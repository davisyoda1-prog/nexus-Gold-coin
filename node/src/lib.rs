//! Public-testnet node for the Nexus proof-of-useful-work chain.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{connect_info::ConnectInfo, DefaultBodyLimit, Path as AxumPath, State},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use nexus_chain::{
    Address, Block, Chain, ChainConfig, ChainError, Genesis, Hash, NexusProofVerifier,
    PendingJobInfo, Transaction, UsefulWorkVerifier, WorkClaim,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::{net::TcpListener, task, time};
use tower::{limit::GlobalConcurrencyLimitLayer, ServiceBuilder};
use tower_http::timeout::TimeoutLayer;
use tracing::{info, warn};

const BLOCK_LOG_FILE: &str = "blocks.postcard";
const MAX_BLOCK_BYTES: usize = 64 * 1024 * 1024;
const MAX_TRANSACTION_BYTES: usize = 16 * 1024 * 1024;
const MAX_WORK_BYTES: usize = 32 * 1024 * 1024;
const MAX_ADMIN_BYTES: usize = 4 * 1024;
const MAX_MEMPOOL_ITEMS: usize = 10_000;
const MAX_PEERS: usize = 256;
const MAX_RATE_CLIENTS: usize = 10_000;
const MAX_FUTURE_BLOCK_SECONDS: u64 = 2 * 60 * 60;
const MIN_ADMIN_TOKEN_LENGTH: usize = 32;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodeConfig {
    pub network_name: String,
    pub listen: SocketAddr,
    pub public_url: String,
    pub data_dir: PathBuf,
    pub peers: Vec<String>,
    pub treasury_address: String,
    pub faucet_address: String,
    pub faucet_balance: u64,
    pub block_reward: u64,
    pub max_supply: u64,
    pub minimum_job_bounty: u64,
    pub treasury_share_percent: u8,
    #[serde(default = "default_sync_interval")]
    pub sync_interval_seconds: u64,
    #[serde(default = "default_max_reorg_depth")]
    pub max_reorg_depth: u64,
    #[serde(default)]
    pub admin_token_env: Option<String>,
    #[serde(default = "default_rpc_rate_limit")]
    pub rpc_rate_limit_per_minute: u32,
    #[serde(default = "default_rpc_concurrency")]
    pub rpc_max_concurrent_requests: usize,
    #[serde(default = "default_rpc_timeout")]
    pub rpc_timeout_seconds: u64,
}

fn default_sync_interval() -> u64 {
    10
}

fn default_max_reorg_depth() -> u64 {
    64
}

fn default_rpc_rate_limit() -> u32 {
    120
}

fn default_rpc_concurrency() -> usize {
    64
}

fn default_rpc_timeout() -> u64 {
    30
}

impl NodeConfig {
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, NodeError> {
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    }

    pub fn genesis(&self) -> Result<Genesis, NodeError> {
        if self.treasury_share_percent > 100 {
            return Err(NodeError::Configuration(
                "treasury_share_percent cannot exceed 100".into(),
            ));
        }
        let treasury_address = parse_address(&self.treasury_address)?;
        let faucet_address = parse_address(&self.faucet_address)?;
        Ok(Genesis {
            config: ChainConfig {
                chain_id: Hash::digest(self.network_name.as_bytes()),
                block_reward: self.block_reward,
                max_supply: self.max_supply,
                minimum_job_bounty: self.minimum_job_bounty,
                treasury_share_bps: self.treasury_share_percent as u16 * 100,
                treasury_address,
            },
            allocations: BTreeMap::from([(faucet_address, self.faucet_balance)]),
        })
    }
}

fn parse_address(value: &str) -> Result<Address, NodeError> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|error| NodeError::Configuration(format!("invalid address: {error}")))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| NodeError::Configuration("addresses must contain 32 bytes".into()))?;
    Ok(Address(bytes))
}

struct BlockStore {
    file: File,
    path: PathBuf,
}

impl BlockStore {
    fn open(data_dir: &Path) -> Result<Self, NodeError> {
        fs::create_dir_all(data_dir)?;
        let path = data_dir.join(BLOCK_LOG_FILE);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self { file, path })
    }

    fn replay<V: UsefulWorkVerifier>(&mut self, chain: &mut Chain<V>) -> Result<(), NodeError> {
        self.file.seek(SeekFrom::Start(0))?;
        loop {
            let mut length = [0_u8; 4];
            match self.file.read_exact(&mut length) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(error) => return Err(error.into()),
            }
            let length = u32::from_le_bytes(length) as usize;
            if length > MAX_BLOCK_BYTES {
                return Err(NodeError::CorruptBlockLog(format!(
                    "block record is {length} bytes"
                )));
            }
            let mut bytes = vec![0; length];
            self.file.read_exact(&mut bytes)?;
            let block: Block = postcard::from_bytes(&bytes)?;
            chain.add_block(block)?;
        }
        Ok(())
    }

    fn append_then<T>(
        &mut self,
        block: &Block,
        operation: impl FnOnce() -> Result<T, ChainError>,
    ) -> Result<T, NodeError> {
        let bytes = postcard::to_stdvec(block)?;
        if bytes.len() > MAX_BLOCK_BYTES {
            return Err(NodeError::BlockTooLarge(bytes.len()));
        }
        let original_length = self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&(bytes.len() as u32).to_le_bytes())?;
        self.file.write_all(&bytes)?;
        self.file.sync_data()?;
        match operation() {
            Ok(value) => Ok(value),
            Err(error) => {
                self.file.set_len(original_length)?;
                self.file.sync_data()?;
                Err(error.into())
            }
        }
    }

    fn replace(&mut self, blocks: &[Block]) -> Result<(), NodeError> {
        let temporary_path = self.path.with_extension("postcard.tmp");
        let mut temporary = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temporary_path)?;
        for block in blocks {
            let bytes = postcard::to_stdvec(block)?;
            if bytes.len() > MAX_BLOCK_BYTES {
                return Err(NodeError::BlockTooLarge(bytes.len()));
            }
            temporary.write_all(&(bytes.len() as u32).to_le_bytes())?;
            temporary.write_all(&bytes)?;
        }
        temporary.sync_all()?;
        fs::rename(&temporary_path, &self.path)?;
        self.file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        Ok(())
    }
}

#[derive(Default)]
struct Metrics {
    accepted_blocks: AtomicU64,
    accepted_transactions: AtomicU64,
    rejected_transactions: AtomicU64,
    accepted_work: AtomicU64,
    rejected_work: AtomicU64,
    authentication_failures: AtomicU64,
    rate_limited_requests: AtomicU64,
}

struct RateWindow {
    started: Instant,
    requests: u32,
}

struct NodeInner {
    chain: Mutex<Chain<NexusProofVerifier>>,
    store: Mutex<BlockStore>,
    transactions: Mutex<BTreeMap<Hash, Transaction>>,
    work: Mutex<BTreeMap<Hash, WorkClaim>>,
    peers: RwLock<BTreeSet<String>>,
    client: reqwest::Client,
    public_url: String,
    max_reorg_depth: u64,
    admin_token_hash: Option<[u8; 32]>,
    rpc_rate_limit_per_minute: u32,
    rpc_timeout: Duration,
    rpc_max_concurrent_requests: usize,
    rate_windows: Mutex<BTreeMap<IpAddr, RateWindow>>,
    metrics: Metrics,
}

#[derive(Clone)]
pub struct Node {
    inner: Arc<NodeInner>,
}

impl Node {
    pub fn open(config: &NodeConfig) -> Result<Self, NodeError> {
        if config.rpc_rate_limit_per_minute == 0 {
            return Err(NodeError::Configuration(
                "rpc_rate_limit_per_minute must be positive".into(),
            ));
        }
        if config.rpc_max_concurrent_requests == 0 {
            return Err(NodeError::Configuration(
                "rpc_max_concurrent_requests must be positive".into(),
            ));
        }
        if config.rpc_timeout_seconds == 0 {
            return Err(NodeError::Configuration(
                "rpc_timeout_seconds must be positive".into(),
            ));
        }
        if !config.listen.ip().is_loopback() && config.admin_token_env.is_none() {
            return Err(NodeError::Configuration(
                "admin_token_env is required when listening beyond localhost".into(),
            ));
        }
        let mut chain = Chain::new(config.genesis()?, NexusProofVerifier)?;
        let mut store = BlockStore::open(&config.data_dir)?;
        store.replay(&mut chain)?;
        let peers = config
            .peers
            .iter()
            .map(|peer| normalize_peer(peer))
            .collect::<Result<_, _>>()?;
        let admin_token_hash = load_admin_token(config.admin_token_env.as_deref())?;
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(config.rpc_timeout_seconds))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            inner: Arc::new(NodeInner {
                chain: Mutex::new(chain),
                store: Mutex::new(store),
                transactions: Mutex::new(BTreeMap::new()),
                work: Mutex::new(BTreeMap::new()),
                peers: RwLock::new(peers),
                client,
                public_url: normalize_peer(&config.public_url)?,
                max_reorg_depth: config.max_reorg_depth,
                admin_token_hash,
                rpc_rate_limit_per_minute: config.rpc_rate_limit_per_minute,
                rpc_timeout: Duration::from_secs(config.rpc_timeout_seconds),
                rpc_max_concurrent_requests: config.rpc_max_concurrent_requests,
                rate_windows: Mutex::new(BTreeMap::new()),
                metrics: Metrics::default(),
            }),
        })
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/health", get(health))
            .route("/metrics", get(metrics))
            .route("/v1/status", get(status))
            .route("/v1/accounts/{address}", get(account))
            .route("/v1/blocks/{height}", get(block_at))
            .route("/v1/explorer/blocks/{height}", get(block_summary))
            .route("/v1/jobs", get(pending_jobs))
            .route("/v1/jobs/{id}", get(pending_job))
            .route(
                "/v1/blocks",
                post(submit_block).layer(DefaultBodyLimit::max(MAX_BLOCK_BYTES)),
            )
            .route(
                "/v1/transactions",
                post(submit_transaction).layer(DefaultBodyLimit::max(MAX_TRANSACTION_BYTES)),
            )
            .route(
                "/v1/work",
                post(submit_work).layer(DefaultBodyLimit::max(MAX_WORK_BYTES)),
            )
            .route("/v1/mempool", get(mempool))
            .route(
                "/v1/mine",
                post(mine).layer(DefaultBodyLimit::max(MAX_ADMIN_BYTES)),
            )
            .route(
                "/v1/peers",
                get(peers)
                    .post(add_peer)
                    .layer(DefaultBodyLimit::max(MAX_ADMIN_BYTES)),
            )
            .layer(
                ServiceBuilder::new()
                    .layer(GlobalConcurrencyLimitLayer::new(
                        self.inner.rpc_max_concurrent_requests,
                    ))
                    .layer(TimeoutLayer::with_status_code(
                        StatusCode::REQUEST_TIMEOUT,
                        self.inner.rpc_timeout,
                    )),
            )
            .with_state(self.clone())
    }

    pub fn height(&self) -> Result<u64, NodeError> {
        Ok(self.lock_chain()?.height())
    }

    fn validate_pending_transaction(&self, transaction: &Transaction) -> Result<Hash, NodeError> {
        let id = transaction.id()?;
        self.lock_chain()?.validate_transaction(transaction)?;
        Ok(id)
    }

    fn authorize(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        let Some(expected) = self.inner.admin_token_hash else {
            return Ok(());
        };
        let provided = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(hash_admin_token);
        if provided.is_some_and(|provided| bool::from(expected.ct_eq(&provided))) {
            return Ok(());
        }
        self.inner
            .metrics
            .authentication_failures
            .fetch_add(1, Ordering::Relaxed);
        Err(ApiError::unauthorized(
            "valid bearer authentication is required",
        ))
    }

    fn check_rate_limit(&self, client: Option<SocketAddr>) -> Result<(), ApiError> {
        let client = client
            .map(|address| address.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let now = Instant::now();
        let mut windows = self
            .inner
            .rate_windows
            .lock()
            .map_err(|_| ApiError::internal("rate-limit lock poisoned"))?;
        if windows.len() >= MAX_RATE_CLIENTS && !windows.contains_key(&client) {
            windows
                .retain(|_, window| now.duration_since(window.started) < Duration::from_secs(60));
            if windows.len() >= MAX_RATE_CLIENTS {
                self.inner
                    .metrics
                    .rate_limited_requests
                    .fetch_add(1, Ordering::Relaxed);
                return Err(ApiError::capacity("rate-limit client table is full"));
            }
        }
        let window = windows.entry(client).or_insert(RateWindow {
            started: now,
            requests: 0,
        });
        if now.duration_since(window.started) >= Duration::from_secs(60) {
            window.started = now;
            window.requests = 0;
        }
        if window.requests >= self.inner.rpc_rate_limit_per_minute {
            self.inner
                .metrics
                .rate_limited_requests
                .fetch_add(1, Ordering::Relaxed);
            return Err(ApiError::capacity("client request rate exceeded"));
        }
        window.requests += 1;
        Ok(())
    }

    fn accept_block(&self, block: Block) -> Result<Hash, NodeError> {
        validate_future_timestamp(block.timestamp)?;
        let included_transactions = block
            .transactions
            .iter()
            .map(Transaction::id)
            .collect::<Result<Vec<_>, _>>()?;
        let included_work = block
            .work
            .iter()
            .map(|claim| claim.job_id)
            .collect::<Vec<_>>();
        let block_for_chain = block.clone();
        let mut chain = self.lock_chain()?;
        let mut store = self.lock_store()?;
        let hash = store.append_then(&block, || chain.add_block(block_for_chain))?;
        self.inner
            .metrics
            .accepted_blocks
            .fetch_add(1, Ordering::Relaxed);
        let mut transactions = self.lock_transactions()?;
        for id in included_transactions {
            transactions.remove(&id);
        }
        drop(transactions);
        let mut work = self.lock_work()?;
        for id in included_work {
            work.remove(&id);
        }
        Ok(hash)
    }

    fn accept_branch(&self, blocks: Vec<Block>, expected_tip: Hash) -> Result<bool, NodeError> {
        for block in &blocks {
            validate_future_timestamp(block.timestamp)?;
        }
        let included_transactions = blocks
            .iter()
            .flat_map(|block| block.transactions.iter())
            .map(Transaction::id)
            .collect::<Result<Vec<_>, _>>()?;
        let included_work = blocks
            .iter()
            .flat_map(|block| block.work.iter())
            .map(|claim| claim.job_id)
            .collect::<Vec<_>>();
        let mut chain = self.lock_chain()?;
        let Some(candidate) = chain.validate_candidate(blocks, self.inner.max_reorg_depth)? else {
            return Ok(false);
        };
        if candidate.tip() != expected_tip {
            return Err(NodeError::InvalidPeerChain(
                "candidate tip does not match advertised tip".into(),
            ));
        }
        self.lock_store()?.replace(candidate.blocks())?;
        *chain = candidate;
        let mut transactions = self.lock_transactions()?;
        for id in included_transactions {
            transactions.remove(&id);
        }
        drop(transactions);
        let mut work = self.lock_work()?;
        for id in included_work {
            work.remove(&id);
        }
        Ok(true)
    }

    async fn broadcast_block(&self, block: &Block) {
        let peers = match self.inner.peers.read() {
            Ok(peers) => peers.clone(),
            Err(_) => {
                warn!("peer lock poisoned; block was not broadcast");
                return;
            }
        };
        for peer in peers {
            if peer == self.inner.public_url {
                continue;
            }
            let result = self
                .inner
                .client
                .post(format!("{peer}/v1/blocks"))
                .json(block)
                .send()
                .await;
            if let Err(error) = result {
                warn!(%peer, %error, "failed to broadcast block");
            }
        }
    }

    async fn sync_once(&self) {
        let peers = match self.inner.peers.read() {
            Ok(peers) => peers.clone(),
            Err(_) => return,
        };
        for peer in peers {
            let Ok(response) = self
                .inner
                .client
                .get(format!("{peer}/v1/status"))
                .send()
                .await
            else {
                continue;
            };
            let Ok(remote) = response.json::<StatusResponse>().await else {
                continue;
            };
            let (local_height, local_chain_id, local_genesis) = match self.lock_chain() {
                Ok(chain) => (chain.height(), chain.chain_id(), chain.genesis_hash()),
                Err(_) => return,
            };
            if remote.chain_id != local_chain_id || remote.genesis_hash != local_genesis {
                warn!(%peer, "peer has a different genesis");
                continue;
            }
            if local_height >= remote.height {
                continue;
            }
            let mut candidate = Vec::new();
            for height in 1..=remote.height {
                let Ok(response) = self
                    .inner
                    .client
                    .get(format!("{peer}/v1/blocks/{height}"))
                    .send()
                    .await
                else {
                    break;
                };
                let Ok(block) = response.json::<Block>().await else {
                    break;
                };
                candidate.push(block);
            }
            if u64::try_from(candidate.len()).ok() != Some(remote.height) {
                continue;
            }
            if let Err(error) = self.accept_branch(candidate, remote.tip) {
                warn!(%peer, %error, "failed to import peer branch");
            }
        }
    }

    fn lock_chain(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Chain<NexusProofVerifier>>, NodeError> {
        self.inner
            .chain
            .lock()
            .map_err(|_| NodeError::Internal("chain lock poisoned".into()))
    }

    fn lock_store(&self) -> Result<std::sync::MutexGuard<'_, BlockStore>, NodeError> {
        self.inner
            .store
            .lock()
            .map_err(|_| NodeError::Internal("store lock poisoned".into()))
    }

    fn lock_transactions(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<Hash, Transaction>>, NodeError> {
        self.inner
            .transactions
            .lock()
            .map_err(|_| NodeError::Internal("transaction lock poisoned".into()))
    }

    fn lock_work(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<Hash, WorkClaim>>, NodeError> {
        self.inner
            .work
            .lock()
            .map_err(|_| NodeError::Internal("work lock poisoned".into()))
    }
}

pub async fn serve(config: NodeConfig) -> Result<(), NodeError> {
    let node = Node::open(&config)?;
    let listener = TcpListener::bind(config.listen).await?;
    let sync_node = node.clone();
    let sync_interval = config.sync_interval_seconds.max(1);
    tokio::spawn(async move {
        let mut interval = time::interval(time::Duration::from_secs(sync_interval));
        loop {
            interval.tick().await;
            sync_node.sync_once().await;
        }
    });
    info!(listen = %config.listen, network = %config.network_name, "Nexus testnet node started");
    axum::serve(
        listener,
        node.router()
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("failed to register SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn health() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn metrics(State(node): State<Node>) -> Result<impl IntoResponse, ApiError> {
    let chain = node.lock_chain()?;
    let body = format!(
        concat!(
            "# TYPE nexus_gold_height gauge\n",
            "nexus_gold_height {}\n",
            "# TYPE nexus_gold_total_supply gauge\n",
            "nexus_gold_total_supply {}\n",
            "# TYPE nexus_gold_accepted_blocks_total counter\n",
            "nexus_gold_accepted_blocks_total {}\n",
            "# TYPE nexus_gold_accepted_transactions_total counter\n",
            "nexus_gold_accepted_transactions_total {}\n",
            "# TYPE nexus_gold_rejected_transactions_total counter\n",
            "nexus_gold_rejected_transactions_total {}\n",
            "# TYPE nexus_gold_accepted_work_total counter\n",
            "nexus_gold_accepted_work_total {}\n",
            "# TYPE nexus_gold_rejected_work_total counter\n",
            "nexus_gold_rejected_work_total {}\n",
            "# TYPE nexus_gold_authentication_failures_total counter\n",
            "nexus_gold_authentication_failures_total {}\n",
            "# TYPE nexus_gold_rate_limited_requests_total counter\n",
            "nexus_gold_rate_limited_requests_total {}\n"
        ),
        chain.height(),
        chain.total_supply(),
        node.inner.metrics.accepted_blocks.load(Ordering::Relaxed),
        node.inner
            .metrics
            .accepted_transactions
            .load(Ordering::Relaxed),
        node.inner
            .metrics
            .rejected_transactions
            .load(Ordering::Relaxed),
        node.inner.metrics.accepted_work.load(Ordering::Relaxed),
        node.inner.metrics.rejected_work.load(Ordering::Relaxed),
        node.inner
            .metrics
            .authentication_failures
            .load(Ordering::Relaxed),
        node.inner
            .metrics
            .rate_limited_requests
            .load(Ordering::Relaxed),
    );
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        body,
    ))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StatusResponse {
    pub chain_id: Hash,
    pub genesis_hash: Hash,
    pub height: u64,
    pub finalized_height: u64,
    pub tip: Hash,
    pub total_supply: u64,
    pub pending_transactions: usize,
    pub pending_work: usize,
    pub peers: usize,
    pub admin_auth_enabled: bool,
    pub rpc_rate_limit_per_minute: u32,
}

async fn status(State(node): State<Node>) -> ApiResult<StatusResponse> {
    let chain = node.lock_chain()?;
    Ok(Json(StatusResponse {
        chain_id: chain.chain_id(),
        genesis_hash: chain.genesis_hash(),
        height: chain.height(),
        finalized_height: chain.height().saturating_sub(node.inner.max_reorg_depth),
        tip: chain.tip(),
        total_supply: chain.total_supply(),
        pending_transactions: node.lock_transactions()?.len(),
        pending_work: node.lock_work()?.len(),
        peers: node
            .inner
            .peers
            .read()
            .map_err(|_| NodeError::Internal("peer lock poisoned".into()))?
            .len(),
        admin_auth_enabled: node.inner.admin_token_hash.is_some(),
        rpc_rate_limit_per_minute: node.inner.rpc_rate_limit_per_minute,
    }))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountResponse {
    pub address: String,
    pub balance: u64,
    pub next_nonce: u64,
}

async fn account(
    State(node): State<Node>,
    AxumPath(address): AxumPath<String>,
) -> ApiResult<AccountResponse> {
    let parsed = parse_address(&address)?;
    let chain = node.lock_chain()?;
    Ok(Json(AccountResponse {
        address: hex::encode(parsed.0),
        balance: chain.balance(parsed),
        next_nonce: chain.next_nonce(parsed),
    }))
}

async fn block_at(State(node): State<Node>, AxumPath(height): AxumPath<u64>) -> ApiResult<Block> {
    if height == 0 {
        return Err(ApiError::not_found(
            "genesis is represented by configuration",
        ));
    }
    let chain = node.lock_chain()?;
    let block = chain
        .blocks()
        .get((height - 1) as usize)
        .cloned()
        .ok_or_else(|| ApiError::not_found("block not found"))?;
    Ok(Json(block))
}

#[derive(Debug, Serialize)]
pub struct TransactionSummary {
    pub id: Hash,
    pub kind: &'static str,
    pub sender: String,
    pub nonce: u64,
    pub recipient: Option<String>,
    pub amount: Option<u64>,
    pub bounty: Option<u64>,
    pub fee: u64,
    pub program_hash: Option<Hash>,
}

#[derive(Debug, Serialize)]
pub struct WorkSummary {
    pub job_id: Hash,
    pub public_output_bytes: usize,
    pub proof_bytes: usize,
}

#[derive(Debug, Serialize)]
pub struct BlockSummary {
    pub hash: Hash,
    pub height: u64,
    pub parent: Hash,
    pub timestamp: u64,
    pub miner: String,
    pub transaction_count: usize,
    pub work_count: usize,
    pub transactions: Vec<TransactionSummary>,
    pub work: Vec<WorkSummary>,
}

async fn block_summary(
    State(node): State<Node>,
    AxumPath(height): AxumPath<u64>,
) -> ApiResult<BlockSummary> {
    if height == 0 {
        return Err(ApiError::not_found(
            "genesis is represented by configuration",
        ));
    }
    let chain = node.lock_chain()?;
    let block = chain
        .blocks()
        .get((height - 1) as usize)
        .ok_or_else(|| ApiError::not_found("block not found"))?;
    let transactions = block
        .transactions
        .iter()
        .map(|transaction| {
            let id = transaction.id()?;
            Ok(match transaction {
                Transaction::Transfer { payload, .. } => TransactionSummary {
                    id,
                    kind: "transfer",
                    sender: hex::encode(payload.sender.0),
                    nonce: payload.nonce,
                    recipient: Some(hex::encode(payload.recipient.0)),
                    amount: Some(payload.amount),
                    bounty: None,
                    fee: payload.fee,
                    program_hash: None,
                },
                Transaction::PublishJob { payload, .. } => TransactionSummary {
                    id,
                    kind: "publish_job",
                    sender: hex::encode(payload.sender.0),
                    nonce: payload.nonce,
                    recipient: None,
                    amount: None,
                    bounty: Some(payload.bounty),
                    fee: payload.fee,
                    program_hash: Some(payload.job.program_hash()),
                },
            })
        })
        .collect::<Result<Vec<_>, ChainError>>()?;
    Ok(Json(BlockSummary {
        hash: block.hash()?,
        height: block.height,
        parent: block.parent,
        timestamp: block.timestamp,
        miner: hex::encode(block.miner.0),
        transaction_count: block.transactions.len(),
        work_count: block.work.len(),
        transactions,
        work: block
            .work
            .iter()
            .map(|claim| WorkSummary {
                job_id: claim.job_id,
                public_output_bytes: claim.public_output.len(),
                proof_bytes: claim.proof.len(),
            })
            .collect(),
    }))
}

#[derive(Debug, Serialize)]
pub struct JobSummary {
    pub id: Hash,
    pub owner: String,
    pub bounty: u64,
    pub program_hash: Hash,
    pub program_bytes: usize,
    pub public_input_bytes: usize,
    pub exit_code: u32,
}

async fn pending_jobs(State(node): State<Node>) -> ApiResult<Vec<JobSummary>> {
    let jobs = available_jobs(&node)?;
    Ok(Json(
        jobs.into_iter()
            .map(|pending| JobSummary {
                id: pending.id,
                owner: hex::encode(pending.owner.0),
                bounty: pending.bounty,
                program_hash: pending.job.program_hash(),
                program_bytes: pending.job.program.len(),
                public_input_bytes: pending.job.public_input.len(),
                exit_code: pending.job.exit_code,
            })
            .collect(),
    ))
}

async fn pending_job(
    State(node): State<Node>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<PendingJobInfo> {
    let id = parse_hash(&id)?;
    available_jobs(&node)?
        .into_iter()
        .find(|pending| pending.id == id)
        .map(Json)
        .ok_or_else(|| ApiError::not_found("job not found"))
}

fn available_jobs(node: &Node) -> Result<Vec<PendingJobInfo>, NodeError> {
    let mut jobs = node.lock_chain()?.pending_jobs();
    let transactions = node.lock_transactions()?;
    for transaction in transactions.values() {
        let Transaction::PublishJob { payload, .. } = transaction else {
            continue;
        };
        let id = transaction.id()?;
        if jobs.iter().any(|pending| pending.id == id) {
            continue;
        }
        jobs.push(PendingJobInfo {
            id,
            owner: payload.sender,
            job: payload.job.clone(),
            bounty: payload.bounty,
        });
    }
    Ok(jobs)
}

fn parse_hash(value: &str) -> Result<Hash, ApiError> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|error| ApiError::bad_request(format!("invalid hash: {error}")))?;
    let bytes = bytes
        .try_into()
        .map_err(|_| ApiError::bad_request("hashes must contain 32 bytes"))?;
    Ok(Hash(bytes))
}

async fn submit_transaction(
    State(node): State<Node>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    Json(transaction): Json<Transaction>,
) -> ApiResult<HashResponse> {
    node.check_rate_limit(Some(client))?;
    let id = match node.validate_pending_transaction(&transaction) {
        Ok(id) => id,
        Err(error) => {
            node.inner
                .metrics
                .rejected_transactions
                .fetch_add(1, Ordering::Relaxed);
            return Err(error.into());
        }
    };
    let mut transactions = node.lock_transactions()?;
    if transactions.len() >= MAX_MEMPOOL_ITEMS && !transactions.contains_key(&id) {
        return Err(ApiError::capacity("transaction mempool is full"));
    }
    if has_pending_nonce_conflict(&transactions, id, &transaction) {
        return Err(ApiError::conflict(
            "a different transaction with this sender and nonce is already pending",
        ));
    }
    transactions.insert(id, transaction);
    node.inner
        .metrics
        .accepted_transactions
        .fetch_add(1, Ordering::Relaxed);
    Ok(Json(HashResponse { hash: id }))
}

fn has_pending_nonce_conflict(
    transactions: &BTreeMap<Hash, Transaction>,
    id: Hash,
    transaction: &Transaction,
) -> bool {
    transactions.iter().any(|(pending_id, pending)| {
        *pending_id != id
            && pending.sender() == transaction.sender()
            && pending.nonce() == transaction.nonce()
    })
}

async fn submit_work(
    State(node): State<Node>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    Json(claim): Json<WorkClaim>,
) -> ApiResult<HashResponse> {
    node.check_rate_limit(Some(client))?;
    let id = claim.job_id;
    let known_job =
        node.lock_chain()?.pending_job(id).is_some() || node.lock_transactions()?.contains_key(&id);
    if !known_job {
        node.inner
            .metrics
            .rejected_work
            .fetch_add(1, Ordering::Relaxed);
        return Err(ApiError::bad_request(
            "work claim does not reference a known job",
        ));
    }
    let mut work = node.lock_work()?;
    if work.len() >= MAX_MEMPOOL_ITEMS && !work.contains_key(&id) {
        return Err(ApiError::capacity("work mempool is full"));
    }
    work.insert(id, claim);
    node.inner
        .metrics
        .accepted_work
        .fetch_add(1, Ordering::Relaxed);
    Ok(Json(HashResponse { hash: id }))
}

#[derive(Debug, Serialize)]
struct MempoolResponse {
    transactions: Vec<Transaction>,
    work: Vec<WorkClaim>,
}

async fn mempool(State(node): State<Node>) -> ApiResult<MempoolResponse> {
    Ok(Json(MempoolResponse {
        transactions: node.lock_transactions()?.values().cloned().collect(),
        work: node.lock_work()?.values().cloned().collect(),
    }))
}

#[derive(Debug, Deserialize)]
struct MineRequest {
    miner: String,
    timestamp: Option<u64>,
}

async fn mine(
    State(node): State<Node>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<MineRequest>,
) -> ApiResult<HashResponse> {
    node.check_rate_limit(Some(client))?;
    node.authorize(&headers)?;
    let miner = parse_address(&request.miner)?;
    let timestamp = request.timestamp.unwrap_or(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| NodeError::Internal(error.to_string()))?
            .as_secs(),
    );
    let transactions = node.lock_transactions()?.values().cloned().collect();
    let work = node.lock_work()?.values().take(1).cloned().collect();
    let block = {
        let chain = node.lock_chain()?;
        Block::new(
            chain.height() + 1,
            chain.tip(),
            timestamp,
            miner,
            transactions,
            work,
        )?
    };
    let blocking_node = node.clone();
    let accepted = block.clone();
    let hash = task::spawn_blocking(move || blocking_node.accept_block(accepted))
        .await
        .map_err(|error| NodeError::Internal(error.to_string()))??;
    node.broadcast_block(&block).await;
    Ok(Json(HashResponse { hash }))
}

async fn submit_block(
    State(node): State<Node>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    Json(block): Json<Block>,
) -> ApiResult<HashResponse> {
    node.check_rate_limit(Some(client))?;
    let blocking_node = node.clone();
    let accepted = block.clone();
    let hash = task::spawn_blocking(move || blocking_node.accept_block(accepted))
        .await
        .map_err(|error| NodeError::Internal(error.to_string()))??;
    node.broadcast_block(&block).await;
    Ok(Json(HashResponse { hash }))
}

#[derive(Debug, Serialize)]
struct HashResponse {
    hash: Hash,
}

async fn peers(State(node): State<Node>) -> ApiResult<Vec<String>> {
    let peers = node
        .inner
        .peers
        .read()
        .map_err(|_| NodeError::Internal("peer lock poisoned".into()))?
        .iter()
        .cloned()
        .collect();
    Ok(Json(peers))
}

#[derive(Debug, Deserialize)]
struct AddPeerRequest {
    url: String,
}

async fn add_peer(
    State(node): State<Node>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<AddPeerRequest>,
) -> ApiResult<Vec<String>> {
    node.check_rate_limit(Some(client))?;
    node.authorize(&headers)?;
    let peer = normalize_public_peer(&request.url)?;
    let mut peers = node
        .inner
        .peers
        .write()
        .map_err(|_| NodeError::Internal("peer lock poisoned".into()))?;
    if peers.len() >= MAX_PEERS && !peers.contains(&peer) {
        return Err(ApiError::capacity("peer set is full"));
    }
    peers.insert(peer);
    Ok(Json(peers.iter().cloned().collect()))
}

fn normalize_peer(peer: &str) -> Result<String, NodeError> {
    let url = reqwest::Url::parse(peer)
        .map_err(|error| NodeError::Configuration(format!("invalid peer URL: {error}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(NodeError::Configuration(
            "peer URLs must start with http:// or https://".into(),
        ));
    }
    if url.username() != "" || url.password().is_some() {
        return Err(NodeError::Configuration(
            "peer URLs cannot contain credentials".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() || !matches!(url.path(), "" | "/") {
        return Err(NodeError::Configuration(
            "peer URLs cannot contain paths, queries, or fragments".into(),
        ));
    }
    if url.host_str().is_none() {
        return Err(NodeError::Configuration(
            "peer URLs must contain a host".into(),
        ));
    }
    Ok(peer.trim_end_matches('/').to_owned())
}

fn normalize_public_peer(peer: &str) -> Result<String, NodeError> {
    let normalized = normalize_peer(peer)?;
    let url = reqwest::Url::parse(&normalized)
        .map_err(|error| NodeError::Configuration(format!("invalid peer URL: {error}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| NodeError::Configuration("peer URLs must contain a host".into()))?;
    let address = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().map_err(|_| {
        NodeError::Configuration(
            "dynamically registered peers must use a public IP literal; configure trusted DNS peers in the node configuration"
                .into(),
        )
    })?;
    if !is_public_peer_address(address) {
        return Err(NodeError::Configuration(
            "dynamically registered peers must use a public IP address".into(),
        ));
    }
    Ok(normalized)
}

fn is_public_peer_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !(address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_broadcast()
                || address.is_documentation()
                || address.is_unspecified()
                || address.is_multicast())
        }
        IpAddr::V6(address) => {
            if let Some(address) = address.to_ipv4_mapped() {
                return is_public_peer_address(IpAddr::V4(address));
            }
            !(address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || is_unique_local(address)
                || is_link_local_v6(address)
                || is_documentation_v6(address))
        }
    }
}

fn is_unique_local(address: Ipv6Addr) -> bool {
    address.octets()[0] & 0xfe == 0xfc
}

fn is_link_local_v6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    segments[0] & 0xffc0 == 0xfe80
}

fn is_documentation_v6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    segments[0] == 0x2001 && segments[1] == 0x0db8
}

fn load_admin_token(variable: Option<&str>) -> Result<Option<[u8; 32]>, NodeError> {
    let Some(variable) = variable else {
        return Ok(None);
    };
    if variable.is_empty() {
        return Err(NodeError::Configuration(
            "admin_token_env cannot be empty".into(),
        ));
    }
    let token = env::var(variable).map_err(|_| {
        NodeError::Configuration(format!(
            "administrative token environment variable {variable} is not set"
        ))
    })?;
    if token.len() < MIN_ADMIN_TOKEN_LENGTH {
        return Err(NodeError::Configuration(format!(
            "{variable} must contain at least {MIN_ADMIN_TOKEN_LENGTH} characters"
        )));
    }
    Ok(Some(hash_admin_token(&token)))
}

fn hash_admin_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn validate_future_timestamp(timestamp: u64) -> Result<(), NodeError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| NodeError::Internal(error.to_string()))?
        .as_secs();
    if timestamp > now.saturating_add(MAX_FUTURE_BLOCK_SECONDS) {
        return Err(NodeError::InvalidPeerChain(
            "block timestamp is more than two hours in the future".into(),
        ));
    }
    Ok(())
}

type ApiResult<T> = Result<Json<T>, ApiError>;

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn capacity(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }
}

impl<E: Into<NodeError>> From<E> for ApiError {
    fn from(error: E) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: error.into().to_string(),
        }
    }
}

impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        (
            self.status,
            Json(ErrorResponse {
                error: self.message,
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("configuration error: {0}")]
    Configuration(String),
    #[error("chain rejected data: {0}")]
    Chain(#[from] ChainError),
    #[error("block log serialization failed: {0}")]
    Serialization(#[from] postcard::Error),
    #[error("JSON encoding failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP client configuration failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("block log is corrupt: {0}")]
    CorruptBlockLog(String),
    #[error("block is too large: {0} bytes")]
    BlockTooLarge(usize),
    #[error("invalid peer chain: {0}")]
    InvalidPeerChain(String),
    #[error("internal node error: {0}")]
    Internal(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_chain::HybridSigningKey;

    #[derive(Debug, Error)]
    #[error("mock verifier error")]
    struct MockVerifierError;

    #[derive(Clone, Copy)]
    struct MockVerifier;

    impl UsefulWorkVerifier for MockVerifier {
        type Error = MockVerifierError;

        fn verify(
            &self,
            _job: &nexus_chain::Job,
            _claim: &WorkClaim,
            _context: nexus_chain::WorkContext,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    fn address(byte: u8) -> Address {
        Address::from(&key(byte))
    }

    fn key(byte: u8) -> HybridSigningKey {
        HybridSigningKey::from_seeds([byte; 32], [byte.wrapping_add(64); 32])
    }

    fn genesis() -> Genesis {
        Genesis {
            config: ChainConfig {
                chain_id: Hash::digest(b"node-test"),
                block_reward: 100,
                max_supply: 10_000,
                minimum_job_bounty: 10,
                treasury_share_bps: 500,
                treasury_address: address(9),
            },
            allocations: BTreeMap::from([(address(1), 1_000)]),
        }
    }

    #[test]
    fn configuration_builds_disclosed_treasury_genesis() {
        let config = NodeConfig {
            network_name: "nexus-gold-testnet".into(),
            listen: "127.0.0.1:8080".parse().unwrap(),
            public_url: "http://127.0.0.1:8080".into(),
            data_dir: PathBuf::from("unused"),
            peers: vec![],
            treasury_address: hex::encode(address(9).0),
            faucet_address: hex::encode(address(1).0),
            faucet_balance: 1_000,
            block_reward: 100,
            max_supply: 10_000,
            minimum_job_bounty: 10,
            treasury_share_percent: 5,
            sync_interval_seconds: 10,
            max_reorg_depth: 64,
            admin_token_env: None,
            rpc_rate_limit_per_minute: 120,
            rpc_max_concurrent_requests: 64,
            rpc_timeout_seconds: 30,
        };
        let genesis = config.genesis().unwrap();
        assert_eq!(genesis.config.treasury_share_bps, 500);
        assert_eq!(genesis.config.treasury_address, address(9));
        assert_eq!(genesis.allocations[&address(1)], 1_000);
    }

    #[test]
    fn accepted_blocks_replay_from_durable_log() {
        let directory = tempfile::tempdir().unwrap();
        let owner = key(1);
        let miner = address(2);
        let job = nexus_chain::Job {
            program: b"mock-program".to_vec(),
            public_input: vec![],
            exit_code: 0,
        };
        let mut chain = Chain::new(genesis(), MockVerifier).unwrap();
        let transaction = Transaction::signed_job(&owner, chain.chain_id(), job, 25, 3, 0).unwrap();
        let claim = WorkClaim {
            job_id: transaction.id().unwrap(),
            public_output: vec![],
            proof: vec![],
        };
        let block = Block::new(1, chain.tip(), 1, miner, vec![transaction], vec![claim]).unwrap();
        let mut store = BlockStore::open(directory.path()).unwrap();
        let persisted = block.clone();
        store
            .append_then(&block, || chain.add_block(persisted))
            .unwrap();
        assert_eq!(chain.height(), 1);
        drop(store);

        let mut restored = Chain::new(genesis(), MockVerifier).unwrap();
        BlockStore::open(directory.path())
            .unwrap()
            .replay(&mut restored)
            .unwrap();
        assert_eq!(restored.height(), 1);
        assert_eq!(restored.tip(), chain.tip());
        assert_eq!(restored.balance(address(9)), 5);
        assert_eq!(restored.balance(miner), 123);

        let mut reopened = BlockStore::open(directory.path()).unwrap();
        reopened.replace(&[]).unwrap();
        let mut replaced = Chain::new(genesis(), MockVerifier).unwrap();
        BlockStore::open(directory.path())
            .unwrap()
            .replay(&mut replaced)
            .unwrap();
        assert_eq!(replaced.height(), 0);
    }

    #[test]
    fn rejects_invalid_transactions_before_mempool_admission() {
        let directory = tempfile::tempdir().unwrap();
        let config = NodeConfig {
            network_name: "node-test".into(),
            listen: "127.0.0.1:8080".parse().unwrap(),
            public_url: "http://127.0.0.1:8080".into(),
            data_dir: directory.path().into(),
            peers: vec![],
            treasury_address: hex::encode(address(9).0),
            faucet_address: hex::encode(address(1).0),
            faucet_balance: 1_000,
            block_reward: 100,
            max_supply: 10_000,
            minimum_job_bounty: 10,
            treasury_share_percent: 5,
            sync_interval_seconds: 10,
            max_reorg_depth: 64,
            admin_token_env: None,
            rpc_rate_limit_per_minute: 120,
            rpc_max_concurrent_requests: 64,
            rpc_timeout_seconds: 30,
        };
        let node = Node::open(&config).unwrap();
        let owner = key(1);
        let valid = Transaction::signed_transfer(
            &owner,
            config.genesis().unwrap().config.chain_id,
            address(2),
            10,
            1,
            0,
        )
        .unwrap();
        assert!(node.validate_pending_transaction(&valid).is_ok());

        let wrong_chain =
            Transaction::signed_transfer(&owner, Hash([0; 32]), address(2), 10, 1, 0).unwrap();
        assert!(matches!(
            node.validate_pending_transaction(&wrong_chain),
            Err(NodeError::Chain(ChainError::InvalidChainId))
        ));

        let conflicting = Transaction::signed_transfer(
            &owner,
            config.genesis().unwrap().config.chain_id,
            address(3),
            10,
            1,
            0,
        )
        .unwrap();
        let mut pending = BTreeMap::from([(valid.id().unwrap(), valid)]);
        assert!(has_pending_nonce_conflict(
            &pending,
            conflicting.id().unwrap(),
            &conflicting
        ));
        pending.clear();
        assert!(!has_pending_nonce_conflict(
            &pending,
            conflicting.id().unwrap(),
            &conflicting
        ));

        let job = nexus_chain::Job {
            program: b"program".to_vec(),
            public_input: vec![],
            exit_code: 0,
        };
        let publication = Transaction::signed_job(
            &owner,
            config.genesis().unwrap().config.chain_id,
            job.clone(),
            10,
            0,
            0,
        )
        .unwrap();
        let job_id = publication.id().unwrap();
        node.lock_transactions()
            .unwrap()
            .insert(job_id, publication);
        let available = available_jobs(&node).unwrap();
        assert_eq!(available.len(), 1);
        assert_eq!(available[0].id, job_id);
        assert_eq!(available[0].job, job);
    }

    #[test]
    fn rejects_invalid_peer_urls_and_oversized_treasury_shares() {
        assert!(normalize_peer("127.0.0.1:8080").is_err());
        assert!(normalize_peer("http://bootstrap-1:8080").is_ok());
        assert!(normalize_peer("http://user:password@example.com").is_err());
        assert!(normalize_peer("https://example.com/peer").is_err());
        assert!(normalize_public_peer("http://127.0.0.1:8080").is_err());
        assert!(normalize_public_peer("http://10.0.0.1:8080").is_err());
        assert!(normalize_public_peer("http://node.local:8080").is_err());
        assert!(normalize_public_peer("https://example.com:8080").is_err());
        assert!(normalize_public_peer("https://1.1.1.1:8080").is_ok());
        assert!(normalize_public_peer("https://[2606:4700:4700::1111]:8080").is_ok());
        assert!(normalize_public_peer("http://[::1]:8080").is_err());
        assert!(normalize_public_peer("http://[::ffff:127.0.0.1]:8080").is_err());
        assert!(normalize_public_peer("http://[::ffff:10.0.0.1]:8080").is_err());
        assert!(normalize_public_peer("http://[::ffff:1.1.1.1]:8080").is_ok());
        let config = NodeConfig {
            network_name: "bad".into(),
            listen: "127.0.0.1:8080".parse().unwrap(),
            public_url: "http://127.0.0.1:8080".into(),
            data_dir: PathBuf::from("unused"),
            peers: vec![],
            treasury_address: hex::encode(address(9).0),
            faucet_address: hex::encode(address(1).0),
            faucet_balance: 1,
            block_reward: 1,
            max_supply: 10,
            minimum_job_bounty: 1,
            treasury_share_percent: 101,
            sync_interval_seconds: 10,
            max_reorg_depth: 64,
            admin_token_env: None,
            rpc_rate_limit_per_minute: 120,
            rpc_max_concurrent_requests: 64,
            rpc_timeout_seconds: 30,
        };
        assert!(config.genesis().is_err());

        let mut exposed = config;
        exposed.treasury_share_percent = 5;
        exposed.listen = "0.0.0.0:8080".parse().unwrap();
        assert!(matches!(
            Node::open(&exposed),
            Err(NodeError::Configuration(message))
                if message == "admin_token_env is required when listening beyond localhost"
        ));
    }

    #[test]
    fn loads_admin_tokens_and_limits_clients() {
        const VARIABLE: &str = "NEXUS_GOLD_TEST_ADMIN_TOKEN";
        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        env::set_var(VARIABLE, TOKEN);
        assert_eq!(
            load_admin_token(Some(VARIABLE)).unwrap(),
            Some(hash_admin_token(TOKEN))
        );
        env::remove_var(VARIABLE);

        let directory = tempfile::tempdir().unwrap();
        let config = NodeConfig {
            network_name: "node-test".into(),
            listen: "127.0.0.1:8080".parse().unwrap(),
            public_url: "http://127.0.0.1:8080".into(),
            data_dir: directory.path().into(),
            peers: vec![],
            treasury_address: hex::encode(address(9).0),
            faucet_address: hex::encode(address(1).0),
            faucet_balance: 1_000,
            block_reward: 100,
            max_supply: 10_000,
            minimum_job_bounty: 10,
            treasury_share_percent: 5,
            sync_interval_seconds: 10,
            max_reorg_depth: 64,
            admin_token_env: None,
            rpc_rate_limit_per_minute: 1,
            rpc_max_concurrent_requests: 1,
            rpc_timeout_seconds: 1,
        };
        let node = Node::open(&config).unwrap();
        let client = "203.0.113.1:1234".parse().unwrap();
        assert!(node.check_rate_limit(Some(client)).is_ok());
        assert!(node.check_rate_limit(Some(client)).is_err());
    }
}
