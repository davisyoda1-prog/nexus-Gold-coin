//! Public-testnet node for the Nexus proof-of-useful-work chain.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{Path as AxumPath, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use nexus_chain::{
    Address, Block, Chain, ChainConfig, ChainError, Genesis, Hash, NexusProofVerifier, Transaction,
    UsefulWorkVerifier, WorkClaim,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{net::TcpListener, task, time};
use tracing::{info, warn};

const BLOCK_LOG_FILE: &str = "blocks.postcard";
const MAX_BLOCK_BYTES: usize = 64 * 1024 * 1024;
const MAX_MEMPOOL_ITEMS: usize = 10_000;
const MAX_PEERS: usize = 256;
const MAX_FUTURE_BLOCK_SECONDS: u64 = 2 * 60 * 60;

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
}

fn default_sync_interval() -> u64 {
    10
}

fn default_max_reorg_depth() -> u64 {
    64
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

struct NodeInner {
    chain: Mutex<Chain<NexusProofVerifier>>,
    store: Mutex<BlockStore>,
    transactions: Mutex<BTreeMap<Hash, Transaction>>,
    work: Mutex<BTreeMap<Hash, WorkClaim>>,
    peers: RwLock<BTreeSet<String>>,
    client: reqwest::Client,
    public_url: String,
    max_reorg_depth: u64,
}

#[derive(Clone)]
pub struct Node {
    inner: Arc<NodeInner>,
}

impl Node {
    pub fn open(config: &NodeConfig) -> Result<Self, NodeError> {
        let mut chain = Chain::new(config.genesis()?, NexusProofVerifier)?;
        let mut store = BlockStore::open(&config.data_dir)?;
        store.replay(&mut chain)?;
        let peers = config
            .peers
            .iter()
            .map(|peer| normalize_peer(peer))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            inner: Arc::new(NodeInner {
                chain: Mutex::new(chain),
                store: Mutex::new(store),
                transactions: Mutex::new(BTreeMap::new()),
                work: Mutex::new(BTreeMap::new()),
                peers: RwLock::new(peers),
                client: reqwest::Client::new(),
                public_url: normalize_peer(&config.public_url)?,
                max_reorg_depth: config.max_reorg_depth,
            }),
        })
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/health", get(health))
            .route("/v1/status", get(status))
            .route("/v1/accounts/{address}", get(account))
            .route("/v1/blocks/{height}", get(block_at))
            .route("/v1/blocks", post(submit_block))
            .route("/v1/transactions", post(submit_transaction))
            .route("/v1/work", post(submit_work))
            .route("/v1/mempool", get(mempool))
            .route("/v1/mine", post(mine))
            .route("/v1/peers", get(peers).post(add_peer))
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BLOCK_BYTES))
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
            let mut candidate = Vec::with_capacity(remote.height as usize);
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
            if candidate.len() != remote.height as usize {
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
    axum::serve(listener, node.router())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn health() -> StatusCode {
    StatusCode::NO_CONTENT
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

async fn submit_transaction(
    State(node): State<Node>,
    Json(transaction): Json<Transaction>,
) -> ApiResult<HashResponse> {
    let id = node.validate_pending_transaction(&transaction)?;
    let mut transactions = node.lock_transactions()?;
    if transactions.len() >= MAX_MEMPOOL_ITEMS && !transactions.contains_key(&id) {
        return Err(ApiError::capacity("transaction mempool is full"));
    }
    transactions.insert(id, transaction);
    Ok(Json(HashResponse { hash: id }))
}

async fn submit_work(
    State(node): State<Node>,
    Json(claim): Json<WorkClaim>,
) -> ApiResult<HashResponse> {
    let id = claim.job_id;
    let mut work = node.lock_work()?;
    if work.len() >= MAX_MEMPOOL_ITEMS && !work.contains_key(&id) {
        return Err(ApiError::capacity("work mempool is full"));
    }
    work.insert(id, claim);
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
    Json(request): Json<MineRequest>,
) -> ApiResult<HashResponse> {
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
    Json(block): Json<Block>,
) -> ApiResult<HashResponse> {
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
    Json(request): Json<AddPeerRequest>,
) -> ApiResult<Vec<String>> {
    let peer = normalize_peer(&request.url)?;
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
    let peer = peer.trim_end_matches('/');
    if !(peer.starts_with("http://") || peer.starts_with("https://")) {
        return Err(NodeError::Configuration(
            "peer URLs must start with http:// or https://".into(),
        ));
    }
    Ok(peer.to_owned())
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
    use ed25519_dalek::SigningKey;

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
        Address::from(&SigningKey::from_bytes(&[byte; 32]))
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
        };
        let genesis = config.genesis().unwrap();
        assert_eq!(genesis.config.treasury_share_bps, 500);
        assert_eq!(genesis.config.treasury_address, address(9));
        assert_eq!(genesis.allocations[&address(1)], 1_000);
    }

    #[test]
    fn accepted_blocks_replay_from_durable_log() {
        let directory = tempfile::tempdir().unwrap();
        let owner = SigningKey::from_bytes(&[1; 32]);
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
        };
        let node = Node::open(&config).unwrap();
        let owner = SigningKey::from_bytes(&[1; 32]);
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
    }

    #[test]
    fn rejects_invalid_peer_urls_and_oversized_treasury_shares() {
        assert!(normalize_peer("127.0.0.1:8080").is_err());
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
        };
        assert!(config.genesis().is_err());
    }
}
