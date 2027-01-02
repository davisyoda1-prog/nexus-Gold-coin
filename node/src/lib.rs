//! Public-testnet node for the Nexus proof-of-useful-work chain.

use std::{
    cmp::Ordering as CmpOrdering,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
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
    body::{Body, Bytes},
    extract::{connect_info::ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, State},
    http::{header::AUTHORIZATION, header::CONTENT_TYPE, HeaderMap, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use nexus_chain::{
    commitment_seal, protocol_fallback_job, protocol_fallback_job_id, Address, Block, Chain,
    ChainConfig, ChainError, ChainSnapshot, Genesis, Hash, HybridPublicKey, Job,
    NexusProofVerifier, PendingJobInfo, Transaction, TransactionAuth, UsefulWorkVerifier,
    WorkClaim, DEFAULT_MINIMUM_TRACE_ROWS, DEFAULT_MINIMUM_WORK_DIFFICULTY,
    DEFAULT_TARGET_BLOCK_SECONDS,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::{
    net::TcpListener,
    sync::{mpsc, Semaphore},
    task, time,
};
use tower::{limit::GlobalConcurrencyLimitLayer, ServiceBuilder};
use tower_http::timeout::TimeoutLayer;
use tracing::{info, warn};

const BLOCK_LOG_FILE: &str = "blocks.postcard";
const BLOCK_LOCK_FILE: &str = "blocks.lock";
const STATE_SNAPSHOT_FILE: &str = "state.snapshot.postcard";
const SNAPSHOT_INTERVAL_BLOCKS: u64 = 32;
const MAX_SNAPSHOT_BYTES: usize = 128 * 1024 * 1024;
const MAX_BLOCK_BYTES: usize = 16 * 1024 * 1024;
const MAX_BLOCK_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_TRANSACTION_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORK_BYTES: usize = 8 * 1024 * 1024;
const MAX_STATUS_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_ANNOUNCE_RESPONSE_BYTES: usize = 1024;
const MAX_ADMIN_BYTES: usize = 4 * 1024;
const MAX_MEMPOOL_ITEMS: usize = 2_000;
const MAX_MEMPOOL_PER_SENDER: usize = 64;
const MAX_MEMPOOL_BYTES_PER_SENDER: usize = 4 * 1024 * 1024;
const MAX_TRANSACTION_POOL_BYTES: usize = 32 * 1024 * 1024;
const MAX_WORK_POOL_BYTES: usize = 32 * 1024 * 1024;
const MAX_WORK_PER_JOB: usize = 16;
const MAX_AUTHENTICATED_FALLBACK_SLOTS: usize = 8;
const MAX_WORK_PER_MINER: usize = 64;
const MAX_MEMPOOL_RESPONSE_ITEMS: usize = 200;
const MAX_MEMPOOL_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_JOBS_PAGE_LIMIT: usize = 200;
const MAX_JOBS_RESPONSE_BYTES: usize = 1_500_000;
const MAX_SYNC_BATCH_BLOCKS: u64 = 64;
const MAX_SYNC_BATCH_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONCURRENT_GOSSIP: usize = 16;
const MAX_GOSSIP_QUEUE: usize = 2048;
const MAX_GOSSIP_QUEUE_BYTES: usize = 64 * 1024 * 1024;
// The shared cap also limits work to the chain's four verification slots and
// reserves blocking capacity for other RPCs.
const MAX_CONCURRENT_PUBLIC_OPERATIONS: usize = 4;
const MAX_CONCURRENT_JOB_ADMISSIONS: usize = 2;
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
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default = "default_minimum_trace_rows")]
    pub minimum_trace_rows: u64,
    #[serde(default = "default_minimum_work_difficulty")]
    pub minimum_work_difficulty: u64,
    #[serde(default = "default_target_block_seconds")]
    pub target_block_seconds: u64,
}

fn default_minimum_trace_rows() -> u64 {
    DEFAULT_MINIMUM_TRACE_ROWS
}

fn default_minimum_work_difficulty() -> u64 {
    DEFAULT_MINIMUM_WORK_DIFFICULTY
}

fn default_target_block_seconds() -> u64 {
    DEFAULT_TARGET_BLOCK_SECONDS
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
        let path = path.as_ref();
        let mut config: Self = serde_json::from_slice(&fs::read(path)?)?;
        if config.data_dir.is_relative() {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    config.data_dir = parent.join(&config.data_dir);
                }
            }
        }
        Ok(config)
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
                max_reorg_depth: self.max_reorg_depth,
                minimum_trace_rows: self.minimum_trace_rows,
                minimum_work_difficulty: self.minimum_work_difficulty,
                target_block_seconds: self.target_block_seconds,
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
    snapshot_path: PathBuf,
    last_snapshot_height: u64,
    _lock_file: File,
    broken: bool,
}

impl BlockStore {
    fn open(data_dir: &Path) -> Result<Self, NodeError> {
        let mut created_dirs = Vec::new();
        let mut cursor = data_dir;
        while !cursor.as_os_str().is_empty() && !cursor.exists() {
            created_dirs.push(cursor.to_path_buf());
            let Some(next) = cursor.parent() else {
                break;
            };
            cursor = next;
        }
        if !created_dirs.is_empty() {
            fs::create_dir_all(data_dir)?;
        }
        let lock_file = acquire_directory_lock(data_dir)?;
        let path = data_dir.join(BLOCK_LOG_FILE);
        let snapshot_path = data_dir.join(STATE_SNAPSHOT_FILE);
        let existed = path.exists();
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        if !existed {
            file.sync_all()?;
            File::open(data_dir)?.sync_all()?;
            for dir in created_dirs {
                let parent = match dir.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => parent,
                    _ => Path::new("."),
                };
                File::open(parent)?.sync_all()?;
            }
        }
        Ok(Self {
            file,
            path,
            snapshot_path,
            last_snapshot_height: 0,
            _lock_file: lock_file,
            broken: false,
        })
    }

    fn read_all_blocks(&mut self) -> Result<Vec<Block>, NodeError> {
        self.file.seek(SeekFrom::Start(0))?;
        let mut blocks = Vec::new();
        loop {
            let record_start = self.file.stream_position()?;
            let mut length = [0_u8; 4];
            match self.file.read_exact(&mut length) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    let file_len = self.file.seek(SeekFrom::End(0))?;
                    if file_len > record_start {
                        self.file.set_len(record_start)?;
                        self.file.sync_data()?;
                        self.file.seek(SeekFrom::End(0))?;
                    }
                    break;
                }
                Err(error) => return Err(error.into()),
            }
            let length = u32::from_le_bytes(length) as usize;
            if length > MAX_BLOCK_BYTES {
                return Err(NodeError::CorruptBlockLog(format!(
                    "block record is {length} bytes"
                )));
            }
            let mut bytes = vec![0; length];
            match self.file.read_exact(&mut bytes) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    self.file.set_len(record_start)?;
                    self.file.sync_data()?;
                    self.file.seek(SeekFrom::End(0))?;
                    break;
                }
                Err(error) => return Err(error.into()),
            }
            let block: Block = postcard::from_bytes(&bytes)
                .map_err(|error| NodeError::CorruptBlockLog(error.to_string()))?;
            blocks.push(block);
        }
        Ok(blocks)
    }

    fn load_snapshot(&self) -> Option<ChainSnapshot> {
        let file = File::open(&self.snapshot_path).ok()?;
        let mut bytes = Vec::new();
        file.take(MAX_SNAPSHOT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return None;
        }
        postcard::from_bytes(&bytes).ok()
    }

    fn prepare_snapshot_file(
        snapshot_path: &Path,
        snapshot: &ChainSnapshot,
    ) -> Result<PathBuf, NodeError> {
        let bytes = postcard::to_stdvec(snapshot)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(NodeError::BlockTooLarge(bytes.len()));
        }
        let temporary_path = snapshot_path.with_extension("postcard.tmp");
        let mut options = OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut temporary = options.open(&temporary_path)?;
        temporary.write_all(&bytes)?;
        temporary.sync_all()?;
        Ok(temporary_path)
    }

    fn commit_prepared_snapshot(
        &mut self,
        temporary_path: &Path,
        snapshot_height: u64,
    ) -> Result<(), NodeError> {
        if self.broken {
            let _ = fs::remove_file(temporary_path);
            return Err(NodeError::CorruptBlockLog(
                "block store requires restart after an incomplete rollback".into(),
            ));
        }
        fs::rename(temporary_path, &self.snapshot_path)?;
        if let Some(parent) = self.snapshot_path.parent() {
            if !parent.as_os_str().is_empty() {
                File::open(parent)?.sync_all()?;
            }
        }
        self.last_snapshot_height = snapshot_height;
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn save_snapshot(&mut self, snapshot: &ChainSnapshot) -> Result<(), NodeError> {
        if self.broken {
            return Err(NodeError::CorruptBlockLog(
                "block store requires restart after an incomplete rollback".into(),
            ));
        }
        let temporary_path = Self::prepare_snapshot_file(&self.snapshot_path, snapshot)?;
        self.commit_prepared_snapshot(&temporary_path, snapshot.height())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn replay<V: UsefulWorkVerifier + Clone>(
        &mut self,
        genesis: Genesis,
        verifier: V,
        replay_from_genesis: bool,
    ) -> Result<Chain<V>, NodeError> {
        let (chain, _) = self.replay_with_finalized(genesis, verifier, replay_from_genesis)?;
        Ok(chain)
    }

    fn replay_with_finalized<V: UsefulWorkVerifier + Clone>(
        &mut self,
        genesis: Genesis,
        verifier: V,
        replay_from_genesis: bool,
    ) -> Result<(Chain<V>, Chain<V>), NodeError> {
        let blocks = self.read_all_blocks()?;
        let natural_finalized =
            (blocks.len() as u64).saturating_sub(genesis.config.max_reorg_depth);
        if !replay_from_genesis {
            if let Some(snapshot) = self.load_snapshot() {
                let snap_height = snapshot.height() as usize;
                let effective_finalized =
                    natural_finalized.max(snapshot.committed_finalized_height());
                if snapshot.height() > 0
                    && snapshot.height() <= effective_finalized
                    && snap_height <= blocks.len()
                {
                    let prefix = blocks[..snap_height].to_vec();
                    match Chain::from_snapshot_and_blocks(
                        genesis.clone(),
                        verifier.clone(),
                        snapshot,
                        prefix,
                    ) {
                        Ok(mut chain) => {
                            let mut finalized_chain = None;
                            if (snap_height as u64) == effective_finalized {
                                finalized_chain = Some(chain.clone());
                            }
                            for (offset, block) in
                                blocks.iter().skip(snap_height).cloned().enumerate()
                            {
                                chain.replay_block(block)?;
                                let height = (snap_height + offset + 1) as u64;
                                if height == effective_finalized {
                                    finalized_chain = Some(chain.clone());
                                }
                            }
                            self.last_snapshot_height = snap_height as u64;
                            info!(
                                snapshot_height = snap_height,
                                tip_height = chain.height(),
                                "restored chain from verified finalized state snapshot"
                            );
                            let finalized = match finalized_chain {
                                Some(finalized) => finalized,
                                None => chain.prefix_clone(effective_finalized)?,
                            };
                            return Ok((chain, finalized));
                        }
                        Err(error) => {
                            warn!(%error, "ignoring invalid state snapshot; replaying from genesis");
                        }
                    }
                }
            }
        }
        let mut chain = Chain::new(genesis, verifier)?;
        let mut finalized_chain = if natural_finalized == 0 {
            Some(chain.clone())
        } else {
            None
        };
        for (index, block) in blocks.into_iter().enumerate() {
            chain.replay_block(block)?;
            if (index as u64 + 1) == natural_finalized {
                finalized_chain = Some(chain.clone());
            }
        }
        let finalized = match finalized_chain {
            Some(finalized) => finalized,
            None => chain.prefix_clone(natural_finalized)?,
        };
        Ok((chain, finalized))
    }

    fn append_blocks(&mut self, blocks: &[Block]) -> Result<(), NodeError> {
        if self.broken {
            return Err(NodeError::CorruptBlockLog(
                "block store requires restart after an incomplete rollback".into(),
            ));
        }
        if blocks.is_empty() {
            return Ok(());
        }
        let mut encoded = Vec::with_capacity(blocks.len());
        for block in blocks {
            let bytes = postcard::to_stdvec(block)?;
            if bytes.len() > MAX_BLOCK_BYTES {
                return Err(NodeError::BlockTooLarge(bytes.len()));
            }
            encoded.push(bytes);
        }
        let original_length = self.file.seek(SeekFrom::End(0))?;
        for bytes in encoded {
            if let Err(error) = self
                .file
                .write_all(&(bytes.len() as u32).to_le_bytes())
                .and_then(|()| self.file.write_all(&bytes))
            {
                if self.file.set_len(original_length).is_err() || self.file.sync_data().is_err() {
                    self.broken = true;
                }
                return Err(error.into());
            }
        }
        if let Err(error) = self.file.sync_data() {
            if self.file.set_len(original_length).is_err() || self.file.sync_data().is_err() {
                self.broken = true;
            }
            return Err(error.into());
        }
        Ok(())
    }

    fn replace(&mut self, blocks: &[Arc<Block>]) -> Result<(), NodeError> {
        if self.broken {
            return Err(NodeError::CorruptBlockLog(
                "block store requires restart after an incomplete rollback".into(),
            ));
        }
        let temporary_path = self.path.with_extension("postcard.tmp");
        let mut temporary = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temporary_path)?;
        for block in blocks {
            let bytes = postcard::to_stdvec(block.as_ref())?;
            if bytes.len() > MAX_BLOCK_BYTES {
                return Err(NodeError::BlockTooLarge(bytes.len()));
            }
            temporary.write_all(&(bytes.len() as u32).to_le_bytes())?;
            temporary.write_all(&bytes)?;
        }
        temporary.sync_all()?;
        drop(temporary);
        // Mark store unusable across rename until directory sync and reopen succeed.
        self.broken = true;
        fs::rename(&temporary_path, &self.path)?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                File::open(parent)?.sync_all()?;
            }
        }
        self.file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        if (blocks.len() as u64) < self.last_snapshot_height {
            let _ = fs::remove_file(&self.snapshot_path);
            self.last_snapshot_height = 0;
        }
        self.broken = false;
        Ok(())
    }
}

fn acquire_directory_lock(data_dir: &Path) -> Result<File, NodeError> {
    let lock_path = data_dir.join(BLOCK_LOCK_FILE);
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let error = io::Error::last_os_error();
            return Err(NodeError::Configuration(format!(
                "data directory {} is already locked by another node: {error}",
                data_dir.display()
            )));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|error| {
                NodeError::Configuration(format!(
                    "data directory {} could not be locked: {error}",
                    data_dir.display()
                ))
            })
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
    fork_rejected_finality: AtomicU64,
    gossip_announcements_sent: AtomicU64,
    gossip_blocks_skipped: AtomicU64,
}

#[derive(Clone, Debug)]
struct FinalityConflict {
    peer: String,
    peer_height: u64,
    local_height: u64,
    finalized_height: u64,
}

struct RateWindow {
    started: Instant,
    requests: u32,
}

struct TransactionEntry {
    transaction: Transaction,
    bytes: usize,
    program_hash: Option<Hash>,
}

fn fee_rate_cmp(fee_a: u64, bytes_a: usize, fee_b: u64, bytes_b: usize) -> CmpOrdering {
    let lhs = (fee_a as u128) * (bytes_b.max(1) as u128);
    let rhs = (fee_b as u128) * (bytes_a.max(1) as u128);
    lhs.cmp(&rhs)
}

#[derive(Default)]
struct TransactionPool {
    entries: BTreeMap<Hash, TransactionEntry>,
    total_bytes: usize,
}

impl TransactionPool {
    fn insert(&mut self, id: Hash, transaction: Transaction) -> Result<bool, ApiError> {
        self.insert_with_eviction_check(id, transaction)
            .map(|(inserted, _)| inserted)
    }

    fn insert_with_eviction_check(
        &mut self,
        id: Hash,
        transaction: Transaction,
    ) -> Result<(bool, bool), ApiError> {
        let sender = transaction.sender();
        let bytes = postcard::to_stdvec(&transaction)
            .map_err(NodeError::from)?
            .len();
        if !self.entries.contains_key(&id) {
            let mut sender_count = 0usize;
            let mut sender_bytes = bytes;
            for entry in self.entries.values() {
                if entry.transaction.sender() == sender {
                    sender_count += 1;
                    sender_bytes = sender_bytes.saturating_add(entry.bytes);
                }
            }
            if sender_count >= MAX_MEMPOOL_PER_SENDER || sender_bytes > MAX_MEMPOOL_BYTES_PER_SENDER
            {
                return Err(ApiError::capacity(
                    "sender pending transaction limit exceeded",
                ));
            }
        }
        self.insert_with_limits(
            id,
            transaction,
            MAX_MEMPOOL_ITEMS,
            MAX_TRANSACTION_POOL_BYTES,
        )
    }

    fn insert_with_limits(
        &mut self,
        id: Hash,
        transaction: Transaction,
        max_items: usize,
        max_bytes: usize,
    ) -> Result<(bool, bool), ApiError> {
        let bytes = postcard::to_stdvec(&transaction)
            .map_err(NodeError::from)?
            .len();
        if bytes > max_bytes {
            return Err(ApiError::capacity(
                "transaction exceeds mempool byte budget",
            ));
        }
        let program_hash = match &transaction {
            Transaction::PublishJob { payload, .. } => Some(payload.job.program_hash()),
            Transaction::Transfer { .. } => None,
        };
        if let Some(existing) = self.entries.get(&id) {
            let new_total = self
                .total_bytes
                .saturating_sub(existing.bytes)
                .checked_add(bytes)
                .ok_or_else(|| ApiError::capacity("transaction pool capacity exceeded"))?;
            if new_total > max_bytes {
                return Err(ApiError::capacity(
                    "transaction mempool byte budget is full",
                ));
            }
            self.total_bytes = new_total;
            self.entries.insert(
                id,
                TransactionEntry {
                    transaction,
                    bytes,
                    program_hash,
                },
            );
            return Ok((false, false));
        }

        let needs_count = self.entries.len() >= max_items;
        let needs_bytes = self
            .total_bytes
            .checked_add(bytes)
            .is_none_or(|total| total > max_bytes);
        let mut evicted_ids = Vec::new();
        if needs_count || needs_bytes {
            let candidate_sender = transaction.sender();
            let candidate_nonce = transaction.nonce();
            let candidate_fee = transaction.fee();

            let mut by_sender: BTreeMap<Address, Vec<(u64, Hash, u64, usize)>> = BTreeMap::new();
            for (entry_id, entry) in &self.entries {
                by_sender
                    .entry(entry.transaction.sender())
                    .or_default()
                    .push((
                        entry.transaction.nonce(),
                        *entry_id,
                        entry.transaction.fee(),
                        entry.bytes,
                    ));
            }
            for list in by_sender.values_mut() {
                list.sort_by_key(|(nonce, _, _, _)| *nonce);
            }

            let mut remaining_len = self.entries.len();
            let mut remaining_bytes = self.total_bytes;
            while remaining_len >= max_items
                || remaining_bytes
                    .checked_add(bytes)
                    .is_none_or(|total| total > max_bytes)
            {
                // Evaluate every evictable suffix per sender so high-fee tail nonces cannot
                // shield low/zero-fee ancestor prefixes from eviction.
                let mut best_victim: Option<(Address, usize, u64, usize, Hash)> = None;
                for (sender, list) in &by_sender {
                    if list.is_empty() {
                        continue;
                    }
                    let mut suffix_fee = 0_u64;
                    let mut suffix_bytes = 0_usize;
                    for start_idx in (0..list.len()).rev() {
                        let (nonce, entry_id, entry_fee, entry_bytes) = list[start_idx];
                        if *sender == candidate_sender && nonce < candidate_nonce {
                            break;
                        }
                        suffix_fee = suffix_fee.saturating_add(entry_fee);
                        suffix_bytes = suffix_bytes.saturating_add(entry_bytes);
                        if fee_rate_cmp(suffix_fee, suffix_bytes, candidate_fee, bytes)
                            != CmpOrdering::Less
                        {
                            continue;
                        }
                        let candidate_victim =
                            (*sender, start_idx, suffix_fee, suffix_bytes, entry_id);
                        let is_worse = match best_victim {
                            None => true,
                            Some((_, _, best_fee, best_bytes, best_id)) => {
                                fee_rate_cmp(suffix_fee, suffix_bytes, best_fee, best_bytes)
                                    .then_with(|| best_bytes.cmp(&suffix_bytes))
                                    .then_with(|| entry_id.cmp(&best_id))
                                    == CmpOrdering::Less
                            }
                        };
                        if is_worse {
                            best_victim = Some(candidate_victim);
                        }
                    }
                }

                let Some((victim_sender, start_idx, _, _, _)) = best_victim else {
                    let message = if remaining_len >= max_items {
                        "transaction mempool is full"
                    } else {
                        "transaction mempool byte budget is full"
                    };
                    return Err(ApiError::capacity(message));
                };
                if let Some(list) = by_sender.get_mut(&victim_sender) {
                    let drained = list.drain(start_idx..);
                    for (_, victim_id, _, victim_bytes) in drained {
                        remaining_len -= 1;
                        remaining_bytes = remaining_bytes.saturating_sub(victim_bytes);
                        evicted_ids.push(victim_id);
                    }
                }
            }
        }

        let mut evicted_job = false;
        for victim_id in evicted_ids {
            if let Some(removed) = self.entries.remove(&victim_id) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
                if matches!(removed.transaction, Transaction::PublishJob { .. }) {
                    evicted_job = true;
                }
            }
        }

        let new_total = self
            .total_bytes
            .checked_add(bytes)
            .ok_or_else(|| ApiError::capacity("transaction pool capacity exceeded"))?;
        self.total_bytes = new_total;
        self.entries.insert(
            id,
            TransactionEntry {
                transaction,
                bytes,
                program_hash,
            },
        );
        Ok((true, evicted_job))
    }

    fn remove(&mut self, id: &Hash) {
        if let Some(entry) = self.entries.remove(id) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn contains_key(&self, id: &Hash) -> bool {
        self.entries.contains_key(id)
    }

    fn get(&self, id: &Hash) -> Option<&Transaction> {
        self.entries.get(id).map(|entry| &entry.transaction)
    }

    fn values(&self) -> impl Iterator<Item = &Transaction> {
        self.entries.values().map(|entry| &entry.transaction)
    }

    fn has_pending_nonce_conflict(&self, id: Hash, transaction: &Transaction) -> bool {
        self.entries.iter().any(|(pending_id, entry)| {
            *pending_id != id
                && entry.transaction.sender() == transaction.sender()
                && entry.transaction.nonce() == transaction.nonce()
        })
    }

    fn revalidate(&mut self, chain: &Chain<NexusProofVerifier>) {
        let mut by_sender: BTreeMap<Address, Vec<(Hash, Transaction)>> = BTreeMap::new();
        for (id, entry) in &self.entries {
            by_sender
                .entry(entry.transaction.sender())
                .or_default()
                .push((*id, entry.transaction.clone()));
        }
        let mut keep = BTreeSet::new();
        for (sender, mut list) in by_sender {
            list.sort_by_key(|(_, tx)| tx.nonce());
            let mut expected_nonce = chain.next_nonce(sender);
            let mut available = chain.balance(sender);
            for (id, tx) in list {
                if tx.nonce() != expected_nonce {
                    continue;
                }
                if matches!(tx.auth(), TransactionAuth::Registered { .. })
                    && !chain.is_key_finalized(sender)
                {
                    continue;
                }
                let Ok(cost) = transaction_cost(&tx) else {
                    continue;
                };
                let Ok(debit) = effective_transaction_debit(&tx) else {
                    continue;
                };
                if available < cost {
                    continue;
                }
                if let Some(next_nonce) = expected_nonce.checked_add(1) {
                    available -= debit;
                    expected_nonce = next_nonce;
                    keep.insert(id);
                }
            }
        }
        let entries = std::mem::take(&mut self.entries);
        self.total_bytes = 0;
        for (id, entry) in entries {
            if keep.contains(&id) {
                self.total_bytes += entry.bytes;
                self.entries.insert(id, entry);
            }
        }
    }
}

struct WorkEntry {
    claim: WorkClaim,
    bytes: usize,
    authenticated: bool,
    seq: u64,
}

#[derive(Default)]
struct WorkPool {
    entries: BTreeMap<(Hash, Address, Hash), WorkEntry>,
    total_bytes: usize,
    next_seq: u64,
}

impl WorkPool {
    #[cfg(test)]
    fn insert(
        &mut self,
        job_id: Hash,
        miner: Address,
        parent: Hash,
        claim: WorkClaim,
    ) -> Result<(), NodeError> {
        self.insert_with_auth(job_id, miner, parent, claim, false)
    }

    fn insert_with_auth(
        &mut self,
        job_id: Hash,
        miner: Address,
        parent: Hash,
        claim: WorkClaim,
        authenticated: bool,
    ) -> Result<(), NodeError> {
        let bytes = postcard::to_stdvec(&claim)?.len();
        let key = (job_id, miner, parent);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if let Some(existing) = self.entries.get(&key) {
            let new_total = self
                .total_bytes
                .saturating_sub(existing.bytes)
                .checked_add(bytes)
                .ok_or_else(|| NodeError::Capacity("work pool capacity exceeded".into()))?;
            if new_total > MAX_WORK_POOL_BYTES {
                return Err(NodeError::Capacity(
                    "work mempool byte budget is full".into(),
                ));
            }
            let keep_auth = existing.authenticated || authenticated;
            self.total_bytes = new_total;
            self.entries.insert(
                key,
                WorkEntry {
                    claim,
                    bytes,
                    authenticated: keep_auth,
                    seq,
                },
            );
            return Ok(());
        }
        let is_fallback = job_id == protocol_fallback_job_id();
        let mut evicted_key = None;
        if is_fallback {
            if authenticated {
                let auth_claims = self
                    .entries
                    .iter()
                    .filter(|((j, _, p), entry)| {
                        *j == job_id && *p == parent && entry.authenticated
                    })
                    .count();
                if auth_claims >= MAX_AUTHENTICATED_FALLBACK_SLOTS {
                    return Err(NodeError::Capacity(
                        "authenticated fallback work mempool limit exceeded".into(),
                    ));
                }
            } else {
                let unauth_claims: Vec<_> = self
                    .entries
                    .iter()
                    .filter(|((j, _, p), entry)| {
                        *j == job_id && *p == parent && !entry.authenticated
                    })
                    .map(|(k, entry)| (*k, entry.seq, entry.bytes))
                    .collect();
                if unauth_claims.len() >= MAX_WORK_PER_JOB {
                    // Evict oldest unauthenticated fallback claim so public spam cannot permanently lock out others.
                    if let Some((oldest_key, _, _)) =
                        unauth_claims.into_iter().min_by_key(|(_, seq, _)| *seq)
                    {
                        evicted_key = Some(oldest_key);
                    }
                }
            }
        } else {
            let job_claims = self
                .entries
                .keys()
                .filter(|(j, _, p)| *j == job_id && *p == parent)
                .count();
            if job_claims >= MAX_WORK_PER_JOB {
                return Err(NodeError::Capacity(
                    "per-job work mempool limit exceeded".into(),
                ));
            }
        }
        let miner_claims = self.entries.keys().filter(|(_, m, _)| *m == miner).count();
        if miner_claims >= MAX_WORK_PER_MINER {
            return Err(NodeError::Capacity(
                "per-miner work mempool limit exceeded".into(),
            ));
        }
        let effective_len = self
            .entries
            .len()
            .saturating_sub(usize::from(evicted_key.is_some()));
        if effective_len >= MAX_MEMPOOL_ITEMS {
            return Err(NodeError::Capacity("work mempool is full".into()));
        }
        let evicted_bytes = evicted_key
            .and_then(|k| self.entries.get(&k).map(|entry| entry.bytes))
            .unwrap_or(0);
        let new_total = self
            .total_bytes
            .saturating_sub(evicted_bytes)
            .checked_add(bytes)
            .ok_or_else(|| NodeError::Capacity("work pool capacity exceeded".into()))?;
        if new_total > MAX_WORK_POOL_BYTES {
            return Err(NodeError::Capacity(
                "work mempool byte budget is full".into(),
            ));
        }
        if let Some(k) = evicted_key {
            self.entries.remove(&k);
        }
        self.total_bytes = new_total;
        self.entries.insert(
            key,
            WorkEntry {
                claim,
                bytes,
                authenticated,
                seq,
            },
        );
        Ok(())
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn retain_valid(&mut self, chain: &Chain<NexusProofVerifier>, transactions: &TransactionPool) {
        let tip = chain.tip();
        let entries = std::mem::take(&mut self.entries);
        self.total_bytes = 0;
        for ((job_id, miner, parent), entry) in entries {
            let known_job = job_id == protocol_fallback_job_id()
                || chain.pending_job(job_id).is_some()
                || matches!(
                    transactions.get(&job_id),
                    Some(Transaction::PublishJob { .. })
                );
            if known_job && parent == tip {
                self.total_bytes += entry.bytes;
                self.entries.insert((job_id, miner, parent), entry);
            }
        }
    }
}

enum GossipItem {
    Block(Block),
    Transaction(Transaction),
}

struct GossipBytePermit {
    queued_bytes: Arc<Mutex<usize>>,
    bytes: usize,
}

impl Drop for GossipBytePermit {
    fn drop(&mut self) {
        let mut total = self
            .queued_bytes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *total = total.saturating_sub(self.bytes);
    }
}

struct QueuedGossipItem {
    item: GossipItem,
    _permit: GossipBytePermit,
}

struct NodeInner {
    chain: Mutex<Chain<NexusProofVerifier>>,
    finalized_chain: Mutex<Chain<NexusProofVerifier>>,
    snapshot_path: PathBuf,
    store: Mutex<BlockStore>,
    transactions: Mutex<TransactionPool>,
    work: Mutex<WorkPool>,
    peers: RwLock<BTreeSet<String>>,
    client: reqwest::Client,
    public_url: String,
    admin_token_hash: Option<[u8; 32]>,
    rpc_rate_limit_per_minute: u32,
    rpc_timeout: Duration,
    rpc_max_concurrent_requests: usize,
    blocking_semaphore: Arc<Semaphore>,
    public_expensive_semaphore: Arc<Semaphore>,
    job_admission_semaphore: Arc<Semaphore>,
    gossip_semaphore: Arc<Semaphore>,
    gossip_queued_bytes: Arc<Mutex<usize>>,
    gossip_tx: mpsc::Sender<QueuedGossipItem>,
    gossip_rx: Mutex<Option<mpsc::Receiver<QueuedGossipItem>>>,
    trusted_proxy_ips: Vec<IpAddr>,
    rate_windows: Mutex<BTreeMap<IpAddr, RateWindow>>,
    last_finality_conflict: Mutex<Option<FinalityConflict>>,
    metrics: Metrics,
}

#[derive(Clone)]
pub struct Node {
    inner: Arc<NodeInner>,
}

impl Node {
    pub fn open(config: &NodeConfig) -> Result<Self, NodeError> {
        Self::open_with_options(config, false)
    }

    pub fn open_with_options(
        config: &NodeConfig,
        replay_from_genesis: bool,
    ) -> Result<Self, NodeError> {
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
        let mut store = BlockStore::open(&config.data_dir)?;
        let snapshot_path = store.snapshot_path.clone();
        let (chain, finalized_chain) = store.replay_with_finalized(
            config.genesis()?,
            NexusProofVerifier,
            replay_from_genesis,
        )?;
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
        let (gossip_tx, gossip_rx) = mpsc::channel(MAX_GOSSIP_QUEUE);
        Ok(Self {
            inner: Arc::new(NodeInner {
                chain: Mutex::new(chain),
                finalized_chain: Mutex::new(finalized_chain),
                snapshot_path,
                store: Mutex::new(store),
                transactions: Mutex::new(TransactionPool::default()),
                work: Mutex::new(WorkPool::default()),
                peers: RwLock::new(peers),
                client,
                public_url: normalize_peer(&config.public_url)?,
                admin_token_hash,
                rpc_rate_limit_per_minute: config.rpc_rate_limit_per_minute,
                rpc_timeout: Duration::from_secs(config.rpc_timeout_seconds),
                rpc_max_concurrent_requests: config.rpc_max_concurrent_requests,
                // A single configured slot needs one additional slot so work
                // verification cannot monopolize all shared blocking capacity.
                blocking_semaphore: Arc::new(Semaphore::new(
                    config.rpc_max_concurrent_requests.max(2),
                )),
                public_expensive_semaphore: Arc::new(Semaphore::new(
                    config
                        .rpc_max_concurrent_requests
                        .saturating_sub(1)
                        .clamp(1, MAX_CONCURRENT_PUBLIC_OPERATIONS),
                )),
                job_admission_semaphore: Arc::new(Semaphore::new(
                    config
                        .rpc_max_concurrent_requests
                        .saturating_sub(1)
                        .clamp(1, MAX_CONCURRENT_JOB_ADMISSIONS),
                )),
                gossip_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_GOSSIP)),
                gossip_queued_bytes: Arc::new(Mutex::new(0)),
                gossip_tx,
                gossip_rx: Mutex::new(Some(gossip_rx)),
                trusted_proxy_ips: config
                    .trusted_proxy_ips
                    .iter()
                    .copied()
                    .map(canonical_proxy_ip)
                    .collect(),
                rate_windows: Mutex::new(BTreeMap::new()),
                last_finality_conflict: Mutex::new(None),
                metrics: Metrics::default(),
            }),
        })
    }

    pub fn router(&self) -> Router {
        let rate_limited = Router::new()
            .route("/metrics", get(metrics))
            .route("/v1/status", get(status))
            .route("/v1/accounts/{address}", get(account))
            .route("/v1/accounts/{address}/pending", get(account_pending))
            .route("/v1/transactions/{id}", get(transaction_by_id))
            .route("/v1/transactions/{id}/status", get(transaction_status))
            .route("/v1/explorer/blocks/{height}", get(block_summary))
            .route("/v1/jobs", get(pending_jobs))
            .route("/v1/jobs/fallback", get(fallback_job))
            .route("/v1/jobs/{id}", get(pending_job))
            .route("/v1/blocks/{height}", get(block_at))
            .route(
                "/v1/blocks",
                post(submit_block).layer(DefaultBodyLimit::max(MAX_BLOCK_BYTES)),
            )
            .route(
                "/v1/blocks/announce",
                post(announce_block).layer(DefaultBodyLimit::max(MAX_ADMIN_BYTES)),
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
            .layer(middleware::from_fn_with_state(
                self.clone(),
                rate_limit_middleware,
            ));

        Router::new()
            .route("/health", get(health))
            .merge(rate_limited)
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

    #[cfg(test)]
    fn validate_pending_transaction(&self, transaction: &Transaction) -> Result<Hash, NodeError> {
        let id = transaction.id()?;
        self.lock_chain()?.validate_transaction(transaction)?;
        Ok(id)
    }

    fn is_admin_authorized(&self, headers: &HeaderMap) -> bool {
        let Some(expected) = self.inner.admin_token_hash else {
            return false;
        };
        let provided = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(hash_admin_token);
        provided.is_some_and(|provided| bool::from(expected.ct_eq(&provided)))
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

    fn check_rate_limit(
        &self,
        client: Option<SocketAddr>,
        headers: &HeaderMap,
    ) -> Result<(), ApiError> {
        let client_ip = canonical_rate_limit_ip(resolve_client_ip(
            client
                .map(|address| address.ip())
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            headers,
            &self.inner.trusted_proxy_ips,
        )?);
        let now = Instant::now();
        let mut windows = self
            .inner
            .rate_windows
            .lock()
            .map_err(|_| ApiError::internal("rate-limit lock poisoned"))?;
        if windows.len() >= MAX_RATE_CLIENTS && !windows.contains_key(&client_ip) {
            windows
                .retain(|_, window| now.duration_since(window.started) < Duration::from_secs(60));
            if windows.len() >= MAX_RATE_CLIENTS {
                if let Some(oldest_ip) = windows
                    .iter()
                    .min_by_key(|(_, window)| window.started)
                    .map(|(ip, _)| *ip)
                {
                    windows.remove(&oldest_ip);
                }
            }
        }
        let window = windows.entry(client_ip).or_insert(RateWindow {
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
        validate_block_wire_size(&block)?;
        let included_transactions = block
            .transactions
            .iter()
            .map(Transaction::id)
            .collect::<Result<Vec<_>, _>>()?;
        // Verify proofs and signatures on a cheap pointer-shared snapshot without holding the chain lock.
        let (expected_tip, mut staged) = {
            let chain = self.lock_chain()?;
            (chain.tip(), chain.clone())
        };
        let hash = staged.add_block(block.clone())?;

        {
            let mut chain = self.lock_chain()?;
            if chain.tip() != expected_tip {
                return Err(NodeError::Chain(ChainError::InvalidParent));
            }
            let mut store = self.lock_store()?;
            store.append_blocks(&[block])?;
            *chain = staged;
            self.inner
                .metrics
                .accepted_blocks
                .fetch_add(1, Ordering::Relaxed);
            let mut transactions = self.lock_transactions()?;
            for id in included_transactions {
                transactions.remove(&id);
            }
            transactions.revalidate(&chain);
            let mut work = self.lock_work()?;
            work.retain_valid(&chain, &transactions);
        }
        self.maybe_checkpoint_finalized(false);
        Ok(hash)
    }

    fn accept_validated_branch(
        &self,
        expected_local_tip: Hash,
        common_height: u64,
        candidate: Chain<NexusProofVerifier>,
        suffix: Vec<Block>,
        expected_tip: Hash,
    ) -> Result<bool, NodeError> {
        {
            let mut chain = self.lock_chain()?;
            if chain.tip() != expected_local_tip {
                return Ok(false);
            }
            let reorg_depth = chain.height().saturating_sub(common_height);
            if reorg_depth > chain.max_reorg_depth() || common_height < chain.finalized_height() {
                return Err(NodeError::Chain(ChainError::ReorgTooDeep {
                    maximum: chain
                        .max_reorg_depth()
                        .min(chain.height().saturating_sub(chain.finalized_height())),
                    actual: reorg_depth,
                }));
            }
            if candidate.cumulative_work() <= chain.cumulative_work() {
                return Ok(false);
            }
            if candidate.tip() != expected_tip {
                return Err(NodeError::InvalidPeerChain(
                    "candidate tip does not match advertised tip".into(),
                ));
            }
            let displaced = chain
                .blocks()
                .get(common_height as usize..)
                .unwrap_or_default()
                .to_vec();
            let mut store = self.lock_store()?;
            if common_height == chain.height() {
                store.append_blocks(&suffix)?;
            } else {
                store.replace(candidate.blocks())?;
            }
            *chain = candidate;

            let included_transactions: BTreeSet<Hash> = suffix
                .iter()
                .flat_map(|block| block.transactions.iter())
                .map(Transaction::id)
                .collect::<Result<_, _>>()?;
            let mut transactions = self.lock_transactions()?;
            for id in &included_transactions {
                transactions.remove(id);
            }
            let mut displaced_txs = Vec::new();
            for block in displaced {
                for tx in &block.transactions {
                    displaced_txs.push(tx.clone());
                }
            }
            displaced_txs.sort_by_key(|tx| (tx.sender(), tx.nonce()));
            for tx in displaced_txs {
                let id = tx.id()?;
                if !included_transactions.contains(&id)
                    && !transactions.contains_key(&id)
                    && !transactions.has_pending_nonce_conflict(id, &tx)
                    && validate_pending_nonce_chain_state_only(&chain, &transactions, &tx).is_ok()
                {
                    let _ = transactions.insert(id, tx);
                }
            }
            transactions.revalidate(&chain);
            let mut work = self.lock_work()?;
            work.retain_valid(&chain, &transactions);
        }
        self.maybe_checkpoint_finalized(false);
        Ok(true)
    }

    fn try_reserve_gossip_bytes(&self, bytes: usize) -> Option<GossipBytePermit> {
        let mut total = self.inner.gossip_queued_bytes.lock().ok()?;
        let next = total.checked_add(bytes)?;
        if next > MAX_GOSSIP_QUEUE_BYTES {
            return None;
        }
        *total = next;
        Some(GossipBytePermit {
            queued_bytes: Arc::clone(&self.inner.gossip_queued_bytes),
            bytes,
        })
    }

    fn spawn_broadcast_block(&self, block: Block) {
        let Ok(bytes) = postcard::to_stdvec(&block).map(|encoded| encoded.len()) else {
            return;
        };
        let Some(permit) = self.try_reserve_gossip_bytes(bytes) else {
            warn!("gossip queue byte budget is full; block broadcast skipped");
            return;
        };
        if self
            .inner
            .gossip_tx
            .try_send(QueuedGossipItem {
                item: GossipItem::Block(block),
                _permit: permit,
            })
            .is_err()
        {
            warn!("gossip queue is full; block broadcast skipped");
        }
    }

    fn spawn_broadcast_transaction(&self, transaction: Transaction) {
        let Ok(bytes) = postcard::to_stdvec(&transaction).map(|encoded| encoded.len()) else {
            return;
        };
        let Some(permit) = self.try_reserve_gossip_bytes(bytes) else {
            warn!("gossip queue byte budget is full; transaction broadcast skipped");
            return;
        };
        if self
            .inner
            .gossip_tx
            .try_send(QueuedGossipItem {
                item: GossipItem::Transaction(transaction),
                _permit: permit,
            })
            .is_err()
        {
            warn!("gossip queue is full; transaction broadcast skipped");
        }
    }

    async fn run_gossip_worker(&self, mut rx: mpsc::Receiver<QueuedGossipItem>) {
        while let Some(queued) = rx.recv().await {
            let QueuedGossipItem { item, _permit } = queued;
            match item {
                GossipItem::Block(block) => {
                    // Await block gossip directly inside the single worker so the bounded channel applies backpressure.
                    self.broadcast_block(&block).await;
                }
                GossipItem::Transaction(transaction) => {
                    // Process transaction gossip in admission order so same-sender nonces arrive in sequence.
                    self.broadcast_transaction(&transaction).await;
                }
            }
        }
    }

    async fn broadcast_block(&self, block: &Block) {
        let Ok(block_hash) = block.hash() else {
            return;
        };
        let (chain_id, genesis_hash) = match self.lock_chain() {
            Ok(chain) => (chain.chain_id(), chain.genesis_hash()),
            Err(_) => return,
        };
        let announcement = BlockAnnouncement {
            chain_id,
            genesis_hash,
            height: block.height,
            hash: block_hash,
            parent: block.parent,
        };
        let Ok(announce_payload) = serde_json::to_vec(&announcement) else {
            return;
        };
        let Ok(block_payload) = serde_json::to_vec(block) else {
            return;
        };
        let announce_bytes = Bytes::from(announce_payload);
        let block_bytes = Bytes::from(block_payload);

        let peers = match self.inner.peers.read() {
            Ok(peers) => peers.clone(),
            Err(_) => {
                warn!("peer lock poisoned; payload was not broadcast");
                return;
            }
        };
        let mut set = tokio::task::JoinSet::new();
        for peer in peers {
            if peer == self.inner.public_url {
                continue;
            }
            let node = self.clone();
            let announce_body = announce_bytes.clone();
            let block_body = block_bytes.clone();
            set.spawn(async move {
                let Ok(_permit) = node.inner.gossip_semaphore.clone().acquire_owned().await else {
                    return;
                };
                node.gossip_block_to_peer(&peer, announce_body, block_body)
                    .await;
            });
        }
        while set.join_next().await.is_some() {}
    }

    async fn gossip_block_to_peer(&self, peer: &str, announce_body: Bytes, block_body: Bytes) {
        self.inner
            .metrics
            .gossip_announcements_sent
            .fetch_add(1, Ordering::Relaxed);
        let announce_url = format!("{peer}/v1/blocks/announce");
        let send_full = match self
            .inner
            .client
            .post(&announce_url)
            .header(CONTENT_TYPE, "application/json")
            .body(announce_body)
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => {
                match read_bounded_json::<BlockAnnounceResponse>(
                    response,
                    MAX_ANNOUNCE_RESPONSE_BYTES,
                )
                .await
                {
                    Ok(reply) if !reply.needed => {
                        self.inner
                            .metrics
                            .gossip_blocks_skipped
                            .fetch_add(1, Ordering::Relaxed);
                        false
                    }
                    _ => true,
                }
            }
            // Fall back to /v1/blocks for older peers that do not implement /v1/blocks/announce.
            Ok(response)
                if response.status() == StatusCode::NOT_FOUND
                    || response.status() == StatusCode::METHOD_NOT_ALLOWED =>
            {
                true
            }
            Ok(response) => {
                warn!(
                    %peer,
                    status = %response.status(),
                    "peer rejected block announcement"
                );
                false
            }
            Err(error) => {
                warn!(%peer, %error, "failed to announce block");
                return;
            }
        };
        if !send_full {
            return;
        }
        let block_url = format!("{peer}/v1/blocks");
        if let Err(error) = self
            .inner
            .client
            .post(&block_url)
            .header(CONTENT_TYPE, "application/json")
            .body(block_body)
            .send()
            .await
        {
            warn!(%peer, %error, "failed to broadcast block");
        }
    }

    async fn broadcast_transaction(&self, transaction: &Transaction) {
        let Ok(payload) = serde_json::to_vec(transaction) else {
            return;
        };
        self.broadcast_json_bytes("/v1/transactions", Bytes::from(payload), false)
            .await;
    }

    async fn broadcast_json_bytes(&self, path: &str, payload: Bytes, warn_on_error: bool) {
        let peers = match self.inner.peers.read() {
            Ok(peers) => peers.clone(),
            Err(_) => {
                if warn_on_error {
                    warn!("peer lock poisoned; payload was not broadcast");
                }
                return;
            }
        };
        let mut set = tokio::task::JoinSet::new();
        for peer in peers {
            if peer == self.inner.public_url {
                continue;
            }
            let semaphore = Arc::clone(&self.inner.gossip_semaphore);
            let client = self.inner.client.clone();
            let body = payload.clone();
            let url = format!("{peer}{path}");
            set.spawn(async move {
                let Ok(_permit) = semaphore.acquire_owned().await else {
                    return;
                };
                let result = client
                    .post(&url)
                    .header(CONTENT_TYPE, "application/json")
                    .body(body)
                    .send()
                    .await;
                if warn_on_error {
                    if let Err(error) = result {
                        warn!(%peer, %error, "failed to broadcast block");
                    }
                }
            });
        }
        while set.join_next().await.is_some() {}
    }

    pub async fn sync_once(&self) {
        let peers = match self.inner.peers.read() {
            Ok(peers) => peers.clone(),
            Err(_) => return,
        };
        for peer in peers {
            if peer == self.inner.public_url {
                continue;
            }
            self.sync_from_peer(&peer).await;
        }
    }

    async fn fetch_remote_block_hash(&self, peer: &str, height: u64) -> Option<Hash> {
        #[derive(Deserialize)]
        struct SummaryHash {
            hash: Hash,
        }
        if let Ok(response) = self
            .inner
            .client
            .get(format!("{peer}/v1/explorer/blocks/{height}"))
            .send()
            .await
        {
            if response.status().is_success() {
                if let Ok(summary) =
                    read_bounded_json::<SummaryHash>(response, MAX_BLOCK_JSON_BYTES).await
                {
                    return Some(summary.hash);
                }
            }
        }
        let response = self
            .inner
            .client
            .get(format!("{peer}/v1/blocks/{height}"))
            .send()
            .await
            .ok()?;
        let block = read_bounded_json::<Block>(response, MAX_BLOCK_JSON_BYTES)
            .await
            .ok()?;
        block.hash().ok()
    }

    async fn sync_from_peer(&self, peer: &str) {
        let Ok(response) = self
            .inner
            .client
            .get(format!("{peer}/v1/status"))
            .send()
            .await
        else {
            return;
        };
        let Ok(remote) =
            read_bounded_json::<StatusResponse>(response, MAX_STATUS_RESPONSE_BYTES).await
        else {
            return;
        };
        let (
            local_height,
            local_tip,
            local_chain_id,
            local_genesis,
            max_reorg,
            local_finalized_height,
            local_cumulative_work,
        ) = match self.lock_chain() {
            Ok(chain) => (
                chain.height(),
                chain.tip(),
                chain.chain_id(),
                chain.genesis_hash(),
                chain.max_reorg_depth(),
                chain.finalized_height(),
                chain.cumulative_work(),
            ),
            Err(_) => return,
        };
        if remote.chain_id != local_chain_id || remote.genesis_hash != local_genesis {
            warn!(%peer, "peer has a different genesis");
            return;
        }
        let remote_cumulative_work = remote.cumulative_work.parse::<u128>().unwrap_or(0);
        if local_cumulative_work >= remote_cumulative_work {
            return;
        }
        let min_common = local_height
            .saturating_sub(max_reorg)
            .max(local_finalized_height);
        if remote.height < min_common {
            self.record_finality_conflict(peer, remote.height, local_height, max_reorg);
            return;
        }
        let mut common_height = local_height.min(remote.height);
        while common_height > 0 {
            let Some(remote_hash) = self.fetch_remote_block_hash(peer, common_height).await else {
                return;
            };
            let matches_local = self
                .lock_chain()
                .ok()
                .and_then(|chain| {
                    chain
                        .block_at(common_height)
                        .and_then(|local| local.hash().ok())
                        .map(|local_hash| local_hash == remote_hash)
                })
                .unwrap_or(false);
            if matches_local {
                break;
            }
            if common_height <= min_common {
                common_height = min_common.saturating_sub(1);
                break;
            }
            common_height -= 1;
        }
        if local_height.saturating_sub(common_height) > max_reorg
            || common_height < local_finalized_height
        {
            self.record_finality_conflict(peer, remote.height, local_height, max_reorg);
            return;
        }
        let snapshot = match self.lock_chain() {
            Ok(chain) => chain.clone(),
            Err(_) => return,
        };
        let Ok(mut candidate) = task::spawn_blocking(move || snapshot.prefix_clone(common_height))
            .await
            .unwrap_or(Err(ChainError::InvalidParent))
        else {
            return;
        };
        let mut suffix = Vec::new();
        let mut valid_batch = true;
        let mut candidate_tip = candidate.tip();
        let mut candidate_height = candidate.height();
        let mut next_height = common_height + 1;
        while next_height <= remote.height {
            let batch_end = remote
                .height
                .min(next_height.saturating_add(MAX_SYNC_BATCH_BLOCKS) - 1);
            let mut batch_bytes = 0usize;
            while next_height <= batch_end {
                let Ok(response) = self
                    .inner
                    .client
                    .get(format!("{peer}/v1/blocks/{next_height}"))
                    .send()
                    .await
                else {
                    valid_batch = false;
                    break;
                };
                let Ok((block, bytes)) =
                    read_bounded_json_sized::<Block>(response, MAX_BLOCK_JSON_BYTES).await
                else {
                    valid_batch = false;
                    break;
                };
                if block.work.len() != 1
                    || validate_future_timestamp(block.timestamp).is_err()
                    || validate_block_wire_size(&block).is_err()
                {
                    valid_batch = false;
                    break;
                }
                batch_bytes = batch_bytes.saturating_add(bytes);
                let verify_block = block.clone();
                let Ok(_permit) = self
                    .inner
                    .public_expensive_semaphore
                    .clone()
                    .acquire_owned()
                    .await
                else {
                    valid_batch = false;
                    break;
                };
                let mut staged_candidate = candidate.clone();
                let (next_candidate, verify_ok) = match task::spawn_blocking(move || {
                    let _permit = _permit;
                    let ok = staged_candidate.add_block(verify_block).is_ok();
                    (staged_candidate, ok)
                })
                .await
                {
                    Ok(pair) => pair,
                    Err(_) => {
                        valid_batch = false;
                        break;
                    }
                };
                candidate = next_candidate;
                if !verify_ok {
                    valid_batch = false;
                    break;
                }
                candidate_tip = candidate.tip();
                candidate_height = candidate.height();
                suffix.push(block);
                next_height += 1;
                if batch_bytes >= MAX_SYNC_BATCH_BYTES {
                    break;
                }
            }
            if !valid_batch {
                break;
            }
            if candidate.cumulative_work() > local_cumulative_work {
                break;
            }
        }
        if !valid_batch || suffix.is_empty() || candidate.cumulative_work() <= local_cumulative_work
        {
            return;
        }
        let expected_tip = if candidate_height == remote.height {
            remote.tip
        } else {
            candidate_tip
        };
        let node = self.clone();
        let Ok(_permit) = self.inner.blocking_semaphore.clone().acquire_owned().await else {
            return;
        };
        let result = task::spawn_blocking(move || {
            let _permit = _permit;
            node.accept_validated_branch(local_tip, common_height, candidate, suffix, expected_tip)
        })
        .await;
        match result {
            Ok(Ok(_)) => {}
            Ok(Err(NodeError::Chain(ChainError::ReorgTooDeep { .. }))) => {
                self.record_finality_conflict(peer, remote.height, local_height, max_reorg);
            }
            Ok(Err(error)) => warn!(%peer, %error, "failed to import peer branch"),
            Err(error) => warn!(%peer, %error, "peer import task failed"),
        }
    }

    fn maybe_checkpoint_finalized(&self, force: bool) {
        let Ok(mut finalized_chain) = self.inner.finalized_chain.lock() else {
            return;
        };
        let (delta, delta_works, reset_prefix) = {
            let Ok(chain) = self.lock_chain() else {
                return;
            };
            let Ok(store) = self.lock_store() else {
                return;
            };
            let finalized_height = chain.finalized_height();
            if finalized_height == 0 || finalized_height <= store.last_snapshot_height {
                return;
            }
            if !force
                && finalized_height.saturating_sub(store.last_snapshot_height)
                    < SNAPSHOT_INTERVAL_BLOCKS
            {
                return;
            }
            let retained_height = finalized_chain.height();
            let retained_matches = retained_height <= finalized_height
                && if retained_height == 0 {
                    finalized_chain.tip() == chain.genesis_hash()
                } else {
                    chain
                        .block_at(retained_height)
                        .and_then(|block| block.hash().ok())
                        == Some(finalized_chain.tip())
                };
            if retained_matches {
                (
                    chain.blocks()[retained_height as usize..finalized_height as usize].to_vec(),
                    chain.block_works()[retained_height as usize..finalized_height as usize]
                        .to_vec(),
                    None,
                )
            } else {
                (
                    Vec::new(),
                    Vec::new(),
                    chain.prefix_clone(finalized_height).ok(),
                )
            }
        };

        if let Some(reanchored) = reset_prefix {
            *finalized_chain = reanchored;
        } else if let Err(error) = finalized_chain.advance_trusted_blocks(&delta, &delta_works) {
            warn!(%error, "failed to advance retained finalized state");
            return;
        }
        let Ok(snapshot) = finalized_chain.export_snapshot() else {
            return;
        };
        let temporary_path =
            match BlockStore::prepare_snapshot_file(&self.inner.snapshot_path, &snapshot) {
                Ok(path) => path,
                Err(error) => {
                    warn!(
                        %error,
                        finalized_height = snapshot.height(),
                        "failed to prepare finalized state snapshot"
                    );
                    return;
                }
            };

        let Ok(chain) = self.lock_chain() else {
            let _ = fs::remove_file(&temporary_path);
            return;
        };
        let Ok(mut store) = self.lock_store() else {
            let _ = fs::remove_file(&temporary_path);
            return;
        };
        let consistent = chain.height() >= snapshot.height()
            && chain
                .block_at(snapshot.height())
                .and_then(|block| block.hash().ok())
                == Some(snapshot.tip_hash())
            && snapshot.height() > store.last_snapshot_height;
        if !consistent {
            let _ = fs::remove_file(&temporary_path);
            return;
        }
        if let Err(error) = store.commit_prepared_snapshot(&temporary_path, snapshot.height()) {
            warn!(
                %error,
                finalized_height = snapshot.height(),
                "failed to commit finalized state snapshot"
            );
        }
    }

    pub fn save_finalized_snapshot_on_shutdown(&self) {
        self.maybe_checkpoint_finalized(true);
    }

    pub fn spawn_gossip_worker(&self) -> Option<task::JoinHandle<()>> {
        let mut slot = self.inner.gossip_rx.lock().ok()?;
        let rx = slot.take()?;
        let gossip_node = self.clone();
        Some(tokio::spawn(async move {
            gossip_node.run_gossip_worker(rx).await;
        }))
    }

    pub fn set_peers(&self, peers: Vec<String>) -> Result<(), NodeError> {
        let normalized: BTreeSet<String> = peers
            .into_iter()
            .map(|peer| normalize_peer(&peer))
            .collect::<Result<_, _>>()?;
        let mut guard = self
            .inner
            .peers
            .write()
            .map_err(|_| NodeError::Internal("peer lock poisoned".into()))?;
        *guard = normalized;
        Ok(())
    }

    fn record_finality_conflict(
        &self,
        peer: &str,
        peer_height: u64,
        local_height: u64,
        max_reorg: u64,
    ) {
        let finalized_height = local_height.saturating_sub(max_reorg);
        self.inner
            .metrics
            .fork_rejected_finality
            .fetch_add(1, Ordering::Relaxed);
        if let Ok(mut last) = self.inner.last_finality_conflict.lock() {
            *last = Some(FinalityConflict {
                peer: peer.to_owned(),
                peer_height,
                local_height,
                finalized_height,
            });
        }
        warn!(
            %peer,
            peer_height,
            local_height,
            finalized_height,
            "peer branch rejected because common ancestor is below local finality horizon; inspect partition via /v1/status or /metrics"
        );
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

    fn lock_transactions(&self) -> Result<std::sync::MutexGuard<'_, TransactionPool>, NodeError> {
        self.inner
            .transactions
            .lock()
            .map_err(|_| NodeError::Internal("transaction lock poisoned".into()))
    }

    fn lock_work(&self) -> Result<std::sync::MutexGuard<'_, WorkPool>, NodeError> {
        self.inner
            .work
            .lock()
            .map_err(|_| NodeError::Internal("work lock poisoned".into()))
    }
}

async fn rate_limit_middleware(
    State(node): State<Node>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let client = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    node.check_rate_limit(client, request.headers())?;
    Ok(next.run(request).await)
}

pub async fn serve(config: NodeConfig) -> Result<(), NodeError> {
    serve_with_options(config, false).await
}

pub async fn serve_with_options(
    config: NodeConfig,
    replay_from_genesis: bool,
) -> Result<(), NodeError> {
    let node = Node::open_with_options(&config, replay_from_genesis)?;
    let listener = TcpListener::bind(config.listen).await?;
    let _gossip_task = node.spawn_gossip_worker();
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
    node.save_finalized_snapshot_on_shutdown();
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
    let body_node = node.clone();
    let body = run_blocking(&node, move || {
        let chain = body_node.lock_chain()?;
        Ok(format!(
            concat!(
                "# TYPE nexus_gold_height gauge\n",
                "nexus_gold_height {}\n",
                "# TYPE nexus_gold_total_supply gauge\n",
                "nexus_gold_total_supply {}\n",
                "# TYPE nexus_gold_cumulative_work gauge\n",
                "nexus_gold_cumulative_work {}\n",
                "# TYPE nexus_gold_work_difficulty gauge\n",
                "nexus_gold_work_difficulty {}\n",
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
                "nexus_gold_rate_limited_requests_total {}\n",
                "# TYPE nexus_fork_rejected_finality_total counter\n",
                "nexus_fork_rejected_finality_total {}\n",
                "# TYPE nexus_gossip_announcements_sent_total counter\n",
                "nexus_gossip_announcements_sent_total {}\n",
                "# TYPE nexus_gossip_blocks_skipped_total counter\n",
                "nexus_gossip_blocks_skipped_total {}\n"
            ),
            chain.height(),
            chain.total_supply(),
            chain.cumulative_work(),
            chain.next_work_difficulty(),
            body_node
                .inner
                .metrics
                .accepted_blocks
                .load(Ordering::Relaxed),
            body_node
                .inner
                .metrics
                .accepted_transactions
                .load(Ordering::Relaxed),
            body_node
                .inner
                .metrics
                .rejected_transactions
                .load(Ordering::Relaxed),
            body_node
                .inner
                .metrics
                .accepted_work
                .load(Ordering::Relaxed),
            body_node
                .inner
                .metrics
                .rejected_work
                .load(Ordering::Relaxed),
            body_node
                .inner
                .metrics
                .authentication_failures
                .load(Ordering::Relaxed),
            body_node
                .inner
                .metrics
                .rate_limited_requests
                .load(Ordering::Relaxed),
            body_node
                .inner
                .metrics
                .fork_rejected_finality
                .load(Ordering::Relaxed),
            body_node
                .inner
                .metrics
                .gossip_announcements_sent
                .load(Ordering::Relaxed),
            body_node
                .inner
                .metrics
                .gossip_blocks_skipped
                .load(Ordering::Relaxed),
        ))
    })
    .await?;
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
    #[serde(default)]
    pub cumulative_work: String,
    #[serde(default = "default_minimum_work_difficulty")]
    pub work_difficulty: u64,
    #[serde(default = "default_minimum_trace_rows")]
    pub minimum_trace_rows: u64,
    pub pending_transactions: usize,
    pub pending_work: usize,
    pub peers: usize,
    pub admin_auth_enabled: bool,
    pub rpc_rate_limit_per_minute: u32,
    #[serde(default)]
    pub fork_rejected_finality_total: u64,
    #[serde(default)]
    pub last_finality_conflict_peer: Option<String>,
    #[serde(default)]
    pub last_finality_conflict_height: Option<u64>,
    #[serde(default)]
    pub finality_partition_warning: Option<String>,
}

async fn status(State(node): State<Node>) -> ApiResult<StatusResponse> {
    let query_node = node.clone();
    let response = run_blocking(&node, move || {
        let chain = query_node.lock_chain()?;
        let conflict = query_node
            .inner
            .last_finality_conflict
            .lock()
            .map_err(|_| NodeError::Internal("finality conflict lock poisoned".into()))?
            .clone();
        let fork_rejected_finality_total = query_node
            .inner
            .metrics
            .fork_rejected_finality
            .load(Ordering::Relaxed);
        let (last_finality_conflict_peer, last_finality_conflict_height, finality_partition_warning) =
            match conflict {
                Some(conflict) => (
                    Some(conflict.peer.clone()),
                    Some(conflict.peer_height),
                    Some(format!(
                        "rejected peer {} at height {} (local height {}, local finality {}): common ancestor exceeds max_reorg_depth",
                        conflict.peer,
                        conflict.peer_height,
                        conflict.local_height,
                        conflict.finalized_height,
                    )),
                ),
                None => (None, None, None),
            };
        Ok(StatusResponse {
            chain_id: chain.chain_id(),
            genesis_hash: chain.genesis_hash(),
            height: chain.height(),
            finalized_height: chain.finalized_height(),
            tip: chain.tip(),
            total_supply: chain.total_supply(),
            cumulative_work: chain.cumulative_work().to_string(),
            work_difficulty: chain.next_work_difficulty(),
            minimum_trace_rows: chain.minimum_trace_rows(),
            pending_transactions: query_node.lock_transactions()?.len(),
            pending_work: query_node.lock_work()?.len(),
            peers: query_node
                .inner
                .peers
                .read()
                .map_err(|_| NodeError::Internal("peer lock poisoned".into()))?
                .len(),
            admin_auth_enabled: query_node.inner.admin_token_hash.is_some(),
            rpc_rate_limit_per_minute: query_node.inner.rpc_rate_limit_per_minute,
            fork_rejected_finality_total,
            last_finality_conflict_peer,
            last_finality_conflict_height,
            finality_partition_warning,
        })
    })
    .await?;
    Ok(Json(response))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountResponse {
    pub address: String,
    pub balance: u64,
    pub next_nonce: u64,
    #[serde(default)]
    pub key_registered: bool,
    #[serde(default)]
    pub key_finalized: bool,
    #[serde(default)]
    pub registered_key: Option<HybridPublicKey>,
}

async fn account(
    State(node): State<Node>,
    AxumPath(address): AxumPath<String>,
) -> ApiResult<AccountResponse> {
    let parsed = parse_address(&address)?;
    let query_node = node.clone();
    let response = run_blocking(&node, move || {
        let chain = query_node.lock_chain()?;
        let registered_key = chain.registered_key(parsed).cloned();
        Ok(AccountResponse {
            address: hex::encode(parsed.0),
            balance: chain.balance(parsed),
            next_nonce: chain.next_nonce(parsed),
            key_registered: registered_key.is_some(),
            key_finalized: chain.is_key_finalized(parsed),
            registered_key,
        })
    })
    .await?;
    Ok(Json(response))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountPendingResponse {
    pub address: String,
    pub confirmed_balance: u64,
    pub confirmed_next_nonce: u64,
    pub finalized_next_nonce: u64,
    pub pending_nonces: Vec<u64>,
    pub next_available_nonce: u64,
    pub has_pending_transactions: bool,
    #[serde(default)]
    pub key_registered: bool,
    #[serde(default)]
    pub key_finalized: bool,
}

async fn account_pending(
    State(node): State<Node>,
    AxumPath(address): AxumPath<String>,
) -> ApiResult<AccountPendingResponse> {
    let parsed = parse_address(&address)?;
    let query_node = node.clone();
    let response = run_blocking(&node, move || {
        let chain = query_node.lock_chain()?;
        let confirmed_balance = chain.balance(parsed);
        let confirmed_next_nonce = chain.next_nonce(parsed);
        let finalized_height = chain.finalized_height();
        let unfinalized_tx_count = chain
            .blocks()
            .get(finalized_height as usize..)
            .unwrap_or_default()
            .iter()
            .flat_map(|block| block.transactions.iter())
            .filter(|tx| tx.sender() == parsed)
            .count() as u64;
        let finalized_next_nonce = confirmed_next_nonce.saturating_sub(unfinalized_tx_count);
        let transactions = query_node.lock_transactions()?;
        let mut pending_nonces: Vec<u64> = transactions
            .values()
            .filter(|tx| tx.sender() == parsed)
            .map(Transaction::nonce)
            .collect();
        pending_nonces.sort_unstable();
        pending_nonces.dedup();
        let mut next_available_nonce = confirmed_next_nonce;
        for &nonce in &pending_nonces {
            if nonce == next_available_nonce {
                next_available_nonce = next_available_nonce.saturating_add(1);
            }
        }
        Ok(AccountPendingResponse {
            address: hex::encode(parsed.0),
            confirmed_balance,
            confirmed_next_nonce,
            finalized_next_nonce,
            has_pending_transactions: !pending_nonces.is_empty(),
            pending_nonces,
            next_available_nonce,
            key_registered: chain.registered_key(parsed).is_some(),
            key_finalized: chain.is_key_finalized(parsed),
        })
    })
    .await?;
    Ok(Json(response))
}

async fn transaction_by_id(
    State(node): State<Node>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Transaction> {
    let id = parse_hash(&id)?;
    let query_node = node.clone();
    let transaction = run_blocking(&node, move || {
        let chain = query_node.lock_chain()?;
        if let Some(height) = chain.confirmed_transaction_height(id) {
            if let Some(block) = chain.block_at(height) {
                for tx in &block.transactions {
                    if tx.id()? == id {
                        return Ok(Some(tx.clone()));
                    }
                }
            }
        }
        let transactions = query_node.lock_transactions()?;
        Ok(transactions.get(&id).cloned())
    })
    .await?
    .ok_or_else(|| ApiError::not_found("transaction not found"))?;
    Ok(Json(transaction))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TransactionStatusResponse {
    pub id: Hash,
    pub status: String,
    pub height: Option<u64>,
}

async fn transaction_status(
    State(node): State<Node>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<TransactionStatusResponse> {
    let id = parse_hash(&id)?;
    let query_node = node.clone();
    let response = run_blocking(&node, move || {
        let chain = query_node.lock_chain()?;
        if let Some(height) = chain.confirmed_transaction_height(id) {
            return Ok(TransactionStatusResponse {
                id,
                status: "confirmed".to_owned(),
                height: Some(height),
            });
        }
        let transactions = query_node.lock_transactions()?;
        let status = if transactions.contains_key(&id) {
            "pending".to_owned()
        } else {
            "unknown".to_owned()
        };
        Ok(TransactionStatusResponse {
            id,
            status,
            height: None,
        })
    })
    .await?;
    Ok(Json(response))
}

async fn block_at(State(node): State<Node>, AxumPath(height): AxumPath<u64>) -> ApiResult<Block> {
    if height == 0 {
        return Err(ApiError::not_found(
            "genesis is represented by configuration",
        ));
    }
    let query_node = node.clone();
    let block = run_blocking(&node, move || {
        let chain = query_node.lock_chain()?;
        Ok(chain.block_at(height).map(|arc| (**arc).clone()))
    })
    .await?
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
    pub difficulty: u64,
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
    let query_node = node.clone();
    let summary = run_blocking(&node, move || {
        let chain = query_node.lock_chain()?;
        let Some(block) = chain.block_at(height) else {
            return Ok(None);
        };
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
        Ok(Some(BlockSummary {
            hash: block.hash()?,
            height: block.height,
            parent: block.parent,
            timestamp: block.timestamp,
            difficulty: block.difficulty,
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
    })
    .await?
    .ok_or_else(|| ApiError::not_found("block not found"))?;
    Ok(Json(summary))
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

#[derive(Debug, Deserialize)]
struct JobsQuery {
    offset: Option<usize>,
    limit: Option<usize>,
}

async fn pending_jobs(
    State(node): State<Node>,
    Query(query): Query<JobsQuery>,
) -> ApiResult<Vec<JobSummary>> {
    let offset = query.offset.unwrap_or(0);
    let limit = query
        .limit
        .unwrap_or(MAX_JOBS_PAGE_LIMIT)
        .min(MAX_JOBS_PAGE_LIMIT);
    let query_node = node.clone();
    let summaries = run_blocking(&node, move || {
        available_job_summaries(&query_node, offset, limit)
    })
    .await?;
    Ok(Json(summaries))
}

async fn fallback_job() -> ApiResult<PendingJobInfo> {
    Ok(Json(PendingJobInfo {
        id: protocol_fallback_job_id(),
        owner: Address([0; 32]),
        job: protocol_fallback_job(),
        bounty: 0,
    }))
}

async fn pending_job(
    State(node): State<Node>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<PendingJobInfo> {
    let id = parse_hash(&id)?;
    let query_node = node.clone();
    let pending = run_blocking(&node, move || find_pending_job_info(&query_node, id))
        .await?
        .ok_or_else(|| ApiError::not_found("job not found"))?;
    Ok(Json(pending))
}

fn available_job_summaries(
    node: &Node,
    offset: usize,
    limit: usize,
) -> Result<Vec<JobSummary>, NodeError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let chain = node.lock_chain()?;
    let chain_job_count = chain.pending_job_count();
    let mut page = Vec::new();
    let mut used_bytes = 2usize;
    for meta in chain.pending_job_summaries_paginated(offset, limit) {
        let summary = JobSummary {
            id: meta.id,
            owner: hex::encode(meta.owner.0),
            bounty: meta.bounty,
            program_hash: meta.program_hash,
            program_bytes: meta.program_bytes,
            public_input_bytes: meta.public_input_bytes,
            exit_code: meta.exit_code,
        };
        let entry_bytes = serde_json::to_vec(&summary)?.len().saturating_add(1);
        if used_bytes.saturating_add(entry_bytes) > MAX_JOBS_RESPONSE_BYTES {
            return Ok(page);
        }
        used_bytes += entry_bytes;
        page.push(summary);
    }

    let remaining_limit = limit.saturating_sub(page.len());
    if remaining_limit == 0 {
        return Ok(page);
    }
    let mempool_offset = offset.saturating_sub(chain_job_count);
    let transactions = node.lock_transactions()?;
    for (id, entry) in transactions
        .entries
        .iter()
        .filter(|(id, entry)| entry.program_hash.is_some() && !chain.contains_pending_job(**id))
        .skip(mempool_offset)
        .take(remaining_limit)
    {
        let Transaction::PublishJob { payload, .. } = &entry.transaction else {
            continue;
        };
        let summary = JobSummary {
            id: *id,
            owner: hex::encode(payload.sender.0),
            bounty: payload.bounty,
            program_hash: entry.program_hash.unwrap_or_default(),
            program_bytes: payload.job.program.len(),
            public_input_bytes: payload.job.public_input.len(),
            exit_code: payload.job.exit_code,
        };
        let entry_bytes = serde_json::to_vec(&summary)?.len().saturating_add(1);
        if used_bytes.saturating_add(entry_bytes) > MAX_JOBS_RESPONSE_BYTES {
            break;
        }
        used_bytes += entry_bytes;
        page.push(summary);
    }
    Ok(page)
}

fn find_pending_job_info(node: &Node, id: Hash) -> Result<Option<PendingJobInfo>, NodeError> {
    if id == protocol_fallback_job_id() {
        return Ok(Some(PendingJobInfo {
            id,
            owner: Address([0; 32]),
            job: protocol_fallback_job(),
            bounty: 0,
        }));
    }
    {
        let chain = node.lock_chain()?;
        if let Some(info) = chain.pending_job_info(id) {
            return Ok(Some(info));
        }
    }
    let transactions = node.lock_transactions()?;
    Ok(match transactions.get(&id) {
        Some(Transaction::PublishJob { payload, .. }) => Some(PendingJobInfo {
            id,
            owner: payload.sender,
            job: payload.job.clone(),
            bounty: payload.bounty,
        }),
        _ => None,
    })
}

fn find_job_for_work(
    chain: &Chain<NexusProofVerifier>,
    transactions: &TransactionPool,
    job_id: Hash,
) -> Option<Job> {
    if job_id == protocol_fallback_job_id() {
        return Some(protocol_fallback_job());
    }
    if let Some(job) = chain.pending_job(job_id) {
        return Some(job.clone());
    }
    match transactions.get(&job_id) {
        Some(Transaction::PublishJob { payload, .. }) => Some(payload.job.clone()),
        _ => None,
    }
}

fn parse_hash(value: &str) -> Result<Hash, ApiError> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|error| ApiError::bad_request(format!("invalid hash: {error}")))?;
    let bytes = bytes
        .try_into()
        .map_err(|_| ApiError::bad_request("hashes must contain 32 bytes"))?;
    Ok(Hash(bytes))
}

enum InsertOutcome {
    Inserted(Hash),
    Duplicate(Hash),
    Conflict,
    Capacity(&'static str),
}

async fn submit_transaction(
    State(node): State<Node>,
    Json(transaction): Json<Transaction>,
) -> ApiResult<HashResponse> {
    let relay_node = node.clone();
    let relay_tx = transaction.clone();
    let query_node = node.clone();
    let is_job = matches!(&transaction, Transaction::PublishJob { .. });
    let operation = move || {
        let id = transaction.id()?;
        let (chain_snapshot, precheck_nonce, precheck_balance) = {
            let chain = query_node.lock_chain()?;
            let transactions = query_node.lock_transactions()?;
            if transactions.contains_key(&id) {
                return Ok(InsertOutcome::Duplicate(id));
            }
            if transactions.has_pending_nonce_conflict(id, &transaction) {
                return Ok(InsertOutcome::Conflict);
            }
            let (expected_nonce, available) =
                pending_nonce_and_balance(&chain, &transactions, transaction.sender())?;
            (chain.clone(), expected_nonce, available)
        };
        // Validate signature, chain/genesis bindings, confirmed/pending nonce & balance,
        // and bounded job ELF/RAM limits outside the canonical chain mutex.
        if let Err(error) = chain_snapshot.validate_transaction_signature_and_economics(
            &transaction,
            precheck_nonce,
            precheck_balance,
        ) {
            query_node
                .inner
                .metrics
                .rejected_transactions
                .fetch_add(1, Ordering::Relaxed);
            return Err(error.into());
        }
        if let Transaction::PublishJob { payload, .. } = &transaction {
            if !payload.job.program.is_empty() {
                if let Err(error) = chain_snapshot.validate_job_if_publish(&transaction) {
                    query_node
                        .inner
                        .metrics
                        .rejected_transactions
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(error.into());
                }
            }
        }

        let chain = query_node.lock_chain()?;
        let mut transactions = query_node.lock_transactions()?;
        if transactions.contains_key(&id) {
            return Ok(InsertOutcome::Duplicate(id));
        }
        if transactions.has_pending_nonce_conflict(id, &transaction) {
            return Ok(InsertOutcome::Conflict);
        }

        let sender = transaction.sender();
        if let Err(error) = chain.validate_transaction_state_only(
            &transaction,
            chain.next_nonce(sender),
            chain.balance(sender),
        ) {
            let mut valid_pending_chain = false;
            if matches!(error, ChainError::InvalidNonce { .. }) {
                valid_pending_chain =
                    validate_pending_nonce_chain_state_only(&chain, &transactions, &transaction)
                        .is_ok();
            }
            if !valid_pending_chain {
                query_node
                    .inner
                    .metrics
                    .rejected_transactions
                    .fetch_add(1, Ordering::Relaxed);
                return Err(error.into());
            }
        }
        match transactions.insert_with_eviction_check(id, transaction) {
            Ok((_, evicted_job)) => {
                if evicted_job {
                    let mut work = query_node.lock_work()?;
                    work.retain_valid(&chain, &transactions);
                }
                query_node
                    .inner
                    .metrics
                    .accepted_transactions
                    .fetch_add(1, Ordering::Relaxed);
                Ok(InsertOutcome::Inserted(id))
            }
            Err(error) => Ok(InsertOutcome::Capacity(error.message_static())),
        }
    };
    let outcome = if is_job {
        run_job_admission_blocking(&node, operation).await?
    } else {
        run_blocking(&node, operation).await?
    };

    match outcome {
        InsertOutcome::Inserted(id) => {
            relay_node.spawn_broadcast_transaction(relay_tx);
            Ok(Json(HashResponse { hash: id }))
        }
        InsertOutcome::Duplicate(id) => Ok(Json(HashResponse { hash: id })),
        InsertOutcome::Conflict => Err(ApiError::conflict(
            "a different transaction with this sender and nonce is already pending",
        )),
        InsertOutcome::Capacity(message) => Err(ApiError::capacity(message)),
    }
}

#[cfg(test)]
fn validate_pending_nonce_chain(
    chain: &Chain<NexusProofVerifier>,
    transactions: &TransactionPool,
    candidate: &Transaction,
) -> Result<(), ChainError> {
    chain.validate_transaction_signature_and_economics(
        candidate,
        candidate.nonce(),
        chain.balance(candidate.sender()),
    )?;
    chain.validate_job_if_publish(candidate)?;
    validate_pending_nonce_chain_state_only(chain, transactions, candidate)
}

fn pending_nonce_and_balance(
    chain: &Chain<NexusProofVerifier>,
    transactions: &TransactionPool,
    sender: Address,
) -> Result<(u64, u64), ChainError> {
    let mut expected_nonce = chain.next_nonce(sender);
    let mut available = chain.balance(sender);
    let mut sender_txs: Vec<_> = transactions
        .values()
        .filter(|pending| pending.sender() == sender)
        .collect();
    sender_txs.sort_by_key(|tx| tx.nonce());
    for pending in sender_txs {
        if pending.nonce() != expected_nonce {
            break;
        }
        let cost = transaction_cost(pending)?;
        let debit = effective_transaction_debit(pending)?;
        if available < cost {
            break;
        }
        available -= debit;
        expected_nonce = expected_nonce
            .checked_add(1)
            .ok_or(ChainError::AmountOverflow)?;
    }
    Ok((expected_nonce, available))
}

fn validate_pending_nonce_chain_state_only(
    chain: &Chain<NexusProofVerifier>,
    transactions: &TransactionPool,
    candidate: &Transaction,
) -> Result<(), ChainError> {
    let (expected_nonce, available) =
        pending_nonce_and_balance(chain, transactions, candidate.sender())?;
    chain.validate_transaction_state_only(candidate, expected_nonce, available)
}

fn transaction_cost(transaction: &Transaction) -> Result<u64, ChainError> {
    match transaction {
        Transaction::Transfer { payload, .. } => payload
            .amount
            .checked_add(payload.fee)
            .ok_or(ChainError::AmountOverflow),
        Transaction::PublishJob { payload, .. } => payload
            .bounty
            .checked_add(payload.fee)
            .ok_or(ChainError::AmountOverflow),
    }
}

fn effective_transaction_debit(transaction: &Transaction) -> Result<u64, ChainError> {
    match transaction {
        Transaction::Transfer { payload, .. } if payload.sender == payload.recipient => {
            Ok(payload.fee)
        }
        _ => transaction_cost(transaction),
    }
}

#[derive(Debug, Deserialize)]
struct SubmitWorkRequest {
    job_id: Hash,
    #[serde(default)]
    nonce: u64,
    public_output: Vec<u8>,
    proof: Vec<u8>,
    miner: String,
}

async fn submit_work(
    State(node): State<Node>,
    headers: HeaderMap,
    Json(request): Json<SubmitWorkRequest>,
) -> ApiResult<HashResponse> {
    let authenticated = node.is_admin_authorized(&headers);
    let miner = parse_address(&request.miner)?;
    let claim = WorkClaim {
        job_id: request.job_id,
        nonce: request.nonce,
        public_output: request.public_output,
        proof: request.proof,
    };
    let job_id = claim.job_id;
    let query_node = node.clone();
    let hash = run_work_blocking(&node, move || {
        let (job, context, verifier, min_trace_rows, target) = {
            let chain = query_node.lock_chain()?;
            let transactions = query_node.lock_transactions()?;
            let Some(job) = find_job_for_work(&chain, &transactions, job_id) else {
                query_node
                    .inner
                    .metrics
                    .rejected_work
                    .fetch_add(1, Ordering::Relaxed);
                return Err(NodeError::Chain(ChainError::JobUnavailable(job_id)));
            };
            let context = chain.work_context(job_id, miner, claim.nonce);
            let verifier = *chain.verifier();
            (
                job,
                context,
                verifier,
                chain.minimum_trace_rows(),
                chain.work_target(),
            )
        };
        let verified = match verifier.verify(&job, &claim, context) {
            Ok(verified) => verified,
            Err(error) => {
                query_node
                    .inner
                    .metrics
                    .rejected_work
                    .fetch_add(1, Ordering::Relaxed);
                return Err(NodeError::Chain(ChainError::InvalidUsefulWork(
                    error.to_string(),
                )));
            }
        };
        if verified.trace_rows < min_trace_rows {
            query_node
                .inner
                .metrics
                .rejected_work
                .fetch_add(1, Ordering::Relaxed);
            return Err(NodeError::Chain(ChainError::InsufficientTraceRows {
                minimum: min_trace_rows,
                actual: verified.trace_rows,
            }));
        }
        let seal = commitment_seal(verified.commitment_digest);
        if seal > target {
            query_node
                .inner
                .metrics
                .rejected_work
                .fetch_add(1, Ordering::Relaxed);
            return Err(NodeError::Chain(ChainError::InsufficientProofWork {
                seal,
                target,
            }));
        }
        let chain = query_node.lock_chain()?;
        if chain.tip() != context.parent {
            query_node
                .inner
                .metrics
                .rejected_work
                .fetch_add(1, Ordering::Relaxed);
            return Err(NodeError::Chain(ChainError::InvalidParent));
        }
        let transactions = query_node.lock_transactions()?;
        if find_job_for_work(&chain, &transactions, job_id).is_none() {
            query_node
                .inner
                .metrics
                .rejected_work
                .fetch_add(1, Ordering::Relaxed);
            return Err(NodeError::Chain(ChainError::JobUnavailable(job_id)));
        }
        let mut work = query_node.lock_work()?;
        work.insert_with_auth(job_id, miner, context.parent, claim, authenticated)?;
        query_node
            .inner
            .metrics
            .accepted_work
            .fetch_add(1, Ordering::Relaxed);
        Ok(job_id)
    })
    .await?;
    Ok(Json(HashResponse { hash }))
}

#[derive(Debug, Deserialize)]
struct MempoolQuery {
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct MempoolResponse {
    transactions: Vec<Transaction>,
    work: Vec<WorkClaim>,
}

async fn mempool(
    State(node): State<Node>,
    Query(query): Query<MempoolQuery>,
) -> ApiResult<MempoolResponse> {
    let limit = query
        .limit
        .unwrap_or(MAX_MEMPOOL_RESPONSE_ITEMS)
        .min(MAX_MEMPOOL_RESPONSE_ITEMS);
    let query_node = node.clone();
    let response = run_blocking(&node, move || {
        let mut transactions = Vec::new();
        let mut used_bytes = 64usize;
        {
            let pool = query_node.lock_transactions()?;
            for entry in pool.entries.values().take(limit) {
                let item_bytes = serde_json::to_vec(&entry.transaction)?.len() + 1;
                if used_bytes.saturating_add(item_bytes) > MAX_MEMPOOL_RESPONSE_BYTES {
                    break;
                }
                used_bytes += item_bytes;
                transactions.push(entry.transaction.clone());
            }
        }
        let mut work = Vec::new();
        {
            let pool = query_node.lock_work()?;
            for entry in pool.entries.values().take(limit) {
                let item_bytes = serde_json::to_vec(&entry.claim)?.len() + 1;
                if used_bytes.saturating_add(item_bytes) > MAX_MEMPOOL_RESPONSE_BYTES {
                    break;
                }
                used_bytes += item_bytes;
                work.push(entry.claim.clone());
            }
        }
        Ok(MempoolResponse { transactions, work })
    })
    .await?;
    Ok(Json(response))
}

#[derive(Debug, Deserialize)]
struct MineRequest {
    miner: String,
    timestamp: Option<u64>,
}

async fn mine(
    State(node): State<Node>,
    headers: HeaderMap,
    Json(request): Json<MineRequest>,
) -> ApiResult<HashResponse> {
    node.authorize(&headers)?;
    let miner = parse_address(&request.miner)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| ApiError::internal(error.to_string()))?
        .as_secs();
    let requested_timestamp = request.timestamp;
    let blocking_node = node.clone();
    let (hash, block) = run_blocking(&node, move || {
        let block = blocking_node.assemble_block(miner, requested_timestamp, now)?;
        let hash = blocking_node.accept_block(block.clone())?;
        Ok((hash, block))
    })
    .await?;
    node.spawn_broadcast_block(block);
    Ok(Json(HashResponse { hash }))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct BlockAnnouncement {
    chain_id: Hash,
    genesis_hash: Hash,
    height: u64,
    hash: Hash,
    parent: Hash,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct BlockAnnounceResponse {
    needed: bool,
}

async fn announce_block(
    State(node): State<Node>,
    Json(announcement): Json<BlockAnnouncement>,
) -> ApiResult<BlockAnnounceResponse> {
    let query_node = node.clone();
    let needed = run_blocking(&node, move || {
        let chain = query_node.lock_chain()?;
        if announcement.chain_id != chain.chain_id() {
            return Err(NodeError::Chain(ChainError::InvalidChainId));
        }
        if announcement.genesis_hash != chain.genesis_hash() {
            return Err(NodeError::Chain(ChainError::InvalidGenesisHash));
        }
        let already_present = chain
            .block_at(announcement.height)
            .and_then(|block| block.hash().ok())
            == Some(announcement.hash);
        Ok(!already_present)
    })
    .await?;
    Ok(Json(BlockAnnounceResponse { needed }))
}

async fn submit_block(
    State(node): State<Node>,
    Json(block): Json<Block>,
) -> ApiResult<HashResponse> {
    let blocking_node = node.clone();
    let accepted = block.clone();
    let hash = run_work_blocking(&node, move || {
        if accepted.work.len() != 1 {
            return Err(NodeError::Chain(ChainError::InvalidWorkCount(
                accepted.work.len(),
            )));
        }
        validate_future_timestamp(accepted.timestamp)?;
        validate_block_wire_size(&accepted)?;
        {
            let chain = blocking_node.lock_chain()?;
            let expected_height = chain.height() + 1;
            if accepted.height != expected_height {
                return Err(NodeError::Chain(ChainError::InvalidHeight {
                    expected: expected_height,
                    actual: accepted.height,
                }));
            }
            if accepted.parent != chain.tip() {
                return Err(NodeError::Chain(ChainError::InvalidParent));
            }
        }
        blocking_node.accept_block(accepted)
    })
    .await?;
    node.spawn_broadcast_block(block);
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
    headers: HeaderMap,
    Json(request): Json<AddPeerRequest>,
) -> ApiResult<Vec<String>> {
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

impl Node {
    fn assemble_block(
        &self,
        miner: Address,
        requested_timestamp: Option<u64>,
        now: u64,
    ) -> Result<Block, NodeError> {
        let chain = self.lock_chain()?;
        let parent_timestamp = chain.last_block().map_or(0, |block| block.timestamp);
        let timestamp =
            requested_timestamp.unwrap_or_else(|| now.max(parent_timestamp.saturating_add(1)));
        let tip = chain.tip();
        let height = chain.height() + 1;
        let difficulty = chain.next_work_difficulty();

        let mut by_sender: BTreeMap<Address, Vec<(Hash, Transaction)>> = BTreeMap::new();
        {
            let transactions = self.lock_transactions()?;
            for (id, entry) in &transactions.entries {
                by_sender
                    .entry(entry.transaction.sender())
                    .or_default()
                    .push((*id, entry.transaction.clone()));
            }
        }
        for list in by_sender.values_mut() {
            list.sort_by_key(|(_, tx)| tx.nonce());
        }

        let mut selected_transactions = Vec::new();
        let mut selected_ids = BTreeSet::new();
        let mut sender_state: BTreeMap<Address, (u64, u64)> = BTreeMap::new();
        let mut total_postcard_bytes = 512usize;
        let mut total_json_bytes = 1024usize;

        // Reserve space for one mandatory verified miner-bound work claim and its job dependencies first.
        let selected_work = {
            let work = self.lock_work()?;
            let mut chosen = Vec::new();
            for ((job_id, entry_miner, parent), entry) in &work.entries {
                if *entry_miner != miner || *parent != tip {
                    continue;
                }
                let claim_postcard = postcard::to_stdvec(&entry.claim)?.len() + 4;
                let claim_json = serde_json::to_vec(&entry.claim)?.len() + 1;
                if total_postcard_bytes + claim_postcard > MAX_BLOCK_BYTES
                    || total_json_bytes + claim_json > MAX_BLOCK_JSON_BYTES
                {
                    continue;
                }
                if *job_id == protocol_fallback_job_id() || chain.pending_job(*job_id).is_some() {
                    total_postcard_bytes += claim_postcard;
                    total_json_bytes += claim_json;
                    chosen.push(entry.claim.clone());
                    break;
                }
                // Job is still in mempool: reserve its PublishJob tx and any prerequisite nonces from that sender.
                let Some((sender, target_nonce)) = by_sender.iter().find_map(|(sender, list)| {
                    list.iter()
                        .find(|(id, tx)| {
                            id == job_id && matches!(tx, Transaction::PublishJob { .. })
                        })
                        .map(|(_, tx)| (*sender, tx.nonce()))
                }) else {
                    continue;
                };
                let mut expected_nonce = chain.next_nonce(sender);
                let mut available = chain.balance(sender);
                let mut prereq_txs = Vec::new();
                let mut extra_postcard = claim_postcard;
                let mut extra_json = claim_json;
                let mut ok = true;
                for (tx_id, tx) in &by_sender[&sender] {
                    if tx.nonce() > target_nonce {
                        break;
                    }
                    if tx.nonce() != expected_nonce {
                        ok = false;
                        break;
                    }
                    let Ok(cost) = transaction_cost(tx) else {
                        ok = false;
                        break;
                    };
                    let Ok(debit) = effective_transaction_debit(tx) else {
                        ok = false;
                        break;
                    };
                    if available < cost {
                        ok = false;
                        break;
                    }
                    let tx_postcard = postcard::to_stdvec(tx)?.len() + 4;
                    let tx_json = serde_json::to_vec(tx)?.len() + 1;
                    extra_postcard += tx_postcard;
                    extra_json += tx_json;
                    if total_postcard_bytes + extra_postcard > MAX_BLOCK_BYTES
                        || total_json_bytes + extra_json > MAX_BLOCK_JSON_BYTES
                    {
                        ok = false;
                        break;
                    }
                    available -= debit;
                    expected_nonce = match expected_nonce.checked_add(1) {
                        Some(next) => next,
                        None => {
                            ok = false;
                            break;
                        }
                    };
                    prereq_txs.push((*tx_id, tx.clone()));
                }
                if ok && expected_nonce > target_nonce {
                    total_postcard_bytes += extra_postcard;
                    total_json_bytes += extra_json;
                    sender_state.insert(sender, (expected_nonce, available));
                    for (tx_id, tx) in prereq_txs {
                        selected_ids.insert(tx_id);
                        selected_transactions.push(tx);
                    }
                    chosen.push(entry.claim.clone());
                    break;
                }
            }
            chosen
        };

        #[derive(Eq, PartialEq)]
        struct BlockTxCandidate {
            sender: Address,
            index: usize,
            id: Hash,
            fee: u64,
            bytes: usize,
        }

        impl Ord for BlockTxCandidate {
            fn cmp(&self, other: &Self) -> CmpOrdering {
                fee_rate_cmp(self.fee, self.bytes, other.fee, other.bytes)
                    .then_with(|| self.fee.cmp(&other.fee))
                    .then_with(|| other.id.cmp(&self.id))
            }
        }

        impl PartialOrd for BlockTxCandidate {
            fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
                Some(self.cmp(other))
            }
        }

        let mut heap = BinaryHeap::new();
        for (sender, list) in &by_sender {
            let (expected_nonce, available) = *sender_state
                .entry(*sender)
                .or_insert_with(|| (chain.next_nonce(*sender), chain.balance(*sender)));
            let mut idx = 0usize;
            while idx < list.len()
                && (selected_ids.contains(&list[idx].0) || list[idx].1.nonce() < expected_nonce)
            {
                idx += 1;
            }
            if let Some((id, tx)) = list.get(idx) {
                if tx.nonce() == expected_nonce
                    && transaction_cost(tx).is_ok_and(|cost| available >= cost)
                {
                    let bytes = postcard::to_stdvec(tx)?.len();
                    heap.push(BlockTxCandidate {
                        sender: *sender,
                        index: idx,
                        id: *id,
                        fee: tx.fee(),
                        bytes,
                    });
                }
            }
        }

        while let Some(candidate) = heap.pop() {
            let sender = candidate.sender;
            let list = &by_sender[&sender];
            let (_, tx) = &list[candidate.index];
            let (mut expected_nonce, mut available) = sender_state[&sender];
            if tx.nonce() == expected_nonce {
                if let (Ok(cost), Ok(debit)) =
                    (transaction_cost(tx), effective_transaction_debit(tx))
                {
                    if available >= cost {
                        let tx_postcard = candidate.bytes + 4;
                        let tx_json = serde_json::to_vec(tx)?.len() + 1;
                        if total_postcard_bytes + tx_postcard <= MAX_BLOCK_BYTES
                            && total_json_bytes + tx_json <= MAX_BLOCK_JSON_BYTES
                        {
                            if let Some(next_nonce) = expected_nonce.checked_add(1) {
                                available -= debit;
                                expected_nonce = next_nonce;
                                sender_state.insert(sender, (expected_nonce, available));
                                total_postcard_bytes += tx_postcard;
                                total_json_bytes += tx_json;
                                selected_ids.insert(candidate.id);
                                selected_transactions.push(tx.clone());

                                let mut next_idx = candidate.index + 1;
                                while next_idx < list.len()
                                    && (selected_ids.contains(&list[next_idx].0)
                                        || list[next_idx].1.nonce() < expected_nonce)
                                {
                                    next_idx += 1;
                                }
                                if let Some((next_id, next_tx)) = list.get(next_idx) {
                                    if next_tx.nonce() == expected_nonce
                                        && transaction_cost(next_tx)
                                            .is_ok_and(|next_cost| available >= next_cost)
                                    {
                                        let next_bytes = postcard::to_stdvec(next_tx)?.len();
                                        heap.push(BlockTxCandidate {
                                            sender,
                                            index: next_idx,
                                            id: *next_id,
                                            fee: next_tx.fee(),
                                            bytes: next_bytes,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let block = Block::new(
            height,
            tip,
            timestamp,
            difficulty,
            miner,
            selected_transactions,
            selected_work,
        )?;
        validate_block_wire_size(&block)?;
        Ok(block)
    }
}

async fn run_blocking<T: Send + 'static>(
    node: &Node,
    operation: impl FnOnce() -> Result<T, NodeError> + Send + 'static,
) -> Result<T, ApiError> {
    let permit = node
        .inner
        .blocking_semaphore
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal("node blocking semaphore closed"))?;
    task::spawn_blocking(move || {
        let _permit = permit;
        operation()
    })
    .await
    .map_err(|error| {
        warn!(%error, "blocking node task failed");
        ApiError::internal("internal node error")
    })?
    .map_err(ApiError::from)
}

async fn run_work_blocking<T: Send + 'static>(
    node: &Node,
    operation: impl FnOnce() -> Result<T, NodeError> + Send + 'static,
) -> Result<T, ApiError> {
    let permit = node
        .inner
        .public_expensive_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|error| match error {
            tokio::sync::TryAcquireError::NoPermits => {
                ApiError::capacity("work verification capacity exceeded")
            }
            tokio::sync::TryAcquireError::Closed => {
                ApiError::internal("work verification semaphore closed")
            }
        })?;
    run_blocking(node, move || {
        let _permit = permit;
        operation()
    })
    .await
}

async fn run_job_admission_blocking<T: Send + 'static>(
    node: &Node,
    operation: impl FnOnce() -> Result<T, NodeError> + Send + 'static,
) -> Result<T, ApiError> {
    let job_permit = node
        .inner
        .job_admission_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|error| match error {
            tokio::sync::TryAcquireError::NoPermits => {
                ApiError::capacity("job admission capacity exceeded")
            }
            tokio::sync::TryAcquireError::Closed => {
                ApiError::internal("job admission semaphore closed")
            }
        })?;
    // Share the public expensive-work budget so jobs and work together cannot
    // occupy all blocking permits, while independently limiting job parsing.
    let public_permit = node
        .inner
        .public_expensive_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|error| match error {
            tokio::sync::TryAcquireError::NoPermits => {
                ApiError::capacity("public work capacity exceeded")
            }
            tokio::sync::TryAcquireError::Closed => {
                ApiError::internal("public work semaphore closed")
            }
        })?;
    run_blocking(node, move || {
        let _permits = (job_permit, public_permit);
        operation()
    })
    .await
}

async fn read_bounded_json_sized<T: DeserializeOwned>(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<(T, usize), NodeError> {
    if !response.status().is_success() {
        return Err(NodeError::InvalidPeerChain(format!(
            "peer returned status {}",
            response.status()
        )));
    }
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(NodeError::BlockTooLarge(max_bytes + 1));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(NodeError::BlockTooLarge(max_bytes + 1));
        }
        bytes.extend_from_slice(&chunk);
    }
    let len = bytes.len();
    Ok((serde_json::from_slice(&bytes)?, len))
}

async fn read_bounded_json<T: DeserializeOwned>(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<T, NodeError> {
    Ok(read_bounded_json_sized(response, max_bytes).await?.0)
}

fn validate_block_wire_size(block: &Block) -> Result<(), NodeError> {
    let postcard_len = postcard::to_stdvec(block)?.len();
    if postcard_len > MAX_BLOCK_BYTES {
        return Err(NodeError::BlockTooLarge(postcard_len));
    }
    let json_len = serde_json::to_vec(block)?.len();
    if json_len > MAX_BLOCK_JSON_BYTES {
        return Err(NodeError::BlockTooLarge(json_len));
    }
    Ok(())
}

fn canonical_proxy_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
    }
}

fn canonical_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match canonical_proxy_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            // Group IPv6 /64 subnets together so rotating /128 addresses cannot evade limits.
            let masked = u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;
            IpAddr::V6(Ipv6Addr::from(masked))
        }
    }
}

fn resolve_client_ip(
    peer: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &[IpAddr],
) -> Result<IpAddr, ApiError> {
    let peer = canonical_proxy_ip(peer);
    if !trusted_proxies
        .iter()
        .any(|proxy| canonical_proxy_ip(*proxy) == peer)
    {
        return Ok(peer);
    }
    let forwarded = headers.get_all("x-forwarded-for");
    if forwarded.iter().next().is_none() {
        return Ok(peer);
    }
    let mut addresses = Vec::new();
    for field in &forwarded {
        let field = field
            .to_str()
            .map_err(|_| ApiError::bad_request("invalid X-Forwarded-For header"))?;
        for address in field.split(',') {
            let parsed = address
                .trim()
                .parse::<IpAddr>()
                .map_err(|_| ApiError::bad_request("invalid X-Forwarded-For client address"))?;
            addresses.push(canonical_proxy_ip(parsed));
        }
    }
    let mut client = peer;
    for address in addresses.into_iter().rev() {
        if !trusted_proxies
            .iter()
            .any(|proxy| canonical_proxy_ip(*proxy) == client)
        {
            break;
        }
        client = address;
    }
    Ok(client)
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

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn message_static(&self) -> &'static str {
        match self.status {
            StatusCode::TOO_MANY_REQUESTS => "mempool capacity exceeded",
            _ => "request rejected",
        }
    }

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

impl From<NodeError> for ApiError {
    fn from(error: NodeError) -> Self {
        match error {
            NodeError::Internal(_)
            | NodeError::Io(_)
            | NodeError::CorruptBlockLog(_)
            | NodeError::Serialization(_) => {
                warn!(%error, "internal node error");
                Self::internal("internal node error")
            }
            NodeError::Configuration(message) | NodeError::InvalidPeerChain(message) => {
                Self::bad_request(message)
            }
            NodeError::Chain(err) => Self::bad_request(err.to_string()),
            NodeError::Json(err) => Self::bad_request(err.to_string()),
            NodeError::Http(err) => Self::bad_request(err.to_string()),
            NodeError::BlockTooLarge(_) => Self::bad_request(error.to_string()),
            NodeError::Capacity(message) => Self::capacity(message),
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
    #[error("capacity exceeded: {0}")]
    Capacity(String),
    #[error("invalid peer chain: {0}")]
    InvalidPeerChain(String),
    #[error("internal node error: {0}")]
    Internal(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_chain::{work_target, HybridSigningKey};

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
        ) -> Result<nexus_chain::VerifiedWork, Self::Error> {
            Ok(nexus_chain::VerifiedWork {
                trace_rows: 16,
                commitment_digest: Hash::default(),
            })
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
                max_reorg_depth: 64,
                minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
                minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
                target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
            },
            allocations: BTreeMap::from([(address(1), 1_000)]),
        }
    }

    fn work_test_node(max_requests: usize) -> (tempfile::TempDir, Node) {
        work_test_node_with_minimum(max_requests, 10)
    }

    fn work_test_node_with_minimum(
        max_requests: usize,
        minimum_job_bounty: u64,
    ) -> (tempfile::TempDir, Node) {
        let directory = tempfile::Builder::new()
            .prefix(".node-work-test-")
            .tempdir_in(".")
            .unwrap();
        let config = NodeConfig {
            network_name: "node-work-test".into(),
            listen: "127.0.0.1:8080".parse().unwrap(),
            public_url: "http://127.0.0.1:8080".into(),
            data_dir: directory.path().into(),
            peers: vec![],
            treasury_address: hex::encode(address(9).0),
            faucet_address: hex::encode(address(1).0),
            faucet_balance: 1_000,
            block_reward: 100,
            max_supply: 10_000,
            minimum_job_bounty,
            treasury_share_percent: 5,
            sync_interval_seconds: 10,
            max_reorg_depth: 64,
            admin_token_env: None,
            rpc_rate_limit_per_minute: 120,
            rpc_max_concurrent_requests: max_requests,
            rpc_timeout_seconds: 1,
            trusted_proxy_ips: vec![],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
        };
        let node = Node::open(&config).unwrap();
        (directory, node)
    }

    #[tokio::test]
    async fn public_transaction_admission_bounds_job_parsing() {
        let (_directory, node) = work_test_node(4);
        let owner = key(1);
        let (chain_id, genesis_hash) = {
            let chain = node.lock_chain().unwrap();
            (chain.chain_id(), chain.genesis_hash())
        };
        let fixture = include_bytes!("../../vm/test/fib_10.elf").to_vec();
        let mut oversized = fixture.clone();
        let phoff = u32::from_le_bytes(oversized[28..32].try_into().unwrap()) as usize;
        let phsize = u16::from_le_bytes(oversized[42..44].try_into().unwrap()) as usize;
        let phcount = u16::from_le_bytes(oversized[44..46].try_into().unwrap()) as usize;
        let load = (0..phcount)
            .map(|index| phoff + index * phsize)
            .find(|&offset| {
                u32::from_le_bytes(oversized[offset..offset + 4].try_into().unwrap()) == 1
            })
            .unwrap();
        oversized[load + 20..load + 24].copy_from_slice(&(9u32 * 1024 * 1024).to_le_bytes());
        let make_job = |program, nonce| {
            Transaction::signed_job(
                &owner,
                chain_id,
                genesis_hash,
                Job {
                    program,
                    public_input: vec![],
                    exit_code: 0,
                },
                10,
                1,
                nonce,
            )
            .unwrap()
        };
        let oversized = make_job(oversized, 0);
        for forge_ed25519 in [true, false] {
            let mut forged = oversized.clone();
            if let Transaction::PublishJob {
                auth: TransactionAuth::Full(signature),
                ..
            } = &mut forged
            {
                if forge_ed25519 {
                    signature.ed25519[0] ^= 1;
                } else {
                    signature.ml_dsa_65[0] ^= 1;
                }
            }
            let error = submit_transaction(State(node.clone()), Json(forged))
                .await
                .unwrap_err();
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert!(error.message.contains("signature"));
        }
        let oversized_program = match &oversized {
            Transaction::PublishJob { payload, .. } => payload.job.program.clone(),
            _ => unreachable!(),
        };
        for (chain, genesis, expected) in [
            (Hash([0; 32]), genesis_hash, "different chain"),
            (chain_id, Hash([0; 32]), "different genesis"),
        ] {
            let job = Transaction::signed_job(
                &owner,
                chain,
                genesis,
                Job {
                    program: oversized_program.clone(),
                    public_input: vec![],
                    exit_code: 0,
                },
                20,
                1,
                0,
            )
            .unwrap();
            let error = submit_transaction(State(node.clone()), Json(job))
                .await
                .unwrap_err();
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert!(error.message.contains(expected));
        }
        for (signer, bounty, fee, expected) in [
            (key(2), 20, 1, "insufficient balance"),
            (owner.clone(), u64::MAX, 1, "amount overflowed"),
            (key(2), 0, 0, "below the minimum"),
            (owner.clone(), 9, 100, "below the minimum"),
        ] {
            let job = Transaction::signed_job(
                &signer,
                chain_id,
                genesis_hash,
                Job {
                    program: oversized_program.clone(),
                    public_input: vec![],
                    exit_code: 0,
                },
                bounty,
                fee,
                0,
            )
            .unwrap();
            let error = submit_transaction(State(node.clone()), Json(job))
                .await
                .unwrap_err();
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert!(error.message.contains(expected));
        }
        let error = submit_transaction(State(node.clone()), Json(oversized))
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert!(error.message.contains("segment bytes resource limit"));
        assert_eq!(node.lock_transactions().unwrap().len(), 0);
        assert_eq!(
            node.inner
                .metrics
                .rejected_transactions
                .load(Ordering::Relaxed),
            9
        );

        let transfer =
            Transaction::signed_transfer(&owner, chain_id, genesis_hash, address(2), 10, 1, 0)
                .unwrap();
        let _ = submit_transaction(State(node.clone()), Json(transfer))
            .await
            .unwrap();
        let job = make_job(fixture, 1);
        let id = job.id().unwrap();
        assert_eq!(
            submit_transaction(State(node.clone()), Json(job.clone()))
                .await
                .unwrap()
                .0
                .hash,
            id
        );
        assert_eq!(
            submit_transaction(State(node.clone()), Json(job))
                .await
                .unwrap()
                .0
                .hash,
            id
        );
        assert_eq!(node.lock_transactions().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn job_admission_allows_zero_minimum_bounty() {
        let (_directory, node) = work_test_node_with_minimum(2, 0);
        let (chain_id, genesis_hash) = {
            let chain = node.lock_chain().unwrap();
            (chain.chain_id(), chain.genesis_hash())
        };
        let transaction = Transaction::signed_job(
            &key(2),
            chain_id,
            genesis_hash,
            Job {
                program: include_bytes!("../../vm/test/fib_10.elf").to_vec(),
                public_input: vec![],
                exit_code: 0,
            },
            0,
            0,
            0,
        )
        .unwrap();
        let id = transaction.id().unwrap();
        assert_eq!(
            submit_transaction(State(node.clone()), Json(transaction))
                .await
                .unwrap()
                .0
                .hash,
            id
        );
    }

    #[tokio::test]
    async fn job_admission_is_bounded_and_keeps_permits_after_cancellation() {
        let (_directory, node) = work_test_node(4);
        let mut releases = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let task_node = node.clone();
            tasks.push(tokio::spawn(async move {
                run_job_admission_blocking(&task_node, move || {
                    let _ = started_tx.send(());
                    release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                    Ok(())
                })
                .await
            }));
            time::timeout(Duration::from_secs(5), started_rx)
                .await
                .unwrap()
                .unwrap();
            releases.push(release_tx);
        }
        for task in tasks {
            task.abort();
        }
        let (chain_id, genesis_hash) = {
            let chain = node.lock_chain().unwrap();
            (chain.chain_id(), chain.genesis_hash())
        };
        let job = Transaction::signed_job(
            &key(1),
            chain_id,
            genesis_hash,
            Job {
                program: include_bytes!("../../vm/test/fib_10.elf").to_vec(),
                public_input: vec![],
                exit_code: 0,
            },
            20,
            1,
            0,
        )
        .unwrap();
        assert_eq!(
            submit_transaction(State(node.clone()), Json(job))
                .await
                .unwrap_err()
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            run_job_admission_blocking(&node, || Ok(()))
                .await
                .unwrap_err()
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let task_node = node.clone();
        let work = tokio::spawn(async move {
            run_work_blocking(&task_node, move || {
                let _ = started_tx.send(());
                release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                Ok(())
            })
            .await
        });
        started_rx.await.unwrap();
        assert_eq!(
            run_work_blocking(&node, || Ok(()))
                .await
                .unwrap_err()
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );
        time::timeout(Duration::from_secs(1), run_blocking(&node, || Ok(())))
            .await
            .expect("jobs and work exhausted shared blocking capacity")
            .unwrap();
        for release in releases {
            release.send(()).unwrap();
        }
        release_tx.send(()).unwrap();
        work.await.unwrap().unwrap();
        time::timeout(Duration::from_secs(5), async {
            while node.inner.job_admission_semaphore.available_permits() != 2 {
                task::yield_now().await;
            }
        })
        .await
        .unwrap();
        run_job_admission_blocking(&node, || Ok(())).await.unwrap();
    }

    #[tokio::test]
    async fn job_admission_and_work_share_reserved_blocking_capacity() {
        for max_requests in [1, 2] {
            let (_directory, node) = work_test_node(max_requests);
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let task_node = node.clone();
            let job = tokio::spawn(async move {
                run_job_admission_blocking(&task_node, move || {
                    let _ = started_tx.send(());
                    release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                    Ok(())
                })
                .await
            });
            started_rx.await.unwrap();
            assert_eq!(
                run_work_blocking(&node, || Ok(()))
                    .await
                    .unwrap_err()
                    .status,
                StatusCode::TOO_MANY_REQUESTS
            );
            time::timeout(Duration::from_secs(1), run_blocking(&node, || Ok(())))
                .await
                .unwrap()
                .unwrap();
            release_tx.send(()).unwrap();
            job.await.unwrap().unwrap();
            run_work_blocking(&node, || Ok(())).await.unwrap();
        }
    }

    #[tokio::test]
    async fn public_work_is_bounded_and_leaves_blocking_capacity_after_cancellation() {
        for max_requests in [1, 2, 4, 8] {
            let (_directory, node) = work_test_node(max_requests);
            let work_limit = max_requests.saturating_sub(1).clamp(1, 4);
            let mut releases = Vec::new();
            let mut tasks = Vec::new();
            for _ in 0..work_limit {
                let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                let (release_tx, release_rx) = std::sync::mpsc::channel();
                let task_node = node.clone();
                tasks.push(tokio::spawn(async move {
                    run_work_blocking(&task_node, move || {
                        let _ = started_tx.send(());
                        release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                        Ok(())
                    })
                    .await
                }));
                time::timeout(Duration::from_secs(5), started_rx)
                    .await
                    .unwrap()
                    .unwrap();
                releases.push(release_tx);
            }
            for task in tasks {
                task.abort();
            }
            let error = submit_work(
                State(node.clone()),
                HeaderMap::new(),
                Json(SubmitWorkRequest {
                    job_id: Hash([0; 32]),
                    nonce: 0,
                    public_output: vec![],
                    proof: vec![],
                    miner: hex::encode(address(2).0),
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(error.status, StatusCode::TOO_MANY_REQUESTS);
            time::timeout(Duration::from_secs(1), run_blocking(&node, || Ok(())))
                .await
                .expect("public work exhausted shared blocking capacity")
                .unwrap();
            for release in releases {
                release.send(()).unwrap();
            }
            time::timeout(Duration::from_secs(5), async {
                while node.inner.public_expensive_semaphore.available_permits() != work_limit {
                    task::yield_now().await;
                }
            })
            .await
            .unwrap();
            run_work_blocking(&node, || Ok(())).await.unwrap();
        }
    }

    #[tokio::test]
    async fn public_work_timeout_keeps_permit_until_blocking_operation_finishes() {
        let (_directory, node) = work_test_node(1);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let task_node = node.clone();
        let timed = tokio::spawn(async move {
            time::timeout(
                Duration::from_millis(100),
                run_work_blocking(&task_node, move || {
                    let _ = started_tx.send(());
                    release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                    Ok(())
                }),
            )
            .await
        });
        started_rx.await.unwrap();
        assert!(timed.await.unwrap().is_err());
        assert_eq!(
            run_work_blocking(&node, || Ok(()))
                .await
                .unwrap_err()
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );
        release_tx.send(()).unwrap();
        time::timeout(Duration::from_secs(5), async {
            while node.inner.public_expensive_semaphore.available_permits() != 1 {
                task::yield_now().await;
            }
        })
        .await
        .unwrap();
        run_work_blocking(&node, || Ok(())).await.unwrap();
    }

    #[tokio::test]
    async fn cancelling_work_waiting_for_blocking_capacity_releases_its_permit() {
        let (_directory, node) = work_test_node(1);
        let shared = node
            .inner
            .blocking_semaphore
            .clone()
            .acquire_many_owned(2)
            .await
            .unwrap();
        let task_node = node.clone();
        let waiting = tokio::spawn(async move { run_work_blocking(&task_node, || Ok(())).await });
        time::timeout(Duration::from_secs(5), async {
            while node.inner.public_expensive_semaphore.available_permits() != 0 {
                task::yield_now().await;
            }
        })
        .await
        .unwrap();
        waiting.abort();
        let _ = waiting.await;
        drop(shared);
        run_work_blocking(&node, || Ok(())).await.unwrap();
    }

    #[test]
    fn forwarded_client_uses_only_validated_trusted_proxy_chain() {
        let edge: IpAddr = "192.0.2.1".parse().unwrap();
        let proxy: IpAddr = "192.0.2.2".parse().unwrap();
        let client: IpAddr = "203.0.113.5".parse().unwrap();
        let spoof: IpAddr = "198.51.100.7".parse().unwrap();
        let trusted = [edge, proxy];
        let mut headers = HeaderMap::new();
        assert_eq!(resolve_client_ip(edge, &headers, &trusted).unwrap(), edge);
        headers.append(
            "x-forwarded-for",
            "198.51.100.7, 203.0.113.5".parse().unwrap(),
        );
        headers.append("x-forwarded-for", "192.0.2.2".parse().unwrap());
        assert_eq!(resolve_client_ip(edge, &headers, &trusted).unwrap(), client);
        assert_eq!(resolve_client_ip(proxy, &headers, &[]).unwrap(), proxy);
        assert_eq!(resolve_client_ip(spoof, &headers, &trusted).unwrap(), spoof);

        headers.clear();
        headers.append("x-forwarded-for", "192.0.2.1".parse().unwrap());
        headers.append("x-forwarded-for", "192.0.2.2".parse().unwrap());
        assert_eq!(resolve_client_ip(edge, &headers, &trusted).unwrap(), edge);

        headers.clear();
        headers.append("x-forwarded-for", "2001:db8::1, 192.0.2.2".parse().unwrap());
        assert_eq!(
            resolve_client_ip(edge, &headers, &trusted).unwrap(),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );

        for malformed in ["", "203.0.113.5,", "not-an-ip", "[::1]", "1.2.3.4:80"] {
            headers.clear();
            headers.append("x-forwarded-for", malformed.parse().unwrap());
            headers.append("x-forwarded-for", "203.0.113.5".parse().unwrap());
            assert_eq!(
                resolve_client_ip(edge, &headers, &trusted)
                    .unwrap_err()
                    .status,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(resolve_client_ip(spoof, &headers, &trusted).unwrap(), spoof);
        }
        headers.clear();
        headers.append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        assert_eq!(
            resolve_client_ip(edge, &headers, &trusted)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(resolve_client_ip(spoof, &headers, &trusted).unwrap(), spoof);
    }

    #[test]
    fn trusted_proxy_cannot_bypass_rate_limit_with_spoofed_prefix() {
        let (_directory, mut node) = work_test_node(1);
        let edge: IpAddr = "192.0.2.1".parse().unwrap();
        let inner = Arc::get_mut(&mut node.inner).unwrap();
        inner.rpc_rate_limit_per_minute = 1;
        inner.trusted_proxy_ips = vec![edge];
        let peer = SocketAddr::new(edge, 1234);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.1, 203.0.113.5".parse().unwrap(),
        );
        assert!(node.check_rate_limit(Some(peer), &headers).is_ok());
        headers.insert(
            "x-forwarded-for",
            "198.51.100.2, 203.0.113.5".parse().unwrap(),
        );
        assert_eq!(
            node.check_rate_limit(Some(peer), &headers)
                .unwrap_err()
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );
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
            trusted_proxy_ips: vec![],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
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
        let transaction = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            job,
            25,
            3,
            0,
        )
        .unwrap();
        let claim = WorkClaim {
            job_id: transaction.id().unwrap(),
            nonce: 0,
            public_output: vec![],
            proof: vec![],
        };
        let block = Block::new(
            1,
            chain.tip(),
            1,
            chain.next_work_difficulty(),
            miner,
            vec![transaction],
            vec![claim],
        )
        .unwrap();
        let mut store = BlockStore::open(directory.path()).unwrap();
        assert!(BlockStore::open(directory.path()).is_err());
        chain.add_block(block.clone()).unwrap();
        store.append_blocks(&[block]).unwrap();
        assert_eq!(chain.height(), 1);
        drop(store);

        let mut raw = OpenOptions::new()
            .append(true)
            .open(directory.path().join(BLOCK_LOG_FILE))
            .unwrap();
        raw.write_all(&[10, 0, 0, 0, 1, 2]).unwrap();
        drop(raw);

        let mut reopened_for_replay = BlockStore::open(directory.path()).unwrap();
        let restored = reopened_for_replay
            .replay(genesis(), MockVerifier, false)
            .unwrap();
        assert_eq!(restored.height(), 1);
        assert_eq!(restored.tip(), chain.tip());
        assert_eq!(restored.balance(address(9)), 5);
        assert_eq!(restored.balance(miner), 123);

        reopened_for_replay.replace(&[]).unwrap();
        drop(reopened_for_replay);
        let replaced = BlockStore::open(directory.path())
            .unwrap()
            .replay(genesis(), MockVerifier, false)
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
            trusted_proxy_ips: vec![],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
        };
        let node = Node::open(&config).unwrap();
        let owner = key(1);
        let (chain_id, genesis_hash) = {
            let chain = node.lock_chain().unwrap();
            (chain.chain_id(), chain.genesis_hash())
        };
        let valid =
            Transaction::signed_transfer(&owner, chain_id, genesis_hash, address(2), 10, 1, 0)
                .unwrap();
        assert!(node.validate_pending_transaction(&valid).is_ok());

        let wrong_chain =
            Transaction::signed_transfer(&owner, Hash([0; 32]), genesis_hash, address(2), 10, 1, 0)
                .unwrap();
        assert!(matches!(
            node.validate_pending_transaction(&wrong_chain),
            Err(NodeError::Chain(ChainError::InvalidChainId))
        ));

        let conflicting =
            Transaction::signed_transfer(&owner, chain_id, genesis_hash, address(3), 10, 1, 0)
                .unwrap();
        let mut pending = TransactionPool::default();
        pending.insert(valid.id().unwrap(), valid).unwrap();
        assert!(pending.has_pending_nonce_conflict(conflicting.id().unwrap(), &conflicting));
        let key_to_remove = *pending.entries.keys().next().unwrap();
        pending.remove(&key_to_remove);
        assert!(!pending.has_pending_nonce_conflict(conflicting.id().unwrap(), &conflicting));

        let job = nexus_chain::Job {
            program: b"program".to_vec(),
            public_input: vec![],
            exit_code: 0,
        };
        let publication =
            Transaction::signed_job(&owner, chain_id, genesis_hash, job.clone(), 10, 0, 0).unwrap();
        let job_id = publication.id().unwrap();
        node.lock_transactions()
            .unwrap()
            .insert(job_id, publication)
            .unwrap();
        let summaries = available_job_summaries(&node, 0, MAX_JOBS_PAGE_LIMIT).unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].id, job_id);
        let found = find_pending_job_info(&node, job_id).unwrap().unwrap();
        assert_eq!(found.job, job);

        let capacity_err = ApiError::from(NodeError::Capacity("work mempool is full".into()));
        assert_eq!(capacity_err.status, StatusCode::TOO_MANY_REQUESTS);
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
            trusted_proxy_ips: vec![],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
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
            trusted_proxy_ips: vec![],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
        };
        let node = Node::open(&config).unwrap();
        let client = "203.0.113.1:1234".parse().unwrap();
        let headers = HeaderMap::new();
        assert!(node.check_rate_limit(Some(client), &headers).is_ok());
        assert!(node.check_rate_limit(Some(client), &headers).is_err());

        let internal_err = ApiError::from(NodeError::Internal("secret lock detail".into()));
        assert_eq!(internal_err.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(internal_err.message, "internal node error");
    }

    #[test]
    fn assembles_nonce_ordered_miner_bound_blocks_and_requeues_on_reorg() {
        let directory = tempfile::tempdir().unwrap();
        let config = NodeConfig {
            network_name: "node-assemble-test".into(),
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
            trusted_proxy_ips: vec![],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
        };
        let node = Node::open(&config).unwrap();
        let owner = key(1);
        let miner = address(2);
        let other_miner = address(3);
        let (chain_id, genesis_hash, tip) = {
            let chain = node.lock_chain().unwrap();
            (chain.chain_id(), chain.genesis_hash(), chain.tip())
        };
        let elf = include_bytes!("../../vm/test/fib_10.elf").to_vec();
        let job = nexus_chain::Job {
            program: elf.clone(),
            public_input: vec![],
            exit_code: 0,
        };
        let tx0 =
            Transaction::signed_job(&owner, chain_id, genesis_hash, job.clone(), 20, 1, 0).unwrap();
        let tx1 =
            Transaction::signed_transfer(&owner, chain_id, genesis_hash, miner, 15, 1, 1).unwrap();
        let job_id = tx0.id().unwrap();
        let context = nexus_chain::WorkContext {
            chain_id,
            genesis_hash,
            parent: tip,
            job_id,
            miner,
            nonce: 0,
        };
        let parsed = nexus_core::nvm::ElfFile::from_bytes(&elf).unwrap();
        let (view, trace) =
            nexus_core::nvm::k_trace(parsed, &context.associated_data(), &[], &[], 1).unwrap();
        let proof = nexus_core::stwo::prove(&trace, &view).unwrap();
        let claim = WorkClaim {
            job_id,
            nonce: 0,
            public_output: view.view_public_output().unwrap_or_default(),
            proof: postcard::to_stdvec(&nexus_chain::NexusWorkProof {
                proof,
                memory_layout: trace.memory_layout,
            })
            .unwrap(),
        };
        {
            let mut tx_pool = node.lock_transactions().unwrap();
            // Insert nonce 1 before nonce 0 to verify nonce-order assembly.
            tx_pool.insert(tx1.id().unwrap(), tx1.clone()).unwrap();
            tx_pool.insert(job_id, tx0.clone()).unwrap();
            let mut work_pool = node.lock_work().unwrap();
            // Insert a claim for another miner first; assemble_block must pick only `miner`.
            work_pool
                .insert(
                    job_id,
                    other_miner,
                    tip,
                    WorkClaim {
                        job_id,
                        nonce: 0,
                        public_output: vec![],
                        proof: vec![],
                    },
                )
                .unwrap();
            work_pool.insert(job_id, miner, tip, claim).unwrap();
        }
        let block = node.assemble_block(miner, Some(100), 100).unwrap();
        assert_eq!(block.transactions.len(), 2);
        assert_eq!(block.transactions[0].nonce(), 0);
        assert_eq!(block.transactions[1].nonce(), 1);
        assert_eq!(block.work.len(), 1);
        node.accept_block(block).unwrap();
        assert_eq!(node.height().unwrap(), 1);
        assert_eq!(node.lock_transactions().unwrap().len(), 0);
        assert_eq!(node.lock_work().unwrap().len(), 0);
    }

    fn mine_test_blocks(node: &Node, owner: &HybridSigningKey, miner: Address, count: u64) {
        let elf = include_bytes!("../../vm/test/fib_10.elf").to_vec();
        let parsed = nexus_core::nvm::ElfFile::from_bytes(&elf).unwrap();
        let job = nexus_chain::Job {
            program: elf,
            public_input: vec![],
            exit_code: 0,
        };
        let (chain_id, genesis_hash) = {
            let chain = node.lock_chain().unwrap();
            (chain.chain_id(), chain.genesis_hash())
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for offset in 0..count {
            let nonce = {
                let chain = node.lock_chain().unwrap();
                chain.next_nonce(owner.into())
            };
            let publish =
                Transaction::signed_job(owner, chain_id, genesis_hash, job.clone(), 20, 1, nonce)
                    .unwrap();
            let job_id = publish.id().unwrap();
            let (parent, difficulty, target) = {
                let chain = node.lock_chain().unwrap();
                (
                    chain.tip(),
                    chain.next_work_difficulty(),
                    chain.work_target(),
                )
            };
            let mut nonce_attempt = 0_u64;
            let claim = loop {
                let context = nexus_chain::WorkContext {
                    chain_id,
                    genesis_hash,
                    parent,
                    job_id,
                    miner,
                    nonce: nonce_attempt,
                };
                let (view, trace) = nexus_core::nvm::k_trace(
                    parsed.clone(),
                    &context.associated_data(),
                    &[],
                    &[],
                    1,
                )
                .unwrap();
                let proof = nexus_core::stwo::prove(&trace, &view).unwrap();
                let seal = nexus_chain::proof_commitment_digest(&proof)
                    .map(commitment_seal)
                    .unwrap();
                if seal <= target {
                    break WorkClaim {
                        job_id,
                        nonce: nonce_attempt,
                        public_output: view.view_public_output().unwrap_or_default(),
                        proof: postcard::to_stdvec(&nexus_chain::NexusWorkProof {
                            proof,
                            memory_layout: trace.memory_layout,
                        })
                        .unwrap(),
                    };
                }
                nonce_attempt += 1;
            };
            let block = Block::new(
                offset + 1,
                parent,
                now + (offset + 1) * 15,
                difficulty,
                miner,
                vec![publish],
                vec![claim],
            )
            .unwrap();
            node.accept_block(block).unwrap();
        }
    }

    #[tokio::test]
    async fn reports_finality_partition_diagnostics_when_peer_diverges_beyond_reorg_limit() {
        let local_dir = tempfile::tempdir().unwrap();
        let peer_dir = tempfile::tempdir().unwrap();
        let owner = key(1);
        let faucet = Address::from(&owner);
        let local_miner = address(2);
        let peer_miner = address(3);

        let make_config = |data_dir: PathBuf| NodeConfig {
            network_name: "node-partition-test".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            public_url: "http://127.0.0.1:8080".into(),
            data_dir,
            peers: vec![],
            treasury_address: hex::encode(address(9).0),
            faucet_address: hex::encode(faucet.0),
            faucet_balance: 1_000_000,
            block_reward: 50,
            max_supply: 10_000_000,
            minimum_job_bounty: 10,
            treasury_share_percent: 5,
            sync_interval_seconds: 60,
            max_reorg_depth: 1,
            admin_token_env: None,
            rpc_rate_limit_per_minute: 120,
            rpc_max_concurrent_requests: 16,
            rpc_timeout_seconds: 30,
            trusted_proxy_ips: vec![],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
        };

        let local = Node::open(&make_config(local_dir.path().into())).unwrap();
        let peer = Node::open(&make_config(peer_dir.path().into())).unwrap();
        // Diverge immediately from genesis beyond max_reorg_depth (1): 2 vs 3 blocks.
        mine_test_blocks(&local, &owner, local_miner, 2);
        mine_test_blocks(&peer, &owner, peer_miner, 3);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let peer_router = peer.router();
        let peer_server = tokio::spawn(async move {
            axum::serve(
                listener,
                peer_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let peer_url = format!("http://{peer_addr}");
        local.sync_from_peer(&peer_url).await;
        assert_eq!(local.height().unwrap(), 2);

        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_listener.local_addr().unwrap();
        let local_router = local.router();
        let local_server = tokio::spawn(async move {
            axum::serve(
                local_listener,
                local_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = reqwest::Client::new();
        let status_body: StatusResponse = client
            .get(format!("http://{local_addr}/v1/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status_body.fork_rejected_finality_total, 1);
        assert_eq!(
            status_body.last_finality_conflict_peer.as_deref(),
            Some(peer_url.as_str())
        );
        assert_eq!(status_body.last_finality_conflict_height, Some(3));
        assert!(status_body
            .finality_partition_warning
            .as_deref()
            .is_some_and(|msg| msg.contains("max_reorg_depth")));

        let metrics_text = client
            .get(format!("http://{local_addr}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics_text.contains("nexus_fork_rejected_finality_total 1\n"));

        peer_server.abort();
        local_server.abort();
    }

    #[tokio::test]
    async fn hash_first_gossip_skips_known_blocks_and_falls_back_on_404() {
        let dir = tempfile::tempdir().unwrap();
        let owner = key(1);
        let config = NodeConfig {
            network_name: "node-gossip-test".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            public_url: "http://127.0.0.1:8080".into(),
            data_dir: dir.path().into(),
            peers: vec![],
            treasury_address: hex::encode(address(9).0),
            faucet_address: hex::encode(address(1).0),
            faucet_balance: 1_000_000,
            block_reward: 50,
            max_supply: 10_000_000,
            minimum_job_bounty: 10,
            treasury_share_percent: 5,
            sync_interval_seconds: 60,
            max_reorg_depth: 64,
            admin_token_env: None,
            rpc_rate_limit_per_minute: 120,
            rpc_max_concurrent_requests: 16,
            rpc_timeout_seconds: 30,
            trusted_proxy_ips: vec![],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
        };
        let node = Node::open(&config).unwrap();
        mine_test_blocks(&node, &owner, address(2), 1);
        let block = {
            let chain = node.lock_chain().unwrap();
            chain.block_at(1).unwrap().as_ref().clone()
        };
        let block_hash = block.hash().unwrap();
        let (chain_id, genesis_hash) = {
            let chain = node.lock_chain().unwrap();
            (chain.chain_id(), chain.genesis_hash())
        };

        // Check /v1/blocks/announce on a real node: false for existing block 1, true for block 2.
        let real_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let real_addr = real_listener.local_addr().unwrap();
        let real_router = node.router();
        let real_server = tokio::spawn(async move {
            axum::serve(
                real_listener,
                real_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let client = reqwest::Client::new();
        let already: BlockAnnounceResponse = client
            .post(format!("http://{real_addr}/v1/blocks/announce"))
            .json(&BlockAnnouncement {
                chain_id,
                genesis_hash,
                height: 1,
                hash: block_hash,
                parent: block.parent,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!already.needed);
        let needed: BlockAnnounceResponse = client
            .post(format!("http://{real_addr}/v1/blocks/announce"))
            .json(&BlockAnnouncement {
                chain_id,
                genesis_hash,
                height: 2,
                hash: Hash([7; 32]),
                parent: block_hash,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(needed.needed);
        real_server.abort();

        // Mock Peer A: already has block (needed: false) -> full /v1/blocks must not be called.
        let peer_a_announces = Arc::new(AtomicU64::new(0));
        let peer_a_blocks = Arc::new(AtomicU64::new(0));
        let peer_a_app = {
            let announces = Arc::clone(&peer_a_announces);
            let blocks = Arc::clone(&peer_a_blocks);
            Router::new()
                .route(
                    "/v1/blocks/announce",
                    post(move || {
                        let announces = Arc::clone(&announces);
                        async move {
                            announces.fetch_add(1, Ordering::Relaxed);
                            Json(BlockAnnounceResponse { needed: false })
                        }
                    }),
                )
                .route(
                    "/v1/blocks",
                    post(move || {
                        let blocks = Arc::clone(&blocks);
                        async move {
                            blocks.fetch_add(1, Ordering::Relaxed);
                            StatusCode::OK
                        }
                    }),
                )
        };
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let server_a = tokio::spawn(async move {
            axum::serve(listener_a, peer_a_app).await.unwrap();
        });

        // Mock Peer B: legacy peer without /v1/blocks/announce (404) -> falls back to /v1/blocks.
        let peer_b_blocks = Arc::new(AtomicU64::new(0));
        let peer_b_app = {
            let blocks = Arc::clone(&peer_b_blocks);
            Router::new().route(
                "/v1/blocks",
                post(move || {
                    let blocks = Arc::clone(&blocks);
                    async move {
                        blocks.fetch_add(1, Ordering::Relaxed);
                        StatusCode::OK
                    }
                }),
            )
        };
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let server_b = tokio::spawn(async move {
            axum::serve(listener_b, peer_b_app).await.unwrap();
        });

        {
            let mut peers = node.inner.peers.write().unwrap();
            peers.insert(format!("http://{addr_a}"));
            peers.insert(format!("http://{addr_b}"));
        }
        node.broadcast_block(&block).await;

        assert_eq!(peer_a_announces.load(Ordering::Relaxed), 1);
        assert_eq!(peer_a_blocks.load(Ordering::Relaxed), 0);
        assert_eq!(peer_b_blocks.load(Ordering::Relaxed), 1);
        assert_eq!(
            node.inner
                .metrics
                .gossip_announcements_sent
                .load(Ordering::Relaxed),
            2
        );
        assert_eq!(
            node.inner
                .metrics
                .gossip_blocks_skipped
                .load(Ordering::Relaxed),
            1
        );

        server_a.abort();
        server_b.abort();
    }

    #[tokio::test]
    async fn self_transfer_preserves_pending_balance_and_jobs_paginate() {
        let dir = tempfile::tempdir().unwrap();
        let owner = key(1);
        let config = NodeConfig {
            network_name: "node-self-tx-paginate-test".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            public_url: "http://127.0.0.1:8080".into(),
            data_dir: dir.path().into(),
            peers: vec![],
            treasury_address: hex::encode(address(9).0),
            faucet_address: hex::encode(Address::from(&owner).0),
            faucet_balance: 100,
            block_reward: 50,
            max_supply: 10_000_000,
            minimum_job_bounty: 10,
            treasury_share_percent: 5,
            sync_interval_seconds: 60,
            max_reorg_depth: 64,
            admin_token_env: None,
            rpc_rate_limit_per_minute: 120,
            rpc_max_concurrent_requests: 16,
            rpc_timeout_seconds: 30,
            trusted_proxy_ips: vec![],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
        };
        let node = Node::open(&config).unwrap();
        let (chain_id, genesis_hash) = {
            let chain = node.lock_chain().unwrap();
            (chain.chain_id(), chain.genesis_hash())
        };
        let self_tx = Transaction::signed_transfer(
            &owner,
            chain_id,
            genesis_hash,
            Address::from(&owner),
            100,
            0,
            0,
        )
        .unwrap();
        {
            let chain = node.lock_chain().unwrap();
            let mut pool = node.lock_transactions().unwrap();
            pool.insert(self_tx.id().unwrap(), self_tx).unwrap();

            let elf = include_bytes!("../../vm/test/fib_10.elf").to_vec();
            let job = nexus_chain::Job {
                program: elf,
                public_input: vec![],
                exit_code: 0,
            };
            let job_tx1 =
                Transaction::signed_job(&owner, chain_id, genesis_hash, job.clone(), 20, 0, 1)
                    .unwrap();
            validate_pending_nonce_chain(&chain, &pool, &job_tx1).unwrap();
            pool.insert(job_tx1.id().unwrap(), job_tx1).unwrap();

            let job_tx2 =
                Transaction::signed_job(&owner, chain_id, genesis_hash, job, 20, 0, 2).unwrap();
            validate_pending_nonce_chain(&chain, &pool, &job_tx2).unwrap();
            pool.insert(job_tx2.id().unwrap(), job_tx2).unwrap();
        }

        let page1 = available_job_summaries(&node, 0, 1).unwrap();
        let page2 = available_job_summaries(&node, 1, 1).unwrap();
        assert_eq!(page1.len(), 1);
        assert_eq!(page2.len(), 1);
        assert_ne!(page1[0].id, page2[0].id);
    }

    #[tokio::test]
    async fn permitted_reorg_syncs_across_common_ancestor() {
        let local_dir = tempfile::tempdir().unwrap();
        let peer_dir = tempfile::tempdir().unwrap();
        let owner = key(1);
        let make_config = |data_dir: PathBuf| NodeConfig {
            network_name: "node-permitted-reorg-test".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            public_url: "http://127.0.0.1:8080".into(),
            data_dir,
            peers: vec![],
            treasury_address: hex::encode(address(9).0),
            faucet_address: hex::encode(Address::from(&owner).0),
            faucet_balance: 1_000_000,
            block_reward: 50,
            max_supply: 10_000_000,
            minimum_job_bounty: 10,
            treasury_share_percent: 5,
            sync_interval_seconds: 60,
            max_reorg_depth: 2,
            admin_token_env: None,
            rpc_rate_limit_per_minute: 120,
            rpc_max_concurrent_requests: 16,
            rpc_timeout_seconds: 30,
            trusted_proxy_ips: vec![],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
        };
        let local = Node::open(&make_config(local_dir.path().into())).unwrap();
        let peer = Node::open(&make_config(peer_dir.path().into())).unwrap();
        mine_test_blocks(&local, &owner, address(2), 2);
        mine_test_blocks(&peer, &owner, address(3), 3);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let peer_router = peer.router();
        let peer_server = tokio::spawn(async move {
            axum::serve(
                listener,
                peer_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        local.sync_from_peer(&format!("http://{peer_addr}")).await;
        assert_eq!(local.height().unwrap(), 3);
        let peer_tip = peer.lock_chain().unwrap().tip();
        assert_eq!(local.lock_chain().unwrap().tip(), peer_tip);
        peer_server.abort();
    }

    #[test]
    fn gossip_queue_enforces_and_releases_byte_budget() {
        let (_dir, node) = work_test_node(4);
        let first = node.try_reserve_gossip_bytes(MAX_GOSSIP_QUEUE_BYTES - 1024);
        assert!(first.is_some());
        assert!(node.try_reserve_gossip_bytes(2048).is_none());
        drop(first);
        assert!(node.try_reserve_gossip_bytes(2048).is_some());
    }

    #[test]
    fn finalized_snapshot_restores_state_and_tampering_falls_back_to_genesis() {
        let directory = tempfile::tempdir().unwrap();
        let owner = key(1);
        let miner = address(2);
        let job = nexus_chain::Job {
            program: b"mock-program".to_vec(),
            public_input: vec![],
            exit_code: 0,
        };
        let genesis = Genesis {
            config: ChainConfig {
                chain_id: Hash::digest(b"snapshot-test"),
                block_reward: 100,
                max_supply: 10_000,
                minimum_job_bounty: 10,
                treasury_share_bps: 500,
                treasury_address: address(9),
                max_reorg_depth: 1,
                minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
                minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
                target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
            },
            allocations: BTreeMap::from([(Address::from(&owner), 1_000)]),
        };
        let mut chain = Chain::new(genesis.clone(), MockVerifier).unwrap();
        let genesis_hash = chain.genesis_hash();
        let mut store = BlockStore::open(directory.path()).unwrap();

        for height in 1..=3_u64 {
            let tx = Transaction::signed_job(
                &owner,
                chain.chain_id(),
                genesis_hash,
                job.clone(),
                20,
                1,
                height - 1,
            )
            .unwrap();
            let job_id = tx.id().unwrap();
            let context = chain.work_context(job_id, miner, 0);
            let mut expected = context.associated_data();
            expected.extend_from_slice(&job.program_hash().0);
            let proof = Hash::digest(&expected).0.to_vec();
            let claim = WorkClaim {
                job_id,
                nonce: 0,
                public_output: vec![],
                proof,
            };
            let block = Block::new(
                height,
                chain.tip(),
                height * 10,
                chain.next_work_difficulty(),
                miner,
                vec![tx],
                vec![claim],
            )
            .unwrap();
            chain.add_block_at(block.clone(), height * 10).unwrap();
            store.append_blocks(&[block]).unwrap();
        }

        // Save finalized snapshot at height 2 (with block 3 left unfinalized above snapshot).
        let finalized_prefix = chain.prefix_clone(2).unwrap();
        let snapshot = finalized_prefix.export_snapshot().unwrap();
        store.save_snapshot(&snapshot).unwrap();
        drop(store);

        // Using a rejecting verifier for the finalized prefix proves heights 1..=2 load from snapshot,
        // while height 3 still runs MockVerifier.
        #[derive(Clone, Copy)]
        struct TailOnlyVerifier;
        impl UsefulWorkVerifier for TailOnlyVerifier {
            type Error = nexus_chain::ChainError;
            fn verify(
                &self,
                job: &nexus_chain::Job,
                claim: &WorkClaim,
                context: nexus_chain::WorkContext,
            ) -> Result<nexus_chain::VerifiedWork, Self::Error> {
                MockVerifier
                    .verify(job, claim, context)
                    .map_err(|_| nexus_chain::ChainError::InvalidUsefulWork("bad".into()))
            }
        }
        let mut reopened = BlockStore::open(directory.path()).unwrap();
        let restored = reopened
            .replay(genesis.clone(), TailOnlyVerifier, false)
            .unwrap();
        assert_eq!(restored.height(), 3);
        assert_eq!(restored.tip(), chain.tip());
        assert_eq!(restored.balance(miner), chain.balance(miner));
        assert_eq!(restored.balance(address(9)), chain.balance(address(9)));

        // --replay-from-genesis bypasses the snapshot and yields identical state.
        let full_replay = reopened
            .replay(genesis.clone(), MockVerifier, true)
            .unwrap();
        assert_eq!(full_replay.tip(), chain.tip());
        assert_eq!(full_replay.total_supply(), chain.total_supply());

        // Tampering with the snapshot file triggers safe fallback to full genesis replay.
        let snap_path = directory.path().join(STATE_SNAPSHOT_FILE);
        let mut bytes = fs::read(&snap_path).unwrap();
        bytes[0] ^= 0xff;
        fs::write(&snap_path, bytes).unwrap();
        let recovered = reopened.replay(genesis, MockVerifier, false).unwrap();
        assert_eq!(recovered.tip(), chain.tip());
        assert_eq!(recovered.balance(miner), chain.balance(miner));
    }

    #[test]
    fn mempool_evicts_lower_fee_per_byte_and_assembles_by_weight() {
        let sender_a = key(10);
        let sender_b = key(11);
        let sender_c = key(12);
        let chain_id = Hash::digest(b"mempool-weight-test");
        let genesis_hash = Hash::digest(b"mempool-weight-genesis");

        let tx_a0 =
            Transaction::signed_transfer(&sender_a, chain_id, genesis_hash, address(1), 10, 100, 0)
                .unwrap();
        let tx_a1 =
            Transaction::signed_transfer(&sender_a, chain_id, genesis_hash, address(1), 10, 5, 1)
                .unwrap();
        let tx_b0 =
            Transaction::signed_transfer(&sender_b, chain_id, genesis_hash, address(1), 10, 50, 0)
                .unwrap();
        let tx_c_equal =
            Transaction::signed_transfer(&sender_c, chain_id, genesis_hash, address(1), 10, 5, 0)
                .unwrap();
        let tx_c_high =
            Transaction::signed_transfer(&sender_c, chain_id, genesis_hash, address(1), 10, 200, 0)
                .unwrap();
        let big_job = Transaction::signed_job(
            &sender_c,
            chain_id,
            genesis_hash,
            nexus_chain::Job {
                program: vec![1_u8; 32_000],
                public_input: vec![],
                exit_code: 0,
            },
            20,
            1_000,
            1,
        )
        .unwrap();
        let big_job_bytes = postcard::to_stdvec(&big_job).unwrap().len();
        let small_bytes = postcard::to_stdvec(&tx_a0).unwrap().len();
        // Verify fee-per-byte weighting: big_job has higher absolute fee (1000 > 200)
        // but lower fee-per-byte because of its 8 KB payload.
        assert_eq!(
            fee_rate_cmp(big_job.fee(), big_job_bytes, tx_c_high.fee(), small_bytes),
            CmpOrdering::Less
        );

        let mut pool = TransactionPool::default();
        pool.insert_with_limits(tx_a0.id().unwrap(), tx_a0.clone(), 3, 64 * 1024)
            .unwrap();
        pool.insert_with_limits(tx_a1.id().unwrap(), tx_a1.clone(), 3, 64 * 1024)
            .unwrap();
        pool.insert_with_limits(tx_b0.id().unwrap(), tx_b0.clone(), 3, 64 * 1024)
            .unwrap();

        // Equal fee-per-byte spam must not churn an existing mempool entry.
        assert!(pool
            .insert_with_limits(tx_c_equal.id().unwrap(), tx_c_equal, 3, 64 * 1024)
            .is_err());

        // Higher fee-per-byte evicts tx_a1 (lowest fee-per-byte leaf), leaving tx_a0 intact.
        pool.insert_with_limits(tx_c_high.id().unwrap(), tx_c_high.clone(), 3, 64 * 1024)
            .unwrap();
        assert!(!pool.contains_key(&tx_a1.id().unwrap()));
        assert!(pool.contains_key(&tx_a0.id().unwrap()));
        assert!(pool.contains_key(&tx_c_high.id().unwrap()));

        // Byte-budget saturation rejects a bloated job whose fee-per-byte is lower than all entries.
        assert!(pool
            .insert_with_limits(big_job.id().unwrap(), big_job, 10, small_bytes * 3)
            .is_err());

        // Block assembly orders cross-sender transactions by fee-per-byte descending.
        let (_dir, node) = work_test_node(4);
        let miner = address(5);
        let job = nexus_chain::Job {
            program: b"mock".to_vec(),
            public_input: vec![],
            exit_code: 0,
        };
        let mut custom_genesis = genesis();
        custom_genesis
            .allocations
            .insert(Address::from(&sender_a), 1_000);
        custom_genesis
            .allocations
            .insert(Address::from(&sender_b), 1_000);
        let custom_chain = Chain::new(custom_genesis, NexusProofVerifier).unwrap();
        let node_chain_id = custom_chain.chain_id();
        let node_genesis_hash = custom_chain.genesis_hash();
        let tip = custom_chain.tip();
        *node.lock_chain().unwrap() = custom_chain;

        let owner = key(1);
        let job_tx =
            Transaction::signed_job(&owner, node_chain_id, node_genesis_hash, job, 10, 0, 0)
                .unwrap();
        let job_id = job_tx.id().unwrap();
        let low_tx = Transaction::signed_transfer(
            &sender_a,
            node_chain_id,
            node_genesis_hash,
            address(1),
            10,
            5,
            0,
        )
        .unwrap();
        let high_tx = Transaction::signed_transfer(
            &sender_b,
            node_chain_id,
            node_genesis_hash,
            address(1),
            10,
            250,
            0,
        )
        .unwrap();
        let low_id = low_tx.id().unwrap();
        let high_id = high_tx.id().unwrap();
        {
            let mut tx_pool = node.lock_transactions().unwrap();
            tx_pool.insert(job_id, job_tx).unwrap();
            tx_pool.insert(low_id, low_tx).unwrap();
            tx_pool.insert(high_id, high_tx).unwrap();
            node.lock_work()
                .unwrap()
                .insert(
                    job_id,
                    miner,
                    tip,
                    WorkClaim {
                        job_id,
                        nonce: 0,
                        public_output: vec![],
                        proof: vec![1, 2, 3],
                    },
                )
                .unwrap();
        }
        let assembled = node.assemble_block(miner, Some(100), 100).unwrap();
        let tx_ids: Vec<Hash> = assembled
            .transactions
            .iter()
            .map(|tx| tx.id().unwrap())
            .collect();
        // First is job_tx (reserved with WorkClaim), then high_tx ahead of low_tx regardless of address order.
        assert_eq!(tx_ids, vec![job_id, high_id, low_id]);
    }

    #[test]
    fn zero_fee_prefix_cannot_shield_mempool_and_work_pool_is_bounded_per_job() {
        let chain_id = Hash::digest(b"shield-test");
        let genesis_hash = Hash::digest(b"shield-genesis");
        let attacker = key(30);
        let victim = key(31);

        // Attacker chains [fee=0, fee=0, fee=100]; average suffix rate is 100 / 3*bytes.
        let z0 =
            Transaction::signed_transfer(&attacker, chain_id, genesis_hash, address(1), 1, 0, 0)
                .unwrap();
        let z1 =
            Transaction::signed_transfer(&attacker, chain_id, genesis_hash, address(1), 1, 0, 1)
                .unwrap();
        let tail =
            Transaction::signed_transfer(&attacker, chain_id, genesis_hash, address(1), 1, 100, 2)
                .unwrap();
        let legit =
            Transaction::signed_transfer(&victim, chain_id, genesis_hash, address(1), 1, 50, 0)
                .unwrap();

        let mut pool = TransactionPool::default();
        pool.insert_with_limits(z0.id().unwrap(), z0.clone(), 3, 128 * 1024)
            .unwrap();
        pool.insert_with_limits(z1.id().unwrap(), z1.clone(), 3, 128 * 1024)
            .unwrap();
        pool.insert_with_limits(tail.id().unwrap(), tail.clone(), 3, 128 * 1024)
            .unwrap();

        // Legitimate tx (50/tx > 100/3tx) evicts the shielded suffix cleanly.
        pool.insert_with_limits(legit.id().unwrap(), legit.clone(), 3, 128 * 1024)
            .unwrap();
        assert!(pool.contains_key(&legit.id().unwrap()));
        assert!(!pool.contains_key(&tail.id().unwrap()));

        // WorkPool caps distinct miners per job to MAX_WORK_PER_JOB.
        let mut work_pool = WorkPool::default();
        let job_id = Hash([9; 32]);
        let parent = Hash([8; 32]);
        for i in 0..MAX_WORK_PER_JOB {
            work_pool
                .insert(
                    job_id,
                    address(i as u8 + 1),
                    parent,
                    WorkClaim {
                        job_id,
                        nonce: 0,
                        public_output: vec![],
                        proof: vec![1],
                    },
                )
                .unwrap();
        }
        assert!(matches!(
            work_pool.insert(
                job_id,
                address(99),
                parent,
                WorkClaim {
                    job_id,
                    nonce: 0,
                    public_output: vec![],
                    proof: vec![1],
                },
            ),
            Err(NodeError::Capacity(_))
        ));
    }

    #[tokio::test]
    async fn rate_limit_covers_read_routes_normalizes_ipv6_and_evicts_oldest() {
        let (_dir, node) = work_test_node(4);
        let mapped_proxy: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let trusted = [canonical_proxy_ip("127.0.0.1".parse().unwrap())];
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "2001:db8:1234:5678::1".parse().unwrap());
        assert_eq!(
            resolve_client_ip(mapped_proxy, &headers, &trusted).unwrap(),
            "2001:db8:1234:5678::1".parse::<IpAddr>().unwrap()
        );

        // Two rotating /128 addresses in the same /64 must share the rate-limit bucket.
        let mut headers_b = HeaderMap::new();
        headers_b.insert(
            "x-forwarded-for",
            "2001:db8:1234:5678::dead".parse().unwrap(),
        );
        let peer_sock: SocketAddr = "[::ffff:127.0.0.1]:4444".parse().unwrap();
        let rl_dir = tempfile::tempdir().unwrap();
        let test_config = NodeConfig {
            network_name: "rl-test".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            public_url: "http://127.0.0.1:8080".into(),
            data_dir: rl_dir.path().to_path_buf(),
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
            rpc_rate_limit_per_minute: 2,
            rpc_max_concurrent_requests: 8,
            rpc_timeout_seconds: 5,
            trusted_proxy_ips: vec!["127.0.0.1".parse().unwrap()],
            minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
            minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
            target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
        };
        let rl_node = Node::open(&test_config).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                rl_node
                    .router()
                    .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");
        // Two /v1/status calls allowed, 3rd returns 429; /health remains 204.
        assert_eq!(
            client
                .get(format!("{base}/v1/status"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/v1/jobs"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/v1/status"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            client
                .get(format!("{base}/health"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::NO_CONTENT
        );
        server.abort();

        // Direct check_rate_limit shares bucket for two /128s in the same /64 and ::ffff:127.0.0.1 proxy.
        assert!(node.check_rate_limit(Some(peer_sock), &headers).is_ok());
        assert_eq!(
            canonical_rate_limit_ip("2001:db8:1234:5678::1".parse().unwrap()),
            canonical_rate_limit_ip("2001:db8:1234:5678::dead".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn admission_rejects_stale_nonce_before_elf_parse_and_caps_mempool_json() {
        let (_dir, node) = work_test_node(4);
        let owner = key(1);
        let (chain_id, genesis_hash) = {
            let chain = node.lock_chain().unwrap();
            (chain.chain_id(), chain.genesis_hash())
        };

        // Nonce 1 when expected_nonce == 0 must fail with InvalidNonce BEFORE ELF parsing runs.
        let future_nonce_bad_elf = Transaction::signed_job(
            &owner,
            chain_id,
            genesis_hash,
            Job {
                program: b"not-an-elf".to_vec(),
                public_input: vec![],
                exit_code: 0,
            },
            20,
            1,
            1,
        )
        .unwrap();
        let error = submit_transaction(State(node.clone()), Json(future_nonce_bad_elf))
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert!(
            error.message.contains("invalid nonce"),
            "unexpected error: {}",
            error.message
        );

        // /v1/mempool must budget JSON size, not postcard size, so response stays <= 4 MiB.
        for nonce in 0..3_u64 {
            let large_job = Transaction::signed_job(
                &owner,
                chain_id,
                genesis_hash,
                Job {
                    program: vec![200_u8; 500_000],
                    public_input: vec![],
                    exit_code: 0,
                },
                20,
                1,
                nonce,
            )
            .unwrap();
            let id = large_job.id().unwrap();
            node.lock_transactions()
                .unwrap()
                .insert(id, large_job)
                .unwrap();
        }
        let Json(resp) = mempool(State(node.clone()), Query(MempoolQuery { limit: Some(10) }))
            .await
            .unwrap();
        let encoded_len = serde_json::to_vec(&resp).unwrap().len();
        assert!(
            encoded_len <= MAX_MEMPOOL_RESPONSE_BYTES,
            "mempool JSON {encoded_len} exceeded {MAX_MEMPOOL_RESPONSE_BYTES}"
        );
        assert!(resp.transactions.len() < 3);

        // Verify pending account & transaction lookup handlers report consistent pending state.
        let pending_id = resp.transactions[0].id().unwrap();
        let Json(pending_acct) = account_pending(
            State(node.clone()),
            AxumPath(hex::encode(Address::from(&owner).0)),
        )
        .await
        .unwrap();
        assert!(pending_acct.has_pending_transactions);
        assert_eq!(pending_acct.confirmed_next_nonce, 0);
        assert_eq!(pending_acct.next_available_nonce, 3);

        let Json(tx_status) =
            transaction_status(State(node.clone()), AxumPath(hex::encode(pending_id.0)))
                .await
                .unwrap();
        assert_eq!(tx_status.status, "pending");
        assert!(
            transaction_by_id(State(node), AxumPath(hex::encode(pending_id.0)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn fallback_job_endpoint_mines_repeatedly_with_empty_user_queue() {
        let (_dir, node) = work_test_node(8);
        let miner = address(4);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = node.router();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        let fallback: PendingJobInfo = client
            .get(format!("{base}/v1/jobs/fallback"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(fallback.id, protocol_fallback_job_id());
        assert_eq!(fallback.bounty, 0);

        // Mine 2 consecutive blocks using only the protocol fallback job.
        let parsed = nexus_core::nvm::ElfFile::from_bytes(&fallback.job.program).unwrap();
        for _ in 0..2 {
            let st: StatusResponse = client
                .get(format!("{base}/v1/status"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let target = work_target(st.work_difficulty);
            let mut nonce = 0_u64;
            let (output, encoded) = loop {
                let context = nexus_chain::WorkContext {
                    chain_id: st.chain_id,
                    genesis_hash: st.genesis_hash,
                    parent: st.tip,
                    job_id: fallback.id,
                    miner,
                    nonce,
                };
                let (view, trace) = nexus_core::nvm::k_trace(
                    parsed.clone(),
                    &context.associated_data(),
                    &[],
                    &[],
                    1,
                )
                .unwrap();
                let proof = nexus_core::stwo::prove(&trace, &view).unwrap();
                let seal = nexus_chain::proof_commitment_digest(&proof)
                    .map(commitment_seal)
                    .unwrap();
                if seal <= target {
                    break (
                        view.view_public_output().unwrap_or_default(),
                        postcard::to_stdvec(&nexus_chain::NexusWorkProof {
                            proof,
                            memory_layout: trace.memory_layout,
                        })
                        .unwrap(),
                    );
                }
                nonce += 1;
            };
            client
                .post(format!("{base}/v1/work"))
                .json(&serde_json::json!({
                    "job_id": fallback.id,
                    "nonce": nonce,
                    "public_output": output,
                    "proof": encoded,
                    "miner": hex::encode(miner.0),
                }))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
            client
                .post(format!("{base}/v1/mine"))
                .json(&serde_json::json!({ "miner": hex::encode(miner.0) }))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }
        let final_status: StatusResponse = client
            .get(format!("{base}/v1/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(final_status.height, 2);
        assert!(final_status.cumulative_work.parse::<u128>().unwrap() >= 32);
        server.abort();
    }

    #[test]
    fn fallback_work_pool_evicts_unauthenticated_and_protects_authenticated_slots() {
        let mut pool = WorkPool::default();
        let fallback_id = protocol_fallback_job_id();
        let parent = Hash([7; 32]);

        // Fill all 16 unauthenticated fallback slots with distinct miners.
        for i in 0..MAX_WORK_PER_JOB {
            pool.insert_with_auth(
                fallback_id,
                Address([i as u8 + 1; 32]),
                parent,
                WorkClaim {
                    job_id: fallback_id,
                    nonce: i as u64,
                    public_output: vec![],
                    proof: vec![1],
                },
                false,
            )
            .unwrap();
        }

        // A new unauthenticated miner must still succeed by evicting the oldest unauthenticated entry.
        let late_public = Address([99; 32]);
        pool.insert_with_auth(
            fallback_id,
            late_public,
            parent,
            WorkClaim {
                job_id: fallback_id,
                nonce: 99,
                public_output: vec![],
                proof: vec![1],
            },
            false,
        )
        .unwrap();
        assert!(!pool
            .entries
            .contains_key(&(fallback_id, Address([1; 32]), parent)));
        assert!(pool
            .entries
            .contains_key(&(fallback_id, late_public, parent)));

        // An authenticated local miner must succeed even when all 16 unauthenticated slots are occupied,
        // and subsequent unauthenticated spam must never evict the authenticated entry.
        let local_miner = Address([200; 32]);
        pool.insert_with_auth(
            fallback_id,
            local_miner,
            parent,
            WorkClaim {
                job_id: fallback_id,
                nonce: 1000,
                public_output: vec![],
                proof: vec![2],
            },
            true,
        )
        .unwrap();
        for i in 120..145_u8 {
            pool.insert_with_auth(
                fallback_id,
                Address([i; 32]),
                parent,
                WorkClaim {
                    job_id: fallback_id,
                    nonce: i as u64,
                    public_output: vec![],
                    proof: vec![1],
                },
                false,
            )
            .unwrap();
        }
        assert!(pool
            .entries
            .contains_key(&(fallback_id, local_miner, parent)));
    }
}
