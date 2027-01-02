use std::{
    collections::BTreeMap,
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use clap::Parser;
use nexus_chain::{
    commitment_seal, proof_commitment_digest, protocol_fallback_job, protocol_fallback_job_id,
    work_target, Address, Hash, HybridPublicKey, NexusProofVerifier, NexusWorkProof,
    PendingJobInfo, Transaction, TransactionAuth, UsefulWorkVerifier, WorkClaim, WorkContext,
    MAX_ELF_DECODED_BYTES, MAX_ELF_INSTRUCTIONS,
};
use nexus_wallet::EncryptedWallet;
use reqwest::Client;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;
use tokio::{task, time};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

mod sandbox;

#[derive(Parser)]
#[command(name = "nexus-miner", about = "Automated Nexus Gold useful-work miner")]
struct Cli {
    #[arg(long, default_value = "nexus-miner.json")]
    config: PathBuf,
    #[arg(long, hide = true)]
    prove_worker: bool,
}

fn default_max_prove_seconds() -> u64 {
    300
}

fn default_max_prove_memory_bytes() -> u64 {
    2 * 1024 * 1024 * 1024
}

#[derive(Clone, Debug, Deserialize)]
struct MinerConfig {
    node_url: String,
    network_name: String,
    wallet_path: String,
    private_input_dir: String,
    admin_token_env: String,
    poll_interval_seconds: u64,
    failed_job_retry_seconds: u64,
    request_timeout_seconds: u64,
    max_program_bytes: usize,
    max_public_input_bytes: usize,
    max_private_input_bytes: usize,
    #[serde(default = "default_max_prove_seconds")]
    max_prove_seconds: u64,
    #[serde(default = "default_max_prove_memory_bytes")]
    max_prove_memory_bytes: u64,
    #[serde(default)]
    expected_genesis_hash: Option<String>,
}

impl MinerConfig {
    fn from_path(path: PathBuf) -> Result<Self, MinerError> {
        let config: Self = serde_json::from_slice(&fs::read(path)?)?;
        if config.poll_interval_seconds == 0
            || config.failed_job_retry_seconds == 0
            || config.request_timeout_seconds == 0
            || config.max_prove_seconds == 0
        {
            return Err(MinerError::Configuration(
                "miner timeouts and intervals must be positive".into(),
            ));
        }
        if config.max_program_bytes == 0
            || config.max_public_input_bytes == 0
            || config.max_private_input_bytes == 0
        {
            return Err(MinerError::Configuration(
                "miner input size limits must be positive".into(),
            ));
        }
        Ok(config)
    }
}

fn validate_node_url(raw: &str) -> Result<String, MinerError> {
    let url = reqwest::Url::parse(raw)
        .map_err(|_| MinerError::Configuration("node_url must be a valid absolute URL".into()))?;
    let host = url.host_str().unwrap_or_default();
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    let secure_transport = url.scheme() == "https" || (url.scheme() == "http" && is_loopback);
    if !secure_transport
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(MinerError::Configuration(
            "node_url must use HTTPS except for a loopback HTTP address".into(),
        ));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

#[derive(Deserialize, Serialize)]
struct WorkerPayload {
    pending: PendingJobInfo,
    private_input: Vec<u8>,
    chain_id: Hash,
    genesis_hash: Hash,
    parent: Hash,
    miner: Address,
    work_difficulty: u64,
    max_memory_bytes: u64,
}

fn default_work_difficulty() -> u64 {
    1
}

#[derive(Clone, Deserialize)]
struct StatusResponse {
    chain_id: Hash,
    genesis_hash: Hash,
    tip: Hash,
    #[serde(default = "default_work_difficulty")]
    work_difficulty: u64,
}

#[derive(Deserialize)]
struct AccountResponse {
    #[serde(default)]
    registered_key: Option<HybridPublicKey>,
}

#[derive(Clone, Deserialize)]
struct JobSummary {
    id: Hash,
    bounty: u64,
}

#[derive(Serialize)]
struct SubmitWorkRequest {
    job_id: Hash,
    nonce: u64,
    public_output: Vec<u8>,
    proof: Vec<u8>,
    miner: String,
}

#[derive(Serialize)]
struct MineRequest {
    miner: String,
}

struct Miner {
    config: MinerConfig,
    client: Client,
    node_url: String,
    chain_id: Hash,
    genesis_hash: Hash,
    miner_address: nexus_chain::Address,
    admin_token: Arc<str>,
    failures: BTreeMap<Hash, Instant>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    if cli.prove_worker {
        run_prove_worker()?;
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run_miner(cli))
}

async fn run_miner(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let config = MinerConfig::from_path(cli.config)?;
    let node_url = validate_node_url(&config.node_url)?;
    let wallet = EncryptedWallet::load(expand_home(&config.wallet_path)?)?;
    let miner_address = wallet.address()?;
    let admin_token = env::var(&config.admin_token_env).map_err(|_| {
        MinerError::Configuration(format!(
            "administrative token environment variable {} is not set",
            config.admin_token_env
        ))
    })?;
    if admin_token.len() < 32 {
        return Err(MinerError::Configuration(
            "the administrative token must contain at least 32 characters".into(),
        )
        .into());
    }
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(config.request_timeout_seconds))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let expected_chain_id = Hash::digest(config.network_name.as_bytes());
    let status: StatusResponse = get_json(
        &client,
        &format!("{node_url}/v1/status"),
        MAX_STATUS_RESPONSE_BYTES,
    )
    .await?;
    if status.chain_id != expected_chain_id {
        return Err(MinerError::Configuration(
            "configured node belongs to a different Nexus Gold network".into(),
        )
        .into());
    }
    if let Some(expected) = config.expected_genesis_hash.as_deref() {
        let bytes = hex::decode(expected.strip_prefix("0x").unwrap_or(expected))?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| MinerError::Configuration("genesis hash must contain 32 bytes".into()))?;
        if status.genesis_hash != Hash(bytes) {
            return Err(MinerError::Configuration(
                "configured node has a different Nexus Gold genesis hash".into(),
            )
            .into());
        }
    }
    let mut miner = Miner {
        config,
        client,
        node_url,
        chain_id: expected_chain_id,
        genesis_hash: status.genesis_hash,
        miner_address,
        admin_token: admin_token.into(),
        failures: BTreeMap::new(),
    };
    info!(
        address = %hex::encode(miner.miner_address.0),
        "Nexus Gold useful-work miner started"
    );
    let interval = Duration::from_secs(miner.config.poll_interval_seconds);
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            result = miner.mine_once() => {
                if let Err(error) = result {
                    warn!(%error, "mining cycle failed");
                }
            }
            _ = &mut shutdown => {
                info!("miner shutdown requested");
                break;
            }
        }
        tokio::select! {
            _ = time::sleep(interval) => {}
            _ = &mut shutdown => {
                info!("miner shutdown requested");
                break;
            }
        }
    }
    Ok(())
}

impl Miner {
    async fn mine_once(&mut self) -> Result<(), MinerError> {
        let status: StatusResponse = get_json(
            &self.client,
            &format!("{}/v1/status", self.node_url),
            MAX_STATUS_RESPONSE_BYTES,
        )
        .await?;
        if status.chain_id != self.chain_id || status.genesis_hash != self.genesis_hash {
            return Err(MinerError::Configuration(
                "node network or genesis changed unexpectedly".into(),
            ));
        }
        let mut jobs = Vec::new();
        let mut offset = 0usize;
        const PAGE_LIMIT: usize = 100;
        const MAX_DISCOVERED_JOBS: usize = 2_000;
        while jobs.len() < MAX_DISCOVERED_JOBS {
            let page: Vec<JobSummary> = get_json(
                &self.client,
                &format!(
                    "{}/v1/jobs?offset={offset}&limit={PAGE_LIMIT}",
                    self.node_url
                ),
                MAX_JOBS_LIST_RESPONSE_BYTES,
            )
            .await?;
            let count = page.len();
            jobs.extend(page);
            if count < PAGE_LIMIT {
                break;
            }
            offset += count;
        }
        let now = Instant::now();
        self.failures.retain(|_, retry_at| *retry_at > now);
        let selected_user_job = jobs
            .into_iter()
            .filter(|job| !self.failures.contains_key(&job.id))
            .max_by_key(|job| job.bounty);

        let (job_id_hash, job_bounty, pending, private_input) = if let Some(job) = selected_user_job
        {
            let id = hex::encode(job.id.0);
            let max_job_response_bytes = self.job_response_budget();
            let pending: PendingJobInfo = match get_json(
                &self.client,
                &format!("{}/v1/jobs/{id}", self.node_url),
                max_job_response_bytes,
            )
            .await
            {
                Ok(pending) => pending,
                Err(error) => {
                    self.defer(job.id);
                    return Err(error);
                }
            };
            if let Err(error) = self.validate_job_size(&pending) {
                self.defer(job.id);
                return Err(error);
            }
            let tx: Transaction = match get_json(
                &self.client,
                &format!("{}/v1/transactions/{id}", self.node_url),
                max_job_response_bytes,
            )
            .await
            {
                Ok(tx) => tx,
                Err(error) => {
                    self.defer(job.id);
                    return Err(error);
                }
            };
            let registered_key = match tx.auth() {
                TransactionAuth::Full(_) => None,
                TransactionAuth::Registered { .. } => {
                    let sender_hex = hex::encode(pending.owner.0);
                    match get_json::<AccountResponse>(
                        &self.client,
                        &format!("{}/v1/accounts/{sender_hex}", self.node_url),
                        MAX_STATUS_RESPONSE_BYTES,
                    )
                    .await
                    {
                        Ok(account) => account.registered_key,
                        Err(error) => {
                            self.defer(job.id);
                            return Err(error);
                        }
                    }
                }
            };
            if let Err(error) =
                self.authenticate_job_transaction(job.id, &pending, &tx, registered_key.as_ref())
            {
                self.defer(job.id);
                return Err(error);
            }
            let private_input = match self.private_input(job.id) {
                Ok(bytes) => bytes,
                Err(error) => {
                    self.defer(job.id);
                    return Err(error);
                }
            };
            (job.id, job.bounty, pending, private_input)
        } else {
            let max_job_response_bytes = self.job_response_budget();
            let fallback: PendingJobInfo = get_json(
                &self.client,
                &format!("{}/v1/jobs/fallback", self.node_url),
                max_job_response_bytes,
            )
            .await?;
            if fallback.id != protocol_fallback_job_id()
                || fallback.bounty != 0
                || fallback.job != protocol_fallback_job()
            {
                return Err(MinerError::Job(
                    "node fallback job does not match protocol fallback job".into(),
                ));
            }
            self.validate_job_size(&fallback)?;
            (fallback.id, 0, fallback, Vec::new())
        };
        let id = hex::encode(job_id_hash.0);
        let payload = WorkerPayload {
            pending,
            private_input,
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            parent: status.tip,
            miner: self.miner_address,
            work_difficulty: status.work_difficulty.max(1),
            max_memory_bytes: self.config.max_prove_memory_bytes,
        };
        let max_prove_duration = Duration::from_secs(self.config.max_prove_seconds);
        let tip_watch = Some(TipWatch {
            client: self.client.clone(),
            node_url: self.node_url.clone(),
            expected_tip: status.tip,
        });
        let claim = match run_bounded_prover(payload, max_prove_duration, tip_watch).await {
            Ok(claim) => claim,
            Err(error) => {
                if job_id_hash != protocol_fallback_job_id() {
                    self.defer(job_id_hash);
                }
                return Err(error);
            }
        };
        if let Err(error) = post_json::<_, serde_json::Value>(
            &self.client,
            &format!("{}/v1/work", self.node_url),
            &SubmitWorkRequest {
                job_id: claim.job_id,
                nonce: claim.nonce,
                public_output: claim.public_output,
                proof: claim.proof,
                miner: hex::encode(self.miner_address.0),
            },
            Some(&self.admin_token),
        )
        .await
        {
            if job_id_hash != protocol_fallback_job_id() {
                self.defer(job_id_hash);
            }
            return Err(error);
        }
        if let Err(error) = post_json::<_, serde_json::Value>(
            &self.client,
            &format!("{}/v1/mine", self.node_url),
            &MineRequest {
                miner: hex::encode(self.miner_address.0),
            },
            Some(&self.admin_token),
        )
        .await
        {
            if job_id_hash != protocol_fallback_job_id() {
                self.defer(job_id_hash);
            }
            return Err(error);
        }
        info!(job_id = %id, bounty = job_bounty, nonce = claim.nonce, "proved job and mined block");
        self.failures.remove(&job_id_hash);
        Ok(())
    }

    fn job_response_budget(&self) -> usize {
        // Serde encodes byte vectors as JSON integer arrays (up to 4 bytes per byte: "255,").
        self.config
            .max_program_bytes
            .saturating_mul(4)
            .saturating_add(self.config.max_public_input_bytes.saturating_mul(4))
            .saturating_add(MAX_JOB_OVERHEAD_BYTES)
    }

    fn validate_job_size(&self, pending: &PendingJobInfo) -> Result<(), MinerError> {
        if pending.job.program.len() > self.config.max_program_bytes {
            return Err(MinerError::Job(format!(
                "job program exceeds {} bytes",
                self.config.max_program_bytes
            )));
        }
        if pending.job.public_input.len() > self.config.max_public_input_bytes {
            return Err(MinerError::Job(format!(
                "job public input exceeds {} bytes",
                self.config.max_public_input_bytes
            )));
        }
        Ok(())
    }

    fn authenticate_job_transaction(
        &self,
        expected_id: Hash,
        pending: &PendingJobInfo,
        transaction: &Transaction,
        registered_key: Option<&HybridPublicKey>,
    ) -> Result<(), MinerError> {
        let actual_id = transaction
            .id()
            .map_err(|error| MinerError::Job(format!("invalid job transaction: {error}")))?;
        if actual_id != expected_id || pending.id != expected_id {
            return Err(MinerError::Job(
                "fetched job transaction ID does not match selected job ID".into(),
            ));
        }
        transaction
            .verify_signature_with_key(registered_key)
            .map_err(|error| MinerError::Job(format!("invalid job signature: {error}")))?;
        let Transaction::PublishJob { payload, .. } = transaction else {
            return Err(MinerError::Job(
                "fetched transaction is not a job publication".into(),
            ));
        };
        if payload.chain_id != self.chain_id || payload.genesis_hash != self.genesis_hash {
            return Err(MinerError::Job(
                "job transaction belongs to a different chain or genesis".into(),
            ));
        }
        if payload.sender != pending.owner
            || payload.bounty != pending.bounty
            || payload.job != pending.job
        {
            return Err(MinerError::Job(
                "fetched job payload does not match signed job transaction".into(),
            ));
        }
        Ok(())
    }

    fn private_input(&self, job_id: Hash) -> Result<Vec<u8>, MinerError> {
        let directory = expand_home(&self.config.private_input_dir)?;
        let path = directory.join(format!("{}.bin", hex::encode(job_id.0)));
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        file.take(self.config.max_private_input_bytes as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > self.config.max_private_input_bytes {
            return Err(MinerError::Job(format!(
                "private input {} exceeds {} bytes",
                path.display(),
                self.config.max_private_input_bytes
            )));
        }
        Ok(bytes)
    }

    fn defer(&mut self, job_id: Hash) {
        self.failures.insert(
            job_id,
            Instant::now() + Duration::from_secs(self.config.failed_job_retry_seconds),
        );
    }
}

const MAX_STATUS_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_JOBS_LIST_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_JOB_OVERHEAD_BYTES: usize = 128 * 1024;
const MAX_POST_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_WORKER_STDIN_BYTES: usize = 128 * 1024 * 1024;
const MAX_WORKER_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_WORKER_STDERR_BYTES: usize = 64 * 1024;

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct TipWatch {
    client: Client,
    node_url: String,
    expected_tip: Hash,
}

fn kill_worker_process(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                let _ = libc::killpg(pid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn read_bounded_stream<R: Read>(mut reader: R, limit: usize) -> Result<Vec<u8>, std::io::Error> {
    let mut output = Vec::new();
    let mut chunk = [0_u8; 8192];
    let mut exceeded = false;
    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        if !exceeded {
            let remaining = limit.saturating_sub(output.len());
            if read <= remaining {
                output.extend_from_slice(&chunk[..read]);
            } else {
                output.extend_from_slice(&chunk[..remaining]);
                exceeded = true;
            }
        }
    }
    if exceeded {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("worker stream exceeded {limit} byte limit"),
        ));
    }
    Ok(output)
}

async fn run_bounded_prover(
    payload: WorkerPayload,
    timeout: Duration,
    tip_watch: Option<TipWatch>,
) -> Result<WorkClaim, MinerError> {
    let exe = env::current_exe()?;
    let input = serde_json::to_vec(&payload)?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let _cancel_guard = CancelOnDrop(Arc::clone(&cancelled));
    let worker_cancelled = Arc::clone(&cancelled);
    let tip_watcher = tip_watch.map(|watch| {
        let cancel_flag = Arc::clone(&cancelled);
        tokio::spawn(async move {
            let mut interval = time::interval(Duration::from_secs(2));
            interval.tick().await;
            loop {
                interval.tick().await;
                if cancel_flag.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(status) = get_json::<StatusResponse>(
                    &watch.client,
                    &format!("{}/v1/status", watch.node_url),
                    MAX_STATUS_RESPONSE_BYTES,
                )
                .await
                {
                    if status.tip != watch.expected_tip {
                        cancel_flag.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
        })
    });
    let mut handle = task::spawn_blocking(move || -> Result<WorkClaim, MinerError> {
        let sandbox_dir = sandbox::SandboxWorkdir::create_read_only();
        let mut command = Command::new(exe);
        command
            .arg("--prove-worker")
            .current_dir(sandbox_dir.path())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(rayon_threads) = env::var_os("RAYON_NUM_THREADS") {
            command.env("RAYON_NUM_THREADS", rayon_threads);
        }
        #[cfg(unix)]
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        let stdout_handle = child.stdout.take().map(|out| {
            std::thread::spawn(move || read_bounded_stream(out, MAX_WORKER_STDOUT_BYTES))
        });
        let stderr_handle = child.stderr.take().map(|err| {
            std::thread::spawn(move || read_bounded_stream(err, MAX_WORKER_STDERR_BYTES))
        });
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&input);
        }
        let deadline = Instant::now() + timeout;
        loop {
            if worker_cancelled.load(Ordering::Relaxed) || Instant::now() >= deadline {
                kill_worker_process(&mut child);
                if let Some(handle) = stdout_handle {
                    let _ = handle.join();
                }
                if let Some(handle) = stderr_handle {
                    let _ = handle.join();
                }
                return Err(MinerError::Job(format!(
                    "job proof worker exceeded {}s budget or was cancelled",
                    timeout.as_secs()
                )));
            }
            match child.try_wait()? {
                Some(status) => {
                    let stdout = match stdout_handle {
                        Some(handle) => handle.join().map_err(|_| {
                            MinerError::Job("worker stdout reader panicked".into())
                        })??,
                        None => Vec::new(),
                    };
                    let stderr = match stderr_handle {
                        Some(handle) => handle
                            .join()
                            .map_err(|_| MinerError::Job("worker stderr reader panicked".into()))?
                            .unwrap_or_default(),
                        None => Vec::new(),
                    };
                    if !status.success() {
                        return Err(MinerError::Job(format!(
                            "proving worker failed ({status}): {}",
                            String::from_utf8_lossy(&stderr).trim()
                        )));
                    }
                    return Ok(serde_json::from_slice(&stdout)?);
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    });
    let outcome = match time::timeout(timeout + Duration::from_secs(2), &mut handle).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => Err(MinerError::Task(error.to_string())),
        Err(_) => {
            cancelled.store(true, Ordering::Relaxed);
            let _ = handle.await;
            Err(MinerError::Job(format!(
                "job proof worker timed out after {} seconds",
                timeout.as_secs()
            )))
        }
    };
    if let Some(watcher) = tip_watcher {
        watcher.abort();
    }
    outcome
}

fn run_prove_worker() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(MAX_WORKER_STDIN_BYTES as u64 + 1)
        .read_to_end(&mut input)?;
    if input.len() > MAX_WORKER_STDIN_BYTES {
        return Err("proving worker input exceeded maximum byte budget".into());
    }
    let payload: WorkerPayload = serde_json::from_slice(&input)?;
    sandbox::apply_worker_sandbox(payload.max_memory_bytes)
        .map_err(|error| MinerError::Job(format!("failed to apply prover sandbox: {error}")))?;
    let claim = prove_and_verify(
        payload.pending,
        payload.private_input,
        payload.chain_id,
        payload.genesis_hash,
        payload.parent,
        payload.miner,
        payload.work_difficulty,
    )?;
    serde_json::to_writer(std::io::stdout(), &claim)?;
    Ok(())
}

fn prove_and_verify(
    pending: PendingJobInfo,
    private_input: Vec<u8>,
    chain_id: Hash,
    genesis_hash: Hash,
    parent: Hash,
    miner: Address,
    work_difficulty: u64,
) -> Result<WorkClaim, MinerError> {
    let elf = nexus_core::nvm::ElfFile::from_bytes_bounded(
        &pending.job.program,
        MAX_ELF_DECODED_BYTES,
        MAX_ELF_INSTRUCTIONS,
    )?;
    let target = work_target(work_difficulty);
    let mut nonce = 0_u64;
    loop {
        let context = WorkContext {
            chain_id,
            genesis_hash,
            parent,
            job_id: pending.id,
            miner,
            nonce,
        };
        let (view, trace) = nexus_core::nvm::k_trace(
            elf.clone(),
            &context.associated_data(),
            &pending.job.public_input,
            &private_input,
            1,
        )?;
        let exit_code = view
            .view_exit_code()
            .and_then(|bytes| bytes.get(..4).and_then(|value| value.try_into().ok()))
            .map(u32::from_le_bytes)
            .ok_or_else(|| MinerError::Job("execution did not produce an exit code".into()))?;
        if exit_code != pending.job.exit_code {
            return Err(MinerError::Job(format!(
                "execution exit code {exit_code} does not match expected {}",
                pending.job.exit_code
            )));
        }
        let public_output = view.view_public_output().unwrap_or_default();
        let proof = nexus_core::stwo::prove(&trace, &view)?;
        let seal = proof_commitment_digest(&proof)
            .map(commitment_seal)
            .ok_or_else(|| {
                MinerError::Job("generated proof is missing commitment metadata".into())
            })?;
        if seal > target {
            nonce = nonce
                .checked_add(1)
                .ok_or_else(|| MinerError::Job("exhausted proof search nonce space".into()))?;
            continue;
        }
        nexus_core::stwo::verify_bounded(
            proof.clone(),
            &view,
            nexus_core::stwo::DEFAULT_MAX_VERIFIER_LOG_SIZE,
        )?;
        let claim = WorkClaim {
            job_id: pending.id,
            nonce,
            public_output,
            proof: postcard::to_stdvec(&NexusWorkProof {
                proof,
                memory_layout: trace.memory_layout,
            })?,
        };
        NexusProofVerifier.verify(&pending.job, &claim, context)?;
        return Ok(claim);
    }
}

async fn read_bounded_json<T: DeserializeOwned>(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<T, MinerError> {
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(MinerError::Job(format!(
            "upstream response exceeds {max_bytes} byte limit"
        )));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(MinerError::Job(format!(
                "upstream response exceeds {max_bytes} byte limit"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

async fn get_json<T: DeserializeOwned>(
    client: &Client,
    url: &str,
    max_bytes: usize,
) -> Result<T, MinerError> {
    let response = client.get(url).send().await?.error_for_status()?;
    read_bounded_json(response, max_bytes).await
}

async fn post_json<B: Serialize, T: DeserializeOwned>(
    client: &Client,
    url: &str,
    body: &B,
    bearer: Option<&str>,
) -> Result<T, MinerError> {
    let request = client.post(url).json(body);
    let request = if let Some(token) = bearer {
        request.bearer_auth(token)
    } else {
        request
    };
    let response = request.send().await?.error_for_status()?;
    read_bounded_json(response, MAX_POST_RESPONSE_BYTES).await
}

fn expand_home(path: &str) -> Result<PathBuf, MinerError> {
    if path == "~" || path.starts_with("~/") {
        let home = env::var_os("HOME")
            .ok_or_else(|| MinerError::Configuration("HOME is not set".into()))?;
        let suffix = path.strip_prefix("~/").unwrap_or("");
        Ok(Path::new(&home).join(suffix))
    } else {
        Ok(PathBuf::from(path))
    }
}

#[derive(Debug, Error)]
enum MinerError {
    #[error("miner configuration is invalid: {0}")]
    Configuration(String),
    #[error("job cannot be mined: {0}")]
    Job(String),
    #[error("miner task failed: {0}")]
    Task(String),
    #[error("miner I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("miner JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("miner HTTP failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("zkVM execution failed: {0}")]
    Vm(#[from] nexus_core::nvm::VMError),
    #[error("proof generation failed: {0}")]
    Proving(#[from] nexus_core::stwo::ProvingError),
    #[error("proof verification failed: {0}")]
    Verification(#[from] nexus_core::stwo::VerificationError),
    #[error("proof encoding failed: {0}")]
    Encoding(#[from] postcard::Error),
    #[error("chain proof validation failed: {0}")]
    ChainProof(#[from] nexus_chain::NexusProofError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_tls_for_remote_node_urls() {
        for url in [
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://localhost:8080",
            "https://node.example:8080",
        ] {
            assert!(validate_node_url(url).is_ok(), "{url}");
        }
        for url in [
            "http://node.example:8080",
            "https://node.example:8080/path",
            "ftp://node.example:8080",
        ] {
            assert!(validate_node_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn rejects_oversized_jobs_and_defers_failures() {
        let mut miner = Miner {
            config: MinerConfig {
                node_url: "http://127.0.0.1:8080".into(),
                network_name: "test".into(),
                wallet_path: "unused".into(),
                private_input_dir: "unused".into(),
                admin_token_env: "NEXUS_NODE_ADMIN_TOKEN".into(),
                poll_interval_seconds: 15,
                failed_job_retry_seconds: 300,
                request_timeout_seconds: 60,
                max_program_bytes: 4,
                max_public_input_bytes: 4,
                max_private_input_bytes: 4,
                max_prove_seconds: 300,
                max_prove_memory_bytes: 2 * 1024 * 1024 * 1024,
                expected_genesis_hash: None,
            },
            client: Client::new(),
            node_url: "http://127.0.0.1:8080".into(),
            chain_id: Hash([1; 32]),
            genesis_hash: Hash([2; 32]),
            miner_address: nexus_chain::Address([3; 32]),
            admin_token: "0123456789abcdef0123456789abcdef".into(),
            failures: BTreeMap::new(),
        };
        let oversized = PendingJobInfo {
            id: Hash([9; 32]),
            owner: nexus_chain::Address([4; 32]),
            job: nexus_chain::Job {
                program: vec![1, 2, 3, 4, 5],
                public_input: vec![],
                exit_code: 0,
            },
            bounty: 10,
        };
        assert!(matches!(
            miner.validate_job_size(&oversized),
            Err(MinerError::Job(_))
        ));
        miner.defer(oversized.id);
        assert!(miner.failures.contains_key(&oversized.id));
    }

    #[test]
    fn authenticates_job_transaction_and_caps_private_input_read() {
        let dir = tempfile::tempdir().unwrap();
        let owner = nexus_chain::HybridSigningKey::from_seeds([4; 32], [40; 32]);
        let chain_id = Hash([1; 32]);
        let genesis_hash = Hash([2; 32]);
        let miner = Miner {
            config: MinerConfig {
                node_url: "http://127.0.0.1:8080".into(),
                network_name: "test".into(),
                wallet_path: "unused".into(),
                private_input_dir: dir.path().to_string_lossy().into_owned(),
                admin_token_env: "NEXUS_NODE_ADMIN_TOKEN".into(),
                poll_interval_seconds: 15,
                failed_job_retry_seconds: 300,
                request_timeout_seconds: 60,
                max_program_bytes: 1024,
                max_public_input_bytes: 1024,
                max_private_input_bytes: 4,
                max_prove_seconds: 300,
                max_prove_memory_bytes: 2 * 1024 * 1024 * 1024,
                expected_genesis_hash: None,
            },
            client: Client::new(),
            node_url: "http://127.0.0.1:8080".into(),
            chain_id,
            genesis_hash,
            miner_address: nexus_chain::Address([3; 32]),
            admin_token: "0123456789abcdef0123456789abcdef".into(),
            failures: BTreeMap::new(),
        };
        let job = nexus_chain::Job {
            program: b"legit-program".to_vec(),
            public_input: b"in".to_vec(),
            exit_code: 0,
        };
        let tx =
            Transaction::signed_job(&owner, chain_id, genesis_hash, job.clone(), 10, 0, 0).unwrap();
        let job_id = tx.id().unwrap();
        let mut pending = PendingJobInfo {
            id: job_id,
            owner: nexus_chain::Address::from(&owner),
            job,
            bounty: 10,
        };
        assert!(miner
            .authenticate_job_transaction(job_id, &pending, &tx, None)
            .is_ok());

        let reg_tx = Transaction::signed_job_registered(
            &owner,
            chain_id,
            genesis_hash,
            pending.job.clone(),
            10,
            0,
            1,
        )
        .unwrap();
        let reg_job_id = reg_tx.id().unwrap();
        let reg_pending = PendingJobInfo {
            id: reg_job_id,
            owner: nexus_chain::Address::from(&owner),
            job: pending.job.clone(),
            bounty: 10,
        };
        let pub_key = owner.public_key();
        let wrong_key = nexus_chain::HybridSigningKey::from_seeds([99; 32], [100; 32]).public_key();
        assert!(miner
            .authenticate_job_transaction(reg_job_id, &reg_pending, &reg_tx, None)
            .is_err());
        assert!(miner
            .authenticate_job_transaction(reg_job_id, &reg_pending, &reg_tx, Some(&wrong_key))
            .is_err());
        assert!(miner
            .authenticate_job_transaction(reg_job_id, &reg_pending, &reg_tx, Some(&pub_key))
            .is_ok());

        pending.job.program = b"malicious-replacement".to_vec();
        assert!(miner
            .authenticate_job_transaction(job_id, &pending, &tx, None)
            .is_err());

        let witness_path = dir.path().join(format!("{}.bin", hex::encode(job_id.0)));
        fs::write(&witness_path, b"12345").unwrap();
        assert!(matches!(
            miner.private_input(job_id),
            Err(MinerError::Job(_))
        ));

        let worst_case_tx = Transaction::signed_job(
            &owner,
            chain_id,
            genesis_hash,
            nexus_chain::Job {
                program: vec![255_u8; miner.config.max_program_bytes],
                public_input: vec![255_u8; miner.config.max_public_input_bytes],
                exit_code: 0,
            },
            10,
            0,
            0,
        )
        .unwrap();
        let json_len = serde_json::to_vec(&worst_case_tx).unwrap().len();
        assert!(json_len <= miner.job_response_budget());
    }
}
