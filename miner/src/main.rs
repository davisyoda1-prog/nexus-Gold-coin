use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use clap::Parser;
use nexus_chain::{
    Hash, NexusProofVerifier, NexusWorkProof, PendingJobInfo, UsefulWorkVerifier, WorkClaim,
    WorkContext,
};
use nexus_wallet::EncryptedWallet;
use reqwest::Client;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;
use tokio::{task, time};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "nexus-miner", about = "Automated Nexus Gold useful-work miner")]
struct Cli {
    #[arg(long, default_value = "nexus-miner.json")]
    config: PathBuf,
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
    #[serde(default)]
    expected_genesis_hash: Option<String>,
}

impl MinerConfig {
    fn from_path(path: PathBuf) -> Result<Self, MinerError> {
        let config: Self = serde_json::from_slice(&fs::read(path)?)?;
        if config.poll_interval_seconds == 0
            || config.failed_job_retry_seconds == 0
            || config.request_timeout_seconds == 0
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

#[derive(Clone, Deserialize)]
struct StatusResponse {
    chain_id: Hash,
    genesis_hash: Hash,
    tip: Hash,
}

#[derive(Clone, Deserialize)]
struct JobSummary {
    id: Hash,
    bounty: u64,
}

#[derive(Serialize)]
struct SubmitWorkRequest {
    job_id: Hash,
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let config = MinerConfig::from_path(Cli::parse().config)?;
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
        .build()?;
    let node_url = config.node_url.trim_end_matches('/').to_owned();
    let expected_chain_id = Hash::digest(config.network_name.as_bytes());
    let status: StatusResponse = get_json(&client, &format!("{node_url}/v1/status")).await?;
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
    loop {
        tokio::select! {
            result = miner.mine_once() => {
                if let Err(error) = result {
                    warn!(%error, "mining cycle failed");
                }
            }
            _ = tokio::signal::ctrl_c() => {
                info!("miner shutdown requested");
                break;
            }
        }
        time::sleep(interval).await;
    }
    Ok(())
}

impl Miner {
    async fn mine_once(&mut self) -> Result<(), MinerError> {
        let status: StatusResponse =
            get_json(&self.client, &format!("{}/v1/status", self.node_url)).await?;
        if status.chain_id != self.chain_id || status.genesis_hash != self.genesis_hash {
            return Err(MinerError::Configuration(
                "node network or genesis changed unexpectedly".into(),
            ));
        }
        let jobs: Vec<JobSummary> =
            get_json(&self.client, &format!("{}/v1/jobs", self.node_url)).await?;
        let now = Instant::now();
        self.failures.retain(|_, retry_at| *retry_at > now);
        let Some(job) = jobs
            .into_iter()
            .filter(|job| !self.failures.contains_key(&job.id))
            .max_by_key(|job| job.bounty)
        else {
            return Ok(());
        };
        let id = hex::encode(job.id.0);
        let pending: PendingJobInfo =
            get_json(&self.client, &format!("{}/v1/jobs/{id}", self.node_url)).await?;
        self.validate_job_size(&pending)?;
        let private_input = self.private_input(job.id)?;
        let context = WorkContext {
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            parent: status.tip,
            job_id: pending.id,
            miner: self.miner_address,
        };
        let claim =
            match task::spawn_blocking(move || prove_and_verify(pending, private_input, context))
                .await
            {
                Ok(Ok(claim)) => claim,
                Ok(Err(error)) => {
                    self.defer(job.id);
                    return Err(error);
                }
                Err(error) => {
                    self.defer(job.id);
                    return Err(MinerError::Task(error.to_string()));
                }
            };
        post_json::<_, serde_json::Value>(
            &self.client,
            &format!("{}/v1/work", self.node_url),
            &SubmitWorkRequest {
                job_id: claim.job_id,
                public_output: claim.public_output,
                proof: claim.proof,
                miner: hex::encode(self.miner_address.0),
            },
            None,
        )
        .await?;
        post_json::<_, serde_json::Value>(
            &self.client,
            &format!("{}/v1/mine", self.node_url),
            &MineRequest {
                miner: hex::encode(self.miner_address.0),
            },
            Some(&self.admin_token),
        )
        .await?;
        info!(job_id = %id, bounty = job.bounty, "proved job and mined block");
        self.failures.remove(&job.id);
        Ok(())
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

    fn private_input(&self, job_id: Hash) -> Result<Vec<u8>, MinerError> {
        let directory = expand_home(&self.config.private_input_dir)?;
        let path = directory.join(format!("{}.bin", hex::encode(job_id.0)));
        match fs::read(&path) {
            Ok(bytes) if bytes.len() <= self.config.max_private_input_bytes => Ok(bytes),
            Ok(_) => Err(MinerError::Job(format!(
                "private input {} exceeds {} bytes",
                path.display(),
                self.config.max_private_input_bytes
            ))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }

    fn defer(&mut self, job_id: Hash) {
        self.failures.insert(
            job_id,
            Instant::now() + Duration::from_secs(self.config.failed_job_retry_seconds),
        );
    }
}

fn prove_and_verify(
    pending: PendingJobInfo,
    private_input: Vec<u8>,
    context: WorkContext,
) -> Result<WorkClaim, MinerError> {
    let elf = nexus_core::nvm::ElfFile::from_bytes(&pending.job.program)?;
    let (view, trace) = nexus_core::nvm::k_trace(
        elf,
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
    nexus_core::stwo::verify(proof.clone(), &view)?;
    let claim = WorkClaim {
        job_id: pending.id,
        public_output,
        proof: postcard::to_stdvec(&NexusWorkProof {
            proof,
            memory_layout: trace.memory_layout,
        })?,
    };
    NexusProofVerifier.verify(&pending.job, &claim, context)?;
    Ok(claim)
}

async fn get_json<T: DeserializeOwned>(client: &Client, url: &str) -> Result<T, MinerError> {
    Ok(client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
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
    Ok(request.send().await?.error_for_status()?.json().await?)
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
}
