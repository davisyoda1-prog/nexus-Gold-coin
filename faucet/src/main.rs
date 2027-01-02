use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{connect_info::ConnectInfo, DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use nexus_chain::{Address, Hash, HybridSigningKey, Transaction};
use nexus_faucet::{ClaimRecord, FaucetLedger, FaucetPolicy, LedgerError, PolicyError};
use nexus_wallet::EncryptedWallet;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{net::TcpListener, sync::Mutex};
use tower::{limit::GlobalConcurrencyLimitLayer, ServiceBuilder};
use tower_http::timeout::TimeoutLayer;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

const MAX_REQUEST_BYTES: usize = 4 * 1024;
const MAX_RECONCILE_LOOKUPS_PER_TICK: usize = 24;

#[derive(Parser)]
#[command(
    name = "nexus-faucet",
    about = "Rate-limited Nexus Gold testnet faucet"
)]
struct Cli {
    #[arg(long, default_value = "nexus-faucet.json")]
    config: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
struct FaucetConfig {
    listen: SocketAddr,
    node_url: String,
    network_name: String,
    wallet_path: String,
    ledger_path: String,
    faucet_address: String,
    claim_amount: u64,
    transaction_fee: u64,
    reserve_balance: u64,
    address_cooldown_seconds: u64,
    client_cooldown_seconds: u64,
    address_daily_limit: u64,
    client_daily_claim_limit: u32,
    daily_total_limit: u64,
    #[serde(default = "default_timeout")]
    request_timeout_seconds: u64,
    #[serde(default = "default_concurrency")]
    max_concurrent_requests: usize,
    #[serde(default)]
    trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    expected_genesis_hash: Option<String>,
}

fn default_timeout() -> u64 {
    15
}

fn default_concurrency() -> usize {
    16
}

impl FaucetConfig {
    fn from_path(path: impl AsRef<Path>) -> Result<Self, FaucetError> {
        let config: Self = serde_json::from_slice(&fs::read(path)?)?;
        config.policy()?;
        if config.transaction_fee > config.claim_amount {
            return Err(FaucetError::Configuration(
                "transaction fee cannot exceed the claim amount".into(),
            ));
        }
        if config.request_timeout_seconds == 0 || config.max_concurrent_requests == 0 {
            return Err(FaucetError::Configuration(
                "request timeout and concurrency must be positive".into(),
            ));
        }
        Ok(config)
    }

    fn policy(&self) -> Result<FaucetPolicy, FaucetError> {
        Ok(FaucetPolicy {
            claim_amount: self.claim_amount,
            address_cooldown_seconds: self.address_cooldown_seconds,
            client_cooldown_seconds: self.client_cooldown_seconds,
            address_daily_limit: self.address_daily_limit,
            client_daily_claim_limit: self.client_daily_claim_limit,
            daily_total_limit: self.daily_total_limit,
        }
        .validate()?)
    }
}

struct Runtime {
    signing_key: HybridSigningKey,
    ledger: FaucetLedger,
    last_verified_chain: Option<(u64, Hash)>,
    confirmed_tip_cache: std::collections::BTreeMap<Hash, u64>,
    reconcile_cursor: usize,
}

impl Runtime {
    fn new(signing_key: HybridSigningKey, ledger: FaucetLedger) -> Self {
        Self {
            signing_key,
            ledger,
            last_verified_chain: None,
            confirmed_tip_cache: std::collections::BTreeMap::new(),
            reconcile_cursor: 0,
        }
    }
}

#[derive(Clone)]
struct AppState {
    config: FaucetConfig,
    chain_id: Hash,
    genesis_hash: Hash,
    faucet_address: Address,
    client: reqwest::Client,
    runtime: Arc<Mutex<Runtime>>,
}

#[derive(Deserialize)]
struct NodeStatus {
    chain_id: Hash,
    genesis_hash: Hash,
    #[serde(default)]
    height: u64,
    finalized_height: u64,
    #[serde(default)]
    tip: Hash,
}

#[derive(Deserialize)]
struct BlockSummaryHash {
    hash: Hash,
}

#[derive(Deserialize)]
struct AccountPendingResponse {
    confirmed_balance: u64,
    confirmed_next_nonce: u64,
    finalized_next_nonce: u64,
    has_pending_transactions: bool,
    #[serde(default)]
    key_finalized: bool,
}

#[derive(Deserialize)]
struct TransactionStatusResponse {
    status: String,
    #[serde(default)]
    height: Option<u64>,
}

#[derive(Deserialize)]
struct ClaimRequest {
    address: String,
}

#[derive(Serialize)]
struct ClaimResponse {
    transaction_id: Hash,
    amount: u64,
}

#[derive(Serialize)]
struct FaucetStatus {
    faucet_address: String,
    claim_amount: u64,
    reserve_balance: u64,
    distributed_last_24_hours: u64,
    address_cooldown_seconds: u64,
    address_daily_limit: u64,
    daily_total_limit: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    let config = FaucetConfig::from_path(cli.config)?;
    let wallet = EncryptedWallet::load(expand_home(&config.wallet_path)?)?;
    let configured_address = parse_address(&config.faucet_address)?;
    if wallet.address()? != configured_address {
        return Err("configured faucet address does not match the encrypted wallet".into());
    }
    let password = Zeroizing::new(rpassword::prompt_password("Faucet wallet password: ")?);
    let signing_key = wallet.decrypt(password.as_str())?;
    drop(password);

    let timeout = Duration::from_secs(config.request_timeout_seconds);
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(timeout)
        .build()?;
    let chain_id = Hash::digest(config.network_name.as_bytes());
    let node_status: NodeStatus = client
        .get(format!(
            "{}/v1/status",
            config.node_url.trim_end_matches('/')
        ))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if node_status.chain_id != chain_id {
        return Err("configured node belongs to a different Nexus Gold network".into());
    }
    if let Some(expected) = config.expected_genesis_hash.as_deref() {
        if node_status.genesis_hash != parse_hash(expected)? {
            return Err("configured node has a different Nexus Gold genesis hash".into());
        }
    }

    let ledger = FaucetLedger::open(expand_home(&config.ledger_path)?, config.policy()?)?;
    let state = AppState {
        config: config.clone(),
        chain_id,
        genesis_hash: node_status.genesis_hash,
        faucet_address: configured_address,
        client,
        runtime: Arc::new(Mutex::new(Runtime::new(signing_key, ledger))),
    };
    {
        let node = state.config.node_url.trim_end_matches('/');
        let mut runtime = state.runtime.lock().await;
        if let Err(error) = reconcile_pending_payouts(
            &state.client,
            node,
            state.faucet_address,
            state.chain_id,
            state.genesis_hash,
            state.config.reserve_balance,
            state.config.transaction_fee,
            &mut runtime,
        )
        .await
        {
            warn!(status = %error.status, message = %error.message, "startup payout reconciliation deferred");
        }
    }
    let reconcile_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.tick().await;
        loop {
            interval.tick().await;
            let node = reconcile_state.config.node_url.trim_end_matches('/');
            let mut runtime = reconcile_state.runtime.lock().await;
            if let Err(error) = reconcile_pending_payouts(
                &reconcile_state.client,
                node,
                reconcile_state.faucet_address,
                reconcile_state.chain_id,
                reconcile_state.genesis_hash,
                reconcile_state.config.reserve_balance,
                reconcile_state.config.transaction_fee,
                &mut runtime,
            )
            .await
            {
                warn!(status = %error.status, message = %error.message, "background payout reconciliation deferred");
            }
        }
    });
    let router = Router::new()
        .route("/health", get(health))
        .route("/v1/status", get(status))
        .route("/v1/claim", post(claim))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(
            ServiceBuilder::new()
                .layer(GlobalConcurrencyLimitLayer::new(
                    config.max_concurrent_requests,
                ))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    timeout,
                )),
        )
        .with_state(state);
    let listener = TcpListener::bind(config.listen).await?;
    info!(listen = %config.listen, "Nexus Gold testnet faucet started");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

async fn health() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn status(State(state): State<AppState>) -> Result<Json<FaucetStatus>, ApiError> {
    let now = unix_time()?;
    let runtime = state.runtime.lock().await;
    let policy = runtime.ledger.policy();
    Ok(Json(FaucetStatus {
        faucet_address: hex::encode(state.faucet_address.0),
        claim_amount: policy.claim_amount,
        reserve_balance: state.config.reserve_balance,
        distributed_last_24_hours: runtime.ledger.distributed_last_day(now)?,
        address_cooldown_seconds: policy.address_cooldown_seconds,
        address_daily_limit: policy.address_daily_limit,
        daily_total_limit: policy.daily_total_limit,
    }))
}

async fn claim(
    State(state): State<AppState>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<ClaimRequest>,
) -> Result<Json<ClaimResponse>, ApiError> {
    let client_ip = resolve_client_ip(client.ip(), &headers, &state.config.trusted_proxy_ips)?;
    let recipient = parse_address(&request.address)?;
    if recipient == state.faucet_address {
        return Err(ApiError::bad_request(
            "faucet claims cannot pay the faucet address",
        ));
    }
    let now = unix_time()?;
    let node = state.config.node_url.trim_end_matches('/');
    let mut runtime = state.runtime.lock().await;
    reconcile_pending_payouts(
        &state.client,
        node,
        state.faucet_address,
        state.chain_id,
        state.genesis_hash,
        state.config.reserve_balance,
        state.config.transaction_fee,
        &mut runtime,
    )
    .await?;
    runtime.ledger.check(now, client_ip, recipient)?;

    let account: AccountPendingResponse = state
        .client
        .get(format!(
            "{node}/v1/accounts/{}/pending",
            hex::encode(state.faucet_address.0)
        ))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if account.has_pending_transactions {
        return Err(ApiError::unavailable(
            "a faucet transaction is pending block inclusion",
        ));
    }

    let required = state
        .config
        .reserve_balance
        .checked_add(state.config.claim_amount)
        .and_then(|amount| amount.checked_add(state.config.transaction_fee))
        .ok_or_else(|| ApiError::internal("faucet balance requirement overflow"))?;
    if account.confirmed_balance < required {
        return Err(ApiError::unavailable("faucet reserve protection is active"));
    }

    let transaction = if account.key_finalized {
        Transaction::signed_transfer_registered(
            &runtime.signing_key,
            state.chain_id,
            state.genesis_hash,
            recipient,
            state.config.claim_amount,
            state.config.transaction_fee,
            account.confirmed_next_nonce,
        )?
    } else {
        Transaction::signed_transfer(
            &runtime.signing_key,
            state.chain_id,
            state.genesis_hash,
            recipient,
            state.config.claim_amount,
            state.config.transaction_fee,
            account.confirmed_next_nonce,
        )?
    };
    let transaction_id = transaction.id()?;
    runtime.ledger.append(ClaimRecord {
        timestamp: now,
        client_ip,
        recipient,
        amount: state.config.claim_amount,
        transaction_id,
        delivered: false,
        transaction: Some(transaction.clone()),
    })?;
    let response = state
        .client
        .post(format!("{node}/v1/transactions"))
        .json(&transaction)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(ApiError::unavailable(
            "node did not accept the payout; retry later after reconciliation",
        ));
    }
    // Keep the signed transaction until canonical block inclusion is confirmed on-chain.
    Ok(Json(ClaimResponse {
        transaction_id,
        amount: state.config.claim_amount,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_pending_payouts(
    client: &reqwest::Client,
    node: &str,
    faucet_address: Address,
    chain_id: Hash,
    genesis_hash: Hash,
    reserve_balance: u64,
    transaction_fee: u64,
    runtime: &mut Runtime,
) -> Result<(), ApiError> {
    let pending = runtime.ledger.pending_payouts();
    if pending.is_empty() {
        return Ok(());
    }
    let node_status: NodeStatus = client
        .get(format!("{node}/v1/status"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let account: AccountPendingResponse = client
        .get(format!(
            "{node}/v1/accounts/{}/pending",
            hex::encode(faucet_address.0)
        ))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    // Preserve cached confirmations when the node purely extends the previous tip;
    // invalidate only on a reorg or when tip continuity cannot be confirmed.
    let cache_valid_for_chain = if node_status.tip == Hash::default() {
        runtime.confirmed_tip_cache.clear();
        runtime.last_verified_chain = None;
        false
    } else if let Some((prev_height, prev_tip)) = runtime.last_verified_chain {
        if prev_height == node_status.height && prev_tip == node_status.tip {
            true
        } else if node_status.height > prev_height && prev_height > 0 {
            let matches_ancestor = match client
                .get(format!("{node}/v1/explorer/blocks/{prev_height}"))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => resp
                    .json::<BlockSummaryHash>()
                    .await
                    .is_ok_and(|summary| summary.hash == prev_tip),
                _ => false,
            };
            if matches_ancestor {
                runtime.last_verified_chain = Some((node_status.height, node_status.tip));
                true
            } else {
                runtime.confirmed_tip_cache.clear();
                runtime.last_verified_chain = Some((node_status.height, node_status.tip));
                false
            }
        } else {
            runtime.confirmed_tip_cache.clear();
            runtime.last_verified_chain = Some((node_status.height, node_status.tip));
            false
        }
    } else {
        runtime.last_verified_chain = Some((node_status.height, node_status.tip));
        false
    };

    let pending_len = pending.len();
    let start = runtime.reconcile_cursor % pending_len;
    let mut lookups = 0usize;
    let mut checked = 0usize;
    for offset in 0..pending_len {
        let index = (start + offset) % pending_len;
        let record = &pending[index];
        if cache_valid_for_chain {
            if let Some(&confirmed_height) = runtime.confirmed_tip_cache.get(&record.transaction_id)
            {
                if confirmed_height <= node_status.finalized_height {
                    runtime.ledger.mark_delivered(record.transaction_id)?;
                    runtime.confirmed_tip_cache.remove(&record.transaction_id);
                }
                checked += 1;
                continue;
            }
        }
        if lookups >= MAX_RECONCILE_LOOKUPS_PER_TICK {
            runtime.reconcile_cursor = index;
            return Err(ApiError::unavailable(
                "faucet payout reconciliation is in progress across pending claims; retry shortly",
            ));
        }
        lookups += 1;
        checked += 1;
        let tx_status: TransactionStatusResponse = client
            .get(format!(
                "{node}/v1/transactions/{}/status",
                hex::encode(record.transaction_id.0)
            ))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        match tx_status.status.as_str() {
            "confirmed" => {
                if let Some(height) = tx_status.height {
                    if height <= node_status.finalized_height {
                        runtime.ledger.mark_delivered(record.transaction_id)?;
                        runtime.confirmed_tip_cache.remove(&record.transaction_id);
                    } else if node_status.tip != Hash::default() {
                        runtime
                            .confirmed_tip_cache
                            .insert(record.transaction_id, height);
                    }
                }
            }
            "pending" => {
                runtime.confirmed_tip_cache.remove(&record.transaction_id);
                return Err(ApiError::unavailable(
                    "previous faucet payout is pending block confirmation",
                ));
            }
            _ => {
                runtime.confirmed_tip_cache.remove(&record.transaction_id);
                let required = reserve_balance
                    .checked_add(record.amount)
                    .and_then(|amount| amount.checked_add(transaction_fee))
                    .ok_or_else(|| ApiError::internal("faucet balance requirement overflow"))?;
                if account.confirmed_balance < required {
                    return Err(ApiError::unavailable("faucet reserve protection is active"));
                }
                let Some(transaction) = record.transaction.clone() else {
                    continue;
                };
                if transaction.nonce() >= account.confirmed_next_nonce {
                    let response = client
                        .post(format!("{node}/v1/transactions"))
                        .json(&transaction)
                        .send()
                        .await?;
                    if response.status().is_success() {
                        return Err(ApiError::unavailable(
                            "previous faucet payout was resubmitted and awaits block confirmation",
                        ));
                    }
                    return Err(ApiError::unavailable(
                        "previous faucet payout is still pending node delivery",
                    ));
                }
                if transaction.nonce() >= account.finalized_next_nonce {
                    return Err(ApiError::unavailable(
                        "previous faucet payout nonce conflict awaits local finality before replacement",
                    ));
                }
                // Nonce was finalized on another transaction; re-sign at current confirmed nonce.
                let replacement = Transaction::signed_transfer(
                    &runtime.signing_key,
                    chain_id,
                    genesis_hash,
                    record.recipient,
                    record.amount,
                    transaction_fee,
                    account.confirmed_next_nonce,
                )?;
                let replacement_id = replacement.id()?;
                runtime.ledger.replace_payout(
                    record.transaction_id,
                    replacement_id,
                    replacement.clone(),
                )?;
                let _ = client
                    .post(format!("{node}/v1/transactions"))
                    .json(&replacement)
                    .send()
                    .await?;
                return Err(ApiError::unavailable(
                    "previous faucet payout was re-issued and awaits block confirmation",
                ));
            }
        }
    }
    if checked == pending_len {
        runtime.reconcile_cursor = 0;
    }
    Ok(())
}

fn parse_hash(value: &str) -> Result<Hash, FaucetError> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|error| FaucetError::Configuration(format!("invalid hash: {error}")))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| FaucetError::Configuration("hashes must contain 32 bytes".into()))?;
    Ok(Hash(bytes))
}

fn parse_address(value: &str) -> Result<Address, FaucetError> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|error| FaucetError::Configuration(format!("invalid address: {error}")))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| FaucetError::Configuration("addresses must contain 32 bytes".into()))?;
    Ok(Address(bytes))
}

fn canonical_proxy_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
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
    let mut chain = Vec::new();
    for forwarded in headers.get_all("x-forwarded-for") {
        let forwarded = forwarded
            .to_str()
            .map_err(|_| ApiError::bad_request("invalid X-Forwarded-For header"))?;
        for address in forwarded.split(',') {
            let parsed = address
                .trim()
                .parse::<IpAddr>()
                .map_err(|_| ApiError::bad_request("invalid X-Forwarded-For address"))?;
            chain.push(canonical_proxy_ip(parsed));
        }
    }
    Ok(chain
        .iter()
        .rev()
        .find(|address| {
            !trusted_proxies
                .iter()
                .any(|proxy| canonical_proxy_ip(*proxy) == **address)
        })
        .or_else(|| chain.first())
        .copied()
        .unwrap_or(peer))
}

fn expand_home(path: &str) -> Result<PathBuf, FaucetError> {
    if path == "~" {
        return Ok(PathBuf::from(std::env::var("HOME")?));
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return Ok(PathBuf::from(std::env::var("HOME")?).join(rest));
    }
    Ok(PathBuf::from(path))
}

fn unix_time() -> Result<u64, ApiError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| ApiError::internal(error.to_string()))?
        .as_secs())
}

#[derive(Debug, Error)]
enum FaucetError {
    #[error("faucet configuration error: {0}")]
    Configuration(String),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Wallet(#[from] nexus_wallet::WalletError),
    #[error("faucet I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("faucet JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("faucet HTTP client failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("environment variable failed: {0}")]
    Environment(#[from] std::env::VarError),
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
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

impl From<FaucetError> for ApiError {
    fn from(error: FaucetError) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<PolicyError> for ApiError {
    fn from(error: PolicyError) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: error.to_string(),
        }
    }
}

impl From<LedgerError> for ApiError {
    fn from(error: LedgerError) -> Self {
        Self::internal(error.to_string())
    }
}

impl From<nexus_chain::ChainError> for ApiError {
    fn from(error: nexus_chain::ChainError) -> Self {
        Self::internal(error.to_string())
    }
}

impl From<reqwest::Error> for ApiError {
    fn from(error: reqwest::Error) -> Self {
        Self::unavailable(format!("node request failed: {error}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusts_forwarded_addresses_only_from_configured_proxies() {
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let remote: IpAddr = "203.0.113.9".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "198.51.100.7".parse().unwrap());

        assert_eq!(
            resolve_client_ip(proxy, &headers, &[proxy]).unwrap(),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            resolve_client_ip(remote, &headers, &[proxy]).unwrap(),
            remote
        );
    }

    #[test]
    fn resolves_complete_forwarded_chain_from_the_right() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let proxy: IpAddr = "2001:db8::1".parse().unwrap();
        let client: IpAddr = "203.0.113.5".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            "198.51.100.1, 203.0.113.5".parse().unwrap(),
        );
        headers.append("x-forwarded-for", "2001:db8::1".parse().unwrap());
        assert_eq!(
            resolve_client_ip(peer, &headers, &[peer, proxy]).unwrap(),
            client
        );
        assert_eq!(resolve_client_ip(peer, &headers, &[peer]).unwrap(), proxy);
        assert_eq!(resolve_client_ip(peer, &headers, &[]).unwrap(), peer);
        assert_eq!(
            resolve_client_ip(peer, &HeaderMap::new(), &[peer]).unwrap(),
            peer
        );

        let mut all_trusted = HeaderMap::new();
        all_trusted.insert("x-forwarded-for", "2001:db8::1, 192.0.2.1".parse().unwrap());
        assert_eq!(
            resolve_client_ip(peer, &all_trusted, &[peer, proxy]).unwrap(),
            proxy
        );

        for invalid in [
            "",
            "203.0.113.5,",
            ",203.0.113.5",
            "bad, 203.0.113.5",
            "203.0.113.5:123",
        ] {
            let mut headers = HeaderMap::new();
            headers.append("x-forwarded-for", invalid.parse().unwrap());
            assert!(
                resolve_client_ip(peer, &headers, &[peer]).is_err(),
                "{invalid:?}"
            );
            assert_eq!(resolve_client_ip(peer, &headers, &[]).unwrap(), peer);
        }
        let mut invalid = HeaderMap::new();
        invalid.append("x-forwarded-for", "203.0.113.5".parse().unwrap());
        invalid.append("x-forwarded-for", "bad".parse().unwrap());
        assert!(resolve_client_ip(peer, &invalid, &[peer]).is_err());
        let mut invalid = HeaderMap::new();
        invalid.append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        assert!(resolve_client_ip(peer, &invalid, &[peer]).is_err());
    }

    #[test]
    fn proxy_trust_defaults_to_empty() {
        let mut example: serde_json::Value =
            serde_json::from_str(include_str!("../nexus-faucet.example.json")).unwrap();
        assert!(serde_json::from_value::<FaucetConfig>(example.clone())
            .unwrap()
            .trusted_proxy_ips
            .is_empty());
        example.as_object_mut().unwrap().remove("trusted_proxy_ips");
        assert!(serde_json::from_value::<FaucetConfig>(example)
            .unwrap()
            .trusted_proxy_ips
            .is_empty());
    }

    type TxStatusMap = Arc<Mutex<std::collections::BTreeMap<Hash, (String, Option<u64>)>>>;

    #[derive(Clone)]
    struct MockNodeState {
        chain_id: Hash,
        genesis_hash: Hash,
        height: Arc<Mutex<u64>>,
        finalized_height: Arc<Mutex<u64>>,
        tip: Arc<Mutex<Hash>>,
        block_hashes: Arc<Mutex<std::collections::BTreeMap<u64, Hash>>>,
        status_lookups: Arc<Mutex<usize>>,
        confirmed_next_nonce: Arc<Mutex<u64>>,
        finalized_next_nonce: Arc<Mutex<u64>>,
        tx_statuses: TxStatusMap,
        submitted: Arc<Mutex<Vec<Transaction>>>,
        reject_submissions: Arc<Mutex<bool>>,
    }

    async fn start_mock_node(
        chain_id: Hash,
        genesis_hash: Hash,
    ) -> (String, MockNodeState, tokio::task::JoinHandle<()>) {
        use axum::extract::Path as AxumPath;
        let state = MockNodeState {
            chain_id,
            genesis_hash,
            height: Arc::new(Mutex::new(0)),
            finalized_height: Arc::new(Mutex::new(0)),
            tip: Arc::new(Mutex::new(Hash([1; 32]))),
            block_hashes: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            status_lookups: Arc::new(Mutex::new(0)),
            confirmed_next_nonce: Arc::new(Mutex::new(0)),
            finalized_next_nonce: Arc::new(Mutex::new(0)),
            tx_statuses: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            submitted: Arc::new(Mutex::new(Vec::new())),
            reject_submissions: Arc::new(Mutex::new(false)),
        };

        async fn status_handler(
            axum::extract::State(st): axum::extract::State<MockNodeState>,
        ) -> Json<serde_json::Value> {
            let height = *st.height.lock().await;
            let fin = *st.finalized_height.lock().await;
            let tip = *st.tip.lock().await;
            Json(serde_json::json!({
                "chain_id": st.chain_id,
                "genesis_hash": st.genesis_hash,
                "height": height,
                "finalized_height": fin,
                "tip": tip,
            }))
        }

        async fn block_summary_handler(
            axum::extract::State(st): axum::extract::State<MockNodeState>,
            AxumPath(height): AxumPath<u64>,
        ) -> (StatusCode, Json<serde_json::Value>) {
            if let Some(hash) = st.block_hashes.lock().await.get(&height).copied() {
                (StatusCode::OK, Json(serde_json::json!({ "hash": hash })))
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": "block not found" })),
                )
            }
        }

        async fn account_handler(
            axum::extract::State(st): axum::extract::State<MockNodeState>,
        ) -> Json<serde_json::Value> {
            let confirmed_nonce = *st.confirmed_next_nonce.lock().await;
            let finalized_nonce = *st.finalized_next_nonce.lock().await;
            Json(serde_json::json!({
                "confirmed_balance": 1_000_000_000_u64,
                "confirmed_next_nonce": confirmed_nonce,
                "finalized_next_nonce": finalized_nonce,
                "has_pending_transactions": false,
            }))
        }

        async fn tx_status_handler(
            axum::extract::State(st): axum::extract::State<MockNodeState>,
            AxumPath(id): AxumPath<String>,
        ) -> Json<serde_json::Value> {
            *st.status_lookups.lock().await += 1;
            let hash = parse_hash(&id).unwrap();
            let map = st.tx_statuses.lock().await;
            let (status, height) = map
                .get(&hash)
                .cloned()
                .unwrap_or_else(|| ("unknown".to_string(), None));
            Json(serde_json::json!({
                "status": status,
                "height": height,
            }))
        }

        async fn submit_tx_handler(
            axum::extract::State(st): axum::extract::State<MockNodeState>,
            Json(tx): Json<Transaction>,
        ) -> (StatusCode, Json<serde_json::Value>) {
            if *st.reject_submissions.lock().await {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "error": "node overloaded" })),
                );
            }
            let id = tx.id().unwrap();
            st.submitted.lock().await.push(tx);
            (StatusCode::OK, Json(serde_json::json!({ "hash": id })))
        }

        let router = Router::new()
            .route("/v1/status", get(status_handler))
            .route("/v1/explorer/blocks/{height}", get(block_summary_handler))
            .route("/v1/accounts/{address}/pending", get(account_handler))
            .route("/v1/transactions/{id}/status", get(tx_status_handler))
            .route("/v1/transactions", post(submit_tx_handler))
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (format!("http://{addr}"), state, task)
    }

    fn test_faucet_runtime(dir: &Path, seed: u8) -> (HybridSigningKey, PathBuf, FaucetPolicy) {
        let signing_key = HybridSigningKey::from_seeds([seed; 32], [seed.wrapping_add(10); 32]);
        let ledger_path = dir.join("faucet-ledger.jsonl");
        let policy = FaucetPolicy {
            claim_amount: 100_000,
            address_cooldown_seconds: 60,
            client_cooldown_seconds: 60,
            address_daily_limit: 500_000,
            client_daily_claim_limit: 5,
            daily_total_limit: 5_000_000,
        };
        (signing_key, ledger_path, policy)
    }

    fn test_app_state(
        node_url: String,
        chain_id: Hash,
        genesis_hash: Hash,
        signing_key: HybridSigningKey,
        ledger: FaucetLedger,
    ) -> AppState {
        let faucet_address = Address::from(&signing_key);
        AppState {
            config: FaucetConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                node_url,
                network_name: "nexus-gold-test".into(),
                wallet_path: "unused".into(),
                expected_genesis_hash: None,
                ledger_path: "unused".into(),
                faucet_address: hex::encode(faucet_address.0),
                claim_amount: 100_000,
                reserve_balance: 1_000_000,
                transaction_fee: 10,
                address_cooldown_seconds: 60,
                client_cooldown_seconds: 60,
                address_daily_limit: 500_000,
                client_daily_claim_limit: 5,
                daily_total_limit: 5_000_000,
                max_concurrent_requests: 8,
                request_timeout_seconds: 5,
                trusted_proxy_ips: vec![],
            },
            chain_id,
            genesis_hash,
            faucet_address,
            client: reqwest::Client::new(),
            runtime: Arc::new(Mutex::new(Runtime::new(signing_key, ledger))),
        }
    }

    #[tokio::test]
    async fn reconcile_waits_for_finality_on_confirmed_payouts() {
        let dir = tempfile::tempdir().unwrap();
        let chain_id = Hash([1; 32]);
        let genesis_hash = Hash([2; 32]);
        let (node_url, mock, task) = start_mock_node(chain_id, genesis_hash).await;
        let (signing_key, ledger_path, policy) = test_faucet_runtime(dir.path(), 1);
        let recipient = Address([9; 32]);
        let tx = Transaction::signed_transfer(
            &signing_key,
            chain_id,
            genesis_hash,
            recipient,
            policy.claim_amount,
            10,
            0,
        )
        .unwrap();
        let tx_id = tx.id().unwrap();
        let mut ledger = FaucetLedger::open(&ledger_path, policy).unwrap();
        ledger
            .append(ClaimRecord {
                timestamp: 100,
                client_ip: "203.0.113.10".parse().unwrap(),
                recipient,
                amount: policy.claim_amount,
                transaction_id: tx_id,
                delivered: false,
                transaction: Some(tx),
            })
            .unwrap();
        let mut runtime = Runtime::new(signing_key, ledger);
        mock.tx_statuses
            .lock()
            .await
            .insert(tx_id, ("confirmed".into(), Some(2)));
        *mock.finalized_height.lock().await = 1;

        let client = reqwest::Client::new();
        reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap();
        assert_eq!(runtime.ledger.pending_payouts().len(), 1);
        assert_eq!(*mock.status_lookups.lock().await, 1);

        // Reconciling again while tip is unchanged must skip re-querying confirmed payouts.
        reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap();
        assert_eq!(*mock.status_lookups.lock().await, 1);

        // Changing tip invalidates the confirmation cache and forces a fresh lookup.
        *mock.tip.lock().await = Hash([2; 32]);
        *mock.finalized_height.lock().await = 2;
        reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap();
        assert!(runtime.ledger.pending_payouts().is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn reconcile_resubmits_reorged_payout_when_nonce_still_matches() {
        let dir = tempfile::tempdir().unwrap();
        let chain_id = Hash([3; 32]);
        let genesis_hash = Hash([4; 32]);
        let (node_url, mock, task) = start_mock_node(chain_id, genesis_hash).await;
        let (signing_key, ledger_path, policy) = test_faucet_runtime(dir.path(), 2);
        let recipient = Address([10; 32]);
        let tx = Transaction::signed_transfer(
            &signing_key,
            chain_id,
            genesis_hash,
            recipient,
            policy.claim_amount,
            10,
            0,
        )
        .unwrap();
        let tx_id = tx.id().unwrap();
        let mut ledger = FaucetLedger::open(&ledger_path, policy).unwrap();
        ledger
            .append(ClaimRecord {
                timestamp: 100,
                client_ip: "203.0.113.11".parse().unwrap(),
                recipient,
                amount: policy.claim_amount,
                transaction_id: tx_id,
                delivered: false,
                transaction: Some(tx),
            })
            .unwrap();
        let mut runtime = Runtime::new(signing_key, ledger);
        *mock.confirmed_next_nonce.lock().await = 0;

        let client = reqwest::Client::new();
        let err = reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(err.message.contains("resubmitted"));
        let submitted = mock.submitted.lock().await;
        assert_eq!(submitted.len(), 1);
        assert_eq!(submitted[0].id().unwrap(), tx_id);
        task.abort();
    }

    #[tokio::test]
    async fn reconcile_waits_for_finalized_nonce_conflict_then_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let chain_id = Hash([5; 32]);
        let genesis_hash = Hash([6; 32]);
        let (node_url, mock, task) = start_mock_node(chain_id, genesis_hash).await;
        let (signing_key, ledger_path, policy) = test_faucet_runtime(dir.path(), 3);
        let recipient = Address([11; 32]);
        let original = Transaction::signed_transfer(
            &signing_key,
            chain_id,
            genesis_hash,
            recipient,
            policy.claim_amount,
            10,
            0,
        )
        .unwrap();
        let original_id = original.id().unwrap();
        let mut ledger = FaucetLedger::open(&ledger_path, policy).unwrap();
        ledger
            .append(ClaimRecord {
                timestamp: 100,
                client_ip: "203.0.113.12".parse().unwrap(),
                recipient,
                amount: policy.claim_amount,
                transaction_id: original_id,
                delivered: false,
                transaction: Some(original),
            })
            .unwrap();
        let mut runtime = Runtime::new(signing_key, ledger);
        *mock.confirmed_next_nonce.lock().await = 1;
        *mock.finalized_next_nonce.lock().await = 0;

        let client = reqwest::Client::new();
        let err = reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(err.message.contains("awaits local finality"));
        assert!(mock.submitted.lock().await.is_empty());

        *mock.finalized_next_nonce.lock().await = 1;
        let err = reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(err.message.contains("re-issued"));

        let submitted = mock.submitted.lock().await.clone();
        assert_eq!(submitted.len(), 1);
        assert_eq!(submitted[0].nonce(), 1);
        let replacement_id = submitted[0].id().unwrap();
        assert_ne!(replacement_id, original_id);

        drop(runtime);
        let reopened = FaucetLedger::open(&ledger_path, policy).unwrap();
        let pending = reopened.pending_payouts();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].transaction_id, replacement_id);
        task.abort();
    }

    #[tokio::test]
    async fn claim_persists_pending_payout_on_submission_failure_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let chain_id = Hash([7; 32]);
        let genesis_hash = Hash([8; 32]);
        let (node_url, mock, task) = start_mock_node(chain_id, genesis_hash).await;
        let (signing_key, ledger_path, policy) = test_faucet_runtime(dir.path(), 4);
        let ledger = FaucetLedger::open(&ledger_path, policy).unwrap();
        let state = test_app_state(
            node_url.clone(),
            chain_id,
            genesis_hash,
            signing_key,
            ledger,
        );
        let recipient = Address([12; 32]);

        *mock.reject_submissions.lock().await = true;
        let Err(err) = claim(
            axum::extract::State(state.clone()),
            ConnectInfo("198.51.100.42:1234".parse().unwrap()),
            HeaderMap::new(),
            Json(ClaimRequest {
                address: hex::encode(recipient.0),
            }),
        )
        .await
        else {
            panic!("expected claim to fail when node rejects transactions");
        };
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(err.message.contains("did not accept"));

        let pending_id = {
            let mut runtime = state.runtime.lock().await;
            let pending = runtime.ledger.pending_payouts();
            assert_eq!(pending.len(), 1);
            let id = pending[0].transaction_id;

            *mock.reject_submissions.lock().await = false;
            let err = reconcile_pending_payouts(
                &state.client,
                &node_url,
                state.faucet_address,
                chain_id,
                genesis_hash,
                state.config.reserve_balance,
                state.config.transaction_fee,
                &mut runtime,
            )
            .await
            .unwrap_err();
            assert!(err.message.contains("resubmitted"));
            id
        };
        assert_eq!(mock.submitted.lock().await.len(), 1);
        assert_eq!(mock.submitted.lock().await[0].id().unwrap(), pending_id);

        mock.tx_statuses
            .lock()
            .await
            .insert(pending_id, ("confirmed".into(), Some(1)));
        *mock.finalized_height.lock().await = 1;
        {
            let mut runtime = state.runtime.lock().await;
            reconcile_pending_payouts(
                &state.client,
                &node_url,
                state.faucet_address,
                chain_id,
                genesis_hash,
                state.config.reserve_balance,
                state.config.transaction_fee,
                &mut runtime,
            )
            .await
            .unwrap();
            assert!(runtime.ledger.pending_payouts().is_empty());
        }
        task.abort();
    }

    #[tokio::test]
    async fn reconcile_rotates_cursor_fairly_and_blocks_until_all_pending_checked() {
        let dir = tempfile::tempdir().unwrap();
        let chain_id = Hash([9; 32]);
        let genesis_hash = Hash([10; 32]);
        let (node_url, mock, task) = start_mock_node(chain_id, genesis_hash).await;
        let (signing_key, ledger_path, policy) = test_faucet_runtime(dir.path(), 5);
        let mut ledger = FaucetLedger::open(&ledger_path, policy).unwrap();

        let total = MAX_RECONCILE_LOOKUPS_PER_TICK + 2;
        let mut tx_ids = Vec::with_capacity(total);
        for nonce in 0..total {
            let recipient = Address([nonce as u8 + 20; 32]);
            let tx = Transaction::signed_transfer(
                &signing_key,
                chain_id,
                genesis_hash,
                recipient,
                policy.claim_amount,
                10,
                nonce as u64,
            )
            .unwrap();
            let tx_id = tx.id().unwrap();
            tx_ids.push(tx_id);
            ledger
                .append(ClaimRecord {
                    timestamp: 100 + nonce as u64,
                    client_ip: "203.0.113.50".parse().unwrap(),
                    recipient,
                    amount: policy.claim_amount,
                    transaction_id: tx_id,
                    delivered: false,
                    transaction: Some(tx),
                })
                .unwrap();
            // First 24 payouts are confirmed (unfinalized); the last 2 are dropped/unknown.
            if nonce < MAX_RECONCILE_LOOKUPS_PER_TICK {
                mock.tx_statuses
                    .lock()
                    .await
                    .insert(tx_id, ("confirmed".into(), Some(2)));
            }
        }
        *mock.finalized_height.lock().await = 1;
        *mock.confirmed_next_nonce.lock().await = MAX_RECONCILE_LOOKUPS_PER_TICK as u64;

        let mut runtime = Runtime::new(signing_key, ledger);
        let client = reqwest::Client::new();

        // Pass 1 hits the 24-lookup cap on confirmed payouts and must return 503 (not Ok(())),
        // advancing reconcile_cursor to index 24.
        let err = reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(err.message.contains("in progress"));
        assert_eq!(runtime.reconcile_cursor, MAX_RECONCILE_LOOKUPS_PER_TICK);
        assert!(mock.submitted.lock().await.is_empty());

        // Simulate tip change (so cache is invalidated) and run Pass 2:
        // Pass 2 starts at cursor=24 and immediately recovers the dropped 25th payout.
        *mock.tip.lock().await = Hash([22; 32]);
        let err2 = reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap_err();
        assert_eq!(err2.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(err2.message.contains("resubmitted"));
        let submitted = mock.submitted.lock().await;
        assert_eq!(submitted.len(), 1);
        assert_eq!(
            submitted[0].id().unwrap(),
            tx_ids[MAX_RECONCILE_LOOKUPS_PER_TICK]
        );
        task.abort();
    }

    #[tokio::test]
    async fn reconcile_preserves_confirmations_across_chain_extensions_beyond_lookup_cap() {
        let dir = tempfile::tempdir().unwrap();
        let chain_id = Hash([11; 32]);
        let genesis_hash = Hash([12; 32]);
        let (node_url, mock, task) = start_mock_node(chain_id, genesis_hash).await;
        let (signing_key, ledger_path, policy) = test_faucet_runtime(dir.path(), 6);
        let mut ledger = FaucetLedger::open(&ledger_path, policy).unwrap();

        let total = MAX_RECONCILE_LOOKUPS_PER_TICK + 6;
        let mut tx_ids = Vec::with_capacity(total);
        for nonce in 0..total {
            let recipient = Address([nonce as u8 + 40; 32]);
            let tx = Transaction::signed_transfer(
                &signing_key,
                chain_id,
                genesis_hash,
                recipient,
                policy.claim_amount,
                10,
                nonce as u64,
            )
            .unwrap();
            let tx_id = tx.id().unwrap();
            tx_ids.push(tx_id);
            ledger
                .append(ClaimRecord {
                    timestamp: 100 + nonce as u64,
                    client_ip: "203.0.113.60".parse().unwrap(),
                    recipient,
                    amount: policy.claim_amount,
                    transaction_id: tx_id,
                    delivered: false,
                    transaction: Some(tx),
                })
                .unwrap();
            mock.tx_statuses
                .lock()
                .await
                .insert(tx_id, ("confirmed".into(), Some(2)));
        }

        let tip2 = Hash([20; 32]);
        let tip3 = Hash([21; 32]);
        *mock.height.lock().await = 2;
        *mock.finalized_height.lock().await = 1;
        *mock.tip.lock().await = tip2;
        mock.block_hashes.lock().await.insert(2, tip2);
        *mock.confirmed_next_nonce.lock().await = total as u64;

        let mut runtime = Runtime::new(signing_key, ledger);
        let client = reqwest::Client::new();

        // Pass 1 caches 24 confirmed entries, then Pass 2 caches the remaining 6.
        let err = reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap();

        let lookups_before_ext = *mock.status_lookups.lock().await;
        // Extend the chain cleanly to height 3 (finalizing height 2) without a reorg.
        *mock.height.lock().await = 3;
        *mock.finalized_height.lock().await = 2;
        *mock.tip.lock().await = tip3;
        mock.block_hashes.lock().await.insert(3, tip3);

        // Must preserve cached confirmations, settle all 30 claims without 503, and issue 0 extra /status lookups.
        reconcile_pending_payouts(
            &client,
            &node_url,
            Address::from(&runtime.signing_key),
            chain_id,
            genesis_hash,
            1_000_000,
            10,
            &mut runtime,
        )
        .await
        .unwrap();
        assert_eq!(*mock.status_lookups.lock().await, lookups_before_ext);
        assert!(runtime.ledger.pending_payouts().is_empty());
        task.abort();
    }
}
