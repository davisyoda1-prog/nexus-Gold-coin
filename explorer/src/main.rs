use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use axum::{
    body::Body,
    extract::{connect_info::ConnectInfo, DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpListener;
use tower::{limit::GlobalConcurrencyLimitLayer, ServiceBuilder};
use tower_http::timeout::TimeoutLayer;
use tracing::info;
use tracing_subscriber::EnvFilter;

const MAX_CLAIM_BYTES: usize = 1024;
const MAX_UPSTREAM_BYTES: usize = 2 * 1024 * 1024;
const INDEX_HTML: &str = include_str!("../static/index.html");
const APP_JS: &str = include_str!("../static/app.js");
const STYLE_CSS: &str = include_str!("../static/style.css");

#[derive(Parser)]
#[command(
    name = "nexus-explorer",
    about = "Restricted Nexus Gold testnet explorer gateway"
)]
struct Cli {
    #[arg(long, default_value = "nexus-explorer.json")]
    config: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
struct ExplorerConfig {
    listen: SocketAddr,
    node_url: String,
    faucet_url: String,
    request_timeout_seconds: u64,
    max_concurrent_requests: usize,
    #[serde(default)]
    trusted_proxy_ips: Vec<IpAddr>,
}

impl ExplorerConfig {
    fn from_path(path: PathBuf) -> Result<Self, ExplorerError> {
        let config: Self = serde_json::from_slice(&fs::read(path)?)?;
        if config.request_timeout_seconds == 0 {
            return Err(ExplorerError::Configuration(
                "request_timeout_seconds must be positive".into(),
            ));
        }
        if config.max_concurrent_requests == 0 {
            return Err(ExplorerError::Configuration(
                "max_concurrent_requests must be positive".into(),
            ));
        }
        Ok(config)
    }
}

#[derive(Clone)]
struct AppState {
    node_url: Arc<str>,
    faucet_url: Arc<str>,
    trusted_proxy_ips: Arc<[IpAddr]>,
    client: Client,
}

#[derive(Deserialize, Serialize)]
struct ClaimRequest {
    address: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let config = ExplorerConfig::from_path(Cli::parse().config)?;
    let timeout = Duration::from_secs(config.request_timeout_seconds);
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(timeout)
        .build()?;
    let state = AppState {
        node_url: config.node_url.trim_end_matches('/').into(),
        faucet_url: config.faucet_url.trim_end_matches('/').into(),
        trusted_proxy_ips: config.trusted_proxy_ips.into(),
        client,
    };
    let app = Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/style.css", get(style_css))
        .route("/health", get(health))
        .route("/api/status", get(node_status))
        .route("/api/jobs", get(jobs))
        .route("/api/blocks/{height}", get(block))
        .route("/api/accounts/{address}", get(account))
        .route("/api/faucet/status", get(faucet_status))
        .route(
            "/api/faucet/claim",
            post(faucet_claim).layer(DefaultBodyLimit::max(MAX_CLAIM_BYTES)),
        )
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
    info!(listen = %config.listen, "Nexus Gold explorer started");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

async fn index() -> Response {
    static_response("text/html; charset=utf-8", INDEX_HTML)
}

async fn app_js() -> Response {
    static_response("text/javascript; charset=utf-8", APP_JS)
}

async fn style_css() -> Response {
    static_response("text/css; charset=utf-8", STYLE_CSS)
}

async fn health() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn node_status(State(state): State<AppState>) -> Result<Response, ApiError> {
    proxy_get(&state, &state.node_url, "/v1/status").await
}

async fn jobs(State(state): State<AppState>) -> Result<Response, ApiError> {
    proxy_get(&state, &state.node_url, "/v1/jobs").await
}

async fn block(
    State(state): State<AppState>,
    Path(height): Path<u64>,
) -> Result<Response, ApiError> {
    proxy_get(
        &state,
        &state.node_url,
        &format!("/v1/explorer/blocks/{height}"),
    )
    .await
}

async fn account(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> Result<Response, ApiError> {
    validate_address(&address)?;
    proxy_get(&state, &state.node_url, &format!("/v1/accounts/{address}")).await
}

async fn faucet_status(State(state): State<AppState>) -> Result<Response, ApiError> {
    proxy_get(&state, &state.faucet_url, "/v1/status").await
}

async fn faucet_claim(
    State(state): State<AppState>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(claim): Json<ClaimRequest>,
) -> Result<Response, ApiError> {
    validate_address(&claim.address)?;
    let client_ip = resolve_client_ip(client.ip(), &headers, &state.trusted_proxy_ips)?;
    let response = state
        .client
        .post(format!("{}/v1/claim", state.faucet_url))
        .header("x-forwarded-for", client_ip.to_string())
        .json(&claim)
        .send()
        .await?;
    upstream_response(response).await
}

fn resolve_client_ip(
    peer: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &[IpAddr],
) -> Result<IpAddr, ApiError> {
    if !trusted_proxies.contains(&peer) {
        return Ok(peer);
    }
    let Some(forwarded) = headers.get("x-forwarded-for") else {
        return Ok(peer);
    };
    let forwarded = forwarded
        .to_str()
        .map_err(|_| ApiError::bad_request("invalid X-Forwarded-For header"))?;
    forwarded
        .split(',')
        .next()
        .map(str::trim)
        .ok_or_else(|| ApiError::bad_request("empty X-Forwarded-For header"))?
        .parse()
        .map_err(|_| ApiError::bad_request("invalid X-Forwarded-For client address"))
}

async fn proxy_get(state: &AppState, base_url: &str, path: &str) -> Result<Response, ApiError> {
    let response = state.client.get(format!("{base_url}{path}")).send().await?;
    upstream_response(response).await
}

async fn upstream_response(response: reqwest::Response) -> Result<Response, ApiError> {
    if response.content_length().unwrap_or(0) > MAX_UPSTREAM_BYTES as u64 {
        return Err(ApiError::bad_gateway("upstream response is too large"));
    }
    let status = StatusCode::from_u16(response.status().as_u16())
        .map_err(|_| ApiError::bad_gateway("upstream returned an invalid status"))?;
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > MAX_UPSTREAM_BYTES {
            return Err(ApiError::bad_gateway("upstream response is too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    add_security_headers(&mut response);
    Ok(response)
}

fn static_response(content_type: &'static str, body: &'static str) -> Response {
    let mut response = Response::new(Body::from(body));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    add_security_headers(&mut response);
    response
}

fn add_security_headers(response: &mut Response) {
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

fn validate_address(address: &str) -> Result<(), ApiError> {
    let address = address.strip_prefix("0x").unwrap_or(address);
    if address.len() != 64 || hex::decode(address).is_err() {
        return Err(ApiError::bad_request(
            "addresses must contain exactly 32 hexadecimal bytes",
        ));
    }
    Ok(())
}

#[derive(Debug, Error)]
enum ExplorerError {
    #[error("explorer configuration is invalid: {0}")]
    Configuration(String),
    #[error("explorer I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("explorer JSON failed: {0}")]
    Json(#[from] serde_json::Error),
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

    fn bad_gateway(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            message: message.into(),
        }
    }
}

impl From<reqwest::Error> for ApiError {
    fn from(error: reqwest::Error) -> Self {
        Self::bad_gateway(format!("upstream request failed: {error}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        #[derive(Serialize)]
        struct ErrorBody {
            error: String,
        }
        let mut response = (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response();
        add_security_headers(&mut response);
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hex_addresses_and_sets_csp_headers() {
        assert!(validate_address(&"ab".repeat(32)).is_ok());
        assert!(validate_address(&format!("0x{}", "cd".repeat(32))).is_ok());
        assert!(validate_address("short").is_err());
        assert!(validate_address(&"zz".repeat(32)).is_err());

        let response = static_response("text/html; charset=utf-8", "<h1>ok</h1>");
        assert!(response
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY));
        assert_eq!(
            response
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap(),
            "nosniff"
        );
    }

    #[test]
    fn resolves_forwarded_client_ip_only_from_trusted_proxies() {
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let untrusted: IpAddr = "198.51.100.10".parse().unwrap();
        let real_client: IpAddr = "203.0.113.42".parse().unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "203.0.113.42, 127.0.0.1".parse().unwrap(),
        );

        assert_eq!(
            resolve_client_ip(proxy, &headers, &[proxy]).unwrap(),
            real_client
        );
        assert_eq!(
            resolve_client_ip(untrusted, &headers, &[proxy]).unwrap(),
            untrusted
        );
        assert_eq!(
            resolve_client_ip(proxy, &HeaderMap::new(), &[proxy]).unwrap(),
            proxy
        );

        let mut bad_headers = HeaderMap::new();
        bad_headers.insert("x-forwarded-for", "not-an-ip".parse().unwrap());
        assert!(resolve_client_ip(proxy, &bad_headers, &[proxy]).is_err());
    }
}
