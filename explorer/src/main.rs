#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::{connect_info::ConnectInfo, DefaultBodyLimit, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpListener;
use tower::{limit::GlobalConcurrencyLimitLayer, ServiceBuilder};
use tower_http::timeout::TimeoutLayer;
use tracing::info;
use tracing_subscriber::EnvFilter;

const MAX_CLAIM_BYTES: usize = 1024;
const MAX_UPSTREAM_BYTES: usize = 2 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 256;
const TELEMETRY_CACHE_TTL: Duration = Duration::from_secs(3);
const BLOCK_CACHE_TTL: Duration = Duration::from_secs(10);
const INDEX_HTML: &str = include_str!("../static/index.html");
const APP_JS: &str = include_str!("../static/app.js");
const STYLE_CSS: &str = include_str!("../static/style.css");
const ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK: HeaderName =
    HeaderName::from_static("access-control-allow-private-network");
const ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK: HeaderName =
    HeaderName::from_static("access-control-request-private-network");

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
    #[serde(default)]
    cors_allowed_origins: Vec<String>,
    #[serde(default)]
    allow_private_network: bool,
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
        parse_allowed_origins(&config.cors_allowed_origins)?;
        Ok(config)
    }
}

struct CachedResponse {
    bytes: Bytes,
    expires_at: Instant,
}

#[derive(Clone, Default)]
struct ResponseCache(Arc<tokio::sync::Mutex<BTreeMap<String, CachedResponse>>>);

use axum::body::Bytes;

#[derive(Clone)]
struct AppState {
    node_url: Arc<str>,
    faucet_url: Arc<str>,
    trusted_proxy_ips: Arc<[IpAddr]>,
    cors_allowed_origins: Arc<[(String, HeaderValue)]>,
    allow_private_network: bool,
    client: Client,
    cache: ResponseCache,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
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
    let cors_allowed_origins = parse_allowed_origins(&config.cors_allowed_origins)?;
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(timeout)
        .build()?;
    let state = AppState {
        node_url: config.node_url.trim_end_matches('/').into(),
        faucet_url: config.faucet_url.trim_end_matches('/').into(),
        trusted_proxy_ips: config.trusted_proxy_ips.into(),
        cors_allowed_origins: cors_allowed_origins.into(),
        allow_private_network: config.allow_private_network,
        client,
        cache: ResponseCache::default(),
    };
    let app = build_app(state, config.max_concurrent_requests, timeout);
    let listener = TcpListener::bind(config.listen).await?;
    info!(listen = %config.listen, "Nexus Gold explorer started");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

fn build_app(state: AppState, max_concurrent_requests: usize, timeout: Duration) -> Router {
    Router::new()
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
        .layer(middleware::from_fn_with_state(
            state.clone(),
            cors_middleware,
        ))
        .layer(
            ServiceBuilder::new()
                .layer(GlobalConcurrencyLimitLayer::new(max_concurrent_requests))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    timeout,
                )),
        )
        .with_state(state)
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
    proxy_get_cached(&state, &state.node_url, "/v1/status", TELEMETRY_CACHE_TTL).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobsQuery {
    offset: Option<usize>,
    limit: Option<usize>,
}

async fn jobs(
    State(state): State<AppState>,
    Query(query): Query<JobsQuery>,
) -> Result<Response, ApiError> {
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(200).min(200);
    proxy_get_cached(
        &state,
        &state.node_url,
        &format!("/v1/jobs?offset={offset}&limit={limit}"),
        TELEMETRY_CACHE_TTL,
    )
    .await
}

async fn block(
    State(state): State<AppState>,
    Path(height): Path<u64>,
) -> Result<Response, ApiError> {
    proxy_get_cached(
        &state,
        &state.node_url,
        &format!("/v1/explorer/blocks/{height}"),
        BLOCK_CACHE_TTL,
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
    proxy_get_cached(&state, &state.faucet_url, "/v1/status", TELEMETRY_CACHE_TTL).await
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

fn parse_allowed_origins(origins: &[String]) -> Result<Vec<(String, HeaderValue)>, ExplorerError> {
    let mut parsed = Vec::with_capacity(origins.len());
    for origin in origins {
        if origin.is_empty() || origin != origin.trim() || origin == "*" || origin.ends_with('/') {
            return Err(ExplorerError::Configuration(format!(
                "invalid CORS origin '{origin}'"
            )));
        }
        let url = Url::parse(origin).map_err(|err| {
            ExplorerError::Configuration(format!("invalid CORS origin '{origin}': {err}"))
        })?;
        let is_loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && is_loopback);
        if !scheme_ok
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
            || url.origin().ascii_serialization() != *origin
        {
            return Err(ExplorerError::Configuration(format!(
                "CORS origin '{origin}' must be a canonical https:// or loopback http:// origin"
            )));
        }
        let header_value = HeaderValue::from_str(origin).map_err(|err| {
            ExplorerError::Configuration(format!("invalid CORS origin header '{origin}': {err}"))
        })?;
        if !parsed.iter().any(|(existing, _)| existing == origin) {
            parsed.push((origin.clone(), header_value));
        }
    }
    Ok(parsed)
}

async fn cors_middleware(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let is_api = path == "/health" || path.starts_with("/api/");
    if !is_api || state.cors_allowed_origins.is_empty() {
        return next.run(request).await;
    }

    let origin_header = request.headers().get(header::ORIGIN);
    let matched_origin = origin_header
        .and_then(|value| value.to_str().ok())
        .and_then(|origin| {
            state
                .cors_allowed_origins
                .iter()
                .find(|(allowed, _)| allowed == origin)
                .map(|(_, header_value)| header_value.clone())
        });

    if request.method() == Method::OPTIONS {
        if let Some(allowed_origin) = matched_origin {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::NO_CONTENT;
            let headers = response.headers_mut();
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, allowed_origin);
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, OPTIONS"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("content-type"),
            );
            headers.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("600"),
            );
            headers.insert(
                header::VARY,
                HeaderValue::from_static("Origin, Access-Control-Request-Private-Network"),
            );
            if state.allow_private_network
                && request
                    .headers()
                    .get(ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK)
                    .and_then(|value| value.to_str().ok())
                    == Some("true")
            {
                headers.insert(
                    ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK,
                    HeaderValue::from_static("true"),
                );
            }
            add_security_headers(&mut response);
            return response;
        }
        if origin_header.is_some() {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::FORBIDDEN;
            response.headers_mut().insert(
                header::VARY,
                HeaderValue::from_static("Origin, Access-Control-Request-Private-Network"),
            );
            add_security_headers(&mut response);
            return response;
        }
        return next.run(request).await;
    }

    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::VARY,
        HeaderValue::from_static("Origin, Access-Control-Request-Private-Network"),
    );
    if let Some(allowed_origin) = matched_origin {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, allowed_origin);
    }
    response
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

async fn proxy_get(state: &AppState, base_url: &str, path: &str) -> Result<Response, ApiError> {
    let response = state.client.get(format!("{base_url}{path}")).send().await?;
    upstream_response(response).await
}

async fn proxy_get_cached(
    state: &AppState,
    base_url: &str,
    path: &str,
    ttl: Duration,
) -> Result<Response, ApiError> {
    let key = format!("{base_url}{path}");
    let now = Instant::now();
    {
        let cache = state.cache.0.lock().await;
        if let Some(entry) = cache.get(&key) {
            if entry.expires_at > now {
                return Ok(json_bytes_response(StatusCode::OK, entry.bytes.clone()));
            }
        }
    }
    let response = state.client.get(&key).send().await?;
    let (status, bytes) = read_upstream_bytes(response).await?;
    if status == StatusCode::OK {
        let mut cache = state.cache.0.lock().await;
        let insert_at = Instant::now();
        if cache.len() >= MAX_CACHE_ENTRIES && !cache.contains_key(&key) {
            cache.retain(|_, entry| entry.expires_at > insert_at);
            if cache.len() >= MAX_CACHE_ENTRIES {
                if let Some(oldest_key) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest_key);
                }
            }
        }
        cache.insert(
            key,
            CachedResponse {
                bytes: bytes.clone(),
                expires_at: insert_at + ttl,
            },
        );
    }
    Ok(json_bytes_response(status, bytes))
}

async fn read_upstream_bytes(response: reqwest::Response) -> Result<(StatusCode, Bytes), ApiError> {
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
    Ok((status, Bytes::from(bytes)))
}

fn json_bytes_response(status: StatusCode, bytes: Bytes) -> Response {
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
    response
}

async fn upstream_response(response: reqwest::Response) -> Result<Response, ApiError> {
    let (status, bytes) = read_upstream_bytes(response).await?;
    Ok(json_bytes_response(status, bytes))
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
        invalid.append("x-forwarded-for", HeaderValue::from_bytes(&[0xff]).unwrap());
        assert!(resolve_client_ip(peer, &invalid, &[peer]).is_err());
    }

    #[test]
    fn proxy_trust_defaults_to_empty() {
        let mut example: serde_json::Value =
            serde_json::from_str(include_str!("../nexus-explorer.example.json")).unwrap();
        assert!(serde_json::from_value::<ExplorerConfig>(example.clone())
            .unwrap()
            .trusted_proxy_ips
            .is_empty());
        example.as_object_mut().unwrap().remove("trusted_proxy_ips");
        assert!(serde_json::from_value::<ExplorerConfig>(example)
            .unwrap()
            .trusted_proxy_ips
            .is_empty());
    }

    #[tokio::test]
    async fn gateway_forwards_only_its_resolved_client_address() {
        let faucet = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let faucet_addr = faucet.local_addr().unwrap();
        let faucet_server = tokio::spawn(async move {
            let app = Router::new().route(
                "/v1/claim",
                post(|headers: HeaderMap| async move {
                    headers
                        .get("x-forwarded-for")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned()
                }),
            );
            axum::serve(faucet, app).await.unwrap();
        });

        for (trusted_proxy_ips, expected) in [
            (vec![], "127.0.0.1"),
            (vec!["127.0.0.1".parse().unwrap()], "203.0.113.5"),
        ] {
            let state = AppState {
                node_url: "http://127.0.0.1:1".into(),
                faucet_url: format!("http://{faucet_addr}").into(),
                trusted_proxy_ips: trusted_proxy_ips.into(),
                cors_allowed_origins: Arc::from([]),
                allow_private_network: false,
                client: Client::new(),
                cache: ResponseCache::default(),
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(
                    listener,
                    build_app(state, 8, Duration::from_secs(5))
                        .into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap();
            });
            let response = Client::new()
                .post(format!("http://{addr}/api/faucet/claim"))
                .header("x-forwarded-for", "198.51.100.1, 203.0.113.5")
                .json(&ClaimRequest {
                    address: "ab".repeat(32),
                })
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.text().await.unwrap(), expected);
            server.abort();
        }
        faucet_server.abort();
    }

    #[test]
    fn validates_cors_origins_strictly() {
        let valid = parse_allowed_origins(&[
            "https://davisyoda1-prog.github.io".to_string(),
            "http://127.0.0.1:8081".to_string(),
            "http://localhost:3000".to_string(),
        ])
        .unwrap();
        assert_eq!(valid.len(), 3);

        for invalid in [
            "*",
            "https://davisyoda1-prog.github.io/",
            "https://davisyoda1-prog.github.io/path",
            "http://example.com",
            "https://user:pass@example.com",
            "https://davisyoda1-prog.github.io:443",
        ] {
            assert!(
                parse_allowed_origins(&[invalid.to_string()]).is_err(),
                "expected origin '{invalid}' to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn handles_cors_and_private_network_preflight_on_api_routes() {
        let allowed = "https://davisyoda1-prog.github.io".to_string();
        let state = AppState {
            node_url: "http://127.0.0.1:1".into(),
            faucet_url: "http://127.0.0.1:1".into(),
            trusted_proxy_ips: Arc::from([]),
            cors_allowed_origins: Arc::from(parse_allowed_origins(&[allowed.clone()]).unwrap()),
            allow_private_network: true,
            client: Client::new(),
            cache: ResponseCache::default(),
        };
        let app = build_app(state, 8, Duration::from_secs(5));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = Client::new();
        let base = format!("http://{addr}");

        let preflight = client
            .request(Method::OPTIONS, format!("{base}/api/accounts/deadbeef"))
            .header(header::ORIGIN, &allowed)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .header("access-control-request-private-network", "true")
            .send()
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            &allowed
        );
        assert_eq!(
            preflight
                .headers()
                .get(ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK)
                .unwrap(),
            "true"
        );

        let disallowed_preflight = client
            .request(Method::OPTIONS, format!("{base}/api/status"))
            .header(header::ORIGIN, "https://evil.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .send()
            .await
            .unwrap();
        assert_eq!(disallowed_preflight.status(), StatusCode::FORBIDDEN);
        assert!(disallowed_preflight
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none());

        let health = client
            .get(format!("{base}/health"))
            .header(header::ORIGIN, &allowed)
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            health
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            &allowed
        );

        let root_page = client
            .get(format!("{base}/"))
            .header(header::ORIGIN, &allowed)
            .send()
            .await
            .unwrap();
        assert_eq!(root_page.status(), StatusCode::OK);
        assert!(root_page
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none());

        let unknown_claim = client
            .post(format!("{base}/api/faucet/claim"))
            .json(&serde_json::json!({
                "address": "ab".repeat(32),
                "unexpected": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown_claim.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let unknown_jobs_query = client
            .get(format!("{base}/api/jobs?offset=0&limit=10&unexpected=1"))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown_jobs_query.status(), StatusCode::BAD_REQUEST);

        server.abort();
    }

    #[tokio::test]
    async fn caches_shared_telemetry_queries_within_ttl() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits = Arc::clone(&hits);
        let node_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_addr = node_listener.local_addr().unwrap();
        let node_server = tokio::spawn(async move {
            let app = Router::new().route(
                "/v1/status",
                get(move || {
                    let hits = Arc::clone(&upstream_hits);
                    async move {
                        hits.fetch_add(1, Ordering::Relaxed);
                        "{\"height\":7}"
                    }
                }),
            );
            axum::serve(node_listener, app).await.unwrap();
        });

        let state = AppState {
            node_url: format!("http://{node_addr}").into(),
            faucet_url: "http://127.0.0.1:1".into(),
            trusted_proxy_ips: Arc::from([]),
            cors_allowed_origins: Arc::from([]),
            allow_private_network: false,
            client: Client::new(),
            cache: ResponseCache::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                build_app(state, 8, Duration::from_secs(5))
                    .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = Client::new();
        for _ in 0..5 {
            let resp = client
                .get(format!("http://{addr}/api/status"))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.text().await.unwrap(), "{\"height\":7}");
        }
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        server.abort();
        node_server.abort();
    }
}
