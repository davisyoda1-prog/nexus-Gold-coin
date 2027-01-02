#![forbid(unsafe_code)]

use std::{path::PathBuf, str::FromStr};

use clap::{Parser, Subcommand};
use nexus_chain::{Address, Hash, Job, Transaction, COIN_SYMBOL};
use nexus_wallet::{format_nxg, parse_nxg, EncryptedWallet};
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "nexus-wallet", about = "Encrypted Nexus Gold testnet wallet")]
struct Cli {
    #[arg(long, default_value = "~/.nexus-gold/wallet.json", global = true)]
    wallet: String,
    #[arg(
        long,
        default_value = "http://127.0.0.1:8080",
        global = true,
        help = "Node URL (mine requires HTTPS or loopback HTTP, without URL credentials)"
    )]
    node: String,
    #[arg(
        long,
        default_value = "nexus-gold-public-testnet-v2.1-pqc",
        global = true
    )]
    network: String,
    #[arg(long, global = true)]
    genesis_hash: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Create,
    ChangePassword,
    Address,
    Balance,
    Send {
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: String,
        #[arg(long, default_value = "0")]
        fee: String,
    },
    PublishJob {
        #[arg(long)]
        program: PathBuf,
        #[arg(long)]
        public_input: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        exit_code: u32,
        #[arg(long)]
        bounty: String,
        #[arg(long, default_value = "0")]
        fee: String,
    },
    SubmitWork {
        #[arg(long)]
        job_id: String,
        #[arg(long, default_value_t = 0)]
        nonce: u64,
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        public_output: Option<PathBuf>,
    },
    Mine,
}

#[derive(Deserialize)]
struct AccountResponse {
    balance: u64,
}

#[derive(Deserialize)]
struct StatusResponse {
    chain_id: Hash,
    genesis_hash: Hash,
}

#[derive(Deserialize)]
struct AccountPendingResponse {
    next_available_nonce: u64,
    #[serde(default)]
    key_finalized: bool,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let wallet_path = expand_home(&cli.wallet)?;
    let node = cli.node.trim_end_matches('/');
    let client = if matches!(&cli.command, Command::Mine) {
        validate_admin_url(&format!("{node}/v1/mine"))?;
        admin_client()?
    } else {
        reqwest::Client::new()
    };
    let expected_chain = Hash::digest(cli.network.as_bytes());
    let expected_genesis = cli.genesis_hash.as_deref().map(parse_hash).transpose()?;

    match cli.command {
        Command::Create => {
            let password = Zeroizing::new(rpassword::prompt_password("New wallet password: ")?);
            let confirmation =
                Zeroizing::new(rpassword::prompt_password("Confirm wallet password: ")?);
            if password.as_str() != confirmation.as_str() {
                return Err("passwords do not match".into());
            }
            let (wallet, signing_key) = EncryptedWallet::create(password.as_str())?;
            wallet.save_new(&wallet_path)?;
            println!("Wallet created: {}", wallet_path.display());
            println!("Address: {}", hex::encode(signing_key.address().0));
        }
        Command::ChangePassword => {
            let old_password =
                Zeroizing::new(rpassword::prompt_password("Current wallet password: ")?);
            let new_password = Zeroizing::new(rpassword::prompt_password("New wallet password: ")?);
            let confirmation =
                Zeroizing::new(rpassword::prompt_password("Confirm new wallet password: ")?);
            if new_password.as_str() != confirmation.as_str() {
                return Err("new passwords do not match".into());
            }
            EncryptedWallet::change_password(
                &wallet_path,
                old_password.as_str(),
                new_password.as_str(),
            )?;
            println!("Wallet password changed: {}", wallet_path.display());
        }
        Command::Address => {
            let wallet = EncryptedWallet::load(wallet_path)?;
            let signing_key = unlock(&wallet)?;
            println!("{}", hex::encode(signing_key.address().0));
        }
        Command::Balance => {
            verify_network(&client, node, expected_chain, expected_genesis).await?;
            let wallet = EncryptedWallet::load(wallet_path)?;
            let account = fetch_account(&client, node, wallet.address()?).await?;
            println!("{} {COIN_SYMBOL}", format_nxg(account.balance));
        }
        Command::Send { to, amount, fee } => {
            let genesis_hash =
                verify_network(&client, node, expected_chain, expected_genesis).await?;
            let wallet = EncryptedWallet::load(wallet_path)?;
            let signing_key = unlock(&wallet)?;
            let address = wallet.address()?;
            let pending = fetch_pending_account(&client, node, address).await?;
            let nonce = pending.next_available_nonce;
            let transaction = if pending.key_finalized {
                Transaction::signed_transfer_registered(
                    &signing_key,
                    expected_chain,
                    genesis_hash,
                    parse_address(&to)?,
                    parse_nxg(&amount)?,
                    parse_nxg(&fee)?,
                    nonce,
                )?
            } else {
                Transaction::signed_transfer(
                    &signing_key,
                    expected_chain,
                    genesis_hash,
                    parse_address(&to)?,
                    parse_nxg(&amount)?,
                    parse_nxg(&fee)?,
                    nonce,
                )?
            };
            submit(&client, format!("{node}/v1/transactions"), &transaction).await?;
            println!("Transaction submitted: {:?}", transaction.id()?);
        }
        Command::PublishJob {
            program,
            public_input,
            exit_code,
            bounty,
            fee,
        } => {
            let genesis_hash =
                verify_network(&client, node, expected_chain, expected_genesis).await?;
            let wallet = EncryptedWallet::load(wallet_path)?;
            let signing_key = unlock(&wallet)?;
            let address = wallet.address()?;
            let pending = fetch_pending_account(&client, node, address).await?;
            let nonce = pending.next_available_nonce;
            let job = Job {
                program: std::fs::read(program)?,
                public_input: read_optional(public_input)?,
                exit_code,
            };
            let transaction = if pending.key_finalized {
                Transaction::signed_job_registered(
                    &signing_key,
                    expected_chain,
                    genesis_hash,
                    job,
                    parse_nxg(&bounty)?,
                    parse_nxg(&fee)?,
                    nonce,
                )?
            } else {
                Transaction::signed_job(
                    &signing_key,
                    expected_chain,
                    genesis_hash,
                    job,
                    parse_nxg(&bounty)?,
                    parse_nxg(&fee)?,
                    nonce,
                )?
            };
            let job_id = transaction.id()?;
            submit(&client, format!("{node}/v1/transactions"), &transaction).await?;
            println!("Job submitted: {}", hex::encode(job_id.0));
        }
        Command::SubmitWork {
            job_id,
            nonce,
            proof,
            public_output,
        } => {
            verify_network(&client, node, expected_chain, expected_genesis).await?;
            let wallet = EncryptedWallet::load(wallet_path)?;
            let request = serde_json::json!({
                "job_id": parse_hash(&job_id)?,
                "nonce": nonce,
                "public_output": read_optional(public_output)?,
                "proof": std::fs::read(proof)?,
                "miner": hex::encode(wallet.address()?.0),
            });
            submit(&client, format!("{node}/v1/work"), &request).await?;
            println!("Work submitted for job: {job_id}");
        }
        Command::Mine => {
            verify_network(&client, node, expected_chain, expected_genesis).await?;
            let wallet = EncryptedWallet::load(wallet_path)?;
            let request = serde_json::json!({
                "miner": hex::encode(wallet.address()?.0),
            });
            submit_admin(format!("{node}/v1/mine"), &request).await?;
            println!("Mining request accepted");
        }
    }
    Ok(())
}

async fn verify_network(
    client: &reqwest::Client,
    node: &str,
    expected: Hash,
    expected_genesis: Option<Hash>,
) -> Result<Hash, Box<dyn std::error::Error>> {
    let response = client.get(format!("{node}/v1/status")).send().await?;
    let status: StatusResponse = decode_json_response(response).await?;
    if status.chain_id != expected {
        return Err("node belongs to a different Nexus Gold network".into());
    }
    if let Some(expected_genesis) = expected_genesis {
        if status.genesis_hash != expected_genesis {
            return Err("node belongs to a different Nexus Gold genesis".into());
        }
    }
    Ok(status.genesis_hash)
}

fn unlock(
    wallet: &EncryptedWallet,
) -> Result<nexus_chain::HybridSigningKey, Box<dyn std::error::Error>> {
    let password = Zeroizing::new(rpassword::prompt_password("Wallet password: ")?);
    Ok(wallet.decrypt(password.as_str())?)
}

async fn fetch_account(
    client: &reqwest::Client,
    node: &str,
    address: Address,
) -> Result<AccountResponse, Box<dyn std::error::Error>> {
    let response = client
        .get(format!("{node}/v1/accounts/{}", hex::encode(address.0)))
        .send()
        .await?;
    decode_json_response(response).await
}

async fn fetch_pending_account(
    client: &reqwest::Client,
    node: &str,
    address: Address,
) -> Result<AccountPendingResponse, Box<dyn std::error::Error>> {
    let response = client
        .get(format!(
            "{node}/v1/accounts/{}/pending",
            hex::encode(address.0)
        ))
        .send()
        .await?;
    decode_json_response(response).await
}

async fn submit<T: serde::Serialize + ?Sized>(
    client: &reqwest::Client,
    url: String,
    value: &T,
) -> Result<(), Box<dyn std::error::Error>> {
    let response = client.post(url).json(value).send().await?;
    check_response(response).await
}

async fn submit_admin<T: serde::Serialize + ?Sized>(
    url: String,
    value: &T,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_admin_url(&url)?;
    let token = match std::env::var("NEXUS_NODE_ADMIN_TOKEN") {
        Ok(token) => Some(Zeroizing::new(token)),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err("NEXUS_NODE_ADMIN_TOKEN must be valid Unicode".into()),
    };
    submit_admin_with_token(&url, value, token.as_ref().map(|token| token.as_str())).await
}

fn validate_admin_url(raw: &str) -> Result<reqwest::Url, Box<dyn std::error::Error>> {
    let url = reqwest::Url::parse(raw).map_err(|_| "invalid admin node URL")?;
    let host = url.host_str().unwrap_or_default();
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    let has_userinfo = raw.split_once("://").is_some_and(|(_, rest)| {
        rest.split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .contains('@')
    });
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
        || url.host_str().is_none()
        || has_userinfo
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "admin node URL must use HTTPS or loopback HTTP, without credentials, query or fragment"
                .into(),
        );
    }
    Ok(url)
}

fn admin_client() -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    // Never forward admin credentials through redirects or environment-configured proxies.
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve_to_addrs(
            "localhost",
            &[
                std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
                std::net::SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0)),
            ],
        )
        .build()
        .map_err(|_| "could not create admin HTTP client")?)
}

async fn submit_admin_with_token<T: serde::Serialize + ?Sized>(
    url: &str,
    value: &T,
    token: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let url = validate_admin_url(url)?;
    let mut request = admin_client()?.post(url).json(value);
    if let Some(token) = token {
        let mut authorization = Zeroizing::new(String::from("Bearer "));
        authorization.push_str(token);
        let mut header = reqwest::header::HeaderValue::from_str(authorization.as_str())
            .map_err(|_| "invalid admin token")?;
        header.set_sensitive(true);
        request = request.header(reqwest::header::AUTHORIZATION, header);
    }
    let response = request.send().await.map_err(|_| "admin request failed")?;
    if response.status().is_success() {
        return Ok(());
    }
    // Response bodies and redirect locations can echo credentials.
    Err(format!("node rejected admin request ({})", response.status()).into())
}

async fn check_response(response: reqwest::Response) -> Result<(), Box<dyn std::error::Error>> {
    if response.status().is_success() {
        return Ok(());
    }
    Err(read_response_error(response).await.into())
}

async fn read_response_error(response: reqwest::Response) -> String {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if let Ok(parsed) = serde_json::from_str::<ErrorBody>(&body) {
        return format!("node rejected request ({status}): {}", parsed.error);
    }
    if body.is_empty() {
        return format!("node rejected request ({status})");
    }
    format!("node rejected request ({status}): {body}")
}

async fn decode_json_response<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, Box<dyn std::error::Error>> {
    if !response.status().is_success() {
        return Err(read_response_error(response).await.into());
    }
    Ok(response.json().await?)
}

fn parse_address(value: &str) -> Result<Address, Box<dyn std::error::Error>> {
    Ok(Address(parse_hex(value, "address")?))
}

fn parse_hash(value: &str) -> Result<Hash, Box<dyn std::error::Error>> {
    Ok(Hash(parse_hex(value, "hash")?))
}

fn parse_hex(value: &str, name: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))?;
    bytes
        .try_into()
        .map_err(|_| format!("{name} must contain 32 bytes").into())
}

fn read_optional(path: Option<PathBuf>) -> Result<Vec<u8>, std::io::Error> {
    path.map(std::fs::read)
        .transpose()
        .map(Option::unwrap_or_default)
}

fn expand_home(path: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if path == "~" {
        return Ok(PathBuf::from(std::env::var("HOME")?));
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return Ok(PathBuf::from(std::env::var("HOME")?).join(rest));
    }
    Ok(PathBuf::from_str(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };

    const TOKEN: &str = "wallet-test-admin-secret";

    fn serve_once(
        listener: TcpListener,
        status: &str,
        extra_headers: &str,
        body: &str,
    ) -> thread::JoinHandle<String> {
        let response = format!(
            "HTTP/1.1 {status}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut bytes = Vec::new();
            loop {
                let mut buffer = [0; 1024];
                let count = stream.read(&mut buffer).unwrap();
                assert!(count > 0, "request ended before its body arrived");
                bytes.extend_from_slice(&buffer[..count]);
                if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..end]);
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .map(|value| value.parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if bytes.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            stream.write_all(response.as_bytes()).unwrap();
            String::from_utf8(bytes).unwrap()
        })
    }

    #[test]
    fn admin_urls_require_secure_transport_and_no_embedded_credentials() {
        for url in [
            "https://node.example/v1/mine",
            "http://localhost:8080/v1/mine",
            "http://127.0.0.1:8080/v1/mine",
            "http://127.23.45.67/v1/mine",
            "http://[::1]:8080/v1/mine",
        ] {
            assert!(validate_admin_url(url).is_ok(), "{url}");
        }
        for url in [
            "http://node.example/v1/mine",
            "http://localhost.example/v1/mine",
            "http://192.168.1.1/v1/mine",
            "http://0.0.0.0/v1/mine",
            "http://[::]/v1/mine",
            "http://[2001:db8::1]/v1/mine",
            "ftp://127.0.0.1/v1/mine",
            "https://user@node.example/v1/mine",
            "http://user@localhost/v1/mine",
            "http://@localhost/v1/mine",
            "https://node.example/v1/mine?token=wallet-test-admin-secret",
            "https://node.example/v1/mine#wallet-test-admin-secret",
            "not a URL wallet-test-admin-secret",
        ] {
            let error = validate_admin_url(url).unwrap_err().to_string();
            assert!(!error.contains(TOKEN));
            assert!(!error.contains(url));
        }
    }

    #[tokio::test]
    async fn admin_requests_send_the_token_only_to_the_validated_endpoint() {
        for host in ["127.0.0.1", "localhost", "[::1]"] {
            for token in [Some(TOKEN), None] {
                let bind_host = if host == "localhost" {
                    "127.0.0.1"
                } else {
                    host
                };
                let listener = TcpListener::bind(format!("{bind_host}:0")).unwrap();
                let url = format!(
                    "http://{host}:{}/v1/mine",
                    listener.local_addr().unwrap().port()
                );
                let server = serve_once(listener, "200 OK", "", "");
                submit_admin_with_token(&url, &serde_json::json!({"miner": "test"}), token)
                    .await
                    .unwrap();
                let request = server.join().unwrap();
                assert!(request.starts_with("POST /v1/mine HTTP/1.1\r\n"));
                if token.is_some() {
                    let expected = ["Bearer ", TOKEN].concat();
                    assert_eq!(
                        request
                            .lines()
                            .find_map(|line| line.strip_prefix("authorization: ")),
                        Some(expected.as_str())
                    );
                } else {
                    assert!(!request.to_ascii_lowercase().contains("authorization:"));
                }
            }
        }
    }

    #[test]
    fn admin_requests_ignore_environment_proxies() {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args([
            "--exact",
            "tests::admin_requests_send_the_token_only_to_the_validated_endpoint",
        ]);
        for name in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            child.env(name, &proxy_url);
        }
        child.env("NO_PROXY", "").env("no_proxy", "");
        let output = child.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(
            proxy.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn admin_requests_never_follow_redirects_or_echo_response_secrets() {
        for status in [
            "301 Moved Permanently",
            "302 Found",
            "303 See Other",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
            "401 Unauthorized",
            "500 Internal Server Error",
        ] {
            let target = TcpListener::bind("127.0.0.1:0").unwrap();
            target.set_nonblocking(true).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/v1/mine", listener.local_addr().unwrap());
            let headers = format!(
                "Location: http://{}/capture?token={TOKEN}\r\n",
                target.local_addr().unwrap()
            );
            let body = format!(r#"{{"error":"{TOKEN}"}}"#);
            let server = serve_once(listener, status, &headers, &body);
            let error = submit_admin_with_token(&url, &serde_json::json!({}), Some(TOKEN))
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains(status));
            assert!(!error.contains(TOKEN));
            assert!(!error.contains("/capture"));
            assert!(server.join().unwrap().contains(TOKEN));
            assert_eq!(
                target.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }

        // Same-origin redirects must not replay authorization either.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/mine", listener.local_addr().unwrap());
        let server = serve_once(
            listener,
            "307 Temporary Redirect",
            "Location: /capture\r\n",
            TOKEN,
        );
        let error = submit_admin_with_token(&url, &serde_json::json!({}), Some(TOKEN))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("307 Temporary Redirect"));
        assert!(!error.contains(TOKEN));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn admin_validation_and_transport_errors_do_not_leak_secrets() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/v1/mine", listener.local_addr().unwrap());
        let invalid_token = format!("{TOKEN}\r\nInjected: secret");
        let error = submit_admin_with_token(&url, &serde_json::json!({}), Some(&invalid_token))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(error, "invalid admin token");
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        let credential_url = format!(
            "http://user:{TOKEN}@{}/v1/mine",
            listener.local_addr().unwrap()
        );
        assert!(submit_admin_with_token(&credential_url, &(), Some(TOKEN))
            .await
            .is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(
            submit_admin_with_token("http://node.example/v1/mine", &(), Some(TOKEN))
                .await
                .is_err()
        );

        // Closing the reserved port forces a connection error without using a remote server.
        drop(listener);
        let error = submit_admin_with_token(&url, &(), Some(TOKEN))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(error, "admin request failed");
        assert!(!error.contains(TOKEN));
        assert!(!error.contains(&url));
    }
}
