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
    #[arg(long, default_value = "http://127.0.0.1:8080", global = true)]
    node: String,
    #[arg(
        long,
        default_value = "nexus-gold-public-testnet-v2-pqc",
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
    next_nonce: u64,
}

#[derive(Deserialize)]
struct StatusResponse {
    chain_id: Hash,
    genesis_hash: Hash,
}

#[derive(Deserialize)]
struct MempoolResponse {
    transactions: Vec<Transaction>,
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
    let client = reqwest::Client::new();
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
            println!("{}", hex::encode(wallet.address()?.0));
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
            let account = fetch_account(&client, node, address).await?;
            let nonce =
                next_pending_aware_nonce(&client, node, address, account.next_nonce).await?;
            let transaction = Transaction::signed_transfer(
                &signing_key,
                expected_chain,
                genesis_hash,
                parse_address(&to)?,
                parse_nxg(&amount)?,
                parse_nxg(&fee)?,
                nonce,
            )?;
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
            let account = fetch_account(&client, node, address).await?;
            let nonce =
                next_pending_aware_nonce(&client, node, address, account.next_nonce).await?;
            let transaction = Transaction::signed_job(
                &signing_key,
                expected_chain,
                genesis_hash,
                Job {
                    program: std::fs::read(program)?,
                    public_input: read_optional(public_input)?,
                    exit_code,
                },
                parse_nxg(&bounty)?,
                parse_nxg(&fee)?,
                nonce,
            )?;
            let job_id = transaction.id()?;
            submit(&client, format!("{node}/v1/transactions"), &transaction).await?;
            println!("Job submitted: {}", hex::encode(job_id.0));
        }
        Command::SubmitWork {
            job_id,
            proof,
            public_output,
        } => {
            verify_network(&client, node, expected_chain, expected_genesis).await?;
            let wallet = EncryptedWallet::load(wallet_path)?;
            let request = serde_json::json!({
                "job_id": parse_hash(&job_id)?,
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
            submit_admin(&client, format!("{node}/v1/mine"), &request).await?;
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

async fn next_pending_aware_nonce(
    client: &reqwest::Client,
    node: &str,
    address: Address,
    confirmed_nonce: u64,
) -> Result<u64, Box<dyn std::error::Error>> {
    let response = client
        .get(format!("{node}/v1/mempool?limit=200"))
        .send()
        .await?;
    let mempool: MempoolResponse = decode_json_response(response).await?;
    let mut next_nonce = confirmed_nonce;
    let mut pending_nonces: Vec<u64> = mempool
        .transactions
        .into_iter()
        .filter(|tx| tx.sender() == address)
        .map(|tx| tx.nonce())
        .collect();
    pending_nonces.sort_unstable();
    for nonce in pending_nonces {
        if nonce == next_nonce {
            next_nonce = next_nonce
                .checked_add(1)
                .ok_or("account nonce overflowed")?;
        }
    }
    Ok(next_nonce)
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
    client: &reqwest::Client,
    url: String,
    value: &T,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut request = client.post(url).json(value);
    match std::env::var("NEXUS_NODE_ADMIN_TOKEN") {
        Ok(token) => {
            let token = Zeroizing::new(token);
            request = request.bearer_auth(token.as_str());
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(error) => return Err(error.into()),
    }
    let response = request.send().await?;
    check_response(response).await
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
