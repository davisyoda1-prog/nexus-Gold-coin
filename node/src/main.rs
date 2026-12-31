use std::path::PathBuf;

use clap::Parser;
use nexus_node::{serve_with_options, NodeConfig};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "nexus-node", about = "Nexus Gold public-testnet node")]
struct Cli {
    /// Path to the node's JSON configuration.
    #[arg(long, default_value = "nexus-node.json")]
    config: PathBuf,
    /// Verify the entire block log from genesis instead of loading a finalized state snapshot.
    #[arg(long)]
    replay_from_genesis: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    serve_with_options(NodeConfig::from_path(cli.config)?, cli.replay_from_genesis).await?;
    Ok(())
}
