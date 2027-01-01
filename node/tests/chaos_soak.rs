use std::{
    env,
    net::SocketAddr,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use nexus_chain::{
    commitment_seal, proof_commitment_digest, work_target, Address, HybridSigningKey, Job,
    NexusWorkProof, Transaction, WorkContext, DEFAULT_MINIMUM_TRACE_ROWS,
    DEFAULT_MINIMUM_WORK_DIFFICULTY, DEFAULT_TARGET_BLOCK_SECONDS,
};
use nexus_node::{Node, NodeConfig, StatusResponse};
use reqwest::Client;
use tokio::net::TcpListener;

const ADMIN_TOKEN: &str = "chaos-test-admin-token-0123456789abcdef";

fn test_key(seed: u8) -> HybridSigningKey {
    HybridSigningKey::from_seeds([seed; 32], [seed.wrapping_add(50); 32])
}

struct RunningNode {
    node: Node,
    addr: SocketAddr,
    server_task: tokio::task::JoinHandle<()>,
    gossip_task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningNode {
    async fn start(mut config: NodeConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        config.public_url = format!("http://{addr}");
        let node = Node::open(&config).expect("open node");
        let gossip_task = node.spawn_gossip_worker();
        let router = node.router();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        Self {
            node,
            addr,
            server_task,
            gossip_task,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    async fn stop(self) {
        self.server_task.abort();
        let _ = self.server_task.await;
        if let Some(gossip_task) = self.gossip_task {
            gossip_task.abort();
            let _ = gossip_task.await;
        }
        self.node.save_finalized_snapshot_on_shutdown();
        drop(self.node);
    }
}

fn make_config(
    data_dir: &Path,
    faucet: Address,
    treasury: Address,
    max_reorg_depth: u64,
    peers: Vec<String>,
) -> NodeConfig {
    NodeConfig {
        network_name: "nexus-chaos-soak".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        public_url: "http://127.0.0.1:8080".into(),
        data_dir: data_dir.to_path_buf(),
        peers,
        treasury_address: hex::encode(treasury.0),
        faucet_address: hex::encode(faucet.0),
        faucet_balance: 1_000_000_000,
        block_reward: 50,
        max_supply: 1_000_000_000_000,
        minimum_job_bounty: 10,
        treasury_share_percent: 5,
        sync_interval_seconds: 60,
        max_reorg_depth,
        admin_token_env: Some("NEXUS_NODE_ADMIN_TOKEN".into()),
        rpc_rate_limit_per_minute: 600,
        rpc_max_concurrent_requests: 16,
        rpc_timeout_seconds: 60,
        trusted_proxy_ips: vec![],
        minimum_trace_rows: DEFAULT_MINIMUM_TRACE_ROWS,
        minimum_work_difficulty: DEFAULT_MINIMUM_WORK_DIFFICULTY,
        target_block_seconds: DEFAULT_TARGET_BLOCK_SECONDS,
    }
}

async fn publish_and_mine_real_block(
    client: &Client,
    node_url: &str,
    owner: &HybridSigningKey,
    miner: Address,
    nonce: u64,
    timestamp: u64,
) {
    let status: StatusResponse = client
        .get(format!("{node_url}/v1/status"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let elf = include_bytes!("../../vm/test/fib_10.elf").to_vec();
    let parsed = nexus_core::nvm::ElfFile::from_bytes(&elf).unwrap();
    let job = Job {
        program: elf,
        public_input: vec![],
        exit_code: 0,
    };
    let tx = Transaction::signed_job(
        owner,
        status.chain_id,
        status.genesis_hash,
        job,
        20,
        1,
        nonce,
    )
    .unwrap();
    let job_id = tx.id().unwrap();

    client
        .post(format!("{node_url}/v1/transactions"))
        .json(&tx)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let target = work_target(status.work_difficulty);
    let mut work_nonce = 0_u64;
    let (public_output, proof_bytes) = loop {
        let context = WorkContext {
            chain_id: status.chain_id,
            genesis_hash: status.genesis_hash,
            parent: status.tip,
            job_id,
            miner,
            nonce: work_nonce,
        };
        let (view, trace) =
            nexus_core::nvm::k_trace(parsed.clone(), &context.associated_data(), &[], &[], 1)
                .unwrap();
        let proof = nexus_core::stwo::prove(&trace, &view).unwrap();
        let seal = proof_commitment_digest(&proof)
            .map(commitment_seal)
            .unwrap();
        if seal <= target {
            break (
                view.view_public_output().unwrap_or_default(),
                postcard::to_stdvec(&NexusWorkProof {
                    proof,
                    memory_layout: trace.memory_layout,
                })
                .unwrap(),
            );
        }
        work_nonce += 1;
    };
    let claim_body = serde_json::json!({
        "job_id": job_id,
        "nonce": work_nonce,
        "public_output": public_output,
        "proof": proof_bytes,
        "miner": hex::encode(miner.0),
    });

    client
        .post(format!("{node_url}/v1/work"))
        .json(&claim_body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    client
        .post(format!("{node_url}/v1/mine"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&serde_json::json!({
            "miner": hex::encode(miner.0),
            "timestamp": timestamp,
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
}

async fn get_status(client: &Client, url: &str) -> StatusResponse {
    client
        .get(format!("{url}/v1/status"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn wait_for_tip(
    client: &Client,
    url: &str,
    expected_height: u64,
    expected_tip: nexus_chain::Hash,
) -> StatusResponse {
    for _ in 0..100 {
        let status = get_status(client, url).await;
        if status.height == expected_height && status.tip == expected_tip {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    get_status(client, url).await
}

#[tokio::test]
async fn three_node_gossip_partition_reorg_and_snapshot_restart() {
    env::set_var("NEXUS_NODE_ADMIN_TOKEN", ADMIN_TOKEN);
    let client = Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap();

    let owner = test_key(1);
    let treasury = Address::from(&test_key(2));
    let miner_a = Address::from(&test_key(3));
    let miner_b = Address::from(&test_key(4));

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();

    let node_a = RunningNode::start(make_config(
        dir_a.path(),
        Address::from(&owner),
        treasury,
        2,
        vec![],
    ))
    .await;
    let node_b = RunningNode::start(make_config(
        dir_b.path(),
        Address::from(&owner),
        treasury,
        2,
        vec![node_a.url()],
    ))
    .await;
    let node_c = RunningNode::start(make_config(
        dir_c.path(),
        Address::from(&owner),
        treasury,
        2,
        vec![node_a.url()],
    ))
    .await;
    node_a
        .node
        .set_peers(vec![node_b.url(), node_c.url()])
        .unwrap();

    let base_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. Mine block 1 on Node A; production gossip worker pushes to B & C without manual sync.
    publish_and_mine_real_block(&client, &node_a.url(), &owner, miner_a, 0, base_ts + 1).await;
    let status_a1 = get_status(&client, &node_a.url()).await;
    let status_b1 = wait_for_tip(&client, &node_b.url(), 1, status_a1.tip).await;
    let status_c1 = wait_for_tip(&client, &node_c.url(), 1, status_a1.tip).await;
    assert_eq!(status_a1.height, 1);
    assert_eq!(status_b1.tip, status_a1.tip);
    assert_eq!(status_c1.tip, status_a1.tip);

    // 2. Explicit partition: isolate Node B from A & C, then Node B mines competing block 2 locally
    //    while Node A mines blocks 2 and 3 (Node C advances via gossip).
    node_a.node.set_peers(vec![node_c.url()]).unwrap();
    node_b.node.set_peers(vec![]).unwrap();
    publish_and_mine_real_block(&client, &node_b.url(), &owner, miner_b, 1, base_ts + 2).await;
    assert_eq!(get_status(&client, &node_b.url()).await.height, 2);
    publish_and_mine_real_block(&client, &node_a.url(), &owner, miner_a, 1, base_ts + 3).await;
    publish_and_mine_real_block(&client, &node_a.url(), &owner, miner_a, 2, base_ts + 4).await;

    let status_a3 = get_status(&client, &node_a.url()).await;
    assert_eq!(status_a3.height, 3);
    let status_c3 = wait_for_tip(&client, &node_c.url(), 3, status_a3.tip).await;
    assert_eq!(status_c3.tip, status_a3.tip);

    // Heal partition within max_reorg_depth (2): restore Node B's peer link and run periodic sync
    // so Node B reorgs onto Node A's height 3 tip.
    node_a
        .node
        .set_peers(vec![node_b.url(), node_c.url()])
        .unwrap();
    node_b.node.set_peers(vec![node_a.url()]).unwrap();
    node_b.node.sync_once().await;
    let status_b3 = get_status(&client, &node_b.url()).await;
    assert_eq!(status_b3.tip, status_a3.tip);

    // 3. Shutdown Node A (writes finalized snapshot at height 1) and restart from disk.
    let tip_before_restart = status_a3.tip;
    node_a.stop().await;
    let snap_file = dir_a.path().join("state.snapshot.postcard");
    assert!(snap_file.exists());
    let restarted_a = RunningNode::start(make_config(
        dir_a.path(),
        Address::from(&owner),
        treasury,
        2,
        vec![],
    ))
    .await;
    let status_restarted = get_status(&client, &restarted_a.url()).await;
    assert_eq!(status_restarted.height, 3);
    assert_eq!(status_restarted.tip, tip_before_restart);

    // 4. Deep partition test (> max_reorg_depth = 2): advance restarted Node A to height 4,
    //    while isolated Node D (same genesis, max_reorg_depth = 2) mines 3 diverging blocks from genesis.
    //    When Node D syncs against restarted Node A (height 4), common_height=0 (depth 3 > 2),
    //    triggering finality rejection and surfacing alerts in /v1/status & /metrics.
    publish_and_mine_real_block(&client, &restarted_a.url(), &owner, miner_a, 3, base_ts + 5).await;
    assert_eq!(get_status(&client, &restarted_a.url()).await.height, 4);

    let dir_d = tempfile::tempdir().unwrap();
    let node_d = RunningNode::start(make_config(
        dir_d.path(),
        Address::from(&owner),
        treasury,
        2,
        vec![restarted_a.url()],
    ))
    .await;
    publish_and_mine_real_block(&client, &node_d.url(), &owner, miner_b, 0, base_ts + 6).await;
    publish_and_mine_real_block(&client, &node_d.url(), &owner, miner_b, 1, base_ts + 7).await;
    publish_and_mine_real_block(&client, &node_d.url(), &owner, miner_b, 2, base_ts + 8).await;
    node_d.node.sync_once().await;
    let status_d = get_status(&client, &node_d.url()).await;
    assert_eq!(status_d.height, 3);
    assert_eq!(status_d.fork_rejected_finality_total, 1);
    assert!(status_d.finality_partition_warning.is_some());
    let metrics_d = client
        .get(format!("{}/metrics", node_d.url()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_d.contains("nexus_fork_rejected_finality_total 1\n"));

    restarted_a.stop().await;
    node_b.stop().await;
    node_c.stop().await;
    node_d.stop().await;
}

#[tokio::test]
#[ignore = "long-running soak test; run explicitly with --release -- --ignored"]
async fn soak_multi_node_chaos_long() {
    env::set_var("NEXUS_NODE_ADMIN_TOKEN", ADMIN_TOKEN);
    let rounds: u64 = env::var("NEXUS_CHAOS_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&value| value > 0)
        .unwrap_or(20);

    let client = Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap();
    let owner = test_key(21);
    let treasury = Address::from(&test_key(22));
    let miner = Address::from(&test_key(23));

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();

    let node_a = RunningNode::start(make_config(
        dir_a.path(),
        Address::from(&owner),
        treasury,
        64,
        vec![],
    ))
    .await;
    let node_b = RunningNode::start(make_config(
        dir_b.path(),
        Address::from(&owner),
        treasury,
        64,
        vec![node_a.url()],
    ))
    .await;
    let node_c = RunningNode::start(make_config(
        dir_c.path(),
        Address::from(&owner),
        treasury,
        64,
        vec![node_b.url()],
    ))
    .await;

    node_a.node.set_peers(vec![node_b.url()]).unwrap();
    node_b.node.set_peers(vec![node_c.url()]).unwrap();

    let base_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for round in 0..rounds {
        publish_and_mine_real_block(
            &client,
            &node_a.url(),
            &owner,
            miner,
            round,
            base_ts + round + 1,
        )
        .await;
    }

    let status_a = get_status(&client, &node_a.url()).await;
    let status_b = wait_for_tip(&client, &node_b.url(), rounds, status_a.tip).await;
    let status_c = wait_for_tip(&client, &node_c.url(), rounds, status_a.tip).await;
    assert_eq!(status_a.height, rounds);
    assert_eq!(status_b.tip, status_a.tip);
    assert_eq!(status_c.tip, status_a.tip);

    node_a.stop().await;
    node_b.stop().await;
    node_c.stop().await;
}
