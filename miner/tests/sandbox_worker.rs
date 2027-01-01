use std::{
    io::Write,
    process::{Command, Stdio},
};

use nexus_chain::{
    Address, Hash, HybridSigningKey, Job, NexusProofVerifier, PendingJobInfo, UsefulWorkVerifier,
    WorkClaim, WorkContext,
};
use serde::Serialize;

#[derive(Serialize)]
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

#[test]
fn prove_worker_succeeds_under_os_sandbox_with_cleared_env() {
    let miner_bin = env!("CARGO_BIN_EXE_nexus-miner");
    let owner = HybridSigningKey::from_seeds([7; 32], [77; 32]);
    let miner = Address::from(&HybridSigningKey::from_seeds([8; 32], [88; 32]));
    let chain_id = Hash::digest(b"miner-sandbox-test");
    let genesis_hash = Hash::digest(b"miner-sandbox-genesis");
    let parent = genesis_hash;
    let job_id = Hash::digest(b"miner-sandbox-job");
    let job = Job {
        program: include_bytes!("../../vm/test/fib_10.elf").to_vec(),
        public_input: Vec::new(),
        exit_code: 0,
    };

    let payload = WorkerPayload {
        pending: PendingJobInfo {
            id: job_id,
            owner: Address::from(&owner),
            job: job.clone(),
            bounty: 10,
        },
        private_input: Vec::new(),
        chain_id,
        genesis_hash,
        parent,
        miner,
        work_difficulty: 1,
        max_memory_bytes: 2 * 1024 * 1024 * 1024,
    };

    let mut child = Command::new(miner_bin)
        .arg("--prove-worker")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn prove-worker");

    let input = serde_json::to_vec(&payload).unwrap();
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "sandboxed prove-worker failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let claim: WorkClaim = serde_json::from_slice(&output.stdout).expect("valid WorkClaim JSON");
    assert_eq!(claim.job_id, job_id);
    let context = WorkContext {
        chain_id,
        genesis_hash,
        parent,
        job_id,
        miner,
        nonce: claim.nonce,
    };
    NexusProofVerifier
        .verify(&job, &claim, context)
        .expect("sandboxed worker proof must pass consensus verification");
}
