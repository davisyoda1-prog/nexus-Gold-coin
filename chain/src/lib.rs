//! Consensus primitives for a local Nexus proof-of-useful-work chain.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as Ed25519Signer, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Signature as MlDsaSignature, Signer as MlDsaSigner,
    SigningKey as MlDsaSigningKey, Verifier as MlDsaVerifier, VerifyingKey as MlDsaVerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const HASH_DOMAIN: &[u8] = b"nexus-l1:v2";
const ADDRESS_DOMAIN: &[u8] = b"nexus-l1:hybrid-address:v1";
const TRANSACTION_DOMAIN: &[u8] = b"nexus-l1:transaction:v2";
const WORK_DOMAIN: &[u8] = b"nexus-l1:useful-work:v2";

pub const COIN_SYMBOL: &str = "NXG";
pub const COIN_DECIMALS: u8 = 8;
pub const COIN: Amount = 100_000_000;

/// Smallest indivisible unit of the native coin.
pub type Amount = u64;
/// Account sequence number used to prevent transaction replay.
pub type Nonce = u64;
/// Block height, with the genesis state at height zero.
pub type Height = u64;

/// A SHA-256 digest used for blocks, transactions, jobs, and programs.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub fn digest(bytes: &[u8]) -> Self {
        hash_bytes(bytes)
    }
}

/// An account address derived from both Ed25519 and ML-DSA-65 public keys.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Address(pub [u8; 32]);

/// Public keys required to authorize a hybrid-signed transaction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HybridPublicKey {
    pub ed25519: [u8; 32],
    pub ml_dsa_65: Vec<u8>,
}

impl HybridPublicKey {
    pub fn address(&self) -> Address {
        let mut bytes =
            Vec::with_capacity(ADDRESS_DOMAIN.len() + self.ed25519.len() + self.ml_dsa_65.len());
        bytes.extend_from_slice(ADDRESS_DOMAIN);
        bytes.extend_from_slice(&self.ed25519);
        bytes.extend_from_slice(&self.ml_dsa_65);
        Address(hash_bytes(&bytes).0)
    }
}

/// Both signatures and public keys required to authorize a transaction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HybridSignature {
    pub public_key: HybridPublicKey,
    pub ed25519: Vec<u8>,
    pub ml_dsa_65: Vec<u8>,
}

/// In-memory hybrid signing key. Wallets persist only its encrypted seeds.
#[derive(Clone)]
pub struct HybridSigningKey {
    ed25519: Ed25519SigningKey,
    ml_dsa_65: MlDsaSigningKey<MlDsa65>,
}

impl HybridSigningKey {
    pub fn from_seeds(ed25519: [u8; 32], ml_dsa_65: [u8; 32]) -> Self {
        Self {
            ed25519: Ed25519SigningKey::from_bytes(&ed25519),
            ml_dsa_65: MlDsaSigningKey::from_seed(&ml_dsa_65.into()),
        }
    }

    pub fn ed25519_seed(&self) -> [u8; 32] {
        self.ed25519.to_bytes()
    }

    pub fn ml_dsa_65_seed(&self) -> [u8; 32] {
        self.ml_dsa_65.to_seed().into()
    }

    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            ed25519: self.ed25519.verifying_key().to_bytes(),
            ml_dsa_65: self.ml_dsa_65.verifying_key().encode().to_vec(),
        }
    }

    pub fn address(&self) -> Address {
        self.public_key().address()
    }

    fn sign(&self, message: &[u8]) -> HybridSignature {
        HybridSignature {
            public_key: self.public_key(),
            ed25519: self.ed25519.sign(message).to_bytes().to_vec(),
            ml_dsa_65: self.ml_dsa_65.sign(message).encode().to_vec(),
        }
    }
}

impl From<&HybridSigningKey> for Address {
    fn from(value: &HybridSigningKey) -> Self {
        value.address()
    }
}

/// Parameters that uniquely identify a chain and constrain native issuance.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChainConfig {
    pub chain_id: Hash,
    pub block_reward: Amount,
    pub max_supply: Amount,
    pub minimum_job_bounty: Amount,
    /// Share of block issuance paid to the public treasury, in basis points.
    pub treasury_share_bps: u16,
    pub treasury_address: Address,
}

/// Initial account balances and consensus parameters.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Genesis {
    pub config: ChainConfig,
    pub allocations: BTreeMap<Address, Amount>,
}

/// A useful computation requested by an account.
///
/// Public input is already encoded in the Nexus zkVM tape format. The miner
/// supplies the public output in its [`WorkClaim`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Job {
    pub program: Vec<u8>,
    pub public_input: Vec<u8>,
    pub exit_code: u32,
}

impl Job {
    pub fn program_hash(&self) -> Hash {
        hash_bytes(&self.program)
    }
}

/// The unsigned portion of a value transfer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Transfer {
    pub chain_id: Hash,
    pub sender: Address,
    pub nonce: Nonce,
    pub recipient: Address,
    pub amount: Amount,
    pub fee: Amount,
}

/// The unsigned portion of a request for useful zkVM work.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PublishJob {
    pub chain_id: Hash,
    pub sender: Address,
    pub nonce: Nonce,
    pub job: Job,
    pub bounty: Amount,
    pub fee: Amount,
}

/// A signed state transition accepted by the chain.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Transaction {
    Transfer {
        payload: Transfer,
        signature: HybridSignature,
    },
    PublishJob {
        payload: PublishJob,
        signature: HybridSignature,
    },
}

impl Transaction {
    pub fn signed_transfer(
        key: &HybridSigningKey,
        chain_id: Hash,
        recipient: Address,
        amount: Amount,
        fee: Amount,
        nonce: Nonce,
    ) -> Result<Self, ChainError> {
        let payload = Transfer {
            chain_id,
            sender: key.into(),
            nonce,
            recipient,
            amount,
            fee,
        };
        let signature = key.sign(&signing_bytes(&payload)?);
        Ok(Self::Transfer { payload, signature })
    }

    pub fn signed_job(
        key: &HybridSigningKey,
        chain_id: Hash,
        job: Job,
        bounty: Amount,
        fee: Amount,
        nonce: Nonce,
    ) -> Result<Self, ChainError> {
        let payload = PublishJob {
            chain_id,
            sender: key.into(),
            nonce,
            job,
            bounty,
            fee,
        };
        let signature = key.sign(&signing_bytes(&payload)?);
        Ok(Self::PublishJob { payload, signature })
    }

    pub fn id(&self) -> Result<Hash, ChainError> {
        hash_serialized(self)
    }

    pub fn sender(&self) -> Address {
        match self {
            Self::Transfer { payload, .. } => payload.sender,
            Self::PublishJob { payload, .. } => payload.sender,
        }
    }

    pub fn nonce(&self) -> Nonce {
        match self {
            Self::Transfer { payload, .. } => payload.nonce,
            Self::PublishJob { payload, .. } => payload.nonce,
        }
    }

    fn fee(&self) -> Amount {
        match self {
            Self::Transfer { payload, .. } => payload.fee,
            Self::PublishJob { payload, .. } => payload.fee,
        }
    }

    fn verify_signature(&self) -> Result<(), ChainError> {
        let (payload, signature) = match self {
            Self::Transfer { payload, signature } => (signing_bytes(payload)?, signature),
            Self::PublishJob { payload, signature } => (signing_bytes(payload)?, signature),
        };
        if signature.public_key.address() != self.sender() {
            return Err(ChainError::InvalidSignature);
        }
        let ed25519_key = Ed25519VerifyingKey::from_bytes(&signature.public_key.ed25519)
            .map_err(|_| ChainError::InvalidSignature)?;
        let ed25519_signature = Ed25519Signature::from_slice(&signature.ed25519)
            .map_err(|_| ChainError::InvalidSignature)?;
        ed25519_key
            .verify_strict(&payload, &ed25519_signature)
            .map_err(|_| ChainError::InvalidSignature)?;

        let encoded_key =
            EncodedVerifyingKey::<MlDsa65>::try_from(signature.public_key.ml_dsa_65.as_slice())
                .map_err(|_| ChainError::InvalidSignature)?;
        let ml_dsa_key = MlDsaVerifyingKey::<MlDsa65>::decode(&encoded_key);
        let ml_dsa_signature = MlDsaSignature::<MlDsa65>::try_from(signature.ml_dsa_65.as_slice())
            .map_err(|_| ChainError::InvalidSignature)?;
        ml_dsa_key
            .verify(&payload, &ml_dsa_signature)
            .map_err(|_| ChainError::InvalidSignature)
    }
}

/// A miner's proof that it completed a posted job.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WorkClaim {
    pub job_id: Hash,
    pub public_output: Vec<u8>,
    pub proof: Vec<u8>,
}

/// Consensus context cryptographically bound into a useful-work proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkContext {
    pub chain_id: Hash,
    pub job_id: Hash,
    pub miner: Address,
}

impl WorkContext {
    pub fn associated_data(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(WORK_DOMAIN.len() + 96);
        bytes.extend_from_slice(WORK_DOMAIN);
        bytes.extend_from_slice(&self.chain_id.0);
        bytes.extend_from_slice(&self.job_id.0);
        bytes.extend_from_slice(&self.miner.0);
        bytes
    }
}

/// Pluggable verification boundary used by consensus.
pub trait UsefulWorkVerifier {
    type Error: std::error::Error + Send + Sync + 'static;

    fn verify(&self, job: &Job, claim: &WorkClaim, context: WorkContext)
        -> Result<(), Self::Error>;
}

/// Verifies serialized Nexus Stwo proofs against the complete public statement.
#[derive(Clone, Copy, Debug, Default)]
pub struct NexusProofVerifier;

/// Wire format submitted by a miner for a Nexus Stwo execution proof.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NexusWorkProof {
    pub proof: nexus_core::stwo::Proof,
    pub memory_layout: nexus_core::nvm::internals::LinearMemoryLayout,
}

#[derive(Debug, Error)]
pub enum NexusProofError {
    #[error("the proof could not be decoded: {0}")]
    Decode(#[from] postcard::Error),
    #[error("the job program is not a valid Nexus RISC-V ELF: {0}")]
    Program(#[from] nexus_core::nvm::VMError),
    #[error("the Nexus proof is invalid: {0}")]
    Verification(#[from] nexus_core::stwo::VerificationError),
}

impl UsefulWorkVerifier for NexusProofVerifier {
    type Error = NexusProofError;

    fn verify(
        &self,
        job: &Job,
        claim: &WorkClaim,
        context: WorkContext,
    ) -> Result<(), Self::Error> {
        let proof: NexusWorkProof = postcard::from_bytes(&claim.proof)?;
        let elf = nexus_core::nvm::ElfFile::from_bytes(&job.program)?;
        let view = nexus_core::nvm::view_from_expected(
            &proof.memory_layout,
            &job.public_input,
            job.exit_code,
            &claim.public_output,
            &elf,
            &context.associated_data(),
        );
        nexus_core::stwo::verify(proof.proof, &view)?;
        Ok(())
    }
}

/// A proof-of-useful-work block.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Block {
    pub height: Height,
    pub parent: Hash,
    pub timestamp: u64,
    pub miner: Address,
    pub transactions: Vec<Transaction>,
    pub work: Vec<WorkClaim>,
    pub transactions_root: Hash,
    pub work_root: Hash,
}

impl Block {
    pub fn new(
        height: Height,
        parent: Hash,
        timestamp: u64,
        miner: Address,
        transactions: Vec<Transaction>,
        work: Vec<WorkClaim>,
    ) -> Result<Self, ChainError> {
        let transactions_root = hash_serialized(&transactions)?;
        let work_root = hash_serialized(&work)?;
        Ok(Self {
            height,
            parent,
            timestamp,
            miner,
            transactions,
            work,
            transactions_root,
            work_root,
        })
    }

    pub fn hash(&self) -> Result<Hash, ChainError> {
        hash_serialized(self)
    }
}

#[derive(Clone, Debug)]
struct PendingJob {
    owner: Address,
    job: Job,
    bounty: Amount,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingJobInfo {
    pub id: Hash,
    pub owner: Address,
    pub job: Job,
    pub bounty: Amount,
}

#[derive(Clone, Debug)]
struct State {
    balances: BTreeMap<Address, Amount>,
    nonces: BTreeMap<Address, Nonce>,
    pending_jobs: BTreeMap<Hash, PendingJob>,
    completed_jobs: BTreeSet<Hash>,
    total_supply: Amount,
}

/// An in-memory canonical chain with deterministic state transitions.
pub struct Chain<V> {
    genesis: Genesis,
    verifier: V,
    blocks: Vec<Block>,
    state: State,
    genesis_hash: Hash,
}

impl<V: UsefulWorkVerifier> Chain<V> {
    pub fn new(genesis: Genesis, verifier: V) -> Result<Self, ChainError> {
        if genesis.config.max_supply == 0 {
            return Err(ChainError::InvalidGenesis("max supply must be positive"));
        }
        if genesis.config.treasury_share_bps > 10_000 {
            return Err(ChainError::InvalidGenesis(
                "treasury share cannot exceed 100%",
            ));
        }
        let total_supply = genesis.allocations.values().try_fold(0_u64, |sum, value| {
            sum.checked_add(*value).ok_or(ChainError::AmountOverflow)
        })?;
        if total_supply > genesis.config.max_supply {
            return Err(ChainError::SupplyCapExceeded);
        }
        let genesis_hash = hash_serialized(&genesis)?;
        let state = State {
            balances: genesis.allocations.clone(),
            nonces: BTreeMap::new(),
            pending_jobs: BTreeMap::new(),
            completed_jobs: BTreeSet::new(),
            total_supply,
        };
        Ok(Self {
            genesis,
            verifier,
            blocks: Vec::new(),
            state,
            genesis_hash,
        })
    }

    pub fn height(&self) -> Height {
        self.blocks.len() as Height
    }

    pub fn tip(&self) -> Hash {
        self.blocks
            .last()
            .map(Block::hash)
            .transpose()
            .expect("validated blocks always serialize")
            .unwrap_or(self.genesis_hash)
    }

    pub fn balance(&self, address: Address) -> Amount {
        self.state.balances.get(&address).copied().unwrap_or(0)
    }

    pub fn next_nonce(&self, address: Address) -> Nonce {
        self.state.nonces.get(&address).copied().unwrap_or(0)
    }

    pub fn total_supply(&self) -> Amount {
        self.state.total_supply
    }

    pub fn chain_id(&self) -> Hash {
        self.genesis.config.chain_id
    }

    pub fn genesis_hash(&self) -> Hash {
        self.genesis_hash
    }

    pub fn pending_job(&self, id: Hash) -> Option<&Job> {
        self.state.pending_jobs.get(&id).map(|pending| &pending.job)
    }

    pub fn pending_jobs(&self) -> Vec<PendingJobInfo> {
        self.state
            .pending_jobs
            .iter()
            .map(|(id, pending)| PendingJobInfo {
                id: *id,
                owner: pending.owner,
                job: pending.job.clone(),
                bounty: pending.bounty,
            })
            .collect()
    }

    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    pub fn validate_transaction(&self, transaction: &Transaction) -> Result<(), ChainError> {
        let mut next = self.state.clone();
        apply_transaction(&self.genesis.config, &mut next, transaction)
    }

    pub fn mine_block(
        &mut self,
        timestamp: u64,
        miner: Address,
        transactions: Vec<Transaction>,
        work: Vec<WorkClaim>,
    ) -> Result<Hash, ChainError> {
        let block = Block::new(
            self.height() + 1,
            self.tip(),
            timestamp,
            miner,
            transactions,
            work,
        )?;
        self.add_block(block)
    }

    pub fn add_block(&mut self, block: Block) -> Result<Hash, ChainError> {
        self.validate_header(&block)?;
        let mut next = self.state.clone();
        let mut fees = 0_u64;
        for transaction in &block.transactions {
            fees = fees
                .checked_add(transaction.fee())
                .ok_or(ChainError::AmountOverflow)?;
            apply_transaction(&self.genesis.config, &mut next, transaction)?;
        }
        let available_jobs: BTreeSet<Hash> = next.pending_jobs.keys().copied().collect();

        if block.work.len() != 1 {
            return Err(ChainError::InvalidWorkCount(block.work.len()));
        }
        let mut claimed_in_block = BTreeSet::new();
        let mut bounties = 0_u64;
        for claim in &block.work {
            if !available_jobs.contains(&claim.job_id)
                || !claimed_in_block.insert(claim.job_id)
                || next.completed_jobs.contains(&claim.job_id)
            {
                return Err(ChainError::JobUnavailable(claim.job_id));
            }
            let pending = next
                .pending_jobs
                .remove(&claim.job_id)
                .ok_or(ChainError::JobUnavailable(claim.job_id))?;
            let context = WorkContext {
                chain_id: self.genesis.config.chain_id,
                job_id: claim.job_id,
                miner: block.miner,
            };
            self.verifier
                .verify(&pending.job, claim, context)
                .map_err(|error| ChainError::InvalidUsefulWork(error.to_string()))?;
            next.completed_jobs.insert(claim.job_id);
            bounties = bounties
                .checked_add(pending.bounty)
                .ok_or(ChainError::AmountOverflow)?;
        }

        let remaining = self
            .genesis
            .config
            .max_supply
            .checked_sub(next.total_supply)
            .ok_or(ChainError::SupplyCapExceeded)?;
        let issuance = self.genesis.config.block_reward.min(remaining);
        next.total_supply = next
            .total_supply
            .checked_add(issuance)
            .ok_or(ChainError::AmountOverflow)?;
        let treasury_reward =
            ((issuance as u128 * self.genesis.config.treasury_share_bps as u128) / 10_000) as u64;
        let miner_issuance = issuance
            .checked_sub(treasury_reward)
            .ok_or(ChainError::AmountOverflow)?;
        let miner_reward = miner_issuance
            .checked_add(fees)
            .and_then(|value| value.checked_add(bounties))
            .ok_or(ChainError::AmountOverflow)?;
        credit(&mut next, block.miner, miner_reward)?;
        credit(
            &mut next,
            self.genesis.config.treasury_address,
            treasury_reward,
        )?;

        let hash = block.hash()?;
        self.state = next;
        self.blocks.push(block);
        Ok(hash)
    }

    pub fn validate_candidate(
        &self,
        blocks: Vec<Block>,
        max_reorg_depth: Height,
    ) -> Result<Option<Self>, ChainError>
    where
        V: Clone,
    {
        let mut candidate = Self::new(self.genesis.clone(), self.verifier.clone())?;
        for block in blocks {
            candidate.add_block(block)?;
        }
        if candidate.height() <= self.height() {
            return Ok(None);
        }
        let common_height = self
            .blocks
            .iter()
            .zip(candidate.blocks.iter())
            .take_while(|(current, proposed)| current == proposed)
            .count() as Height;
        let reorg_depth = self.height() - common_height;
        if reorg_depth > max_reorg_depth {
            return Err(ChainError::ReorgTooDeep {
                maximum: max_reorg_depth,
                actual: reorg_depth,
            });
        }
        Ok(Some(candidate))
    }

    fn validate_header(&self, block: &Block) -> Result<(), ChainError> {
        let expected_height = self.height() + 1;
        if block.height != expected_height {
            return Err(ChainError::InvalidHeight {
                expected: expected_height,
                actual: block.height,
            });
        }
        if block.parent != self.tip() {
            return Err(ChainError::InvalidParent);
        }
        if block.transactions_root != hash_serialized(&block.transactions)?
            || block.work_root != hash_serialized(&block.work)?
        {
            return Err(ChainError::InvalidCommitment);
        }
        if let Some(parent) = self.blocks.last() {
            if block.timestamp <= parent.timestamp {
                return Err(ChainError::InvalidTimestamp);
            }
        }
        Ok(())
    }
}

fn apply_transaction(
    config: &ChainConfig,
    state: &mut State,
    transaction: &Transaction,
) -> Result<(), ChainError> {
    transaction.verify_signature()?;
    let transaction_chain = match transaction {
        Transaction::Transfer { payload, .. } => payload.chain_id,
        Transaction::PublishJob { payload, .. } => payload.chain_id,
    };
    if transaction_chain != config.chain_id {
        return Err(ChainError::InvalidChainId);
    }
    let sender = transaction.sender();
    let expected_nonce = state.nonces.get(&sender).copied().unwrap_or(0);
    if transaction.nonce() != expected_nonce {
        return Err(ChainError::InvalidNonce {
            expected: expected_nonce,
            actual: transaction.nonce(),
        });
    }

    match transaction {
        Transaction::Transfer { payload, .. } => {
            let debit_amount = payload
                .amount
                .checked_add(payload.fee)
                .ok_or(ChainError::AmountOverflow)?;
            debit(state, sender, debit_amount)?;
            credit(state, payload.recipient, payload.amount)?;
        }
        Transaction::PublishJob { payload, .. } => {
            if payload.job.program.is_empty() {
                return Err(ChainError::EmptyProgram);
            }
            if payload.bounty < config.minimum_job_bounty {
                return Err(ChainError::BountyTooSmall {
                    minimum: config.minimum_job_bounty,
                    actual: payload.bounty,
                });
            }
            let debit_amount = payload
                .bounty
                .checked_add(payload.fee)
                .ok_or(ChainError::AmountOverflow)?;
            debit(state, sender, debit_amount)?;
            let job_id = transaction.id()?;
            state.pending_jobs.insert(
                job_id,
                PendingJob {
                    owner: payload.sender,
                    job: payload.job.clone(),
                    bounty: payload.bounty,
                },
            );
        }
    }
    state.nonces.insert(
        sender,
        expected_nonce
            .checked_add(1)
            .ok_or(ChainError::AmountOverflow)?,
    );
    Ok(())
}

fn debit(state: &mut State, address: Address, amount: Amount) -> Result<(), ChainError> {
    let balance = state.balances.get(&address).copied().unwrap_or(0);
    if balance < amount {
        return Err(ChainError::InsufficientBalance {
            available: balance,
            required: amount,
        });
    }
    state.balances.insert(address, balance - amount);
    Ok(())
}

fn credit(state: &mut State, address: Address, amount: Amount) -> Result<(), ChainError> {
    let balance = state.balances.get(&address).copied().unwrap_or(0);
    state.balances.insert(
        address,
        balance
            .checked_add(amount)
            .ok_or(ChainError::AmountOverflow)?,
    );
    Ok(())
}

fn signing_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ChainError> {
    let mut bytes = TRANSACTION_DOMAIN.to_vec();
    bytes.extend(postcard::to_stdvec(value)?);
    Ok(bytes)
}

fn hash_serialized<T: Serialize>(value: &T) -> Result<Hash, ChainError> {
    Ok(hash_bytes(&postcard::to_stdvec(value)?))
}

fn hash_bytes(bytes: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(HASH_DOMAIN);
    hasher.update(bytes);
    Hash(hasher.finalize().into())
}

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("serialization failed: {0}")]
    Serialization(#[from] postcard::Error),
    #[error("invalid genesis: {0}")]
    InvalidGenesis(&'static str),
    #[error("an amount overflowed")]
    AmountOverflow,
    #[error("the configured supply cap was exceeded")]
    SupplyCapExceeded,
    #[error("invalid transaction signature")]
    InvalidSignature,
    #[error("transaction is signed for a different chain")]
    InvalidChainId,
    #[error("invalid nonce: expected {expected}, received {actual}")]
    InvalidNonce { expected: Nonce, actual: Nonce },
    #[error("insufficient balance: {available} available, {required} required")]
    InsufficientBalance { available: Amount, required: Amount },
    #[error("job bounty {actual} is below the minimum {minimum}")]
    BountyTooSmall { minimum: Amount, actual: Amount },
    #[error("a useful-work job must contain a program")]
    EmptyProgram,
    #[error("invalid block height: expected {expected}, received {actual}")]
    InvalidHeight { expected: Height, actual: Height },
    #[error("block does not extend the canonical tip")]
    InvalidParent,
    #[error("block transaction or work commitment is invalid")]
    InvalidCommitment,
    #[error("block timestamp must be greater than its parent timestamp")]
    InvalidTimestamp,
    #[error("a proof-of-useful-work block must contain exactly one claim, received {0}")]
    InvalidWorkCount(usize),
    #[error("reorganization depth {actual} exceeds the maximum {maximum}")]
    ReorgTooDeep { maximum: Height, actual: Height },
    #[error("job {0:?} is unavailable or has already been completed")]
    JobUnavailable(Hash),
    #[error("useful-work proof is invalid: {0}")]
    InvalidUsefulWork(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Error)]
    #[error("mock proof rejected")]
    struct MockProofError;

    #[derive(Clone, Copy)]
    struct MockVerifier;

    impl UsefulWorkVerifier for MockVerifier {
        type Error = MockProofError;

        fn verify(
            &self,
            job: &Job,
            claim: &WorkClaim,
            context: WorkContext,
        ) -> Result<(), Self::Error> {
            let mut expected = context.associated_data();
            expected.extend_from_slice(&job.program_hash().0);
            expected.extend_from_slice(&claim.public_output);
            if claim.proof == hash_bytes(&expected).0 {
                Ok(())
            } else {
                Err(MockProofError)
            }
        }
    }

    fn key(byte: u8) -> HybridSigningKey {
        HybridSigningKey::from_seeds([byte; 32], [byte.wrapping_add(64); 32])
    }

    fn genesis(owner: Address) -> Genesis {
        Genesis {
            config: ChainConfig {
                chain_id: hash_bytes(b"testnet"),
                block_reward: 50,
                max_supply: 1_000,
                minimum_job_bounty: 10,
                treasury_share_bps: 500,
                treasury_address: Address::from(&key(9)),
            },
            allocations: BTreeMap::from([(owner, 500)]),
        }
    }

    fn job() -> Job {
        Job {
            program: b"test-program".to_vec(),
            public_input: b"input".to_vec(),
            exit_code: 0,
        }
    }

    fn claim_for(job_id: Hash, job: &Job, miner: Address, chain_id: Hash) -> WorkClaim {
        let public_output = b"output".to_vec();
        let context = WorkContext {
            chain_id,
            job_id,
            miner,
        };
        let mut proof_input = context.associated_data();
        proof_input.extend_from_slice(&job.program_hash().0);
        proof_input.extend_from_slice(&public_output);
        WorkClaim {
            job_id,
            public_output,
            proof: hash_bytes(&proof_input).0.to_vec(),
        }
    }

    fn mine_job(
        chain: &mut Chain<MockVerifier>,
        owner: &HybridSigningKey,
        miner: Address,
        timestamp: u64,
    ) {
        let posted = job();
        let transaction = Transaction::signed_job(
            owner,
            chain.chain_id(),
            posted.clone(),
            10,
            0,
            chain.next_nonce(owner.into()),
        )
        .unwrap();
        let claim = claim_for(transaction.id().unwrap(), &posted, miner, chain.chain_id());
        chain
            .mine_block(timestamp, miner, vec![transaction], vec![claim])
            .unwrap();
    }

    #[test]
    fn mines_bounty_backed_useful_work_and_tracks_supply() {
        let owner = key(1);
        let miner = Address::from(&key(2));
        let mut chain = Chain::new(genesis((&owner).into()), MockVerifier).unwrap();
        let primary_job = job();
        let publish =
            Transaction::signed_job(&owner, chain.chain_id(), primary_job.clone(), 25, 3, 0)
                .unwrap();
        let job_id = publish.id().unwrap();

        let claim = claim_for(job_id, &primary_job, miner, chain.genesis.config.chain_id);
        chain
            .mine_block(1, miner, vec![publish], vec![claim])
            .unwrap();
        assert_eq!(chain.balance(miner), 76);
        assert_eq!(chain.balance(Address::from(&key(9))), 2);
        assert_eq!(chain.total_supply(), 550);
        assert_eq!(chain.balance((&owner).into()), 472);
        assert_eq!(chain.next_nonce((&owner).into()), 1);
        assert!(chain.pending_job(job_id).is_none());
    }

    #[test]
    fn rejects_bad_signatures_proofs_replays_and_tampered_roots() {
        let owner = key(4);
        let miner = Address::from(&key(5));
        let mut chain = Chain::new(genesis((&owner).into()), MockVerifier).unwrap();
        let mut publish =
            Transaction::signed_job(&owner, chain.chain_id(), job(), 10, 0, 0).unwrap();
        if let Transaction::PublishJob { signature, .. } = &mut publish {
            signature.ed25519[0] ^= 1;
        }
        assert!(matches!(
            chain.validate_transaction(&publish),
            Err(ChainError::InvalidSignature)
        ));

        let mut publish =
            Transaction::signed_job(&owner, chain.chain_id(), job(), 10, 0, 0).unwrap();
        if let Transaction::PublishJob { signature, .. } = &mut publish {
            signature.ml_dsa_65[0] ^= 1;
        }
        assert!(matches!(
            chain.validate_transaction(&publish),
            Err(ChainError::InvalidSignature)
        ));
        let fake_claim = WorkClaim {
            job_id: Hash([7; 32]),
            public_output: vec![],
            proof: vec![],
        };
        assert!(matches!(
            chain.mine_block(1, miner, vec![publish], vec![fake_claim]),
            Err(ChainError::InvalidSignature)
        ));

        let posted = job();
        let tx =
            Transaction::signed_job(&owner, chain.chain_id(), posted.clone(), 10, 0, 0).unwrap();
        let job_id = tx.id().unwrap();
        let bad_claim = WorkClaim {
            job_id,
            public_output: b"wrong".to_vec(),
            proof: vec![0; 32],
        };
        assert!(matches!(
            chain.mine_block(1, miner, vec![tx.clone()], vec![bad_claim]),
            Err(ChainError::InvalidUsefulWork(_))
        ));

        let valid = claim_for(job_id, &posted, miner, chain.genesis.config.chain_id);
        chain
            .mine_block(1, miner, vec![tx], vec![valid.clone()])
            .unwrap();
        assert!(matches!(
            chain.mine_block(2, miner, vec![], vec![valid]),
            Err(ChainError::JobUnavailable(_))
        ));

        let mut block = Block::new(
            2,
            chain.tip(),
            2,
            miner,
            vec![],
            vec![WorkClaim {
                job_id: Hash([8; 32]),
                public_output: vec![],
                proof: vec![],
            }],
        )
        .unwrap();
        block.work_root = Hash([0; 32]);
        assert!(matches!(
            chain.add_block(block),
            Err(ChainError::InvalidCommitment)
        ));
    }

    #[test]
    fn enforces_nonce_balance_bounty_and_supply_cap() {
        let owner = key(6);
        let recipient = Address::from(&key(7));
        let mut chain = Chain::new(genesis((&owner).into()), MockVerifier).unwrap();

        let wrong_chain =
            Transaction::signed_transfer(&owner, Hash([0; 32]), recipient, 1, 0, 0).unwrap();
        let fake_claim = WorkClaim {
            job_id: Hash([0; 32]),
            public_output: vec![],
            proof: vec![],
        };
        assert!(matches!(
            chain.mine_block(1, recipient, vec![wrong_chain], vec![fake_claim]),
            Err(ChainError::InvalidChainId)
        ));

        let fake_claim = WorkClaim {
            job_id: Hash([3; 32]),
            public_output: vec![],
            proof: vec![],
        };
        assert!(matches!(
            chain.mine_block(1, recipient, vec![], vec![fake_claim.clone(), fake_claim]),
            Err(ChainError::InvalidWorkCount(2))
        ));

        let low_bounty = Transaction::signed_job(&owner, chain.chain_id(), job(), 9, 0, 0).unwrap();
        let fake_claim = WorkClaim {
            job_id: Hash([1; 32]),
            public_output: vec![],
            proof: vec![],
        };
        assert!(matches!(
            chain.mine_block(1, recipient, vec![low_bounty], vec![fake_claim]),
            Err(ChainError::BountyTooSmall { .. })
        ));

        let transfer =
            Transaction::signed_transfer(&owner, chain.chain_id(), recipient, 600, 0, 0).unwrap();
        let fake_claim = WorkClaim {
            job_id: Hash([2; 32]),
            public_output: vec![],
            proof: vec![],
        };
        assert!(matches!(
            chain.mine_block(1, recipient, vec![transfer], vec![fake_claim]),
            Err(ChainError::InsufficientBalance { .. })
        ));

        let over_cap = Genesis {
            config: ChainConfig {
                chain_id: hash_bytes(b"bad"),
                block_reward: 1,
                max_supply: 10,
                minimum_job_bounty: 1,
                treasury_share_bps: 500,
                treasury_address: recipient,
            },
            allocations: BTreeMap::from([((&owner).into(), 11)]),
        };
        assert!(matches!(
            Chain::new(over_cap, MockVerifier),
            Err(ChainError::SupplyCapExceeded)
        ));
    }

    #[test]
    fn selects_only_longer_branches_within_the_reorg_limit() {
        let owner = key(8);
        let owner_address = Address::from(&owner);
        let mut current = Chain::new(genesis(owner_address), MockVerifier).unwrap();
        mine_job(&mut current, &owner, owner_address, 1);
        mine_job(&mut current, &owner, owner_address, 2);

        let mut longer = Chain::new(genesis(owner_address), MockVerifier).unwrap();
        mine_job(&mut longer, &owner, Address::from(&key(7)), 10);
        mine_job(&mut longer, &owner, Address::from(&key(7)), 11);
        mine_job(&mut longer, &owner, Address::from(&key(7)), 12);

        assert!(matches!(
            current.validate_candidate(longer.blocks().to_vec(), 1),
            Err(ChainError::ReorgTooDeep {
                maximum: 1,
                actual: 2
            })
        ));
        let selected = current
            .validate_candidate(longer.blocks().to_vec(), 2)
            .unwrap()
            .unwrap();
        assert_eq!(selected.tip(), longer.tip());
        assert!(selected
            .validate_candidate(current.blocks().to_vec(), 64)
            .unwrap()
            .is_none());
    }
}
