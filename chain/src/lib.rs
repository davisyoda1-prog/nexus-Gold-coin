#![forbid(unsafe_code)]

//! Consensus primitives for a local Nexus proof-of-useful-work chain.

use std::{
    collections::{BTreeMap, BTreeSet},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Arc, Condvar, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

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

const HASH_DOMAIN: &[u8] = b"nexus-l1:v2.1";
const ADDRESS_DOMAIN: &[u8] = b"nexus-l1:hybrid-address:v1";
const TRANSACTION_DOMAIN: &[u8] = b"nexus-l1:transaction:v2.1";
const TRANSFER_KIND_TAG: &[u8] = b"transfer\0";
const PUBLISH_JOB_KIND_TAG: &[u8] = b"publish-job\0";
const WORK_DOMAIN: &[u8] = b"nexus-l1:useful-work:v2.1";
const WORK_COMMITMENT_DOMAIN: &[u8] = b"nexus-l1:work-commitment:v2.1";
const FALLBACK_JOB_DOMAIN: &[u8] = b"nexus-l1:protocol-fallback-job:v2.1";
const SNAPSHOT_DOMAIN: &[u8] = b"nexus-l1:snapshot:v2";
const SNAPSHOT_VERSION: u8 = 2;
const DIFFICULTY_RETARGET_WINDOW: usize = 8;
const FALLBACK_JOB_ELF: &[u8] = include_bytes!("../../vm/test/fib_10.elf");

pub const COIN_SYMBOL: &str = "NXG";
pub const COIN_DECIMALS: u8 = 8;
pub const COIN: Amount = 100_000_000;
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
pub const MAX_FUTURE_BLOCK_SECONDS: u64 = 2 * 60 * 60;
pub const MAX_ELF_DECODED_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ELF_INSTRUCTIONS: usize = 1usize << nexus_core::stwo::DEFAULT_MAX_VERIFIER_LOG_SIZE;
pub const DEFAULT_MINIMUM_TRACE_ROWS: u64 = 16;
pub const DEFAULT_MINIMUM_WORK_DIFFICULTY: u64 = 1;
pub const DEFAULT_TARGET_BLOCK_SECONDS: u64 = 15;
const MAX_CONCURRENT_VERIFICATIONS: usize = 4;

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
    pub fn validate(&self) -> Result<(), ChainError> {
        Ed25519VerifyingKey::from_bytes(&self.ed25519).map_err(|_| ChainError::InvalidSignature)?;
        if self.ml_dsa_65.len() != ML_DSA_65_PUBLIC_KEY_BYTES {
            return Err(ChainError::InvalidSignature);
        }
        let encoded_ml_dsa: EncodedVerifyingKey<MlDsa65> = self
            .ml_dsa_65
            .as_slice()
            .try_into()
            .map_err(|_| ChainError::InvalidSignature)?;
        let _ = MlDsaVerifyingKey::<MlDsa65>::decode(&encoded_ml_dsa);
        Ok(())
    }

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

/// Authorization material attached to a transaction (RFC-001 key registry).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TransactionAuth {
    Full(HybridSignature),
    Registered {
        ed25519: Vec<u8>,
        ml_dsa_65: Vec<u8>,
    },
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

    fn sign_registered(&self, message: &[u8]) -> TransactionAuth {
        TransactionAuth::Registered {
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

fn default_minimum_trace_rows() -> u64 {
    DEFAULT_MINIMUM_TRACE_ROWS
}

fn default_minimum_work_difficulty() -> u64 {
    DEFAULT_MINIMUM_WORK_DIFFICULTY
}

fn default_target_block_seconds() -> u64 {
    DEFAULT_TARGET_BLOCK_SECONDS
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
    pub max_reorg_depth: Height,
    #[serde(default = "default_minimum_trace_rows")]
    pub minimum_trace_rows: u64,
    #[serde(default = "default_minimum_work_difficulty")]
    pub minimum_work_difficulty: u64,
    #[serde(default = "default_target_block_seconds")]
    pub target_block_seconds: u64,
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
    pub genesis_hash: Hash,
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
    pub genesis_hash: Hash,
    pub sender: Address,
    pub nonce: Nonce,
    pub job: Job,
    pub bounty: Amount,
    pub fee: Amount,
}

/// Deterministic protocol fallback job available at zero bounty when user job queues are empty.
pub fn protocol_fallback_job() -> Job {
    Job {
        program: FALLBACK_JOB_ELF.to_vec(),
        public_input: Vec::new(),
        exit_code: 0,
    }
}

/// Deterministic identifier for [`protocol_fallback_job`].
pub fn protocol_fallback_job_id() -> Hash {
    hash_bytes(FALLBACK_JOB_DOMAIN)
}

/// A signed state transition accepted by the chain.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Transaction {
    Transfer {
        payload: Transfer,
        auth: TransactionAuth,
    },
    PublishJob {
        payload: PublishJob,
        auth: TransactionAuth,
    },
}

impl Transaction {
    pub fn signed_transfer(
        key: &HybridSigningKey,
        chain_id: Hash,
        genesis_hash: Hash,
        recipient: Address,
        amount: Amount,
        fee: Amount,
        nonce: Nonce,
    ) -> Result<Self, ChainError> {
        let payload = Transfer {
            chain_id,
            genesis_hash,
            sender: key.into(),
            nonce,
            recipient,
            amount,
            fee,
        };
        let auth = TransactionAuth::Full(key.sign(&signing_bytes(TRANSFER_KIND_TAG, &payload)?));
        Ok(Self::Transfer { payload, auth })
    }

    pub fn signed_transfer_registered(
        key: &HybridSigningKey,
        chain_id: Hash,
        genesis_hash: Hash,
        recipient: Address,
        amount: Amount,
        fee: Amount,
        nonce: Nonce,
    ) -> Result<Self, ChainError> {
        let payload = Transfer {
            chain_id,
            genesis_hash,
            sender: key.into(),
            nonce,
            recipient,
            amount,
            fee,
        };
        let auth = key.sign_registered(&signing_bytes(TRANSFER_KIND_TAG, &payload)?);
        Ok(Self::Transfer { payload, auth })
    }

    pub fn signed_job(
        key: &HybridSigningKey,
        chain_id: Hash,
        genesis_hash: Hash,
        job: Job,
        bounty: Amount,
        fee: Amount,
        nonce: Nonce,
    ) -> Result<Self, ChainError> {
        let payload = PublishJob {
            chain_id,
            genesis_hash,
            sender: key.into(),
            nonce,
            job,
            bounty,
            fee,
        };
        let auth = TransactionAuth::Full(key.sign(&signing_bytes(PUBLISH_JOB_KIND_TAG, &payload)?));
        Ok(Self::PublishJob { payload, auth })
    }

    pub fn signed_job_registered(
        key: &HybridSigningKey,
        chain_id: Hash,
        genesis_hash: Hash,
        job: Job,
        bounty: Amount,
        fee: Amount,
        nonce: Nonce,
    ) -> Result<Self, ChainError> {
        let payload = PublishJob {
            chain_id,
            genesis_hash,
            sender: key.into(),
            nonce,
            job,
            bounty,
            fee,
        };
        let auth = key.sign_registered(&signing_bytes(PUBLISH_JOB_KIND_TAG, &payload)?);
        Ok(Self::PublishJob { payload, auth })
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

    pub fn fee(&self) -> Amount {
        match self {
            Self::Transfer { payload, .. } => payload.fee,
            Self::PublishJob { payload, .. } => payload.fee,
        }
    }

    pub fn auth(&self) -> &TransactionAuth {
        match self {
            Self::Transfer { auth, .. } | Self::PublishJob { auth, .. } => auth,
        }
    }

    pub fn verify_signature(&self) -> Result<(), ChainError> {
        self.verify_signature_with_key(None)
    }

    pub fn verify_signature_with_key(
        &self,
        registered_key: Option<&HybridPublicKey>,
    ) -> Result<(), ChainError> {
        let (public_key, ed25519_bytes, ml_dsa_bytes) = match self.auth() {
            TransactionAuth::Full(signature) => {
                if signature.public_key.ml_dsa_65.len() != ML_DSA_65_PUBLIC_KEY_BYTES {
                    return Err(ChainError::InvalidSignature);
                }
                if signature.public_key.address() != self.sender() {
                    return Err(ChainError::InvalidSignature);
                }
                (
                    &signature.public_key,
                    signature.ed25519.as_slice(),
                    signature.ml_dsa_65.as_slice(),
                )
            }
            TransactionAuth::Registered { ed25519, ml_dsa_65 } => {
                let public_key = registered_key.ok_or(ChainError::KeyNotFinalized)?;
                if public_key.ml_dsa_65.len() != ML_DSA_65_PUBLIC_KEY_BYTES
                    || public_key.address() != self.sender()
                {
                    return Err(ChainError::InvalidSignature);
                }
                (public_key, ed25519.as_slice(), ml_dsa_65.as_slice())
            }
        };
        let ed25519_key = Ed25519VerifyingKey::from_bytes(&public_key.ed25519)
            .map_err(|_| ChainError::InvalidSignature)?;
        let ed25519_signature = Ed25519Signature::from_slice(ed25519_bytes)
            .map_err(|_| ChainError::InvalidSignature)?;
        let payload = match self {
            Self::Transfer { payload, .. } => signing_bytes(TRANSFER_KIND_TAG, payload)?,
            Self::PublishJob { payload, .. } => signing_bytes(PUBLISH_JOB_KIND_TAG, payload)?,
        };
        ed25519_key
            .verify_strict(&payload, &ed25519_signature)
            .map_err(|_| ChainError::InvalidSignature)?;

        let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(public_key.ml_dsa_65.as_slice())
            .map_err(|_| ChainError::InvalidSignature)?;
        let ml_dsa_key = MlDsaVerifyingKey::<MlDsa65>::decode(&encoded_key);
        let ml_dsa_signature = MlDsaSignature::<MlDsa65>::try_from(ml_dsa_bytes)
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
    pub nonce: u64,
    pub public_output: Vec<u8>,
    pub proof: Vec<u8>,
}

/// Consensus context cryptographically bound into a useful-work proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkContext {
    pub chain_id: Hash,
    pub genesis_hash: Hash,
    pub parent: Hash,
    pub job_id: Hash,
    pub miner: Address,
    pub nonce: u64,
}

impl WorkContext {
    pub fn associated_data(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(WORK_DOMAIN.len() + 168);
        bytes.extend_from_slice(WORK_DOMAIN);
        bytes.extend_from_slice(&self.chain_id.0);
        bytes.extend_from_slice(&self.genesis_hash.0);
        bytes.extend_from_slice(&self.parent.0);
        bytes.extend_from_slice(&self.job_id.0);
        bytes.extend_from_slice(&self.miner.0);
        bytes.extend_from_slice(&self.nonce.to_le_bytes());
        bytes
    }
}

/// Metadata extracted from a verified useful-work proof for consensus difficulty & fork weighting.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VerifiedWork {
    pub trace_rows: u64,
    pub commitment_digest: Hash,
}

/// Pluggable verification boundary used by consensus.
pub trait UsefulWorkVerifier {
    type Error: std::error::Error + Send + Sync + 'static;

    fn validate_job(&self, _job: &Job) -> Result<(), Self::Error> {
        Ok(())
    }

    fn verify(
        &self,
        job: &Job,
        claim: &WorkClaim,
        context: WorkContext,
    ) -> Result<VerifiedWork, Self::Error>;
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
    #[error("the proof memory layout is invalid: {0}")]
    MemoryLayout(#[from] nexus_core::nvm::ViewError),
    #[error("the Nexus proof is invalid: {0}")]
    Verification(#[from] nexus_core::stwo::VerificationError),
    #[error("job initialization requires {required_rows} RAM trace rows, exceeding the verifier cap of {max_rows}")]
    RamTraceBudgetExceeded {
        required_rows: usize,
        max_rows: usize,
    },
    #[error("the proof contains unexpected trailing bytes")]
    TrailingProofBytes,
    #[error("proof verification aborted unexpectedly")]
    VerificationPanic,
}

struct VerificationGate {
    active: Mutex<usize>,
    available: Condvar,
}

impl VerificationGate {
    const fn new() -> Self {
        Self {
            active: Mutex::new(0),
            available: Condvar::new(),
        }
    }

    fn acquire(&self) -> VerificationPermit<'_> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while *active >= MAX_CONCURRENT_VERIFICATIONS {
            active = self
                .available
                .wait(active)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        *active += 1;
        VerificationPermit(self)
    }
}

struct VerificationPermit<'a>(&'a VerificationGate);

impl Drop for VerificationPermit<'_> {
    fn drop(&mut self) {
        let mut active = self
            .0
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *active = active.saturating_sub(1);
        self.0.available.notify_one();
    }
}

static VERIFICATION_GATE: VerificationGate = VerificationGate::new();

fn validate_job_ram_budget(
    elf: &nexus_core::nvm::ElfFile,
    job: &Job,
) -> Result<(), NexusProofError> {
    const WORD_BYTES: usize = 4;
    let program_bytes = elf.instructions.len().checked_mul(WORD_BYTES).ok_or(
        NexusProofError::RamTraceBudgetExceeded {
            required_rows: usize::MAX,
            max_rows: 1usize << nexus_core::stwo::DEFAULT_MAX_VERIFIER_LOG_SIZE,
        },
    )?;
    let entry_offset = elf
        .entry
        .checked_sub(elf.base)
        .ok_or(NexusProofError::MemoryLayout(
            nexus_core::nvm::ViewError::InvalidMemoryLayout("ELF entry precedes base"),
        ))?;
    if !(entry_offset as usize).is_multiple_of(WORD_BYTES)
        || (entry_offset as usize) >= program_bytes
    {
        return Err(NexusProofError::MemoryLayout(
            nexus_core::nvm::ViewError::InvalidMemoryLayout(
                "ELF entry outside executable instructions",
            ),
        ));
    }
    let max_rows = 1usize << nexus_core::stwo::DEFAULT_MAX_VERIFIER_LOG_SIZE;
    if !elf.rom_image.is_empty() {
        let rom_len = u32::try_from(elf.rom_image.len_bytes()).map_err(|_| {
            NexusProofError::RamTraceBudgetExceeded {
                required_rows: usize::MAX,
                max_rows,
            }
        })?;
        let rom_end =
            elf.rom_image
                .base()
                .checked_add(rom_len)
                .ok_or(NexusProofError::MemoryLayout(
                    nexus_core::nvm::ViewError::Overflow,
                ))?;
        if elf.rom_image.base() < elf.base || rom_end < elf.rom_image.base() {
            return Err(NexusProofError::MemoryLayout(
                nexus_core::nvm::ViewError::InvalidMemoryLayout("invalid ROM image bounds"),
            ));
        }
    }
    if !elf.ram_image.is_empty() {
        let ram_len = u32::try_from(elf.ram_image.len_bytes()).map_err(|_| {
            NexusProofError::RamTraceBudgetExceeded {
                required_rows: usize::MAX,
                max_rows,
            }
        })?;
        let ram_end =
            elf.ram_image
                .base()
                .checked_add(ram_len)
                .ok_or(NexusProofError::MemoryLayout(
                    nexus_core::nvm::ViewError::Overflow,
                ))?;
        if elf.ram_image.base() < elf.base || ram_end < elf.ram_image.base() {
            return Err(NexusProofError::MemoryLayout(
                nexus_core::nvm::ViewError::InvalidMemoryLayout("invalid RAM image bounds"),
            ));
        }
    }
    if !elf.rom_image.is_empty() && !elf.ram_image.is_empty() {
        let rom_start = elf.rom_image.base();
        let rom_end = rom_start + elf.rom_image.len_bytes() as u32;
        let ram_start = elf.ram_image.base();
        let ram_end = ram_start + elf.ram_image.len_bytes() as u32;
        if rom_start < ram_end && ram_start < rom_end {
            return Err(NexusProofError::MemoryLayout(
                nexus_core::nvm::ViewError::InvalidMemoryLayout("ROM and RAM images overlap"),
            ));
        }
    }
    if u32::try_from(job.public_input.len()).is_err() {
        return Err(NexusProofError::RamTraceBudgetExceeded {
            required_rows: usize::MAX,
            max_rows,
        });
    }
    let padded_input_len = job.public_input.len().checked_next_multiple_of(WORD_BYTES);
    // Count the mandatory initial RAM entries: two pointer words, input length word, exit code word,
    // static ROM/RAM images, and padded public input.
    let required_rows = WORD_BYTES
        .checked_mul(4)
        .and_then(|rows| rows.checked_add(elf.rom_image.len_bytes()))
        .and_then(|rows| rows.checked_add(elf.ram_image.len_bytes()))
        .and_then(|rows| padded_input_len.and_then(|input| rows.checked_add(input)));
    match required_rows {
        Some(rows) if rows <= max_rows => Ok(()),
        other => Err(NexusProofError::RamTraceBudgetExceeded {
            required_rows: other.unwrap_or(usize::MAX),
            max_rows,
        }),
    }
}

impl UsefulWorkVerifier for NexusProofVerifier {
    type Error = NexusProofError;

    fn validate_job(&self, job: &Job) -> Result<(), Self::Error> {
        match catch_unwind(AssertUnwindSafe(|| -> Result<(), NexusProofError> {
            let elf = nexus_core::nvm::ElfFile::from_bytes_bounded(
                &job.program,
                MAX_ELF_DECODED_BYTES,
                MAX_ELF_INSTRUCTIONS,
            )?;
            validate_job_ram_budget(&elf, job)?;
            Ok(())
        })) {
            Ok(result) => result,
            Err(_) => Err(NexusProofError::VerificationPanic),
        }
    }

    fn verify(
        &self,
        job: &Job,
        claim: &WorkClaim,
        context: WorkContext,
    ) -> Result<VerifiedWork, Self::Error> {
        let _permit = VERIFICATION_GATE.acquire();
        match catch_unwind(AssertUnwindSafe(
            || -> Result<VerifiedWork, NexusProofError> {
                let (proof, trailing): (NexusWorkProof, &[u8]) =
                    postcard::take_from_bytes(&claim.proof)?;
                if !trailing.is_empty() {
                    return Err(NexusProofError::TrailingProofBytes);
                }
                let log_size = *proof.proof.log_size.first().ok_or_else(|| {
                    NexusProofError::Verification(
                        nexus_core::stwo::VerificationError::InvalidStructure(
                            "missing main log size".to_owned(),
                        ),
                    )
                })?;
                let active_steps = u64::from(proof.proof.active_steps);
                let mut hasher = Sha256::new();
                hasher.update(WORK_COMMITMENT_DOMAIN);
                hasher.update(log_size.to_le_bytes());
                hasher.update(proof.proof.active_steps.to_le_bytes());
                for tree in &proof.proof.stark_proof.commitments.0 {
                    hasher.update(tree.as_ref());
                }
                let commitment_digest = Hash(hasher.finalize().into());

                let elf = nexus_core::nvm::ElfFile::from_bytes_bounded(
                    &job.program,
                    MAX_ELF_DECODED_BYTES,
                    MAX_ELF_INSTRUCTIONS,
                )?;
                let view = nexus_core::nvm::try_view_from_expected(
                    &proof.memory_layout,
                    &job.public_input,
                    job.exit_code,
                    &claim.public_output,
                    &elf,
                    &context.associated_data(),
                )?;
                nexus_core::stwo::verify_bounded(
                    proof.proof,
                    &view,
                    nexus_core::stwo::DEFAULT_MAX_VERIFIER_LOG_SIZE,
                )?;
                Ok(VerifiedWork {
                    trace_rows: active_steps,
                    commitment_digest,
                })
            },
        )) {
            Ok(result) => result,
            Err(_) => Err(NexusProofError::VerificationPanic),
        }
    }
}

/// Computes the deterministic consensus seal digest for an already-constructed Nexus proof.
pub fn proof_commitment_digest(proof: &nexus_core::stwo::Proof) -> Option<Hash> {
    let log_size = *proof.log_size.first()?;
    let mut hasher = Sha256::new();
    hasher.update(WORK_COMMITMENT_DOMAIN);
    hasher.update(log_size.to_le_bytes());
    hasher.update(proof.active_steps.to_le_bytes());
    for tree in &proof.stark_proof.commitments.0 {
        hasher.update(tree.as_ref());
    }
    Some(Hash(hasher.finalize().into()))
}

/// Computes the inclusive seal threshold (`seal <= work_target(difficulty)`) for a proof commitment.
pub fn work_target(difficulty: u64) -> u64 {
    u64::MAX / difficulty.max(1)
}

/// Extracts the 64-bit seal score from a verified work commitment digest.
pub fn commitment_seal(commitment_digest: Hash) -> u64 {
    u64::from_le_bytes(
        commitment_digest.0[..8]
            .try_into()
            .expect("8-byte prefix of 32-byte digest"),
    )
}

/// A proof-of-useful-work block.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Block {
    pub height: Height,
    pub parent: Hash,
    pub timestamp: u64,
    pub difficulty: u64,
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
        difficulty: u64,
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
            difficulty,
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct PendingJob {
    owner: Address,
    job: Job,
    program_hash: Hash,
    bounty: Amount,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct SnapshotPayload {
    version: u8,
    chain_id: Hash,
    genesis_hash: Hash,
    height: Height,
    committed_finalized_height: Height,
    tip_hash: Hash,
    balances: BTreeMap<Address, Amount>,
    nonces: BTreeMap<Address, Nonce>,
    registered_keys: BTreeMap<Address, (HybridPublicKey, Height)>,
    pending_jobs: BTreeMap<Hash, PendingJob>,
    completed_jobs: BTreeSet<Hash>,
    confirmed_transactions: BTreeMap<Hash, Height>,
    total_supply: Amount,
    cumulative_work: u128,
    block_works: Vec<u128>,
}

/// Authenticated checkpoint of canonical chain state at a finalized height.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChainSnapshot {
    version: u8,
    chain_id: Hash,
    genesis_hash: Hash,
    height: Height,
    committed_finalized_height: Height,
    tip_hash: Hash,
    balances: BTreeMap<Address, Amount>,
    nonces: BTreeMap<Address, Nonce>,
    registered_keys: BTreeMap<Address, (HybridPublicKey, Height)>,
    pending_jobs: BTreeMap<Hash, PendingJob>,
    completed_jobs: BTreeSet<Hash>,
    confirmed_transactions: BTreeMap<Hash, Height>,
    total_supply: Amount,
    cumulative_work: u128,
    block_works: Vec<u128>,
    digest: Hash,
}

impl ChainSnapshot {
    pub fn height(&self) -> Height {
        self.height
    }

    pub fn committed_finalized_height(&self) -> Height {
        self.committed_finalized_height
    }

    pub fn tip_hash(&self) -> Hash {
        self.tip_hash
    }

    fn expected_digest(&self) -> Result<Hash, ChainError> {
        let payload = SnapshotPayload {
            version: self.version,
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            height: self.height,
            committed_finalized_height: self.committed_finalized_height,
            tip_hash: self.tip_hash,
            balances: self.balances.clone(),
            nonces: self.nonces.clone(),
            registered_keys: self.registered_keys.clone(),
            pending_jobs: self.pending_jobs.clone(),
            completed_jobs: self.completed_jobs.clone(),
            confirmed_transactions: self.confirmed_transactions.clone(),
            total_supply: self.total_supply,
            cumulative_work: self.cumulative_work,
            block_works: self.block_works.clone(),
        };
        let mut bytes = Vec::with_capacity(SNAPSHOT_DOMAIN.len());
        bytes.extend_from_slice(SNAPSHOT_DOMAIN);
        bytes.extend(postcard::to_stdvec(&payload)?);
        Ok(hash_bytes(&bytes))
    }

    pub fn verify_integrity(&self) -> Result<(), ChainError> {
        if self.version != SNAPSHOT_VERSION {
            return Err(ChainError::InvalidSnapshot("unsupported snapshot version"));
        }
        if self.digest != self.expected_digest()? {
            return Err(ChainError::InvalidSnapshot("snapshot digest mismatch"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingJobInfo {
    pub id: Hash,
    pub owner: Address,
    pub job: Job,
    pub bounty: Amount,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingJobMetadata {
    pub id: Hash,
    pub owner: Address,
    pub bounty: Amount,
    pub program_hash: Hash,
    pub program_bytes: usize,
    pub public_input_bytes: usize,
    pub exit_code: u32,
}

#[derive(Clone, Debug)]
struct State {
    balances: Arc<BTreeMap<Address, Amount>>,
    nonces: Arc<BTreeMap<Address, Nonce>>,
    registered_keys: Arc<BTreeMap<Address, (HybridPublicKey, Height)>>,
    pending_jobs: Arc<BTreeMap<Hash, Arc<PendingJob>>>,
    completed_jobs: Arc<BTreeSet<Hash>>,
    confirmed_transactions: Arc<BTreeMap<Hash, Height>>,
    total_supply: Amount,
    cumulative_work: u128,
    committed_finalized_height: Height,
}

/// An in-memory canonical chain with deterministic state transitions.
#[derive(Clone)]
pub struct Chain<V> {
    genesis: Genesis,
    verifier: V,
    blocks: Vec<Arc<Block>>,
    block_works: Vec<u128>,
    state: State,
    genesis_hash: Hash,
    tip_hash: Hash,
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
        if genesis.config.max_reorg_depth == 0 {
            return Err(ChainError::InvalidGenesis(
                "max reorg depth must be positive",
            ));
        }
        if genesis.config.minimum_trace_rows == 0 {
            return Err(ChainError::InvalidGenesis(
                "minimum trace rows must be positive",
            ));
        }
        if genesis.config.minimum_work_difficulty == 0 {
            return Err(ChainError::InvalidGenesis(
                "minimum work difficulty must be positive",
            ));
        }
        if genesis.config.target_block_seconds == 0 {
            return Err(ChainError::InvalidGenesis(
                "target block seconds must be positive",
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
            balances: Arc::new(genesis.allocations.clone()),
            nonces: Arc::new(BTreeMap::new()),
            registered_keys: Arc::new(BTreeMap::new()),
            pending_jobs: Arc::new(BTreeMap::new()),
            completed_jobs: Arc::new(BTreeSet::new()),
            confirmed_transactions: Arc::new(BTreeMap::new()),
            total_supply,
            cumulative_work: 0,
            committed_finalized_height: 0,
        };
        Ok(Self {
            genesis,
            verifier,
            blocks: Vec::new(),
            block_works: Vec::new(),
            state,
            genesis_hash,
            tip_hash: genesis_hash,
        })
    }

    pub fn height(&self) -> Height {
        self.blocks.len() as Height
    }

    pub fn finalized_height(&self) -> Height {
        self.state.committed_finalized_height
    }

    pub fn tip(&self) -> Hash {
        self.tip_hash
    }

    pub fn balance(&self, address: Address) -> Amount {
        self.state.balances.get(&address).copied().unwrap_or(0)
    }

    pub fn next_nonce(&self, address: Address) -> Nonce {
        self.state.nonces.get(&address).copied().unwrap_or(0)
    }

    pub fn registered_key(&self, address: Address) -> Option<&HybridPublicKey> {
        self.state.registered_keys.get(&address).map(|(key, _)| key)
    }

    pub fn is_key_finalized(&self, address: Address) -> bool {
        let finalized_height = self.finalized_height();
        self.state
            .registered_keys
            .get(&address)
            .is_some_and(|(_, reg_height)| *reg_height <= finalized_height)
    }

    pub fn confirmed_transaction_height(&self, id: Hash) -> Option<Height> {
        self.state.confirmed_transactions.get(&id).copied()
    }

    pub fn total_supply(&self) -> Amount {
        self.state.total_supply
    }

    pub fn cumulative_work(&self) -> u128 {
        self.state.cumulative_work
    }

    pub fn next_work_difficulty(&self) -> u64 {
        let min_diff = self.genesis.config.minimum_work_difficulty.max(1);
        if self.blocks.len() < 2 {
            return min_diff;
        }
        let start_idx = self
            .blocks
            .len()
            .saturating_sub(DIFFICULTY_RETARGET_WINDOW + 1);
        let first = &self.blocks[start_idx];
        let last = &self.blocks[self.blocks.len() - 1];
        let intervals = (self.blocks.len() - 1 - start_idx) as u64;
        let actual_seconds = last.timestamp.saturating_sub(first.timestamp).max(1);
        let target_seconds = intervals
            .saturating_mul(self.genesis.config.target_block_seconds)
            .max(1);
        let min_actual = (target_seconds / 4).max(1);
        let max_actual = target_seconds.saturating_mul(4);
        let clamped_actual = actual_seconds.clamp(min_actual, max_actual);
        let prev_difficulty = last.difficulty.max(min_diff);
        let scaled = (prev_difficulty as u128).saturating_mul(target_seconds as u128)
            / (clamped_actual as u128);
        u64::try_from(scaled).unwrap_or(u64::MAX).max(min_diff)
    }

    pub fn work_target(&self) -> u64 {
        work_target(self.next_work_difficulty())
    }

    pub fn minimum_trace_rows(&self) -> u64 {
        self.genesis.config.minimum_trace_rows
    }

    pub fn chain_id(&self) -> Hash {
        self.genesis.config.chain_id
    }

    pub fn genesis_hash(&self) -> Hash {
        self.genesis_hash
    }

    pub fn max_reorg_depth(&self) -> Height {
        self.genesis.config.max_reorg_depth
    }

    pub fn work_context(&self, job_id: Hash, miner: Address, nonce: u64) -> WorkContext {
        WorkContext {
            chain_id: self.genesis.config.chain_id,
            genesis_hash: self.genesis_hash,
            parent: self.tip_hash,
            job_id,
            miner,
            nonce,
        }
    }

    pub fn verifier(&self) -> &V {
        &self.verifier
    }

    pub fn pending_job(&self, id: Hash) -> Option<&Job> {
        self.state.pending_jobs.get(&id).map(|pending| &pending.job)
    }

    pub fn pending_job_info(&self, id: Hash) -> Option<PendingJobInfo> {
        self.state
            .pending_jobs
            .get(&id)
            .map(|pending| PendingJobInfo {
                id,
                owner: pending.owner,
                job: pending.job.clone(),
                bounty: pending.bounty,
            })
    }

    pub fn pending_job_summaries(&self) -> Vec<PendingJobMetadata> {
        self.pending_job_summaries_paginated(0, usize::MAX)
    }

    pub fn pending_job_summaries_paginated(
        &self,
        offset: usize,
        limit: usize,
    ) -> Vec<PendingJobMetadata> {
        self.state
            .pending_jobs
            .iter()
            .skip(offset)
            .take(limit)
            .map(|(id, pending)| PendingJobMetadata {
                id: *id,
                owner: pending.owner,
                bounty: pending.bounty,
                program_hash: pending.program_hash,
                program_bytes: pending.job.program.len(),
                public_input_bytes: pending.job.public_input.len(),
                exit_code: pending.job.exit_code,
            })
            .collect()
    }

    pub fn pending_job_count(&self) -> usize {
        self.state.pending_jobs.len()
    }

    pub fn contains_pending_job(&self, id: Hash) -> bool {
        self.state.pending_jobs.contains_key(&id)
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

    pub fn blocks(&self) -> &[Arc<Block>] {
        &self.blocks
    }

    pub fn last_block(&self) -> Option<&Arc<Block>> {
        self.blocks.last()
    }

    pub fn block_at(&self, height: Height) -> Option<&Arc<Block>> {
        height
            .checked_sub(1)
            .and_then(|idx| self.blocks.get(idx as usize))
    }

    pub fn prefix_clone(&self, common_height: Height) -> Result<Self, ChainError>
    where
        V: Clone,
    {
        let common_len = usize::try_from(common_height).map_err(|_| ChainError::InvalidHeight {
            expected: self.height(),
            actual: common_height,
        })?;
        if common_len > self.blocks.len() {
            return Err(ChainError::InvalidHeight {
                expected: self.height(),
                actual: common_height,
            });
        }
        if common_len == self.blocks.len() {
            return Ok(self.clone());
        }
        let mut prefix = Self::new(self.genesis.clone(), self.verifier.clone())?;
        for (block, &known_work) in self.blocks[..common_len]
            .iter()
            .zip(&self.block_works[..common_len])
        {
            prefix.apply_trusted_block(Arc::clone(block), known_work)?;
        }
        // Finality is monotonic across shorter-but-heavier branch replacements.
        prefix.state.committed_finalized_height = prefix
            .state
            .committed_finalized_height
            .max(self.state.committed_finalized_height);
        Ok(prefix)
    }

    pub fn export_snapshot(&self) -> Result<ChainSnapshot, ChainError> {
        let pending_jobs = self
            .state
            .pending_jobs
            .iter()
            .map(|(id, job)| (*id, (**job).clone()))
            .collect();
        let mut snapshot = ChainSnapshot {
            version: SNAPSHOT_VERSION,
            chain_id: self.genesis.config.chain_id,
            genesis_hash: self.genesis_hash,
            height: self.height(),
            committed_finalized_height: self.state.committed_finalized_height,
            tip_hash: self.tip_hash,
            balances: (*self.state.balances).clone(),
            nonces: (*self.state.nonces).clone(),
            registered_keys: (*self.state.registered_keys).clone(),
            pending_jobs,
            completed_jobs: (*self.state.completed_jobs).clone(),
            confirmed_transactions: (*self.state.confirmed_transactions).clone(),
            total_supply: self.state.total_supply,
            cumulative_work: self.state.cumulative_work,
            block_works: self.block_works.clone(),
            digest: Hash::default(),
        };
        snapshot.digest = snapshot.expected_digest()?;
        Ok(snapshot)
    }

    pub fn from_snapshot_and_blocks(
        genesis: Genesis,
        verifier: V,
        snapshot: ChainSnapshot,
        prefix_blocks: Vec<Block>,
    ) -> Result<Self, ChainError> {
        snapshot.verify_integrity()?;
        let mut chain = Self::new(genesis, verifier)?;
        if snapshot.chain_id != chain.chain_id() || snapshot.genesis_hash != chain.genesis_hash() {
            return Err(ChainError::InvalidSnapshot(
                "snapshot belongs to a different chain or genesis",
            ));
        }
        if snapshot.total_supply > chain.genesis.config.max_supply {
            return Err(ChainError::SupplyCapExceeded);
        }
        if prefix_blocks.len() as Height != snapshot.height
            || snapshot.block_works.len() as Height != snapshot.height
        {
            return Err(ChainError::InvalidSnapshot(
                "block count does not match snapshot height",
            ));
        }
        if snapshot.committed_finalized_height > snapshot.height {
            return Err(ChainError::InvalidSnapshot(
                "snapshot finalized height exceeds snapshot height",
            ));
        }
        let sum_works: u128 = snapshot
            .block_works
            .iter()
            .copied()
            .try_fold(0_u128, u128::checked_add)
            .ok_or(ChainError::AmountOverflow)?;
        if sum_works != snapshot.cumulative_work {
            return Err(ChainError::InvalidSnapshot(
                "snapshot cumulative work does not match block works",
            ));
        }
        let mut expected_parent = chain.genesis_hash;
        for (index, block) in prefix_blocks.iter().enumerate() {
            let expected_height = index as Height + 1;
            if block.height != expected_height {
                return Err(ChainError::InvalidHeight {
                    expected: expected_height,
                    actual: block.height,
                });
            }
            if block.parent != expected_parent {
                return Err(ChainError::InvalidParent);
            }
            if block.difficulty < chain.genesis.config.minimum_work_difficulty {
                return Err(ChainError::InvalidDifficulty {
                    expected: chain.genesis.config.minimum_work_difficulty,
                    actual: block.difficulty,
                });
            }
            if block.transactions_root != hash_serialized(&block.transactions)?
                || block.work_root != hash_serialized(&block.work)?
            {
                return Err(ChainError::InvalidCommitment);
            }
            if block.timestamp == u64::MAX {
                return Err(ChainError::InvalidTimestamp);
            }
            if let Some(prev) = index
                .checked_sub(1)
                .and_then(|prev_idx| prefix_blocks.get(prev_idx))
            {
                if block.timestamp <= prev.timestamp {
                    return Err(ChainError::InvalidTimestamp);
                }
            }
            expected_parent = block.hash()?;
        }
        if expected_parent != snapshot.tip_hash {
            return Err(ChainError::InvalidSnapshot(
                "snapshot tip hash does not match block history",
            ));
        }
        let pending_jobs = snapshot
            .pending_jobs
            .into_iter()
            .map(|(id, job)| (id, Arc::new(job)))
            .collect();
        chain.blocks = prefix_blocks.into_iter().map(Arc::new).collect();
        chain.block_works = snapshot.block_works;
        chain.tip_hash = snapshot.tip_hash;
        chain.state = State {
            balances: Arc::new(snapshot.balances),
            nonces: Arc::new(snapshot.nonces),
            registered_keys: Arc::new(snapshot.registered_keys),
            pending_jobs: Arc::new(pending_jobs),
            completed_jobs: Arc::new(snapshot.completed_jobs),
            confirmed_transactions: Arc::new(snapshot.confirmed_transactions),
            total_supply: snapshot.total_supply,
            cumulative_work: snapshot.cumulative_work,
            committed_finalized_height: snapshot.committed_finalized_height.max(
                snapshot
                    .height
                    .saturating_sub(chain.genesis.config.max_reorg_depth),
            ),
        };
        Ok(chain)
    }

    pub fn validate_transaction(&self, transaction: &Transaction) -> Result<(), ChainError> {
        let sender = transaction.sender();
        self.validate_transaction_with_state(
            transaction,
            self.next_nonce(sender),
            self.balance(sender),
        )
    }

    pub fn validate_transaction_with_state(
        &self,
        transaction: &Transaction,
        expected_nonce: Nonce,
        available: Amount,
    ) -> Result<(), ChainError> {
        self.validate_transaction_signature_and_economics(transaction, expected_nonce, available)?;
        self.validate_job_if_publish(transaction)
    }

    pub fn validate_transaction_signature_and_economics(
        &self,
        transaction: &Transaction,
        expected_nonce: Nonce,
        available: Amount,
    ) -> Result<(), ChainError> {
        let finalized_key = match transaction.auth() {
            TransactionAuth::Full(_) => None,
            TransactionAuth::Registered { .. } => {
                let finalized_height = self.finalized_height();
                let (key, reg_height) = self
                    .state
                    .registered_keys
                    .get(&transaction.sender())
                    .ok_or(ChainError::KeyNotFinalized)?;
                if *reg_height > finalized_height {
                    return Err(ChainError::KeyNotFinalized);
                }
                Some(key)
            }
        };
        transaction.verify_signature_with_key(finalized_key)?;
        let (transaction_chain, transaction_genesis) = match transaction {
            Transaction::Transfer { payload, .. } => (payload.chain_id, payload.genesis_hash),
            Transaction::PublishJob { payload, .. } => (payload.chain_id, payload.genesis_hash),
        };
        if transaction_chain != self.genesis.config.chain_id {
            return Err(ChainError::InvalidChainId);
        }
        if transaction_genesis != self.genesis_hash {
            return Err(ChainError::InvalidGenesisHash);
        }
        self.validate_transaction_state_only(transaction, expected_nonce, available)
    }

    pub fn validate_transaction_state_only(
        &self,
        transaction: &Transaction,
        expected_nonce: Nonce,
        available: Amount,
    ) -> Result<(), ChainError> {
        if transaction.nonce() != expected_nonce {
            return Err(ChainError::InvalidNonce {
                expected: expected_nonce,
                actual: transaction.nonce(),
            });
        }
        expected_nonce
            .checked_add(1)
            .ok_or(ChainError::AmountOverflow)?;
        let required = match transaction {
            Transaction::Transfer { payload, .. } => {
                if payload.amount == 0 && payload.fee == 0 {
                    return Err(ChainError::ZeroValueTransfer);
                }
                payload
                    .amount
                    .checked_add(payload.fee)
                    .ok_or(ChainError::AmountOverflow)?
            }
            Transaction::PublishJob { payload, .. } => {
                if payload.job.program.is_empty() {
                    return Err(ChainError::EmptyProgram);
                }
                if payload.bounty < self.genesis.config.minimum_job_bounty {
                    return Err(ChainError::BountyTooSmall {
                        minimum: self.genesis.config.minimum_job_bounty,
                        actual: payload.bounty,
                    });
                }
                payload
                    .bounty
                    .checked_add(payload.fee)
                    .ok_or(ChainError::AmountOverflow)?
            }
        };
        if available < required {
            return Err(ChainError::InsufficientBalance {
                available,
                required,
            });
        }
        Ok(())
    }

    pub fn validate_job_if_publish(&self, transaction: &Transaction) -> Result<(), ChainError> {
        if let Transaction::PublishJob { payload, .. } = transaction {
            self.verifier
                .validate_job(&payload.job)
                .map_err(|error| ChainError::InvalidJobProgram(error.to_string()))?;
        }
        Ok(())
    }

    /// Advances a chain by previously verified canonical blocks without repeating proof verification.
    pub fn advance_trusted_blocks(
        &mut self,
        blocks: &[Arc<Block>],
        works: &[u128],
    ) -> Result<(), ChainError> {
        if blocks.len() != works.len() {
            return Err(ChainError::InvalidSnapshot(
                "trusted block work metadata mismatch",
            ));
        }
        for (block, &work) in blocks.iter().zip(works) {
            self.apply_trusted_block(Arc::clone(block), work)?;
        }
        Ok(())
    }

    pub fn block_works(&self) -> &[u128] {
        &self.block_works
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
            self.next_work_difficulty(),
            miner,
            transactions,
            work,
        )?;
        self.add_block(block)
    }

    pub fn add_block(&mut self, block: Block) -> Result<Hash, ChainError> {
        self.add_block_at(block, current_unix_seconds()?)
    }

    pub fn add_block_at(&mut self, block: Block, now: u64) -> Result<Hash, ChainError> {
        self.apply_block_internal(Arc::new(block), true, Some(now), None)
    }

    /// Replays a previously persisted historical block without applying wall-clock future bounds.
    pub fn replay_block(&mut self, block: Block) -> Result<Hash, ChainError> {
        self.apply_block_internal(Arc::new(block), true, None, None)
    }

    /// Replays an already-verified canonical block prefix without repeating proof verification.
    fn apply_trusted_block(
        &mut self,
        block: Arc<Block>,
        known_work: u128,
    ) -> Result<Hash, ChainError> {
        self.apply_block_internal(block, false, None, Some(known_work))
    }

    fn apply_block_internal(
        &mut self,
        block: Arc<Block>,
        verify_proofs: bool,
        now: Option<u64>,
        trusted_work: Option<u128>,
    ) -> Result<Hash, ChainError> {
        self.validate_header(&block, now)?;
        if block.work.len() != 1 {
            return Err(ChainError::InvalidWorkCount(block.work.len()));
        }
        let finalized_height = self.finalized_height();
        let mut next = self.state.clone();
        let mut fees = 0_u64;
        if !block.transactions.is_empty() {
            let confirmed = Arc::make_mut(&mut next.confirmed_transactions);
            for transaction in &block.transactions {
                let tx_id = transaction.id()?;
                confirmed.insert(tx_id, block.height);
            }
        }
        for transaction in &block.transactions {
            fees = fees
                .checked_add(transaction.fee())
                .ok_or(ChainError::AmountOverflow)?;
            apply_transaction(
                &self.genesis.config,
                self.genesis_hash,
                &self.verifier,
                &mut next,
                transaction,
                block.height,
                finalized_height,
                verify_proofs,
            )?;
        }

        let fallback_id = protocol_fallback_job_id();
        let mut claimed_in_block = BTreeSet::new();
        let mut bounties = 0_u64;
        let mut block_work: u128 = 0;
        for claim in &block.work {
            if !claimed_in_block.insert(claim.job_id) {
                return Err(ChainError::JobUnavailable(claim.job_id));
            }
            let (job, bounty, is_fallback) = if claim.job_id == fallback_id {
                (protocol_fallback_job(), 0_u64, true)
            } else {
                if next.completed_jobs.contains(&claim.job_id) {
                    return Err(ChainError::JobUnavailable(claim.job_id));
                }
                let pending = Arc::make_mut(&mut next.pending_jobs)
                    .remove(&claim.job_id)
                    .ok_or(ChainError::JobUnavailable(claim.job_id))?;
                (pending.job.clone(), pending.bounty, false)
            };
            if verify_proofs {
                let context = WorkContext {
                    chain_id: self.genesis.config.chain_id,
                    genesis_hash: self.genesis_hash,
                    parent: block.parent,
                    job_id: claim.job_id,
                    miner: block.miner,
                    nonce: claim.nonce,
                };
                let verified = self
                    .verifier
                    .verify(&job, claim, context)
                    .map_err(|error| ChainError::InvalidUsefulWork(error.to_string()))?;
                if verified.trace_rows < self.genesis.config.minimum_trace_rows {
                    return Err(ChainError::InsufficientTraceRows {
                        minimum: self.genesis.config.minimum_trace_rows,
                        actual: verified.trace_rows,
                    });
                }
                let seal = commitment_seal(verified.commitment_digest);
                let target = work_target(block.difficulty);
                if seal > target {
                    return Err(ChainError::InsufficientProofWork { seal, target });
                }
                let claim_work =
                    (block.difficulty as u128).saturating_mul(verified.trace_rows as u128);
                block_work = block_work.saturating_add(claim_work);
            } else if let Some(known_work) = trusted_work {
                block_work = known_work;
            }
            if !is_fallback {
                Arc::make_mut(&mut next.completed_jobs).insert(claim.job_id);
            }
            bounties = bounties
                .checked_add(bounty)
                .ok_or(ChainError::AmountOverflow)?;
        }

        next.cumulative_work = next.cumulative_work.saturating_add(block_work);
        next.committed_finalized_height = next.committed_finalized_height.max(
            block
                .height
                .saturating_sub(self.genesis.config.max_reorg_depth),
        );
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
        self.tip_hash = hash;
        self.blocks.push(block);
        self.block_works.push(block_work);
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
        let common_height = self
            .blocks
            .iter()
            .zip(blocks.iter())
            .take_while(|(current, proposed)| current.as_ref() == *proposed)
            .count();
        let suffix = blocks.into_iter().skip(common_height).collect();
        self.validate_candidate_suffix(common_height as Height, suffix, max_reorg_depth)
    }

    pub fn validate_candidate_suffix(
        &self,
        common_height: Height,
        suffix: Vec<Block>,
        max_reorg_depth: Height,
    ) -> Result<Option<Self>, ChainError>
    where
        V: Clone,
    {
        let now = current_unix_seconds()?;
        let common_len = usize::try_from(common_height).map_err(|_| ChainError::InvalidHeight {
            expected: self.height(),
            actual: common_height,
        })?;
        if common_len > self.blocks.len() {
            return Err(ChainError::InvalidHeight {
                expected: self.height(),
                actual: common_height,
            });
        }
        let reorg_depth = self.height() - common_height;
        if reorg_depth > max_reorg_depth || common_height < self.finalized_height() {
            return Err(ChainError::ReorgTooDeep {
                maximum: max_reorg_depth.min(self.height().saturating_sub(self.finalized_height())),
                actual: reorg_depth,
            });
        }
        if suffix.is_empty() {
            return Ok(None);
        }
        let mut candidate = self.prefix_clone(common_height)?;
        for block in suffix {
            candidate.add_block_at(block, now)?;
        }
        if candidate.cumulative_work() <= self.cumulative_work() {
            return Ok(None);
        }
        Ok(Some(candidate))
    }

    fn validate_header(&self, block: &Block, now: Option<u64>) -> Result<(), ChainError> {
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
        let expected_difficulty = self.next_work_difficulty();
        if block.difficulty != expected_difficulty {
            return Err(ChainError::InvalidDifficulty {
                expected: expected_difficulty,
                actual: block.difficulty,
            });
        }
        if block.transactions_root != hash_serialized(&block.transactions)?
            || block.work_root != hash_serialized(&block.work)?
        {
            return Err(ChainError::InvalidCommitment);
        }
        if block.timestamp == u64::MAX {
            return Err(ChainError::InvalidTimestamp);
        }
        if let Some(now) = now {
            if block.timestamp > now.saturating_add(MAX_FUTURE_BLOCK_SECONDS) {
                return Err(ChainError::InvalidTimestamp);
            }
        }
        if let Some(parent) = self.blocks.last() {
            if block.timestamp <= parent.timestamp {
                return Err(ChainError::InvalidTimestamp);
            }
        }
        Ok(())
    }
}

fn current_unix_seconds() -> Result<u64, ChainError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| ChainError::InvalidTimestamp)
}

#[allow(clippy::too_many_arguments)]
fn apply_transaction<V: UsefulWorkVerifier>(
    config: &ChainConfig,
    genesis_hash: Hash,
    verifier: &V,
    state: &mut State,
    transaction: &Transaction,
    block_height: Height,
    finalized_height: Height,
    verify_jobs: bool,
) -> Result<(), ChainError> {
    let sender = transaction.sender();
    if verify_jobs {
        let finalized_key = match transaction.auth() {
            TransactionAuth::Full(_) => None,
            TransactionAuth::Registered { .. } => {
                let (key, reg_height) = state
                    .registered_keys
                    .get(&sender)
                    .ok_or(ChainError::KeyNotFinalized)?;
                if *reg_height > finalized_height {
                    return Err(ChainError::KeyNotFinalized);
                }
                Some(key)
            }
        };
        transaction.verify_signature_with_key(finalized_key)?;
    }
    let (transaction_chain, transaction_genesis) = match transaction {
        Transaction::Transfer { payload, .. } => (payload.chain_id, payload.genesis_hash),
        Transaction::PublishJob { payload, .. } => (payload.chain_id, payload.genesis_hash),
    };
    if transaction_chain != config.chain_id {
        return Err(ChainError::InvalidChainId);
    }
    if transaction_genesis != genesis_hash {
        return Err(ChainError::InvalidGenesisHash);
    }
    let expected_nonce = state.nonces.get(&sender).copied().unwrap_or(0);
    if transaction.nonce() != expected_nonce {
        return Err(ChainError::InvalidNonce {
            expected: expected_nonce,
            actual: transaction.nonce(),
        });
    }

    match transaction {
        Transaction::Transfer { payload, .. } => {
            if payload.amount == 0 && payload.fee == 0 {
                return Err(ChainError::ZeroValueTransfer);
            }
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
            if verify_jobs {
                verifier
                    .validate_job(&payload.job)
                    .map_err(|error| ChainError::InvalidJobProgram(error.to_string()))?;
            }
            let job_id = transaction.id()?;
            if job_id == protocol_fallback_job_id() {
                return Err(ChainError::JobUnavailable(job_id));
            }
            let program_hash = payload.job.program_hash();
            Arc::make_mut(&mut state.pending_jobs).insert(
                job_id,
                Arc::new(PendingJob {
                    owner: payload.sender,
                    job: payload.job.clone(),
                    program_hash,
                    bounty: payload.bounty,
                }),
            );
        }
    }
    if let TransactionAuth::Full(signature) = transaction.auth() {
        if !state.registered_keys.contains_key(&sender) {
            Arc::make_mut(&mut state.registered_keys)
                .insert(sender, (signature.public_key.clone(), block_height));
        }
    }
    Arc::make_mut(&mut state.nonces).insert(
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
    Arc::make_mut(&mut state.balances).insert(address, balance - amount);
    Ok(())
}

fn credit(state: &mut State, address: Address, amount: Amount) -> Result<(), ChainError> {
    let balance = state.balances.get(&address).copied().unwrap_or(0);
    Arc::make_mut(&mut state.balances).insert(
        address,
        balance
            .checked_add(amount)
            .ok_or(ChainError::AmountOverflow)?,
    );
    Ok(())
}

fn signing_bytes<T: Serialize>(kind: &[u8], value: &T) -> Result<Vec<u8>, ChainError> {
    let mut bytes = Vec::with_capacity(TRANSACTION_DOMAIN.len() + kind.len());
    bytes.extend_from_slice(TRANSACTION_DOMAIN);
    bytes.extend_from_slice(kind);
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
    #[error("registered sender public key is not yet finalized")]
    KeyNotFinalized,
    #[error("transaction is signed for a different chain")]
    InvalidChainId,
    #[error("transaction is signed for a different genesis")]
    InvalidGenesisHash,
    #[error("invalid nonce: expected {expected}, received {actual}")]
    InvalidNonce { expected: Nonce, actual: Nonce },
    #[error("zero-amount transfer with zero fee is rejected")]
    ZeroValueTransfer,
    #[error("insufficient balance: {available} available, {required} required")]
    InsufficientBalance { available: Amount, required: Amount },
    #[error("job bounty {actual} is below the minimum {minimum}")]
    BountyTooSmall { minimum: Amount, actual: Amount },
    #[error("a useful-work job must contain a program")]
    EmptyProgram,
    #[error("useful-work job program is invalid: {0}")]
    InvalidJobProgram(String),
    #[error("invalid block height: expected {expected}, received {actual}")]
    InvalidHeight { expected: Height, actual: Height },
    #[error("invalid block work difficulty: expected {expected}, received {actual}")]
    InvalidDifficulty { expected: u64, actual: u64 },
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
    #[error("useful-work trace rows {actual} are below the minimum {minimum}")]
    InsufficientTraceRows { minimum: u64, actual: u64 },
    #[error("useful-work commitment seal {seal} exceeds target {target}")]
    InsufficientProofWork { seal: u64, target: u64 },
    #[error("chain snapshot is invalid: {0}")]
    InvalidSnapshot(&'static str),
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
        ) -> Result<VerifiedWork, Self::Error> {
            let mut expected = context.associated_data();
            expected.extend_from_slice(&job.program_hash().0);
            expected.extend_from_slice(&claim.public_output);
            if claim.proof.len() >= 32 && claim.proof[..32] == hash_bytes(&expected).0 {
                let trace_rows = if claim.proof.len() == 40 {
                    u64::from_le_bytes(claim.proof[32..40].try_into().unwrap())
                } else {
                    16
                };
                Ok(VerifiedWork {
                    trace_rows,
                    commitment_digest: hash_bytes(&claim.proof),
                })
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
                max_reorg_depth: 64,
                minimum_trace_rows: 16,
                minimum_work_difficulty: 1,
                target_block_seconds: 15,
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

    fn claim_for(
        job_id: Hash,
        job: &Job,
        miner: Address,
        chain_id: Hash,
        genesis_hash: Hash,
        parent: Hash,
    ) -> WorkClaim {
        claim_for_nonce_and_rows(job_id, job, miner, chain_id, genesis_hash, parent, 0, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn claim_for_nonce_and_rows(
        job_id: Hash,
        job: &Job,
        miner: Address,
        chain_id: Hash,
        genesis_hash: Hash,
        parent: Hash,
        nonce: u64,
        trace_rows_override: Option<u64>,
    ) -> WorkClaim {
        let public_output = b"output".to_vec();
        let context = WorkContext {
            chain_id,
            genesis_hash,
            parent,
            job_id,
            miner,
            nonce,
        };
        let mut proof_input = context.associated_data();
        proof_input.extend_from_slice(&job.program_hash().0);
        proof_input.extend_from_slice(&public_output);
        let mut proof = hash_bytes(&proof_input).0.to_vec();
        if let Some(rows) = trace_rows_override {
            proof.extend_from_slice(&rows.to_le_bytes());
        }
        WorkClaim {
            job_id,
            nonce,
            public_output,
            proof,
        }
    }

    fn claim_for_chain(
        chain: &Chain<MockVerifier>,
        job_id: Hash,
        job: &Job,
        miner: Address,
        trace_rows_override: Option<u64>,
    ) -> WorkClaim {
        let target = chain.work_target();
        let mut nonce = 0_u64;
        loop {
            let candidate = claim_for_nonce_and_rows(
                job_id,
                job,
                miner,
                chain.chain_id(),
                chain.genesis_hash(),
                chain.tip(),
                nonce,
                trace_rows_override,
            );
            if commitment_seal(hash_bytes(&candidate.proof)) <= target {
                return candidate;
            }
            nonce += 1;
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
            chain.genesis_hash(),
            posted.clone(),
            10,
            0,
            chain.next_nonce(owner.into()),
        )
        .unwrap();
        let claim = claim_for_chain(chain, transaction.id().unwrap(), &posted, miner, None);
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
        let publish = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            primary_job.clone(),
            25,
            3,
            0,
        )
        .unwrap();
        let job_id = publish.id().unwrap();

        let claim = claim_for(
            job_id,
            &primary_job,
            miner,
            chain.chain_id(),
            chain.genesis_hash(),
            chain.tip(),
        );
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
        let mut publish = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            job(),
            10,
            0,
            0,
        )
        .unwrap();
        if let Transaction::PublishJob {
            auth: TransactionAuth::Full(signature),
            ..
        } = &mut publish
        {
            signature.ed25519[0] ^= 1;
        }
        assert!(matches!(
            chain.validate_transaction(&publish),
            Err(ChainError::InvalidSignature)
        ));

        let mut publish = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            job(),
            10,
            0,
            0,
        )
        .unwrap();
        if let Transaction::PublishJob {
            auth: TransactionAuth::Full(signature),
            ..
        } = &mut publish
        {
            signature.ml_dsa_65[0] ^= 1;
        }
        assert!(matches!(
            chain.validate_transaction(&publish),
            Err(ChainError::InvalidSignature)
        ));
        let fake_claim = WorkClaim {
            job_id: Hash([7; 32]),
            nonce: 0,
            public_output: vec![],
            proof: vec![],
        };
        assert!(matches!(
            chain.mine_block(1, miner, vec![publish], vec![fake_claim]),
            Err(ChainError::InvalidSignature)
        ));

        let posted = job();
        let tx = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            posted.clone(),
            10,
            0,
            0,
        )
        .unwrap();
        let job_id = tx.id().unwrap();
        let bad_claim = WorkClaim {
            job_id,
            nonce: 0,
            public_output: b"wrong".to_vec(),
            proof: vec![0; 32],
        };
        assert!(matches!(
            chain.mine_block(1, miner, vec![tx.clone()], vec![bad_claim]),
            Err(ChainError::InvalidUsefulWork(_))
        ));

        let valid = claim_for(
            job_id,
            &posted,
            miner,
            chain.chain_id(),
            chain.genesis_hash(),
            chain.tip(),
        );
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
            chain.next_work_difficulty(),
            miner,
            vec![],
            vec![WorkClaim {
                job_id: Hash([8; 32]),
                nonce: 0,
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

        let wrong_chain = Transaction::signed_transfer(
            &owner,
            Hash([0; 32]),
            chain.genesis_hash(),
            recipient,
            1,
            0,
            0,
        )
        .unwrap();
        let fake_claim = WorkClaim {
            job_id: Hash([0; 32]),
            nonce: 0,
            public_output: vec![],
            proof: vec![],
        };
        assert!(matches!(
            chain.mine_block(1, recipient, vec![wrong_chain], vec![fake_claim]),
            Err(ChainError::InvalidChainId)
        ));

        let wrong_genesis = Transaction::signed_transfer(
            &owner,
            chain.chain_id(),
            Hash([9; 32]),
            recipient,
            1,
            0,
            0,
        )
        .unwrap();
        assert!(matches!(
            chain.validate_transaction(&wrong_genesis),
            Err(ChainError::InvalidGenesisHash)
        ));

        let zero_transfer = Transaction::signed_transfer(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            recipient,
            0,
            0,
            0,
        )
        .unwrap();
        assert!(matches!(
            chain.validate_transaction(&zero_transfer),
            Err(ChainError::ZeroValueTransfer)
        ));

        let fake_claim = WorkClaim {
            job_id: Hash([3; 32]),
            nonce: 0,
            public_output: vec![],
            proof: vec![],
        };
        assert!(matches!(
            chain.mine_block(1, recipient, vec![], vec![fake_claim.clone(), fake_claim]),
            Err(ChainError::InvalidWorkCount(2))
        ));

        let low_bounty = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            job(),
            9,
            0,
            0,
        )
        .unwrap();
        let fake_claim = WorkClaim {
            job_id: Hash([1; 32]),
            nonce: 0,
            public_output: vec![],
            proof: vec![],
        };
        assert!(matches!(
            chain.mine_block(1, recipient, vec![low_bounty], vec![fake_claim]),
            Err(ChainError::BountyTooSmall { .. })
        ));

        let transfer = Transaction::signed_transfer(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            recipient,
            600,
            0,
            0,
        )
        .unwrap();
        let fake_claim = WorkClaim {
            job_id: Hash([2; 32]),
            nonce: 0,
            public_output: vec![],
            proof: vec![],
        };
        assert!(matches!(
            chain.mine_block(1, recipient, vec![transfer], vec![fake_claim]),
            Err(ChainError::InsufficientBalance { .. })
        ));

        let max_ts_tx = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            job(),
            10,
            0,
            0,
        )
        .unwrap();
        let max_ts_claim = claim_for(
            max_ts_tx.id().unwrap(),
            &job(),
            recipient,
            chain.chain_id(),
            chain.genesis_hash(),
            chain.tip(),
        );
        assert!(matches!(
            chain.mine_block(u64::MAX, recipient, vec![max_ts_tx], vec![max_ts_claim]),
            Err(ChainError::InvalidTimestamp)
        ));

        let over_cap = Genesis {
            config: ChainConfig {
                chain_id: hash_bytes(b"bad"),
                block_reward: 1,
                max_supply: 10,
                minimum_job_bounty: 1,
                treasury_share_bps: 500,
                treasury_address: recipient,
                max_reorg_depth: 64,
                minimum_trace_rows: 16,
                minimum_work_difficulty: 1,
                target_block_seconds: 15,
            },
            allocations: BTreeMap::from([((&owner).into(), 11)]),
        };
        assert!(matches!(
            Chain::new(over_cap, MockVerifier),
            Err(ChainError::SupplyCapExceeded)
        ));
    }

    #[test]
    fn verifies_real_stwo_proof_and_rejects_context_or_statement_tampering() {
        let owner = key(10);
        let miner_key = key(11);
        let miner = Address::from(&miner_key);
        let mut chain = Chain::new(genesis((&owner).into()), NexusProofVerifier).unwrap();

        let bad_elf_tx = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            job(),
            10,
            0,
            0,
        )
        .unwrap();
        assert!(matches!(
            chain.validate_transaction(&bad_elf_tx),
            Err(ChainError::InvalidJobProgram(_))
        ));

        let elf_bytes = include_bytes!("../../vm/test/fib_10.elf").to_vec();
        let real_job = Job {
            program: elf_bytes.clone(),
            public_input: Vec::new(),
            exit_code: 0,
        };
        let publish = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            real_job.clone(),
            10,
            0,
            0,
        )
        .unwrap();
        chain.validate_transaction(&publish).unwrap();
        let job_id = publish.id().unwrap();
        let context = chain.work_context(job_id, miner, 0);
        let elf = nexus_core::nvm::ElfFile::from_bytes(&elf_bytes).unwrap();
        let (view, trace) =
            nexus_core::nvm::k_trace(elf, &context.associated_data(), &[], &[], 1).unwrap();
        let proof = nexus_core::stwo::prove(&trace, &view).unwrap();
        let encoded = postcard::to_stdvec(&NexusWorkProof {
            proof,
            memory_layout: trace.memory_layout,
        })
        .unwrap();
        let claim = WorkClaim {
            job_id,
            nonce: 0,
            public_output: view.view_public_output().unwrap_or_default(),
            proof: encoded,
        };

        // Tampering with miner, parent, output, exit code, or ELF entry point must fail verification.
        let mut wrong_miner = context;
        wrong_miner.miner = Address::from(&owner);
        assert!(NexusProofVerifier
            .verify(&real_job, &claim, wrong_miner)
            .is_err());

        let mut wrong_parent = context;
        wrong_parent.parent = Hash([0xff; 32]);
        assert!(NexusProofVerifier
            .verify(&real_job, &claim, wrong_parent)
            .is_err());

        let mut wrong_nonce = context;
        wrong_nonce.nonce = 1;
        assert!(NexusProofVerifier
            .verify(&real_job, &claim, wrong_nonce)
            .is_err());

        let mut wrong_output = claim.clone();
        wrong_output.public_output = vec![1, 2, 3, 4];
        assert!(NexusProofVerifier
            .verify(&real_job, &wrong_output, context)
            .is_err());

        let mut wrong_exit = real_job.clone();
        wrong_exit.exit_code = 1;
        assert!(NexusProofVerifier
            .verify(&wrong_exit, &claim, context)
            .is_err());

        // Tampering with the ELF entry point (e_entry at offset 24 in ELF32 header) must fail verification.
        let mut tampered_entry_job = real_job.clone();
        let entry_le = u32::from_le_bytes(tampered_entry_job.program[24..28].try_into().unwrap());
        tampered_entry_job.program[24..28].copy_from_slice(&(entry_le + 4).to_le_bytes());
        assert!(NexusProofVerifier
            .verify(&tampered_entry_job, &claim, context)
            .is_err());

        // Appending trailing padding bytes to claim.proof must be rejected.
        let mut padded_claim = claim.clone();
        padded_claim.proof.extend_from_slice(&[0xaa; 64]);
        assert!(matches!(
            NexusProofVerifier.verify(&real_job, &padded_claim, context),
            Err(NexusProofError::TrailingProofBytes)
        ));

        // Far-future timestamps beyond MAX_FUTURE_BLOCK_SECONDS must be rejected at consensus.
        let now = current_unix_seconds().unwrap();
        let future_block = Block::new(
            1,
            chain.tip(),
            now + MAX_FUTURE_BLOCK_SECONDS + 60,
            chain.next_work_difficulty(),
            miner,
            vec![publish.clone()],
            vec![claim.clone()],
        )
        .unwrap();
        assert!(matches!(
            chain.add_block_at(future_block, now),
            Err(ChainError::InvalidTimestamp)
        ));

        chain
            .mine_block(1, miner, vec![publish], vec![claim])
            .unwrap();
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn verifies_real_stwo_proof_with_unaligned_public_input() {
        let owner = key(12);
        let miner = Address::from(&key(13));
        let chain = Chain::new(genesis((&owner).into()), NexusProofVerifier).unwrap();
        let elf_bytes = include_bytes!("../../vm/test/fib_10.elf").to_vec();
        let unaligned_input = b"abc".to_vec();
        let job = Job {
            program: elf_bytes.clone(),
            public_input: unaligned_input.clone(),
            exit_code: 0,
        };
        let tx = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            job.clone(),
            10,
            0,
            0,
        )
        .unwrap();
        let job_id = tx.id().unwrap();
        let context = chain.work_context(job_id, miner, 0);
        let elf = nexus_core::nvm::ElfFile::from_bytes(&elf_bytes).unwrap();
        let (view, trace) =
            nexus_core::nvm::k_trace(elf, &context.associated_data(), &unaligned_input, &[], 1)
                .unwrap();
        let proof = nexus_core::stwo::prove(&trace, &view).unwrap();
        let claim = WorkClaim {
            job_id,
            nonce: 0,
            public_output: view.view_public_output().unwrap_or_default(),
            proof: postcard::to_stdvec(&NexusWorkProof {
                proof,
                memory_layout: trace.memory_layout,
            })
            .unwrap(),
        };
        let verified = NexusProofVerifier.verify(&job, &claim, context).unwrap();
        assert!(verified.trace_rows >= 16);
    }

    #[test]
    fn shorter_heavier_reorg_preserves_monotonic_finality_and_padding_does_not_inflate_work() {
        let owner = key(28);
        let owner_addr = Address::from(&owner);
        let miner_a = Address::from(&key(29));
        let miner_b = Address::from(&key(30));

        // 1. Shorter, heavier reorg must not move finality backwards.
        let mut cfg = genesis(owner_addr);
        cfg.config.max_reorg_depth = 2;
        let mut chain = Chain::new(cfg.clone(), MockVerifier).unwrap();
        for height in 1..=5_u64 {
            let claim = claim_for_chain(
                &chain,
                protocol_fallback_job_id(),
                &protocol_fallback_job(),
                miner_a,
                Some(16),
            );
            chain
                .mine_block(height * 15, miner_a, vec![], vec![claim])
                .unwrap();
        }
        assert_eq!(chain.height(), 5);
        assert_eq!(chain.finalized_height(), 3);

        // Build a shorter-but-heavier branch forking at height 3 (length 1 -> height 4).
        let mut heavier = chain.prefix_clone(3).unwrap();
        let heavy_claim = claim_for_chain(
            &heavier,
            protocol_fallback_job_id(),
            &protocol_fallback_job(),
            miner_b,
            Some(128),
        );
        heavier
            .mine_block(100, miner_b, vec![], vec![heavy_claim])
            .unwrap();
        assert_eq!(heavier.height(), 4);
        assert!(heavier.cumulative_work() > chain.cumulative_work());

        let suffix: Vec<Block> = heavier.blocks()[3..]
            .iter()
            .map(|b| (**b).clone())
            .collect();
        let switched = chain
            .validate_candidate_suffix(3, suffix, 2)
            .unwrap()
            .expect("heavier shorter branch at finalized common ancestor must win");
        // Height fell from 5 to 4, so naive (height - 2) = 2, but finality MUST stay >= 3.
        assert_eq!(switched.finalized_height(), 3);

        // A later fork below height 3 must still be rejected even if reorg_depth == 1 <= 2.
        let mut rollback_attempt = switched.prefix_clone(2).unwrap();
        let rollback_claim = claim_for_chain(
            &rollback_attempt,
            protocol_fallback_job_id(),
            &protocol_fallback_job(),
            miner_a,
            Some(512),
        );
        rollback_attempt
            .mine_block(200, miner_a, vec![], vec![rollback_claim])
            .unwrap();
        let rollback_suffix: Vec<Block> = rollback_attempt.blocks()[2..]
            .iter()
            .map(|b| (**b).clone())
            .collect();
        assert!(matches!(
            switched.validate_candidate_suffix(2, rollback_suffix, 2),
            Err(ChainError::ReorgTooDeep { .. })
        ));

        // 2. VerifiedWork.trace_rows must reflect active executed steps, not padded (1 << log_size).
        let elf_bytes = include_bytes!("../../vm/test/fib_10.elf").to_vec();
        let real_job = Job {
            program: elf_bytes.clone(),
            public_input: vec![],
            exit_code: 0,
        };
        let real_chain = Chain::new(cfg, NexusProofVerifier).unwrap();
        let job_id = protocol_fallback_job_id();
        let context = real_chain.work_context(job_id, miner_a, 0);
        let elf1 = nexus_core::nvm::ElfFile::from_bytes(&elf_bytes).unwrap();
        let (view1, trace1) =
            nexus_core::nvm::k_trace(elf1, &context.associated_data(), &[], &[], 1).unwrap();
        let proof1 = nexus_core::stwo::prove(&trace1, &view1).unwrap();
        let padded_rows = 1_u64 << proof1.log_size[0];
        let mut forged_proof = proof1.clone();
        forged_proof.active_steps = padded_rows as u32;
        let forged_claim = WorkClaim {
            job_id,
            nonce: 0,
            public_output: view1.view_public_output().unwrap_or_default(),
            proof: postcard::to_stdvec(&NexusWorkProof {
                proof: forged_proof,
                memory_layout: trace1.memory_layout,
            })
            .unwrap(),
        };
        assert!(NexusProofVerifier
            .verify(&real_job, &forged_claim, context)
            .is_err());

        let claim1 = WorkClaim {
            job_id,
            nonce: 0,
            public_output: view1.view_public_output().unwrap_or_default(),
            proof: postcard::to_stdvec(&NexusWorkProof {
                proof: proof1,
                memory_layout: trace1.memory_layout,
            })
            .unwrap(),
        };
        let w1 = NexusProofVerifier
            .verify(&real_job, &claim1, context)
            .unwrap();
        assert!(w1.trace_rows < padded_rows);
        assert!(w1.trace_rows >= 16);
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

        let longer_blocks: Vec<Block> = longer.blocks().iter().map(|b| (**b).clone()).collect();
        let current_blocks: Vec<Block> = current.blocks().iter().map(|b| (**b).clone()).collect();

        assert!(matches!(
            current.validate_candidate(longer_blocks.clone(), 1),
            Err(ChainError::ReorgTooDeep {
                maximum: 1,
                actual: 2
            })
        ));
        let selected = current
            .validate_candidate(longer_blocks, 2)
            .unwrap()
            .unwrap();
        assert_eq!(selected.tip(), longer.tip());
        assert!(selected
            .validate_candidate(current_blocks, 64)
            .unwrap()
            .is_none());
    }

    #[test]
    fn checks_bounty_and_balance_before_parsing_job_elf() {
        let owner = key(11);
        let unfunded = key(12);
        let chain = Chain::new(genesis(Address::from(&owner)), NexusProofVerifier).unwrap();

        let small_bounty = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            Job {
                program: b"not-an-elf".to_vec(),
                public_input: vec![],
                exit_code: 0,
            },
            1,
            0,
            0,
        )
        .unwrap();
        assert!(matches!(
            chain.validate_transaction(&small_bounty),
            Err(ChainError::BountyTooSmall { .. })
        ));

        let no_funds = Transaction::signed_job(
            &unfunded,
            chain.chain_id(),
            chain.genesis_hash(),
            Job {
                program: b"not-an-elf".to_vec(),
                public_input: vec![],
                exit_code: 0,
            },
            10,
            0,
            0,
        )
        .unwrap();
        assert!(matches!(
            chain.validate_transaction(&no_funds),
            Err(ChainError::InsufficientBalance { .. })
        ));
    }

    #[test]
    fn rejects_job_whose_initial_ram_exceeds_verifier_trace_budget() {
        let owner = key(14);
        let chain = Chain::new(genesis(Address::from(&owner)), NexusProofVerifier).unwrap();
        let elf_bytes = include_bytes!("../../vm/test/fib_10.elf").to_vec();
        let max_rows = 1usize << nexus_core::stwo::DEFAULT_MAX_VERIFIER_LOG_SIZE;

        let oversized_input_job = Job {
            program: elf_bytes.clone(),
            public_input: vec![0_u8; max_rows + 1],
            exit_code: 0,
        };
        assert!(matches!(
            NexusProofVerifier.validate_job(&oversized_input_job),
            Err(NexusProofError::RamTraceBudgetExceeded { .. })
        ));
        let tx = Transaction::signed_job(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            oversized_input_job,
            10,
            0,
            0,
        )
        .unwrap();
        assert!(matches!(
            chain.validate_transaction(&tx),
            Err(ChainError::InvalidJobProgram(message)) if message.contains("RAM trace rows")
        ));

        // Even a smaller public input must fail if static images + metadata + input exceed max_rows.
        let elf = nexus_core::nvm::ElfFile::from_bytes(&elf_bytes).unwrap();
        let overhead = 16 + elf.rom_image.len_bytes() + elf.ram_image.len_bytes();
        let boundary_input = max_rows - overhead;
        let boundary_job = Job {
            program: elf_bytes.clone(),
            public_input: vec![0_u8; boundary_input],
            exit_code: 0,
        };
        assert!(NexusProofVerifier.validate_job(&boundary_job).is_ok());

        let over_boundary_job = Job {
            program: elf_bytes,
            public_input: vec![0_u8; boundary_input + 1],
            exit_code: 0,
        };
        assert!(matches!(
            NexusProofVerifier.validate_job(&over_boundary_job),
            Err(NexusProofError::RamTraceBudgetExceeded { .. })
        ));
    }

    #[test]
    fn rejects_invalid_ml_dsa_key_length_and_bad_ed25519_before_ml_dsa() {
        let sender = key(15);
        let recipient = Address::from(&key(16));
        let mut tx = Transaction::signed_transfer(
            &sender,
            Hash::digest(b"sig-order"),
            Hash::digest(b"sig-order-genesis"),
            recipient,
            10,
            1,
            0,
        )
        .unwrap();
        assert!(tx.verify_signature().is_ok());

        let mut bad_ed = tx.clone();
        if let Transaction::Transfer {
            auth: TransactionAuth::Full(signature),
            ..
        } = &mut bad_ed
        {
            signature.ed25519[0] ^= 1;
            signature.ml_dsa_65.clear();
        }
        assert!(matches!(
            bad_ed.verify_signature(),
            Err(ChainError::InvalidSignature)
        ));

        if let Transaction::Transfer {
            auth: TransactionAuth::Full(signature),
            ..
        } = &mut tx
        {
            signature.public_key.ml_dsa_65.pop();
        }
        assert!(matches!(
            tx.verify_signature(),
            Err(ChainError::InvalidSignature)
        ));
    }

    #[test]
    fn selects_heavier_cumulative_work_branch_over_lighter_longer_branch() {
        let owner = key(20);
        let owner_addr = Address::from(&owner);
        let miner_a = Address::from(&key(21));
        let miner_b = Address::from(&key(22));

        let mut lighter = Chain::new(genesis(owner_addr), MockVerifier).unwrap();
        for height in 1..=3_u64 {
            let claim = claim_for_chain(
                &lighter,
                protocol_fallback_job_id(),
                &protocol_fallback_job(),
                miner_a,
                Some(16),
            );
            lighter
                .mine_block(height * 15, miner_a, vec![], vec![claim])
                .unwrap();
        }
        assert_eq!(lighter.height(), 3);
        assert_eq!(lighter.cumulative_work(), 48);

        let mut heavier = Chain::new(genesis(owner_addr), MockVerifier).unwrap();
        for height in 1..=2_u64 {
            let claim = claim_for_chain(
                &heavier,
                protocol_fallback_job_id(),
                &protocol_fallback_job(),
                miner_b,
                Some(64),
            );
            heavier
                .mine_block(height * 15 + 1, miner_b, vec![], vec![claim])
                .unwrap();
        }
        assert_eq!(heavier.height(), 2);
        assert_eq!(heavier.cumulative_work(), 128);

        let heavier_blocks: Vec<Block> = heavier.blocks().iter().map(|b| (**b).clone()).collect();
        let selected = lighter
            .validate_candidate(heavier_blocks, 64)
            .unwrap()
            .expect("heavier cumulative-work branch must win even at lower height");
        assert_eq!(selected.tip(), heavier.tip());
        assert_eq!(selected.cumulative_work(), 128);
    }

    #[test]
    fn protocol_fallback_job_mines_repeatedly_and_retargets_difficulty() {
        let owner = key(23);
        let miner = Address::from(&key(24));
        let mut cfg = genesis(Address::from(&owner));
        cfg.config.target_block_seconds = 10;
        let mut chain = Chain::new(cfg, MockVerifier).unwrap();
        assert!(NexusProofVerifier
            .validate_job(&protocol_fallback_job())
            .is_ok());

        // Fast 1-second blocks should ramp difficulty upward after window intervals.
        for height in 1..=6_u64 {
            let difficulty = chain.next_work_difficulty();
            let target = work_target(difficulty);
            let mut nonce = 0_u64;
            let claim = loop {
                let candidate = claim_for_nonce_and_rows(
                    protocol_fallback_job_id(),
                    &protocol_fallback_job(),
                    miner,
                    chain.chain_id(),
                    chain.genesis_hash(),
                    chain.tip(),
                    nonce,
                    None,
                );
                if commitment_seal(hash_bytes(&candidate.proof)) <= target {
                    break candidate;
                }
                nonce += 1;
            };
            chain
                .mine_block(height, miner, vec![], vec![claim])
                .unwrap();
        }
        assert!(chain.next_work_difficulty() > 1);
    }

    #[test]
    fn rfc001_registered_auth_requires_finalized_first_spend_and_reduces_wire_size() {
        let owner = key(25);
        let owner_addr = Address::from(&owner);
        let recipient = Address::from(&key(26));
        let miner = Address::from(&key(27));
        let mut cfg = genesis(owner_addr);
        cfg.config.max_reorg_depth = 2;
        let mut chain = Chain::new(cfg, MockVerifier).unwrap();

        // First spend uses Full auth and registers the public key at height 1.
        let tx0 = Transaction::signed_transfer(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            recipient,
            10,
            1,
            0,
        )
        .unwrap();
        let full_bytes = postcard::to_stdvec(&tx0).unwrap().len();
        let claim1 = claim_for(
            protocol_fallback_job_id(),
            &protocol_fallback_job(),
            miner,
            chain.chain_id(),
            chain.genesis_hash(),
            chain.tip(),
        );
        chain.mine_block(1, miner, vec![tx0], vec![claim1]).unwrap();
        assert!(chain.registered_key(owner_addr).is_some());
        assert!(!chain.is_key_finalized(owner_addr));

        // Before height >= 1 + max_reorg_depth (3), Registered auth must be rejected.
        let tx1_reg = Transaction::signed_transfer_registered(
            &owner,
            chain.chain_id(),
            chain.genesis_hash(),
            recipient,
            10,
            1,
            1,
        )
        .unwrap();
        let reg_bytes = postcard::to_stdvec(&tx1_reg).unwrap().len();
        assert!(full_bytes - reg_bytes >= 1984);
        assert!(matches!(
            chain.validate_transaction(&tx1_reg),
            Err(ChainError::KeyNotFinalized)
        ));

        // Advance 2 more blocks so height=3 => finalized_height=1 >= registration height 1.
        for height in 2..=3_u64 {
            let claim = claim_for_chain(
                &chain,
                protocol_fallback_job_id(),
                &protocol_fallback_job(),
                miner,
                None,
            );
            chain
                .mine_block(height, miner, vec![], vec![claim])
                .unwrap();
        }
        assert!(chain.is_key_finalized(owner_addr));
        assert!(chain.validate_transaction(&tx1_reg).is_ok());
        let claim4 = claim_for_chain(
            &chain,
            protocol_fallback_job_id(),
            &protocol_fallback_job(),
            miner,
            None,
        );
        chain
            .mine_block(4, miner, vec![tx1_reg], vec![claim4])
            .unwrap();
        assert_eq!(chain.balance(recipient), 20);
        assert_eq!(chain.next_nonce(owner_addr), 2);

        // Tampering with snapshot or verifying snapshot round-trip preserves registered_keys & cumulative_work.
        let snapshot = chain.export_snapshot().unwrap();
        let prefix: Vec<Block> = chain.blocks().iter().map(|b| (**b).clone()).collect();
        let restored =
            Chain::from_snapshot_and_blocks(chain.genesis.clone(), MockVerifier, snapshot, prefix)
                .unwrap();
        assert_eq!(restored.cumulative_work(), chain.cumulative_work());
        assert!(restored.is_key_finalized(owner_addr));
    }
}
