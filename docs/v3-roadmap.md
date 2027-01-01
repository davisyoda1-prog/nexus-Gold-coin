# Nexus Gold v3 Scaling & Cryptography Roadmap (Design RFCs)

This document captures design notes for post-v2 scaling, bandwidth reduction,
and cryptographic upgrades. Note that **RFC-001 (First-Spend Public Key Registry)**
is now active on `nexus-gold-public-testnet-v2.1-pqc`; the remaining v3 proposals
below remain inactive design notes requiring a future `nexus-l1:v3` upgrade and
independent security review.

---

## RFC-001: First-Spend Public Key Registry (~37% Bandwidth Reduction)

### Problem

Hybrid v2 authorization attaches the full `HybridPublicKey` (`32` bytes Ed25519 +
`1,952` bytes ML-DSA-65 = `1,984` bytes) to every outgoing transaction alongside
the dual signatures (`64` + `3,309` bytes = `3,373` bytes), totaling `5,357`
bytes of authentication material per transaction.

### Proposed Mechanism

1. **Canonical Key Registry:** Maintain `registered_keys: BTreeMap<Address, HybridPublicKey>`
   in canonical chain state (and in finalized `ChainSnapshot`s).
2. **First Outgoing Transaction (`FullKey`):** When `sender` is not yet in
   `registered_keys`, the transaction must include the full `HybridPublicKey`.
   Upon block inclusion, consensus verifies `public_key.address() == sender` and
   inserts `(sender, public_key)` into `registered_keys`.
3. **Subsequent Transactions (`RegisteredKey`):** Once `sender` is present in a
   **locally finalized** block (`height <= finalized_height`), subsequent
   transactions from `sender` may carry an `AuthReference::Registered` tag
   instead of repeating the `1,984`-byte `HybridPublicKey`.
4. **Reorg Safety:** Mempool admission and unfinalized-block validation only
   permit `Registered` transactions if the key registration is already at or
   below `finalized_height`, preventing a shallow reorg from invalidating later
   nonces or creating ambiguous key bindings.
5. **Expected Savings:** Reduces per-transaction auth payload from `5,357` bytes
   to `3,373` bytes (~37% reduction) for active accounts, wallets, and the
   testnet faucet.

---

## Design Note: Stwo Proof Aggregation of Hybrid Signatures

Verification of `ML-DSA-65` (`Dilithium3`) and `Ed25519` scales linearly per
transaction across validators. In a future v3 protocol:

- Block builders or dedicated aggregators can verify a batch of `(tx_digest, sig)`
  pairs inside a dedicated RISC-V/Stwo verification circuit whose public input
  commits to the ordered transaction root `transactions_root` and block `chain_id`
  + `genesis_hash`.
- Validators then check one succinct STARK batch proof alongside transaction
  semantics rather than running hundreds of separate lattice verifications.
- Individual dual signatures remain available in archival blocks for light
  clients and external audits.

---

## Design Note: Encrypted Off-Chain Private Witnesses (`X25519 + ML-KEM`)

Currently (`nexus-miner`), private witnesses remain strictly local under
`~/nexus-gold/miner-inputs/<job-id>.bin`. To allow untrusted third-party
provers to compute proofs for private enterprise jobs without leaking plaintext
inputs publicly on-chain:

1. **Prover Key Advertisement:** Miners register a hybrid KEM encapsulation key
   (`X25519` + `ML-KEM-768` / FIPS 203) off-chain or in a signed job-bid message.
2. **Client-Side Hybrid Encapsulation:** Job requesters encapsulate a symmetric
   AEAD (`XChaCha20-Poly1305`) data-encryption key to the selected miner's
   `X25519 + ML-KEM-768` public key, binding the AAD to `(chain_id, genesis_hash, job_id)`.
3. **TEE / Oblivious Proving Gate:** Note that encryption in transit only hides
   witnesses from third parties, not from the prover executing the zkVM trace;
   enterprises requiring prover privacy must pair encrypted witness delivery
   with attested confidential compute or collaborative MPC proving.
