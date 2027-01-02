# Nexus Gold Public Testnet Consensus

This document defines the version 2.1 (`nexus-gold-public-testnet-v2.1-pqc`)
public-testnet fork-choice, useful-work difficulty, key-registry, and finality rules.

## Chain identity

- The chain ID is `SHA-256("nexus-l1:v2.1" || network_name)`.
- The genesis hash commits to the complete serialized genesis configuration,
  including economics, treasury address, target difficulty parameters, and
  initial allocations.
- Peers must have both the same chain ID and genesis hash before synchronizing.
- Signed transfers and job publications include the chain ID.
- Version 2.1 resets genesis and does not accept version 1 or version 2.0
  transactions, blocks, or persisted chain state.

## Hybrid transaction authorization (RFC-001)

- An address is
  `SHA-256("nexus-l1:v2.1" || "nexus-l1:hybrid-address:v1" || ed25519_public_key || ml_dsa_65_public_key)`.
- A sender's first transaction uses `TransactionAuth::Full` carrying both public
  keys, one Ed25519 signature, and one ML-DSA-65 signature.
- Once a sender's `Full` key registration is confirmed at or below the node's
  `finalized_height`, subsequent transactions may use
  `TransactionAuth::Registered`, omitting both public keys (~37% smaller wire
  payload) while still requiring valid Ed25519 and ML-DSA-65 signatures over
  the same domain-separated serialized payload.
- A failure in either algorithm rejects the complete transaction. There is no
  legacy-signature fallback or optional post-quantum flag.
- ML-DSA-65 follows NIST FIPS 204. Hybrid authorization is defense in depth
  during the transition to post-quantum cryptography and remains subject to
  independent implementation and protocol review.

## Valid blocks

A valid block:

1. Extends a known parent at the next height and matches the retargeted block
   `difficulty` (8-block window toward `target_block_seconds = 15s`, floored by
   `minimum_work_difficulty`).
2. Commits to its complete transaction and work-claim lists.
3. Contains exactly one available user job (or the deterministic zero-bounty
   protocol fallback job) and one valid Nexus useful-work proof whose verified
   active execution steps (`active_steps >= minimum_trace_rows`) and
   `WorkClaim.nonce`-bound commitment seal (`seal <= u64::MAX / difficulty`)
   satisfy the block target.
4. Has a timestamp greater than its parent and no more than two hours ahead of
   the receiving node's clock.
5. Produces valid balances, nonces, key registrations, rewards, treasury
   issuance, and supply.

## Fork choice

- Every valid non-genesis block contributes `difficulty * active_steps` (`u128`)
  of verified useful work.
- The canonical branch is the valid branch with the greatest cumulative
  verified proof cost (`cumulative_work: u128`), even if that branch has a
  lower or equal block height.
- A node does not reorganize to a branch with equal or lower `cumulative_work`.
- Before switching, the node validates the candidate branch from the common
  ancestor state, not from untrusted peer scores.

This is cumulative proof-cost fork choice gated by verified zkVM execution and
difficulty seals. Independent external cryptographic and economic audits remain
required before any value-bearing mainnet.

## Reorganizations and finality

- A node may replace at most the latest 64 canonical blocks.
- Finality (`committed_finalized_height`) advances monotonically with
  `max(committed_finalized_height, height - 64)` and never moves backwards if a
  shorter, heavier branch replaces the tip.
- A candidate that diverges before `committed_finalized_height` is rejected, even
  if it has greater cumulative work.
- Canonical storage is replaced atomically only after the complete candidate
  branch validates.
- Transactions and work claims removed by a reorganization may return to the
  mempool only if they remain valid and are absent from the new branch.

The 64-block rule is a deterministic safety checkpoint, not Byzantine finality.
Nodes that remain disconnected for more than 64 blocks may require an explicit
operator checkpoint to converge. No testnet confirmation should be represented
as irreversible financial settlement.

## Peer synchronization

Peer status includes chain ID, genesis hash, height, `cumulative_work`,
`work_difficulty`, and tip hash. A node downloads a candidate when the peer
advertises greater `cumulative_work` on the same genesis, verifies every
downloaded block, and confirms the resulting tip matches the advertised tip
before applying fork choice.

## Future work

Later protocol versions (`nexus-l1:v3`) may add recursive STARK signature
aggregation and encrypted private witnesses as outlined in `docs/v3-roadmap.md`.
Changing consensus rules requires a new network version and chain ID; it cannot
be activated silently.
