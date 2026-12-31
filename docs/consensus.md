# Nexus Gold Public Testnet Consensus

This document defines the version 2 public-testnet fork-choice and finality rules.
They are intentionally conservative until Nexus proofs expose a consensus-safe
measure of verified execution cost.

## Chain identity

- The chain ID is `SHA-256("nexus-l1:v2" || network_name)`.
- The genesis hash commits to the complete serialized genesis configuration,
  including economics, treasury address, and initial allocations.
- Peers must have both the same chain ID and genesis hash before synchronizing.
- Signed transfers and job publications include the chain ID.
- Version 2 resets genesis and does not accept version 1 transactions, wallets,
  blocks, or persisted chain state.

## Hybrid transaction authorization

- An address is
  `SHA-256("nexus-l1:v2" || "nexus-l1:hybrid-address:v1" || ed25519_public_key || ml_dsa_65_public_key)`.
- Every transfer and job publication carries both public keys, one Ed25519
  signature, and one ML-DSA-65 signature.
- Both signatures must verify over the same domain-separated serialized
  payload, and the public keys must derive the payload sender address.
- A failure in either algorithm rejects the complete transaction. There is no
  legacy-signature fallback or optional post-quantum flag.
- ML-DSA-65 follows NIST FIPS 204. Hybrid authorization is defense in depth
  during the transition to post-quantum cryptography and remains subject to
  independent implementation and protocol review.

## Valid blocks

A valid block:

1. Extends a known parent at the next height.
2. Commits to its complete transaction and work-claim lists.
3. Contains exactly one available job and one valid Nexus useful-work proof.
4. Has a timestamp greater than its parent and no more than two hours ahead of
   the receiving node's clock.
5. Produces valid balances, nonces, rewards, treasury issuance, and supply.

Exactly one proof is required because the current proof statement does not
expose a trustworthy execution-cost metric. Counting multiple heterogeneous
proofs as equal work would make branch weight gameable.

## Fork choice

- Every valid non-genesis block contributes one unit of verified useful work.
- The canonical branch is the valid branch with the greatest height.
- A node does not reorganize to an equal-height branch. This prevents
  same-height oscillation; the first fully validated branch remains canonical
  until another branch becomes longer.
- Before switching, the node validates the candidate branch from the committed
  genesis state, not from untrusted peer scores.

This is longest-valid-chain consensus gated by useful work. It does not claim
that all useful computations have equal real-world cost. In this alpha testnet,
consensus does not yet measure verified proof complexity or prevent a miner
from publishing and proving its own trivial job for the same per-block issuance
and fork-choice weight; bootstrap nodes should therefore rely on trusted
network operators until cumulative execution-cost weighting is enforced.

## Reorganizations and finality

- A node may replace at most the latest 64 canonical blocks.
- At height `H`, blocks through `H - 64` are locally finalized.
- A candidate that diverges before the locally finalized height is rejected,
  even if it is longer.
- Canonical storage is replaced atomically only after the complete candidate
  branch validates.
- Transactions and work claims removed by a reorganization may return to the
  mempool only if they remain valid and are absent from the new branch.

The 64-block rule is a deterministic safety checkpoint, not Byzantine finality.
Nodes that remain disconnected for more than 64 blocks may require an explicit
operator checkpoint to converge. No testnet confirmation should be represented
as irreversible financial settlement.

## Peer synchronization

Peer status includes chain ID, genesis hash, height, and tip hash. A node only
downloads a candidate when the peer advertises a longer branch on the same
genesis. The node verifies every downloaded block and confirms the resulting tip
matches the advertised tip before applying fork choice.

## Future work

A later protocol version may replace one-block-one-unit scoring with cumulative
verified execution steps when those steps are cryptographically committed by
the proof system. Changing branch weight requires a new network version and
chain ID; it cannot be activated silently.
