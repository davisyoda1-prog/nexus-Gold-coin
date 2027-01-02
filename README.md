![Nexus Gold — Proof of Useful Work & Post-Quantum Layer 1](./assets/nexus_docs-header.png)

# Nexus Gold (Testnet v2)

<div align="left">
    <a href="https://davisyoda1-prog.github.io/nexus-Gold-coin/">
        <img src="https://img.shields.io/badge/Explorer-GitHub%20Pages-F5B83D" alt="GitHub Pages Explorer"/></a>
    <img src="https://img.shields.io/static/v1?label=Stage&message=Testnet%20v2%20Alpha&color=2BB4AB" alt="Stage: Testnet v2 Alpha"/>
    <img src="https://img.shields.io/static/v1?label=Auth&message=Ed25519%20%2B%20ML--DSA--65&color=1F6FEB" alt="Hybrid Ed25519 + ML-DSA-65"/>
</div>

**Nexus Gold** is an experimental Proof-of-Useful-Work Layer 1 built in Rust with
the Nexus RISC-V zkVM, [Stwo](https://github.com/starkware-libs/stwo) by
[StarkWare](https://starkware.co/blog/starkware-new-proving-record/), and
mandatory hybrid **Ed25519 + NIST FIPS 204 ML-DSA-65** transaction
authorization.

> **Independent Project Notice:** Nexus Gold (`NXG`) is an independent
> experimental public testnet built on the retained Nexus zkVM 3.0 core
> ([specification](./specification/zkvm-spec-3.0.pdf), governed by
> [LICENSE](./LICENSE), [LICENSE-NEXUS-GOLD](./LICENSE-NEXUS-GOLD), and
> [NOTICE](./NOTICE)). It is not affiliated with, sponsored by, or endorsed by
> Nexus Laboratories, Inc. or `nexus.xyz`, and testnet `NXG` has no monetary
> value.

*Both the underlying zkVM and Nexus Gold Layer 1 are in an experimental alpha
stage and are not currently recommended for production or value-bearing use.*

## Experimental Proof-of-Useful-Work Layer 1

This fork includes an independent, experimental Layer 1 consensus core in
[`chain`](./chain). It is not the official Nexus network and does not imply
ownership of or affiliation with `nexus.xyz`.

Instead of spending energy on arbitrary hash puzzles, a block must contain
exactly one valid Nexus zkVM proof for a bounty-backed computation:

1. A requester signs and publishes a job containing a Nexus RISC-V program,
   public input, bounty, and transaction fee.
2. A miner executes the program and generates a Stwo proof with associated data
   binding it to the chain ID, job ID, and miner address.
3. Every validator reconstructs the public execution statement and verifies the
   proof with the Nexus core verifier.
4. A valid block transfers the bounty and fees to the miner and issues the
   configured block reward without exceeding the maximum supply.

The current local-chain milestone includes:

- Ed25519-signed transfers and job transactions with replay-protected nonces.
- Deterministic block, transaction, job, program, and commitment hashes.
- Bounty escrow, account balances, transaction fees, block rewards, and a hard
  supply cap.
- One-time job completion and proof replay protection.
- A real serialized Stwo-proof adapter at the consensus verification boundary.
- Atomic state transitions: an invalid signature, proof, nonce, balance,
  commitment, timestamp, or reward leaves chain state unchanged.

The crate is currently an in-memory consensus engine. A public network still
requires hardened fork choice and finality, key management, and adversarial
review.

### Public Testnet Node

The [`nexus-node`](./node) crate adds a persistent, internet-facing alpha
testnet node:

- Append-only block storage with consensus replay on restart.
- Transaction and useful-work proof mempools.
- Peer registration, periodic peer catch-up, and accepted-block gossip.
- JSON APIs for status, blocks, transactions, work claims, mining, and peers.
- Consensus validation before transaction mempool admission, preventing invalid
  signatures, wrong-chain payloads, bad nonces, and unfunded transactions from
  consuming bounded mempool capacity.
- A disclosed 5% treasury share of newly issued block rewards. Job bounties and
  transaction fees are paid entirely to miners.
- An encrypted `nexus-wallet` CLI for addresses, balances, signed transfers,
  job publication, proof submission, and mining requests.
- A separate `nexus-faucet` service with interactive encrypted-wallet unlock,
  durable claim records, client and address cooldowns, daily caps, and a
  protected balance reserve.
- A restricted `nexus-explorer` gateway and responsive public website that
  exposes compact chain summaries without exposing administrative credentials.
- An automated `nexus-miner` that discovers bounty-backed jobs, keeps private
  witnesses local, generates proofs, verifies them locally and through the
  consensus verifier, and only then requests block assembly.

Public testnet v2.1 (`nexus-gold-public-testnet-v2.1-pqc`) builds on v2's
mandatory hybrid transaction authorization (`Ed25519` + `NIST FIPS 204 ML-DSA-65`)
and adds:

- **Cumulative verified proof-cost fork choice:** Branches are ordered by
  cumulative `difficulty * trace_rows` (`u128`) rather than raw block count.
- **Difficulty retargeting & proof seal:** Blocks bind a target `difficulty`
  retargeted over an 8-block window toward `target_block_seconds` (15s default),
  with a minimum trace-row floor and a `WorkClaim.nonce` bound into zkVM
  associated data (`seal <= u64::MAX / difficulty`).
- **Deterministic protocol fallback job (`GET /v1/jobs/fallback`):** Miners can
  always mine the embedded zero-bounty fallback program when user job queues
  are empty.
- **RFC-001 first-spend key registry:** After an account's first `Full`
  transaction is finalized (`height - max_reorg_depth`), repeat spends from
  `nexus-wallet` and `nexus-faucet` automatically use `TransactionAuth::Registered`,
  saving 1,984 bytes (~37%) per transaction.

An address is a domain-separated SHA-256 commitment to an Ed25519 public key
and an ML-DSA-65 public key. ML-DSA-65 implements the final NIST FIPS 204
standard and is intended as a defense against future cryptographically relevant
quantum computers; this does not replace independent cryptographic review or
make an unqualified claim of quantum-proof security.

Upgrading from pre-v2.1 testnet data: keep your existing encrypted v2 hybrid
wallets (`~/.nexus-gold/*.json`), and start from a fresh v2.1 data directory
(`~/nexus-gold/data-v2.1`).

NXG uses eight decimal places. The example testnet has a maximum supply of
21,000,000 NXG, a 50 NXG block reward, and a 5% treasury share. These parameters
are experimental and testnet NXG has no represented monetary value.

Install a Linux testnet release bundle matching the current protocol version
(for example `v0.2.0-testnet.1` once published) or build from source with
`cargo build --locked --release -p nexus-node -p nexus-wallet -p nexus-faucet -p nexus-explorer -p nexus-miner`:

```shell
curl -LO https://github.com/davisyoda1-prog/nexus-Gold-coin/releases/download/<release-tag>/nexus-gold-testnet-linux-x86_64.tar.gz
sha256sum -c nexus-gold-testnet-linux-x86_64.tar.gz.sha256
mkdir -p ~/nexus-gold-installer
tar -xzf nexus-gold-testnet-linux-x86_64.tar.gz -C ~/nexus-gold-installer
cd ~/nexus-gold-installer/nexus-gold-testnet-linux-x86_64
./install.sh
source ~/.bashrc
export NEXUS_NODE_ADMIN_TOKEN="$(cat "$HOME/nexus-gold/admin-token")"
# Replace the placeholder owner and faucet addresses in ~/nexus-gold/nexus-node.json first
nexus-node --config "$HOME/nexus-gold/nexus-node.json"
```

In another terminal, create an encrypted testnet wallet:

```shell
nexus-wallet create
nexus-wallet address
nexus-wallet balance
```

Wallet private keys are encrypted with Argon2id-derived keys and
XChaCha20-Poly1305. Wallet passwords are read from the terminal without echo and
are never accepted as command-line arguments. The wallet file is created with
owner-only permissions on Unix and existing wallets are never overwritten.
Change a wallet password atomically with `nexus-wallet change-password`; the
old password must decrypt the wallet before a fresh salt and nonce are written.
Version 1 Ed25519-only wallet files are deliberately incompatible with version
2. Generate new owner, faucet, and miner wallets and reset testnet state. Never
copy a version 1 address into a version 2 genesis configuration.

The configured faucet and treasury addresses are disclosed public keys whose
encrypted private keys are not stored in this repository. The owner wallet is
reserved for treasury custody; the separate faucet wallet holds the initial
testnet allocation for controlled distribution. Set `public_url` to the
externally reachable URL of the node and add bootstrap URLs to `peers`. Every
node joining the same network must use identical economic and genesis settings.

Core endpoints:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Liveness probe |
| `GET` | `/metrics` | Prometheus-compatible operational counters |
| `GET` | `/v1/status` | Chain identity, height, finalized height, tip, supply, peers, and mempool sizes |
| `GET` | `/v1/accounts/{address}` | Retrieve a balance and next nonce |
| `GET` | `/v1/blocks/{height}` | Retrieve a block |
| `GET` | `/v1/explorer/blocks/{height}` | Retrieve a compact proof-safe block summary |
| `GET` | `/v1/jobs` | List open useful-work job summaries |
| `GET` | `/v1/jobs/fallback` | Retrieve the deterministic zero-bounty protocol fallback job |
| `GET` | `/v1/jobs/{id}` | Retrieve one open job for proving |
| `POST` | `/v1/blocks` | Validate, persist, and gossip a block |
| `POST` | `/v1/transactions` | Submit a signed transfer or job |
| `POST` | `/v1/work` | Submit a useful-work proof claim |
| `GET` | `/v1/mempool` | Retrieve transactions and work for mining |
| `POST` | `/v1/mine` | Authenticated assembly and verification of a block |
| `GET/POST` | `/v1/peers` | List peers or authenticate to register a public-safe peer URL |

Mining and dynamic peer registration use a bearer token loaded from the
environment variable named by `admin_token_env`; the example uses
`NEXUS_NODE_ADMIN_TOKEN`. The node stores only a SHA-256 digest of the token in
memory. The node also exposes `/v1/transactions/{id}` (full confirmed or pending
transaction lookup for miner job verification) and enforces public RPC write
rate limits, endpoint-specific body limits, request timeouts, and a global
concurrency bound. Outbound peer requests also have connect and total timeouts.

Consensus-level ELF and proof limits are enforced by `NexusProofVerifier`
during job validation, block submission, peer synchronization, and replay:
untrusted ELF job programs are bounded to `16 MiB` raw file bytes, `1,024`
entries per header table, `8 MiB` cumulative word-rounded LOAD/NOTE segment
bytes, `8 MiB` per data-image span (and up to `32 MiB` decoded data), `16 Mi`
word/section checks and section-name scanning work, `262,144` instructions
(`1 << 18`), and Stwo proof trace `log_size <= 18`.

Separate **RPC admission policies** protect node responsiveness: new public
job transactions are signature- and balance-checked before bounded ELF parsing,
the `4 MiB` transaction HTTP body limit applies, and concurrency semaphores cap
job admissions at two concurrent slots and shared expensive operations (jobs and
public work) at four slots (with lower limits for small
`rpc_max_concurrent_requests`). Saturated admissions return HTTP 429, and slots
remain occupied until blocking work ends, even after a timeout.

The node also supports periodic finalized state snapshots
(`state.snapshot.postcard` in `data_dir`, checkpointed every 32 finalized blocks
and on graceful shutdown) so restarts verify finalized headers and replay only
unfinalized blocks with full proof verification; pass `--replay-from-genesis` to
`nexus-node` to re-verify every historical block from genesis.

A provider-neutral, non-root three-node deployment with persistent volumes,
health checks, resource limits, metrics, and backup instructions is available
in [deploy/docker-compose](deploy/docker-compose/README.md).

Start the controlled faucet only after the node is healthy:

```shell
nexus-faucet --config "$HOME/nexus-gold/nexus-faucet.json"
```

The faucet binds to `127.0.0.1:8090` by default and prompts for the dedicated
faucet-wallet password at startup. It never accepts the password as a command
argument. Its backend endpoints are:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Faucet liveness |
| `GET` | `/v1/status` | Public limits and 24-hour distribution |
| `POST` | `/v1/claim` | Request the fixed testnet claim for an address |

Keep the faucet behind a TLS reverse proxy before making it publicly reachable.
The owner treasury wallet must never be configured as the faucet wallet.

Start the restricted explorer gateway after the node and faucet:

```shell
nexus-explorer --config "$HOME/nexus-gold/nexus-explorer.json"
```

Open `http://127.0.0.1:8081`. For public operation, terminate TLS at a hardened
reverse proxy. The explorer uses compact node responses, enforces response
limits, applies a restrictive Content Security Policy, and never receives the
node administrative token.

**Proxy trust and faucet limits:** Both services default to an empty
`trusted_proxy_ips` list, including in the example configs; existing config
files are not changed. With no trusted proxies each service ignores inbound
`X-Forwarded-For` and uses the TCP peer. In particular, when the explorer
forwards claims to an unconfigured faucet, all explorer users share the
explorer's IP-based cooldown and daily limit. Claims still work, but one user
can temporarily prevent others from claiming. Address and total limits remain
in effect.

To preserve per-client limits through a gateway, configure each service
separately: the explorer trusts the actual source IPs of its ingress proxies,
and the faucet trusts the actual source IP used by the explorer. For a direct
connection to the explorer, leave its trust list empty. List every trusted hop
in a multi-proxy chain, not client IPs or entire shared networks. Each trusted
proxy must either overwrite the header with the verified client IP or append
the actual TCP peer; configure the public edge to discard incoming forwarded
headers. The explorer sends the faucet a single resolved address. A service
ignores the header from an untrusted TCP peer; from a trusted peer it validates
all comma-separated addresses across all header fields and walks right to left
through trusted hops to the first untrusted address. If all addresses are
trusted it uses the leftmost; a missing header uses the TCP peer. Invalid
trusted headers are rejected. Only bare IPv4 or IPv6 addresses are supported.

An IP allowlist is not authentication: anyone able to connect using a trusted
source IP can forge client addresses and evade IP limits. **Loopback alone
cannot distinguish the explorer or reverse proxy from other local clients.**
Do not trust `127.0.0.1` or `::1` unless access to that listener and source is
restricted to the intended proxy (for example with isolation and network
policy); otherwise use dedicated, isolated proxy source addresses. The same
warning applies to shared NATs, container networks, and other shared addresses.
Avoid exposing the faucet directly to clients that share a trusted proxy IP.
Review existing configs explicitly: previously configured loopback entries
remain trusted and may be unsafe. Verify actual peer addresses and firewall
rules in the deployed topology before enabling trust.

A static public landing page and read-only explorer console for GitHub Pages is
also included under [website/](./website) and deployed via
[Deploy GitHub Pages](./.github/workflows/pages.yml). It contains no secrets or
credentials and connects only to a user-specified HTTPS explorer endpoint (or
local loopback `http://127.0.0.1:8081`). To allow cross-origin requests from a
static frontend, configure `cors_allowed_origins` (for example
`["https://davisyoda1-prog.github.io"]`) in `nexus-explorer.json`; wildcard
`*` is rejected, and `allow_private_network: true` may be enabled for local
loopback testing in Chromium-based browsers.

Create a separate hybrid miner wallet, publish an initial bounty-backed job from
the funded faucet wallet (fresh genesis has no open jobs and every block requires
one useful-work proof), and start useful-work automation:

```shell
nexus-wallet --wallet "$HOME/.nexus-gold/faucet-wallet-v2.json" publish-job --program ./vm/test/fib_10.elf --bounty 10
export NEXUS_NODE_ADMIN_TOKEN="$(cat "$HOME/nexus-gold/admin-token")"
nexus-miner --config "$HOME/nexus-gold/nexus-miner.json"
```

If a job needs a private witness, place its already encoded bytes at
`~/nexus-gold/miner-inputs/<job-id>.bin`. Witnesses remain local. The miner
checks configured size bounds, verifies the generated proof locally, invokes
the chain verifier again, submits the work claim, and then makes an
authenticated mining request. The miner permits plain HTTP only for loopback
node URLs; use HTTPS for any remote node to avoid sending authorization data
in cleartext. Redirects are disabled for the authenticated client.

The approved public-testnet fork-choice and finality rules are specified in
[docs/consensus.md](docs/consensus.md). The design requires exactly one verified
useful-work proof per block, selects the valid branch with the greatest
cumulative verified proof cost (`difficulty * trace_rows`, which can switch to a
shorter heavier branch), and preserves a monotonically advancing 64-block local
finality checkpoint.

This is suitable for an alpha public testnet, not a value-bearing mainnet. The
current node implements bounded cumulative-work reorganization, but the 64-block
checkpoint is local deterministic finality rather than Byzantine finality.
Mainnet additionally requires TLS termination, independent security and
economic audits, distributed monitoring, and applicable legal and tax review.

### The Nexus Gold Assurance through Open Science

We believe a zkVM must provide an efficient proving mechanism without compromising on security and correctness. A zkVM cannot provide transparency without being transparent itself. Every component of a zkVM should be powered by fully and publicly specified cryptographic components, with careful analysis of security and performance.

The Nexus zkVM features no code obfuscation, no proprietary components, and no closed-source code.

### Modular and Extensible

The Nexus zkVM is designed to be defense-in-depth and extensible, with highly optimized isolated components. Configured out of the box with thoroughly-analyzed, sensible defaults (such as the choice of prover and the memory model) that will work for most users, developers can feel confident in the security and performance of the zkVM whatever their application.

That said, the Nexus zkVM is also designed to be extensible. Source-available code and consistent development enables support for new languages, new precompiles, and new provers as the state-of-the-art advances, all with no vendor lock-in.

### Learn More

- **Consensus & Fork-Choice Spec:** [docs/consensus.md](./docs/consensus.md)
- **v3 Scaling & Cryptography Roadmap (RFCs):** [docs/v3-roadmap.md](./docs/v3-roadmap.md)
- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Licensing & Attribution:** [LICENSE-NEXUS-GOLD](./LICENSE-NEXUS-GOLD) (original Nexus Gold additions), [LICENSE](./LICENSE) (upstream zkVM 3.0), [NOTICE](./NOTICE)
- **Three-Node Docker Deployment:** [deploy/docker-compose/README.md](./deploy/docker-compose/README.md)
- **Live Static Explorer & Docs:** [https://davisyoda1-prog.github.io/nexus-Gold-coin/](https://davisyoda1-prog.github.io/nexus-Gold-coin/)
- **Upstream Nexus zkVM 3.0 Spec:** [specification/zkvm-spec-3.0.pdf](./specification/zkvm-spec-3.0.pdf)
- **Source Repository:** [https://github.com/davisyoda1-prog/nexus-Gold-coin](https://github.com/davisyoda1-prog/nexus-Gold-coin)
