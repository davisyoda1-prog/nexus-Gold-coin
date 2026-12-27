# The Nexus gold coin

<div align="left">
    <a 
        <img src="https://img.shields.io/github/contributors/nexus-xyz/nexus-zkvm.svg"></a>
    <a href="https://x.com/NexusLabs">
        <img src="https://img.shields.io/badge/Twitter-black?logo=x&logoColor=white"/></a>
    <a href="https://nexus.xyz">
        <img src="https://img.shields.io/static/v1?label=Stage&message=Alpha&color=2BB4AB"/></a>
</div>


The Nexus zero-knowledge virtual machine is a modular, extensible, prover-optimized, fully-specified zkVM written in Rust, focused on performance and security. Built with [Stwo](https://github.com/starkware-libs/stwo) by [StarkWare](https://starkware.co/blog/starkware-new-proving-record/). Review the specification [here](./specification/zkvm-spec-3.0.pdf).

To get started with the Nexus zkVM, check out the [Getting Started](https://docs.nexus.xyz/zkvm/proving/index) page.

*The Nexus zkVM is in an experimental stage and is not currently recommended for production use.*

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

Public testnet v2 uses mandatory hybrid transaction authorization. An address
is a domain-separated SHA-256 commitment to an Ed25519 public key and an
ML-DSA-65 public key. Every transaction must carry valid signatures from both
keys. ML-DSA-65 implements the final NIST FIPS 204 standard and is intended as a
defense against future cryptographically relevant quantum computers; this does
not replace independent cryptographic review or make an unqualified claim of
quantum-proof security.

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
memory. Public write routes have per-client rate limits, endpoint-specific body
limits, request timeouts, and a global concurrency bound. Outbound peer requests
also have connect and total timeouts.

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
Only proxy IPs listed in `trusted_proxy_ips` may supply `X-Forwarded-For`; the
proxy must overwrite that header rather than append untrusted client input.
The owner treasury wallet must never be configured as the faucet wallet.

Start the restricted explorer gateway after the node and faucet:

```shell
nexus-explorer --config "$HOME/nexus-gold/nexus-explorer.json"
```

Open `http://127.0.0.1:8081`. For public operation, terminate TLS at a hardened
reverse proxy and list only the proxy IPs in `trusted_proxy_ips` (the proxy
must overwrite `X-Forwarded-For` with the real client IP before forwarding so
the explorer forwards the real client IP to the faucet). The explorer uses
compact node responses, enforces response limits, applies a restrictive Content
Security Policy, and never receives the node administrative token.

A static public landing page and read-only explorer console for GitHub Pages is
also included under [website/](./website) and deployed via
[Deploy GitHub Pages](./.github/workflows/pages.yml). It contains no secrets or
credentials and connects only to a user-specified HTTPS explorer endpoint (or
local loopback `http://127.0.0.1:8081`). To allow cross-origin requests from a
static frontend, configure `cors_allowed_origins` (for example
`["https://davisyoda1-prog.github.io"]`) in `nexus-explorer.json`; wildcard
`*` is rejected, and `allow_private_network: true` may be enabled for local
loopback testing in Chromium-based browsers.

Create a separate hybrid miner wallet and start useful-work automation:

```shell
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
useful-work proof per block, follows the longest valid branch, and locally
finalizes blocks after 64 descendants.

This is suitable for an alpha public testnet, not a value-bearing mainnet. The
current node implements bounded longest-valid-chain reorganization, but the
64-block checkpoint is local deterministic finality rather than Byzantine
finality. Mainnet additionally requires TLS termination, independent security
and economic audits, distributed monitoring, and applicable legal and tax
review.

### The Nexus gold  Assurance through Open Science

We believe a zkVM must provide an efficient proving mechanism without compromising on security and correctness. A zkVM cannot provide transparency without being transparent itself. Every component of a zkVM should be powered by fully and publicly specified cryptographic components, with careful analysis of security and performance.

The Nexus zkVM features no code obfuscation, no proprietary components, and no closed-source code.

### Modular and Extensible

The Nexus zkVM is designed to be defense in depth  and extensible, with highly optimized isolated components. Configured out of the box with thoroughly-analyzed, sensible defaults (such as the choice of prover and the memory model) that will work for most users, developers can feel confident in the security and performance of the zkVM whatever their application.

That said, the Nexus zkVM is also designed to be extensible. Source-available code and consistent development by the Nexus team enables support for new languages, new precompiles, and new provers as the state-of-the-art advances, all with no vendor lock-in.

### Learn More

See our zkVM documentation, including guides and walkthroughs, at .
