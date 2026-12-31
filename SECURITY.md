# Security Policy

## Supported Scope

Security updates and testing currently target the active v2 post-quantum public
testnet branch (`nexus-gold-testnet-v0.1.0`):

| Component | Path | Status |
| --- | --- | --- |
| Consensus & hybrid PQC (`Ed25519` + `ML-DSA-65`) | `chain/` | Active (Alpha Testnet) |
| Persistent node, sync, gossip & RPC | `node/` | Active (Alpha Testnet) |
| Encrypted wallet CLI (`Argon2id` + `XChaCha20-Poly1305`) | `wallet/` | Active (Alpha Testnet) |
| Rate-limited faucet & ledger | `faucet/` | Active (Alpha Testnet) |
| Read-only explorer gateway | `explorer/` | Active (Alpha Testnet) |
| Bounded useful-work miner | `miner/` | Active (Alpha Testnet) |
| Static GitHub Pages frontend | `website/` | Active (Alpha Testnet) |

Version 1 (`Ed25519`-only) artifacts and state are unsupported and rejected by v2.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Please report suspected vulnerabilities privately via GitHub **Security →
Advisories → Report a vulnerability** on
`davisyoda1-prog/nexus-Gold-coin`.

When reporting, include:

- Component and commit/tag affected
- Clear reproduction steps or proof-of-concept
- Expected vs. actual security impact

## Operational Security Boundaries

- **Never commit or share** encrypted wallet JSON files, wallet passwords,
  private seeds, `NEXUS_NODE_ADMIN_TOKEN`, or private miner witness inputs.
- **Keep administrative and monitoring endpoints local** (`/v1/mine`,
  `/v1/peers`, `/metrics`), or enforce TLS 1.3 and explicit IP/header rules
  behind a reverse proxy such as `deploy/Caddyfile`.
- **Testnet notice:** Testnet `NXG` has no monetary value, and the alpha network
  still requires cumulative proof-cost weighting, fuzzing, and independent
  external audits prior to any value-bearing mainnet.
