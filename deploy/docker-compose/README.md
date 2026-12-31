# Three-node bootstrap network

This deployment runs three hardened Nexus Gold public-testnet nodes on one
Docker host. It is provider-neutral and intended as the first bootstrap
topology before placing nodes on separate VPS providers.

## Start

Public testnet v2 resets genesis for mandatory Ed25519 plus ML-DSA-65
authorization. Before starting, replace the PQC owner and faucet address
placeholders in all three files under `nodes/` with addresses from newly
generated, separately backed-up version 2 wallets. The placeholders
intentionally make node startup fail closed.

```shell
cd deploy/docker-compose
install -m 0600 .env.example .env
sed -i "s|^NEXUS_NODE_ADMIN_TOKEN=.*|NEXUS_NODE_ADMIN_TOKEN=$(openssl rand -hex 32)|" .env
docker compose config --quiet
docker compose up --build -d
docker compose ps
```

Status endpoints are bound to the local host (leaving port `8081` free for `nexus-explorer`):

```shell
curl http://127.0.0.1:8080/v1/status
curl http://127.0.0.1:8082/v1/status
curl http://127.0.0.1:8083/v1/status
curl http://127.0.0.1:8080/metrics
```

For a public VPS, `deploy/Caddyfile` is an optional Caddy reverse proxy for
the first node, and `deploy/Caddyfile.explorer` is an optional TLS 1.3 reverse
proxy for `nexus-explorer` on `127.0.0.1:8081`. Set `NEXUS_PUBLIC_HOST` (or
`NEXUS_EXPLORER_HOST`) in Caddy's service environment to a DNS name pointing to
the VPS, then configure Caddy to load the file. Open ports 80 and 443 for
automatic certificate issuance and HTTPS. Both Caddyfiles require TLS 1.3,
overwrite `X-Forwarded-For` with `{remote_host}` to prevent client rate-limit
spoofing, and set defensive response headers; `deploy/Caddyfile` also denies
`/metrics`, `/v1/mine`, and `/v1/peers` (use those only locally via
`127.0.0.1:8080`). Keep the Compose host ports bound to loopback and restrict
direct access with firewall rules.

The node sees the proxy as its client unless its trusted proxies are explicitly
configured. Do not trust forwarded client IPs from arbitrary hosts. Keep admin
tokens out of public requests, and never send them over unencrypted networks.

## Multi-host bootstrap deployment (separate VPS hosts)

To move from single-host Compose to independent bootstrap nodes across separate
providers:

1. Generate one shared v2 `treasury_address` and `faucet_address` from offline
   hardware/Chromebook-backed wallets and commit or distribute the identical
   genesis economics across all three nodes.
2. On each host, bind `nexus-node` to `127.0.0.1:8080`, run Caddy with
   `deploy/Caddyfile` in front of it, and allow only `80/tcp` and `443/tcp`
   (plus SSH) in the host firewall (`ufw` / cloud security group).
3. List each node's `https://<host-n>` URL in `public_url` and the other two
   `https://` bootstrap URLs in `peers` (keep `trusted_proxy_ips` restricted to
   `["127.0.0.1", "::1"]`).

## Prometheus alerting

An optional hardened Prometheus stack with alert rules for node downtime,
finality partitions (`nexus_fork_rejected_finality_total`), authentication
failures, rate-limit surges, and rejected work/transactions lives under
`deploy/monitoring/`:

```shell
cd deploy/docker-compose
docker compose -f compose.yml -f ../monitoring/compose.monitoring.yml up -d
```

Prometheus listens strictly on `http://127.0.0.1:9090` (never expose port 9090
publicly). For multi-host VPS setups, scrape each host over an encrypted private
mesh (WireGuard/Tailscale) or SSH tunnel rather than exposing `/metrics` over
the public internet.

## Chaos & soak testing

Run the 3-node multi-peer chaos test (gossip, partition/reorg recovery, finality
conflict alerts, and snapshot restart):

```shell
cargo test --locked --release -p nexus-node --test chaos_soak
```

Run the extended multi-round soak test (configure rounds via
`NEXUS_CHAOS_ROUNDS`, default `20`):

```shell
NEXUS_CHAOS_ROUNDS=20 cargo test --locked --release -p nexus-node --test chaos_soak -- --ignored --nocapture
```

## Administrative requests

Mining and dynamic peer registration require the bearer token stored in `.env`:

```shell
set -a
source .env
set +a

curl -X POST http://127.0.0.1:8080/v1/peers \
  -H "Authorization: Bearer $NEXUS_NODE_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url":"http://PUBLIC_IP_ADDRESS:8080"}'
```

The wallet reads the same environment variable for `nexus-wallet mine`. Never
put the token in repository files, screenshots, shell history, or chat.

## Backup

Stop writes before taking a consistent volume backup:

```shell
docker compose stop
docker run --rm \
  -v nexus-gold-bootstrap_bootstrap-1-data:/data:ro \
  -v "$PWD/backups:/backup" \
  debian:bookworm-slim \
  tar -C /data -czf /backup/bootstrap-1-$(date +%Y%m%d%H%M%S).tar.gz .
docker compose start
```

Repeat for the other two volumes. Store backups encrypted and off-host. Test
restoration before relying on them.

## Stop

```shell
docker compose down
```

Do not use `docker compose down --volumes` unless permanently deleting all local
chain data is intentional.
