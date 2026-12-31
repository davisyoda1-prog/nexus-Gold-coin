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

Status endpoints are bound to the local host:

```shell
curl http://127.0.0.1:8080/v1/status
curl http://127.0.0.1:8081/v1/status
curl http://127.0.0.1:8082/v1/status
curl http://127.0.0.1:8080/metrics
```

For a public VPS, `deploy/Caddyfile` is an optional Caddy reverse proxy for
the first node. Set `NEXUS_PUBLIC_HOST` in Caddy's service environment to a
DNS name pointing to the VPS, then configure Caddy to load that file. Open
ports 80 and 443 for automatic certificate issuance and HTTPS. It requires
TLS 1.3, overwrites `X-Forwarded-For` with `{remote_host}` to prevent client
rate-limit spoofing, sets defensive response headers, and denies `/metrics`,
`/v1/mine`, and `/v1/peers`; use those endpoints only from the host via
`127.0.0.1:8080`. Keep the Compose host ports bound to loopback and restrict
direct access with firewall rules. The other two nodes remain local unless
separately configured.

The node sees the proxy as its client unless its trusted proxies are explicitly
configured. Do not trust forwarded client IPs from arbitrary hosts. Keep admin
tokens out of public requests, and never send them over unencrypted networks.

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
