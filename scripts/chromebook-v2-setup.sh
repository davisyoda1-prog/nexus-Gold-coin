#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${NEXUS_REPO_URL:-https://github.com/davisyoda1-prog/nexus-Gold-coin.git}"
REPO_BRANCH="${NEXUS_REPO_BRANCH:-nexus-gold-testnet-v0.1.0}"
if [[ -n "${NEXUS_REPO_DIR:-}" ]]; then
    REPO_DIR="$NEXUS_REPO_DIR"
elif [[ -d "$HOME/nexus-Gold-coin/.git" ]]; then
    REPO_DIR="$HOME/nexus-Gold-coin"
elif [[ -d "$HOME/nexus-gold-source/.git" ]]; then
    REPO_DIR="$HOME/nexus-gold-source"
else
    REPO_DIR="$HOME/nexus-Gold-coin"
fi
WALLET_DIR="$HOME/.nexus-gold"
CONFIG_DIR="$HOME/nexus-gold"
BIN_DIR="$HOME/.local/bin"
DATA_DIR="$CONFIG_DIR/data-v2.1"
TOKEN_FILE="$CONFIG_DIR/admin-token"
SKIP_USB_BACKUP=false
OVERWRITE_CONFIGS=false

for arg in "$@"; do
    case "$arg" in
        --skip-usb-backup)
            SKIP_USB_BACKUP=true
            ;;
        --overwrite-configs)
            OVERWRITE_CONFIGS=true
            ;;
        -h|--help)
            cat <<'EOF'
Usage: chromebook-v2-setup.sh [--skip-usb-backup] [--overwrite-configs]

Safely backs up existing v2 hybrid wallets to a Linux-shared USB drive,
updates and builds the Nexus Gold v2 binaries, generates isolated v2 configs
when missing (preserving existing configs unless --overwrite-configs is given),
and installs simple launcher commands in ~/.local/bin.
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

if [[ -f "$HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
fi

for cmd in git cargo python3 openssl cmp; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Missing required tool: $cmd" >&2
        echo "Install prerequisites on Debian/Chromebook Linux with:" >&2
        echo "  sudo apt-get update && sudo apt-get install -y git curl build-essential pkg-config libssl-dev python3 openssl" >&2
        exit 1
    fi
done

OWNER_WALLET="$WALLET_DIR/owner-wallet-v2.json"
FAUCET_WALLET="$WALLET_DIR/faucet-wallet-v2.json"
MINER_WALLET="$WALLET_DIR/miner-wallet-v2.json"

for wallet in "$OWNER_WALLET" "$FAUCET_WALLET" "$MINER_WALLET"; do
    if [[ ! -f "$wallet" ]]; then
        echo "Missing encrypted v2 wallet: $wallet" >&2
        echo "Create missing v2 wallets before running setup (existing wallets are never overwritten):" >&2
        echo "  nexus-wallet --wallet \"$wallet\" create" >&2
        exit 1
    fi
done

if [[ "$SKIP_USB_BACKUP" != true ]]; then
    USB_CANDIDATES=()
    for removable_root in /mnt/chromeos/removable /mnt/shared/removable; do
        if [[ -d "$removable_root" ]]; then
            while IFS= read -r -d '' entry; do
                if [[ -d "$entry" ]]; then
                    USB_CANDIDATES+=("$entry")
                fi
            done < <(find "$removable_root" -mindepth 1 -maxdepth 1 -print0)
        fi
    done
    if [[ ${#USB_CANDIDATES[@]} -eq 0 ]]; then
        echo "No Linux-shared USB drive found under /mnt/chromeos/removable/ or /mnt/shared/removable/." >&2
        echo "1. Plug in your USB stick." >&2
        echo "2. Open ChromeOS Files -> right-click the USB drive -> Share with Linux." >&2
        echo "3. Re-run this script (or pass --skip-usb-backup only if you already verified another offline backup)." >&2
        exit 1
    fi
    if [[ ${#USB_CANDIDATES[@]} -gt 1 ]]; then
        echo "Multiple USB drives found:" >&2
        printf '  %s\n' "${USB_CANDIDATES[@]}" >&2
        echo "Leave only the intended backup USB shared with Linux and re-run." >&2
        exit 1
    fi
    USB_DIR="${USB_CANDIDATES[0]}"
    BACKUP_DIR="$USB_DIR/nexus-gold-v2-backup"
    mkdir -p "$BACKUP_DIR"
    for name in owner-wallet-v2.json faucet-wallet-v2.json miner-wallet-v2.json; do
        src="$WALLET_DIR/$name"
        dst="$BACKUP_DIR/$name"
        if [[ -f "$dst" ]] && ! cmp -s "$src" "$dst"; then
            echo "Refusing to overwrite different existing backup at $dst" >&2
            exit 1
        fi
        cp "$src" "$dst"
    done
    sync
    for name in owner-wallet-v2.json faucet-wallet-v2.json miner-wallet-v2.json; do
        if cmp -s "$WALLET_DIR/$name" "$BACKUP_DIR/$name"; then
            echo "VERIFIED USB BACKUP: $name"
        else
            echo "USB BACKUP VERIFICATION FAILED: $name" >&2
            exit 1
        fi
    done
fi

if [[ -d "$REPO_DIR/.git" ]]; then
    if ! git -C "$REPO_DIR" diff --quiet || ! git -C "$REPO_DIR" diff --cached --quiet; then
        echo "Repository at $REPO_DIR has uncommitted local changes; refusing to overwrite them." >&2
        exit 1
    fi
    git -C "$REPO_DIR" fetch origin "$REPO_BRANCH"
    git -C "$REPO_DIR" checkout "$REPO_BRANCH"
    git -C "$REPO_DIR" merge --ff-only "origin/$REPO_BRANCH"
else
    git clone --branch "$REPO_BRANCH" "$REPO_URL" "$REPO_DIR"
fi

echo "Building Nexus Gold v2 release binaries (this may take a few minutes)..."
(
    cd "$REPO_DIR"
    cargo build --locked --release \
        -p nexus-node \
        -p nexus-wallet \
        -p nexus-faucet \
        -p nexus-explorer \
        -p nexus-miner
)

mkdir -p "$BIN_DIR" "$CONFIG_DIR" "$DATA_DIR" "$CONFIG_DIR/miner-inputs"
for binary in nexus-node nexus-wallet nexus-faucet nexus-explorer nexus-miner; do
    install -m 0755 "$REPO_DIR/target/release/$binary" "$BIN_DIR/$binary"
done

if [[ ! -f "$TOKEN_FILE" ]]; then
    (
        umask 077
        openssl rand -hex 32 > "$TOKEN_FILE"
    )
fi
chmod 0600 "$TOKEN_FILE"

echo "Verifying encrypted v2 wallet addresses (prompts for each wallet password)..."
echo "1/3: Unlock Owner wallet ($OWNER_WALLET)"
OWNER_ADDRESS="$("$BIN_DIR/nexus-wallet" --wallet "$OWNER_WALLET" address)"
echo "2/3: Unlock Faucet wallet ($FAUCET_WALLET)"
FAUCET_ADDRESS="$("$BIN_DIR/nexus-wallet" --wallet "$FAUCET_WALLET" address)"
echo "3/3: Unlock Miner wallet ($MINER_WALLET)"
MINER_ADDRESS="$("$BIN_DIR/nexus-wallet" --wallet "$MINER_WALLET" address)"

# Note: this creates a standalone local v2 genesis from your own owner/faucet
# addresses unless the tracked templates already specify a shared public genesis.
# To join a multi-node public testnet, copy its published genesis parameters
# into ~/nexus-gold/nexus-node-v2.json and ~/nexus-gold/nexus-faucet-v2.json
# instead of generating per-operator genesis addresses.

export NEXUS_REPO_DIR="$REPO_DIR"
export NEXUS_CONFIG_DIR="$CONFIG_DIR"
export NEXUS_DATA_DIR="$DATA_DIR"
export NEXUS_OWNER_ADDR="$OWNER_ADDRESS"
export NEXUS_FAUCET_ADDR="$FAUCET_ADDRESS"
export NEXUS_OWNER_WALLET="$OWNER_WALLET"
export NEXUS_FAUCET_WALLET="$FAUCET_WALLET"
export NEXUS_MINER_WALLET="$MINER_WALLET"
export NEXUS_OVERWRITE_CONFIGS="$OVERWRITE_CONFIGS"

python3 - <<'PY'
import json
import os
from pathlib import Path

repo = Path(os.environ["NEXUS_REPO_DIR"])
cfg = Path(os.environ["NEXUS_CONFIG_DIR"])
owner_addr = os.environ["NEXUS_OWNER_ADDR"]
faucet_addr = os.environ["NEXUS_FAUCET_ADDR"]
overwrite = os.environ.get("NEXUS_OVERWRITE_CONFIGS") == "true"

node_path = cfg / "nexus-node-v2.json"
template_node = json.loads((repo / "node/nexus-node.example.json").read_text(encoding="utf-8"))
v21_network = template_node["network_name"]
if overwrite or not node_path.exists():
    node_cfg = dict(template_node)
    if node_cfg["treasury_address"].startswith("REPLACE_"):
        node_cfg["treasury_address"] = owner_addr
    if node_cfg["faucet_address"].startswith("REPLACE_"):
        node_cfg["faucet_address"] = faucet_addr
    node_cfg["data_dir"] = os.environ["NEXUS_DATA_DIR"]
    node_path.write_text(json.dumps(node_cfg, indent=2) + "\n", encoding="utf-8")
else:
    node_cfg = json.loads(node_path.read_text(encoding="utf-8"))
    faucet_cfg = json.loads(faucet_path.read_text(encoding="utf-8")) if (cfg / "nexus-faucet-v2.json").exists() else {}
    old_faucet_addr = faucet_cfg.get("faucet_address")
    if node_cfg.get("network_name") == "nexus-gold-public-testnet-v2-pqc" or (
        node_cfg.get("network_name") == v21_network
        and template_node["faucet_address"].startswith("REPLACE_")
        and old_faucet_addr
        and old_faucet_addr != faucet_addr
        and node_cfg.get("faucet_address") == old_faucet_addr
    ):
        node_cfg["network_name"] = v21_network
        node_cfg["data_dir"] = os.environ["NEXUS_DATA_DIR"]
        if template_node["treasury_address"].startswith("REPLACE_"):
            node_cfg["treasury_address"] = owner_addr
        else:
            node_cfg["treasury_address"] = template_node["treasury_address"]
        if template_node["faucet_address"].startswith("REPLACE_"):
            node_cfg["faucet_address"] = faucet_addr
        else:
            node_cfg["faucet_address"] = template_node["faucet_address"]
        node_path.write_text(json.dumps(node_cfg, indent=2) + "\n", encoding="utf-8")

faucet_path = cfg / "nexus-faucet-v2.json"
template_faucet = json.loads((repo / "faucet/nexus-faucet.example.json").read_text(encoding="utf-8"))
if overwrite or not faucet_path.exists():
    faucet_cfg = dict(template_faucet)
    if faucet_cfg["faucet_address"].startswith("REPLACE_"):
        faucet_cfg["faucet_address"] = faucet_addr
    faucet_cfg["wallet_path"] = os.environ["NEXUS_FAUCET_WALLET"]
    faucet_cfg["ledger_path"] = str(cfg / "faucet-claims-v2.1.jsonl")
    faucet_path.write_text(json.dumps(faucet_cfg, indent=2) + "\n", encoding="utf-8")
    os.chmod(faucet_path, 0o600)
else:
    faucet_cfg = json.loads(faucet_path.read_text(encoding="utf-8"))
    if faucet_cfg.get("network_name") == "nexus-gold-public-testnet-v2-pqc" or (
        faucet_cfg.get("network_name") == v21_network
        and template_faucet["faucet_address"].startswith("REPLACE_")
        and faucet_cfg.get("wallet_path") == os.environ["NEXUS_FAUCET_WALLET"]
        and faucet_cfg.get("faucet_address") != faucet_addr
    ):
        faucet_cfg["network_name"] = v21_network
        faucet_cfg["wallet_path"] = os.environ["NEXUS_FAUCET_WALLET"]
        faucet_cfg["ledger_path"] = str(cfg / "faucet-claims-v2.1.jsonl")
        if template_faucet["faucet_address"].startswith("REPLACE_"):
            faucet_cfg["faucet_address"] = faucet_addr
        else:
            faucet_cfg["faucet_address"] = template_faucet["faucet_address"]
        faucet_path.write_text(json.dumps(faucet_cfg, indent=2) + "\n", encoding="utf-8")
        os.chmod(faucet_path, 0o600)

explorer_path = cfg / "nexus-explorer-v2.json"
if overwrite or not explorer_path.exists():
    explorer_cfg = json.loads((repo / "explorer/nexus-explorer.example.json").read_text(encoding="utf-8"))
    explorer_cfg["cors_allowed_origins"] = ["https://davisyoda1-prog.github.io"]
    explorer_cfg["allow_private_network"] = True
    explorer_path.write_text(json.dumps(explorer_cfg, indent=2) + "\n", encoding="utf-8")
else:
    explorer_cfg = json.loads(explorer_path.read_text(encoding="utf-8"))
    updated = False
    if "cors_allowed_origins" not in explorer_cfg:
        explorer_cfg["cors_allowed_origins"] = ["https://davisyoda1-prog.github.io"]
        updated = True
    if "allow_private_network" not in explorer_cfg:
        explorer_cfg["allow_private_network"] = True
        updated = True
    if updated:
        explorer_path.write_text(json.dumps(explorer_cfg, indent=2) + "\n", encoding="utf-8")

miner_path = cfg / "nexus-miner-v2.json"
if overwrite or not miner_path.exists():
    miner_cfg = json.loads((repo / "miner/nexus-miner.example.json").read_text(encoding="utf-8"))
    miner_cfg["wallet_path"] = os.environ["NEXUS_MINER_WALLET"]
    miner_cfg["private_input_dir"] = str(cfg / "miner-inputs")
    miner_path.write_text(json.dumps(miner_cfg, indent=2) + "\n", encoding="utf-8")
    os.chmod(miner_path, 0o600)
else:
    miner_cfg = json.loads(miner_path.read_text(encoding="utf-8"))
    if miner_cfg.get("network_name") == "nexus-gold-public-testnet-v2-pqc":
        miner_cfg["network_name"] = v21_network
        miner_path.write_text(json.dumps(miner_cfg, indent=2) + "\n", encoding="utf-8")
        os.chmod(miner_path, 0o600)
PY

cat > "$BIN_DIR/nexus-v2-node" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
export NEXUS_NODE_ADMIN_TOKEN="$(cat "$HOME/nexus-gold/admin-token")"
exec "$HOME/.local/bin/nexus-node" --config "$HOME/nexus-gold/nexus-node-v2.json" "$@"
EOF

cat > "$BIN_DIR/nexus-v2-faucet" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exec "$HOME/.local/bin/nexus-faucet" --config "$HOME/nexus-gold/nexus-faucet-v2.json" "$@"
EOF

cat > "$BIN_DIR/nexus-v2-explorer" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exec "$HOME/.local/bin/nexus-explorer" --config "$HOME/nexus-gold/nexus-explorer-v2.json" "$@"
EOF

cat > "$BIN_DIR/nexus-v2-miner" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
export NEXUS_NODE_ADMIN_TOKEN="$(cat "$HOME/nexus-gold/admin-token")"
exec "$HOME/.local/bin/nexus-miner" --config "$HOME/nexus-gold/nexus-miner-v2.json" "$@"
EOF

chmod 0755 \
    "$BIN_DIR/nexus-v2-node" \
    "$BIN_DIR/nexus-v2-faucet" \
    "$BIN_DIR/nexus-v2-explorer" \
    "$BIN_DIR/nexus-v2-miner"

if [[ -f "$HOME/.bashrc" ]] && ! grep -qF '$HOME/.local/bin' "$HOME/.bashrc"; then
    printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$HOME/.bashrc"
elif [[ ! -f "$HOME/.bashrc" ]]; then
    printf 'export PATH="$HOME/.local/bin:$PATH"\n' > "$HOME/.bashrc"
fi

echo
echo "=== Nexus Gold v2.1 setup complete ==="
echo "Owner address:  $OWNER_ADDRESS"
echo "Faucet address: $FAUCET_ADDRESS"
echo "Miner address:  $MINER_ADDRESS"
echo
echo "Open 4 terminal tabs and run one command per tab:"
echo "  1. source ~/.bashrc && nexus-v2-node"
echo "  2. source ~/.bashrc && nexus-v2-faucet"
echo "  3. source ~/.bashrc && nexus-v2-explorer   (open http://127.0.0.1:8081)"
echo "  4. source ~/.bashrc && nexus-v2-miner      (mines posted jobs or the protocol fallback job automatically)"
