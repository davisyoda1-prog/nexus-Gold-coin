#!/usr/bin/env bash
set -euo pipefail

bundle_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install_dir="$HOME/.local/bin"
config_dir="$HOME/nexus-gold"
token_file="$config_dir/admin-token"

mkdir -p "$install_dir" "$config_dir"
install -m 0755 "$bundle_dir/nexus-node" "$install_dir/nexus-node"
install -m 0755 "$bundle_dir/nexus-wallet" "$install_dir/nexus-wallet"
install -m 0755 "$bundle_dir/nexus-faucet" "$install_dir/nexus-faucet"
install -m 0755 "$bundle_dir/nexus-explorer" "$install_dir/nexus-explorer"
install -m 0755 "$bundle_dir/nexus-miner" "$install_dir/nexus-miner"

if [[ ! -f "$config_dir/nexus-node.json" ]]; then
    install -m 0644 "$bundle_dir/nexus-node.json" "$config_dir/nexus-node.json"
fi
if [[ ! -f "$config_dir/nexus-faucet.json" ]]; then
    install -m 0600 "$bundle_dir/nexus-faucet.json" "$config_dir/nexus-faucet.json"
fi
if [[ ! -f "$config_dir/nexus-explorer.json" ]]; then
    install -m 0644 "$bundle_dir/nexus-explorer.json" "$config_dir/nexus-explorer.json"
fi
if [[ ! -f "$config_dir/nexus-miner.json" ]]; then
    install -m 0600 "$bundle_dir/nexus-miner.json" "$config_dir/nexus-miner.json"
fi
if [[ ! -f "$token_file" ]]; then
    umask 077
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$token_file"
    printf '\n' >> "$token_file"
fi
chmod 0600 "$token_file"
if grep -qF "/home/CHROMEBOOK_USER" "$config_dir/nexus-node.json"; then
    sed -i "s|/home/CHROMEBOOK_USER|$HOME|" "$config_dir/nexus-node.json"
fi
if grep -qF "/home/CHROMEBOOK_USER" "$config_dir/nexus-faucet.json"; then
    sed -i "s|/home/CHROMEBOOK_USER|$HOME|g" "$config_dir/nexus-faucet.json"
fi
if grep -qF "/home/CHROMEBOOK_USER" "$config_dir/nexus-explorer.json"; then
    sed -i "s|/home/CHROMEBOOK_USER|$HOME|g" "$config_dir/nexus-explorer.json"
fi
if grep -qF "/home/CHROMEBOOK_USER" "$config_dir/nexus-miner.json"; then
    sed -i "s|/home/CHROMEBOOK_USER|$HOME|g" "$config_dir/nexus-miner.json"
fi

case ":$PATH:" in
    *":$install_dir:"*) ;;
    *)
        printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$HOME/.bashrc"
        ;;
esac

echo "Nexus Gold testnet node installed."
echo "Before starting v2, replace the PQC owner and faucet address placeholders."
echo "Start it with:"
echo "  export NEXUS_NODE_ADMIN_TOKEN=\"\$(cat \"$token_file\")\""
echo "  source \"$HOME/.bashrc\""
echo "  nexus-node --config \"$config_dir/nexus-node.json\""
echo "Create an encrypted wallet with:"
echo "  nexus-wallet create"
echo "Start the controlled faucet with:"
echo "  nexus-faucet --config \"$config_dir/nexus-faucet.json\""
echo "Start the read-only explorer with:"
echo "  nexus-explorer --config \"$config_dir/nexus-explorer.json\""
echo "Start useful-work mining with a separate miner wallet:"
echo "  nexus-miner --config \"$config_dir/nexus-miner.json\""
