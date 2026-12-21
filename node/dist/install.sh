#!/usr/bin/env bash
set -euo pipefail

bundle_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install_dir="$HOME/.local/bin"
config_dir="$HOME/nexus-gold"

mkdir -p "$install_dir" "$config_dir"
install -m 0755 "$bundle_dir/nexus-node" "$install_dir/nexus-node"
install -m 0755 "$bundle_dir/nexus-wallet" "$install_dir/nexus-wallet"

if [[ ! -f "$config_dir/nexus-node.json" ]]; then
    install -m 0644 "$bundle_dir/nexus-node.json" "$config_dir/nexus-node.json"
    sed -i "s|/home/CHROMEBOOK_USER|$HOME|" "$config_dir/nexus-node.json"
fi

case ":$PATH:" in
    *":$install_dir:"*) ;;
    *)
        printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$HOME/.bashrc"
        ;;
esac

echo "Nexus Gold testnet node installed."
echo "Start it with:"
echo "  source \"$HOME/.bashrc\""
echo "  nexus-node --config \"$config_dir/nexus-node.json\""
echo "Create an encrypted wallet with:"
echo "  nexus-wallet create"
