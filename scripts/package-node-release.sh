#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 ]]; then
    echo "usage: $0 <architecture> <nexus-node-binary> <nexus-wallet-binary> <output-directory>" >&2
    exit 2
fi

architecture="$1"
node_binary="$2"
wallet_binary="$3"
output_dir="$4"
bundle_name="nexus-gold-testnet-linux-$architecture"
staging_dir="$output_dir/$bundle_name"
archive="$output_dir/$bundle_name.tar.gz"

test -x "$node_binary"
test -x "$wallet_binary"
rm -rf "$staging_dir"
mkdir -p "$staging_dir"

install -m 0755 "$node_binary" "$staging_dir/nexus-node"
install -m 0755 "$wallet_binary" "$staging_dir/nexus-wallet"
install -m 0755 node/dist/install.sh "$staging_dir/install.sh"
install -m 0644 node/dist/INSTALL.txt "$staging_dir/INSTALL.txt"
sed "s|\\.nexus-gold-testnet|/home/CHROMEBOOK_USER/nexus-gold/data|" \
    node/nexus-node.example.json > "$staging_dir/nexus-node.json"

tar -C "$output_dir" -czf "$archive" "$bundle_name"
(
    cd "$output_dir"
    sha256sum "$(basename "$archive")" > "$(basename "$archive").sha256"
)
rm -rf "$staging_dir"
