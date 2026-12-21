#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 <architecture> <nexus-node-binary> <output-directory>" >&2
    exit 2
fi

architecture="$1"
binary="$2"
output_dir="$3"
bundle_name="nexus-gold-testnet-linux-$architecture"
staging_dir="$output_dir/$bundle_name"
archive="$output_dir/$bundle_name.tar.gz"

test -x "$binary"
rm -rf "$staging_dir"
mkdir -p "$staging_dir"

install -m 0755 "$binary" "$staging_dir/nexus-node"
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
