#!/bin/sh

set -e
eval `ssh-agent -s`
printf '%s\n' "$deploy_key" | ssh-add -
echo
cargo update
