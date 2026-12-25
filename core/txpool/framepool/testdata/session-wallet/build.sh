#!/usr/bin/env bash
# Builds SessionWallet on the unchanged LeanAccountBase.sol of kassandraoftroy/lean-account#27 and prints its
# runtime code, which is hexSessionWallet in condition_code_test.go of the pool.
# Usage: ./build.sh [new directory]    Needs git and forge (Foundry).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:-$(mktemp -d)/wallet}
[ ! -e "$dir" ] || { echo "$dir already exists" >&2; exit 1; }
get() { # directory, repository, commit
  git init -q "$1"
  git -C "$1" fetch -q --depth 1 "$2" "$3"
  git -C "$1" checkout -q FETCH_HEAD
}
get "$dir/lean-account" https://github.com/kassandraoftroy/lean-account a43a11e567546a78b16492cf8ab80b1027693a74 # head of pull request 27 on 25 Dec 2026
get "$dir/build/lib/openzeppelin-contracts" https://github.com/OpenZeppelin/openzeppelin-contracts fcbae5394ae8ad52d8e580a3477db99814b9d565 # v5.5.0, as pinned there
mkdir -p "$dir/build/src/libraries"
cp "$dir/lean-account/src/LeanAccountBase.sol" "$dir/build/src/"
cp "$dir/lean-account/src/libraries/DefaultAccount.sol" "$dir/build/src/libraries/"
cp "$here/Wallets.sol" "$dir/build/src/"
cp "$here/foundry.toml" "$dir/build/"
cd "$dir/build" && forge build -q && forge inspect SessionWallet deployedBytecode
