#!/usr/bin/env bash
# Pinned public inputs of the six network profiles (fixtures/profiles/manifest.json).
#
# From the repository root: bash scripts/profiles.sh fetch|check|reference
#   fetch      download and verify every pinned input into $MARROW_CACHE/profiles
#   check      offline: recompute the reference genesis hashes and compare every declared setting
#   reference  also recompute the genesis hashes with the pinned reference cardano-cli releases
#              (downloads about 750 MB of release archives once)
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
    fetch | check | reference) ;;
    *)
        echo "usage: bash scripts/profiles.sh fetch|check|reference" >&2
        exit 2
        ;;
esac
cache="${MARROW_CACHE:?MARROW_CACHE is not set}/profiles"
mkdir -p "$cache"
# One run at a time: scratch copies on one host share this cache.
exec {lock}>"$cache/lock"
flock "$lock"
exec python3 fixtures/profiles/pins.py "$1"
