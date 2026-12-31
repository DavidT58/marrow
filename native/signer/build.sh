#!/usr/bin/env bash
# libmarrow_signer: VRF draft-03 proofs, Sum6KES signing and key wiping, for marrow-signer only.
#
# From the repository root, after `source $MARROW_CACHE/env`: bash native/signer/build.sh fetch|build|check
#   fetch  fill the Cargo cache from native/signer/Cargo.lock
#   build  offline: write pkg/signer/lib/libmarrow_signer.a (after scripts/headers.sh build)
#   check  offline: run the public vectors against the built library
#
# Pinned inputs:
#   Cardano libsodium fork, ISC: the build of scripts/headers.sh
#   kes-summed-ed25519 0.2.1, Apache-2.0, https://github.com/input-output-hk/kes
#   Its Rust dependencies, locked with checksums in native/signer/Cargo.lock
set -euo pipefail
source scripts/clean-env.sh

readonly manifest=native/signer/Cargo.toml

cache="${MARROW_CACHE:?MARROW_CACHE is not set}"
# The pin of scripts/headers.sh, which builds this library.
sodium_rev=$(sed -n 's/^readonly sodium_rev=//p' scripts/headers.sh)
sodium="$cache/headers/libsodium-$sodium_rev/lib"
target="$cache/signer/target"

fetch() {
    cargo fetch --locked --manifest-path "$manifest"
}

build() {
    if [[ ! -f "$sodium/libsodium.a" ]]; then
        echo 'libsodium is missing: run bash scripts/headers.sh build first' >&2
        exit 1
    fi
    MARROW_SODIUM_LIB="$sodium" CARGO_TARGET_DIR="$target" \
        cargo build --frozen --release --manifest-path "$manifest"
    localize "$target/release/libmarrow_signer.a"
}

# Each Rust static library carries the same std symbols, so libmarrow_headers cannot link beside
# the one that cargo writes. Link the members that the exports need into one object, then make
# every other symbol local.
localize() {
    work=$(mktemp -d "$cache/signer/link.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    local exports
    exports=$(sed -n 's/^int32_t \(marrow_signer_[a-z_]*\)(.*/\1/p' native/signer/marrow_signer.h)
    # shellcheck disable=SC2046,SC2086 # each name is one word
    ld -r --force-group-allocation -o "$work/marrow_signer.o" $(printf -- '-u %s ' $exports) "$1"
    # shellcheck disable=SC2046,SC2086
    objcopy $(printf -- '--keep-global-symbol=%s ' $exports) "$work/marrow_signer.o"
    mkdir -p pkg/signer/lib
    rm -f pkg/signer/lib/libmarrow_signer.a
    ar rcsD pkg/signer/lib/libmarrow_signer.a "$work/marrow_signer.o"
}

# The same C program twice: optimized, and with AddressSanitizer.
check() {
    work=$(mktemp -d "$cache/signer/check.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    local flags
    for flags in -O2 '-O1 -g -fsanitize=address'; do
        # shellcheck disable=SC2086 # flags is a list of words
        "${CC:-cc}" -std=c11 -Wall -Wextra -Werror $flags -Inative/signer \
            native/signer/check.c pkg/signer/lib/libmarrow_signer.a -o "$work/check"
        "$work/check"
    done
}

mkdir -p "$cache/signer"
# One run at a time: scratch copies on one host share this cache.
exec {lock}>"$cache/signer/lock"
flock "$lock"

case "${1:-}" in
    fetch | build | check) "$1" ;;
    *)
        echo "usage: bash native/signer/build.sh fetch|build|check" >&2
        exit 2
        ;;
esac
