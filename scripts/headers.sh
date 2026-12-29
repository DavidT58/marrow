#!/usr/bin/env bash
# libmarrow_headers: VRF draft 03, Sum6KES, Ed25519 and BLAKE2b for headers.
#
# From the repository root: bash scripts/headers.sh fetch|build|check
#   fetch  download and check the pinned inputs, fill the Cargo cache
#   build  offline: write pkg/headers/lib/libmarrow_headers.a
#   check  offline: run the public vectors against the built library
#
# Pinned inputs:
#   Cardano libsodium fork, ISC, https://github.com/IntersectMBO/libsodium
#     commit dbb48cce5429cb6585c9034f002568964f1ce567 (the cardano-node pin)
#   kes-summed-ed25519 0.2.1, Apache-2.0, https://github.com/input-output-hk/kes
#     (equal to commit 57d2f944ae87bc9d9281521f910caf3bf4976a68)
#   Its Rust dependencies, locked with checksums in native/headers/Cargo.lock
set -euo pipefail

readonly sodium_rev=dbb48cce5429cb6585c9034f002568964f1ce567
readonly sodium_sha256=e4f29ae3c16037e484bb69e3fa22a5565c42adf497f8f88e61ff8d9486ab863e
readonly manifest=native/headers/Cargo.toml

cache="${MARROW_CACHE:?MARROW_CACHE is not set}/headers"
archive="$cache/libsodium-$sodium_rev.tar.gz"
sodium="$cache/libsodium-$sodium_rev"

fetch() {
    if [[ ! -f $archive ]]; then
        curl --fail --location --silent --show-error --proto '=https' \
            --output "$archive.part" \
            "https://github.com/IntersectMBO/libsodium/archive/$sodium_rev.tar.gz"
        echo "$sodium_sha256  $archive.part" | sha256sum --check --quiet
        mv "$archive.part" "$archive"
    fi
    echo "$sodium_sha256  $archive" | sha256sum --check --quiet
    cargo fetch --locked --manifest-path "$manifest"
}

# The archive carries a generated configure script, so no autotools are needed.
build_sodium() {
    if [[ -f "$sodium/lib/libsodium.a" ]]; then
        return
    fi
    echo "$sodium_sha256  $archive" | sha256sum --check --quiet
    work=$(mktemp -d "$cache/sodium-build.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    tar -xzf "$archive" -C "$work" --strip-components=1
    (
        cd "$work"
        ./configure --prefix="$work/prefix" --disable-shared --enable-static \
            --with-pic --disable-pie --disable-dependency-tracking CFLAGS=-O2
        make -j"${MARROW_JOBS:-2}"
        make install
    ) >"$cache/libsodium-build.log"
    mv "$work/prefix" "$sodium"
}

build() {
    build_sodium
    MARROW_SODIUM_LIB="$sodium/lib" CARGO_TARGET_DIR="$cache/target" \
        cargo build --frozen --release --manifest-path "$manifest"
    install -D -m 644 "$cache/target/release/libmarrow_headers.a" \
        pkg/headers/lib/libmarrow_headers.a
}

# The same C program twice: optimized, and with AddressSanitizer.
check() {
    work=$(mktemp -d "$cache/check.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    local flags
    for flags in -O2 '-O1 -g -fsanitize=address'; do
        # shellcheck disable=SC2086 # flags is a list of words
        "${CC:-cc}" -std=c11 -Wall -Wextra -Werror $flags -Inative/headers \
            native/headers/check.c pkg/headers/lib/libmarrow_headers.a -o "$work/check"
        "$work/check"
    done
}

mkdir -p "$cache"
# One run at a time: scratch copies on one host share this cache.
exec {lock}>"$cache/lock"
flock "$lock"

case "${1:-}" in
    fetch | build | check) "$1" ;;
    *)
        echo "usage: bash scripts/headers.sh fetch|build|check" >&2
        exit 2
        ;;
esac
