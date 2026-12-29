#!/usr/bin/env bash
# Run through make. Paths in the fixtures are relative to the workspace root.
set -euo pipefail
cd "$(dirname "$0")/.."
source "${MARROW_CACHE:-$HOME/.cache/marrow/m0}/env"
key=$(sha256sum tools/linux-amd64.sha256 | cut -d' ' -f1)
[[ $MARROW_TOOLCHAIN == "$MARROW_CACHE/toolchain-$key" ]] || { echo 'Toolchain pins changed. Run make fetch.' >&2; exit 1; }
export BLOOD_OFFLINE=1
export LD_LIBRARY_PATH=$PWD/pkg/plutus/lib:$LD_LIBRARY_PATH
bin=$PWD/.build/bin
mkdir -p "$bin"

case ${1-} in
    build)
        bash scripts/headers.sh build
        blood --frozen build marrow.main -o "$bin/marrow"
        ;;
    m0)
        # Do not let a cached pass count as a new execution of a native proof.
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        export BLOOD_DB=$work/store
        bash scripts/headers.sh build
        bash scripts/headers.sh check
        bash scripts/plutus.sh test
        packages=(pkg/{profiles,wire,headers,headercheck,plutus,bearer,transport,store})
        blood --frozen check "${packages[@]}"
        blood --frozen lint "${packages[@]}"
        blood --frozen test --engine native --release "${packages[@]}"
        blood --frozen test --engine native --release --asan pkg/headers pkg/plutus
        for name in profiles headercheck plutus store transport; do
            blood --frozen build "$name.main" -o "$bin/$name"
        done
        python3 tests/profiles.py "$bin/profiles"
        python3 tests/headers.py "$bin/headercheck"
        python3 tests/plutus.py "$bin/plutus"
        python3 tests/transport.py "$bin/transport"
        python3 tests/store.py "$bin/store"

        # Repeat the native proofs with no compiler, package cache or host root.
        iso=tools/isolate/isolate.py
        "$iso" run --data fixtures/headers -- "$bin/headercheck" \
            mainnet-conway-10882991.cbor mainnet-conway-10882991.json
        "$iso" run --data fixtures/plutus --lib pkg/plutus/lib/libmarrow_plutus_go.so \
            -- "$bin/plutus" vectors.json > "$work/outcomes.jsonl"
        "$iso" run -- "$bin/store"
        echo 'M0: offline build and acceptance checks passed'
        ;;
    *) echo 'usage: make build | make m0' >&2; exit 2 ;;
esac
