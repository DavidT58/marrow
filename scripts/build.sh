#!/usr/bin/env bash
# Run through make. Paths in the fixtures are relative to the workspace root.
set -euo pipefail
cd "$(dirname "$0")/.."
source "${MARROW_CACHE:-$HOME/.cache/marrow/m0}/env"
source scripts/clean-env.sh
key=$(sha256sum tools/linux-amd64.sha256 | cut -d' ' -f1)
[[ $MARROW_TOOLCHAIN == "$MARROW_CACHE/toolchain-$key" ]] || { echo 'Toolchain pins changed. Run make fetch.' >&2; exit 1; }
export BLOOD_OFFLINE=1
export LD_LIBRARY_PATH=$PWD/pkg/plutus/lib:$LD_LIBRARY_PATH
bin=$PWD/.build/bin
mkdir -p "$bin"

case ${1-} in
    build | m1 | check)
        bash scripts/headers.sh build
        bash scripts/plutus.sh build
        blood --frozen build marrow.main -o "$bin/marrow"
        if [[ $1 != build ]]; then
            if [[ $1 == m1 ]]; then
                packages=(pkg/{profiles,parameters,genesis,topology,wire,blocks,eras,handshake,offercheck,exchange,txwire,localtx,localquery,txseq,transaction,outputs,peer,download})
            else
                packages=(pkg/*)
                # pkg/signer links it. The relay does not.
                bash native/signer/build.sh build
                bash native/signer/build.sh check
            fi
            blood --frozen check "${packages[@]}"
            blood --frozen lint "${packages[@]}"
            # Pure test processes run without LD_LIBRARY_PATH. Keep the test
            # library search path in their executables, not in the node.
            MARROW_TEST_CC="$BLOOD_CC" BLOOD_CC="$PWD/scripts/test-cc" \
            LD_RUN_PATH="$PWD/pkg/plutus/lib:$MARROW_TOOLCHAIN/usr/lib/x86_64-linux-gnu" \
                blood --frozen test --engine native --release "${packages[@]}"
            python3 tests/launch.py "$bin/marrow"
            if [[ $1 == check ]]; then
                python3 tests/operator_contract.py "$bin/marrow"
            fi
        fi
        ;;
    signer)
        # The signer for private networks. The relay and its release bundle do not contain it.
        bash scripts/headers.sh build
        bash native/signer/build.sh build
        bash native/signer/build.sh check
        blood --frozen build signer.main -o "$bin/marrow-signer"
        ;;
    m0)
        # Do not let a cached pass count as a new execution of a native proof.
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        export BLOOD_DB=$work/store
        bash scripts/headers.sh build
        bash scripts/headers.sh check
        bash scripts/plutus.sh test
        packages=(pkg/{profiles,profilecheck,parameters,genesis,genesischeck,wire,headers,headercheck,plutus,plutuscheck,bearer,transport,transportcheck,store,storecheck})
        blood --frozen check "${packages[@]}"
        blood --frozen lint "${packages[@]}"
        blood --frozen test --engine native --release "${packages[@]}"
        blood --frozen test --engine native --release --asan pkg/headers pkg/plutus pkg/plutuscheck
        for name in profilecheck genesischeck headercheck plutuscheck storecheck transportcheck; do
            blood --frozen build "$name.main" -o "$bin/$name"
        done
        python3 tests/profiles.py "$bin/profilecheck"
        python3 tests/genesis.py "$bin/genesischeck"
        python3 tests/headers.py "$bin/headercheck"
        python3 tests/plutus.py "$bin/plutuscheck"
        python3 tests/transport.py "$bin/transportcheck"
        python3 tests/store.py "$bin/storecheck"

        # Repeat the native proofs with no compiler, package cache or host root.
        iso=tools/isolate/isolate.py
        "$iso" run --data fixtures/headers -- "$bin/headercheck" \
            mainnet-conway-10882991.cbor mainnet-conway-10882991.json
        "$iso" run --data fixtures/plutus --lib pkg/plutus/lib/libmarrow_plutus_go.so \
            -- "$bin/plutuscheck" vectors.json > "$work/outcomes.jsonl"
        "$iso" run -- "$bin/storecheck"
        echo 'M0: offline build and acceptance checks passed'
        ;;
    *) echo 'usage: make build | make signer | make m0 | make m1 | make check' >&2; exit 2 ;;
esac
