#!/usr/bin/env bash
# libmarrow_plutus: the C ABI over the pinned plutigo evaluator (native/plutus) with
# native/plutus/plutigo.patch, blst and libsecp256k1 (the versions of cardano-node 11.2.4).
#   fetch  download the locked Go modules and libsecp256k1 into $MARROW_CACHE/plutus
#   build  build pkg/plutus/lib/libmarrow_plutus{,_go}.so offline, with license texts
#   test   build, then run the adapter tests and a C host offline
# Run it after `source $MARROW_CACHE/env`.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/clean-env.sh

cache=$MARROW_CACHE/plutus
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOFLAGS= CGO_ENABLED=1 CC=clang
# One build cache per recipe: an object of another one can hold paths of this host.
recipe=$(cat scripts/plutus.sh scripts/go-asm.sh | sha256sum | cut -c1-16)
export GOPATH=$cache/gopath GOMODCACHE=$cache/mod GOCACHE=$cache/build-$recipe
# No path of this host in the debug records of the C code. clang names its own headers by the real
# path of the toolchain, which can lie outside MARROW_CACHE (a symlink). blst chooses its assembly by
# the CPU at run time instead of assuming ADX, which x86-64-v3 does not have.
toolchain=$(readlink -f "$MARROW_TOOLCHAIN")
export CGO_CFLAGS="-O2 -g -D__BLST_PORTABLE__ '-ffile-prefix-map=$MARROW_CACHE/=/marrow-cache/' '-ffile-prefix-map=$toolchain/=/marrow-cache/${MARROW_TOOLCHAIN##*/}/' '-ffile-prefix-map=$PWD/=/marrow/'"
[[ $(go env GOVERSION) == go1.27.5 ]] || { echo 'plutus.sh: need Go 1.27.5' >&2; exit 1; }
lib=$PWD/pkg/plutus/lib
patched=native/plutus/.plutigo # go.mod replaces plutigo with it

# libsecp256k1 v0.3.2, MIT, https://github.com/bitcoin-core/secp256k1
readonly secp_rev=acf5c55ae6a94e5ca847e07def40427547876101
readonly secp_sha256=e8b6e9ea5a6b8020025335a22940ddca60d565bd42163fc8390eefba3163d41c
secp_archive="$cache/secp256k1-$secp_rev.tar.gz"
secp=native/plutus/.secp256k1 # native/plutus/secp256k1.c compiles it

unpack_secp256k1() {
    echo "$secp_sha256  $secp_archive" | sha256sum --check --quiet
    rm -rf "$secp"
    mkdir "$secp"
    tar -xzf "$secp_archive" -C "$secp" --strip-components=1
}

# $1: a go mod command. Runs it over the requirements of native/plutus without the replacement,
# so that it also covers plutigo, then writes $patched from the verified plutigo.
patch_plutigo() {
    local pin src
    pin=$(mktemp -d)
    rm -rf "$patched"
    grep -v '^replace ' native/plutus/go.mod >"$pin/go.mod"
    cp native/plutus/go.sum "$pin/"
    go -C "$pin" mod "$1"
    go -C "$pin" mod verify >/dev/null
    src=$(go -C "$pin" list -m -f '{{.Dir}}' github.com/blinklabs-io/plutigo)
    cp -r "$src" "$patched"
    chmod -R u+w "$patched"
    patch -d "$patched" -p1 -F0 --quiet --no-backup-if-mismatch <native/plutus/plutigo.patch
    rm -rf "$pin"
}

# $1: output library; $2: main package in native/plutus. No build id: it hashes the flags above.
build_go() {
    go -C native/plutus build -mod=readonly -p 2 -trimpath -buildvcs=false -buildmode=c-shared \
        -toolexec="'$PWD/scripts/go-asm.sh'" \
        -ldflags="-buildid= -extldflags='-Wl,-soname,libmarrow_plutus_go.so,--version-script=$PWD/native/plutus/exports.map'" -o "$1" "$2"
}

build() {
    export GOPROXY=off GOSUMDB=off
    patch_plutigo verify
    unpack_secp256k1
    mkdir -p "$lib"
    stage=$(mktemp -d "$lib/.build.XXXXXXXX")
    trap 'rm -rf "$stage"' EXIT
    build_go "$stage/libmarrow_plutus_go.so" .
    # The library hosts link: it loads the Go library on the first call.
    clang -shared -fPIC -O2 -Wall -Wextra -Werror -pthread -I native/plutus native/plutus/loader/loader.c \
        -Wl,-soname,libmarrow_plutus.so -Wl,-rpath,'$ORIGIN' -ldl -o "$stage/libmarrow_plutus.so"
    # The license of every module linked into the library, and of Go itself.
    go -C native/plutus list -mod=readonly -deps \
        -f '{{with .Module}}{{if .Version}}{{.Path}}@{{.Version}} {{.Dir}}{{end}}{{end}}' . | sort -u |
        while read -r module dir; do
            mkdir -p "$stage/licenses/$module"
            find "$dir" -maxdepth 1 \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' \) \
                -exec cp {} "$stage/licenses/$module/" \;
        done
    mkdir -p "$stage/licenses/go"
    cp "$(go env GOROOT)/LICENSE" "$stage/licenses/go/"
    mkdir -p "$stage/licenses/libsecp256k1"
    cp "$secp/COPYING" "$stage/licenses/libsecp256k1/"
    # Apache-2.0: the changes to plutigo go with its license.
    cp native/plutus/plutigo.patch "$stage/licenses/github.com/blinklabs-io/plutigo@v0.13.5/"
    rm -rf "$lib/licenses"
    mv "$stage/licenses" "$lib/"
    # Renames: a process that mapped an old library keeps a whole file.
    mv -f "$stage/libmarrow_plutus_go.so" "$stage/libmarrow_plutus.so" "$lib/"
}

case ${1-} in
fetch)
    export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
    patch_plutigo download
    mkdir -p "$cache"
    if [[ ! -f $secp_archive ]]; then
        curl --fail --location --silent --show-error --proto '=https' --output "$secp_archive.part" \
            "https://github.com/bitcoin-core/secp256k1/archive/$secp_rev.tar.gz"
        echo "$secp_sha256  $secp_archive.part" | sha256sum --check --quiet
        mv "$secp_archive.part" "$secp_archive"
    fi
    unpack_secp256k1
    ;;
build)
    build
    ;;
test)
    build
    go -C native/plutus test -mod=readonly -p 2 -count=1 ./...
    clang -Wall -Wextra -Werror -fsanitize=address -pthread -I native/plutus native/plutus/testdata/abi.c \
        -L "$lib" -lmarrow_plutus -o "$stage/abi"
    LD_LIBRARY_PATH=$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH} "$stage/abi"
    # The same loader with a Go library that dereferences nil (testdata/fault).
    mkdir "$stage/fault"
    cp "$lib/libmarrow_plutus.so" "$stage/fault/"
    build_go "$stage/fault/libmarrow_plutus_go.so" ./testdata/fault
    LD_LIBRARY_PATH=$stage/fault${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH} "$stage/abi" fault
    ;;
*)
    echo 'usage: scripts/plutus.sh fetch|build|test' >&2
    exit 2
    ;;
esac
