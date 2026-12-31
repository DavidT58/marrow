#!/usr/bin/env bash
# libmarrow_plutus: the C ABI over the pinned plutigo evaluator (native/plutus).
#   fetch  download the locked Go modules into $MARROW_CACHE/plutus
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
# No path of this host in the debug records of the C code.
export CGO_CFLAGS="-O2 -g '-ffile-prefix-map=$MARROW_CACHE=/marrow-cache' '-ffile-prefix-map=$PWD=/marrow'"
[[ $(go env GOVERSION) == go1.27.5 ]] || { echo 'plutus.sh: need Go 1.27.5' >&2; exit 1; }
lib=$PWD/pkg/plutus/lib

# $1: output library; $2: main package in native/plutus. No build id: it hashes the flags above.
build_go() {
    go -C native/plutus build -mod=readonly -p 2 -trimpath -buildvcs=false -buildmode=c-shared \
        -toolexec="'$PWD/scripts/go-asm.sh'" \
        -ldflags='-buildid= -extldflags=-Wl,-soname,libmarrow_plutus_go.so' -o "$1" "$2"
}

build() {
    export GOPROXY=off GOSUMDB=off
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
    rm -rf "$lib/licenses"
    mv "$stage/licenses" "$lib/"
    # Renames: a process that mapped an old library keeps a whole file.
    mv -f "$stage/libmarrow_plutus_go.so" "$stage/libmarrow_plutus.so" "$lib/"
}

case ${1-} in
fetch)
    export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
    go -C native/plutus mod download
    go -C native/plutus mod verify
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
