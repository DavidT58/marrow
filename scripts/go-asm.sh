#!/usr/bin/env bash
# The -toolexec of scripts/plutus.sh. Go's -trimpath shortens the paths of the package that it
# assembles, but not those of a file that this package includes from another one, as
# gnark-crypto does. Remove the module cache prefix from the paths of the assembler too.
tool=$1
shift
if [[ ${tool##*/} == asm ]]; then
    args=()
    while (($#)); do
        if [[ $1 == -trimpath ]]; then
            args+=("$1" "$2;$GOMODCACHE")
            shift 2
        else
            args+=("$1")
            shift
        fi
    done
    set -- "${args[@]}"
fi
exec "$tool" "$@"
