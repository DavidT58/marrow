#!/usr/bin/env bash
# Fetch an unprivileged toolchain. The system C runtime and linker come from Ubuntu 24.04.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Need Linux x86-64' >&2; exit 1; }
cache=${MARROW_CACHE:-$HOME/.cache/marrow/m0}
mkdir -p "$cache/downloads"
cache=$(realpath "$cache")
exec 9>"$cache/toolchain.lock"
flock 9
manifest=tools/linux-amd64.sha256
key=$(sha256sum "$manifest" | cut -d' ' -f1)
prefix=$cache/toolchain-$key

if [[ ! -d $prefix ]]; then
    stage=$(mktemp -d "$cache/.unpack.XXXXXXXX")
    trap 'chmod -R u+w "$stage" && rm -rf "$stage"' EXIT
    mkdir -p "$stage"/{blood,rust}
    while read -r hash url; do
        archive=$cache/downloads/${url##*/}
        if [[ ! -f $archive ]]; then
            curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 \
                --speed-limit 1 --speed-time 60 --retry 5 --retry-delay 15 --retry-all-errors \
                "$url" -o "$archive.part"
            printf '%s  %s\n' "$hash" "$archive.part" | sha256sum --check --status
            mv "$archive.part" "$archive"
        else
            printf '%s  %s\n' "$hash" "$archive" | sha256sum --check --status
        fi
        echo "Unpack ${archive##*/}"
        case ${archive##*/} in
            blood-*) tar -xzf "$archive" -C "$stage/blood" ;;
            go*.tar.gz) tar -xzf "$archive" -C "$stage" ;;
            *.tar.xz)
                # Rust's component archives have <release>/<component>/{bin,lib,...}.
                component=${archive##*/}
                component=${component%%-[0-9]*}
                if [[ $component == rust-std ]]; then component=rust-std-x86_64-unknown-linux-gnu; fi
                tar -xJf "$archive" -C "$stage/rust" --strip-components=2 --wildcards "*/$component/*"
                ;;
            *.deb) dpkg-deb -x "$archive" "$stage" ;;
            *) exit 1 ;;
        esac
    done < "$manifest"
    mv "$stage" "$prefix"
    trap - EXIT
fi

# Set the explicit compiler before other versions on PATH. Keep the host installation untouched.
{
    printf 'export MARROW_CACHE=%q\nexport MARROW_TOOLCHAIN=%q\n' "$cache" "$prefix"
    cat <<'ENV'
export BLOOD_CC=$MARROW_TOOLCHAIN/usr/lib/llvm-18/bin/clang
export PATH=$MARROW_TOOLCHAIN/blood:$MARROW_TOOLCHAIN/usr/lib/llvm-18/bin:$MARROW_TOOLCHAIN/go/bin:$MARROW_TOOLCHAIN/rust/bin:$PATH
export CPATH=$MARROW_TOOLCHAIN/usr/include${CPATH:+:$CPATH}
export LIBRARY_PATH=$MARROW_TOOLCHAIN/usr/lib/x86_64-linux-gnu${LIBRARY_PATH:+:$LIBRARY_PATH}
export LD_LIBRARY_PATH=$MARROW_TOOLCHAIN/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
export BLOOD_TOOLCHAIN_AUTO=0 BLOOD_JOBS=${BLOOD_JOBS:-2} GOTOOLCHAIN=local GOMAXPROCS=${GOMAXPROCS:-2} CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
unset BLOOD_TOOLCHAIN GOROOT
ENV
} > "$cache/env.tmp"
source "$cache/env.tmp"
blood --version
clang --version
go version
rustc --version
cargo --version
mv "$cache/env.tmp" "$cache/env"
