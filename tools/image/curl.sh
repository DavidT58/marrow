#!/bin/sh
# HTTP GET probe for the container health checks that call curl, installed as /usr/bin/curl. It is
# not curl. It makes the request with busybox wget, knows the options below and refuses every other
# one, so a check never passes on an option that the probe did not apply. It is stricter than curl:
# an HTTP error status fails also without -f, redirects are followed also without -L, and proxy
# variables do not apply.
set -u

usage() {
    echo "usage: curl [-fsSL] [-m SECONDS] [--connect-timeout SECONDS] [-o FILE] URL"
    echo "HTTP GET probe of the Marrow image, not curl."
    exit 0
}

version() {
    echo "curl-compatible HTTP GET probe (busybox wget) of the Marrow image, not curl"
    exit 0
}

refuse() {
    echo "curl: $1 is not supported by the HTTP GET probe of this image" >&2
    exit 2
}

# option NAME VALUE: an option that takes a value.
option() {
    case $1 in
        -o | --output) out=$2 ;;
        *)
            case $2 in
                '' | *[!0-9]*) refuse "$1 $2 (give whole seconds)" ;;
            esac
            case $1 in
                -m | --max-time) total=$2 ;;
                *) idle=$2 ;;
            esac
            ;;
    esac
}

out=-
quiet=0
show=0
total=0
idle=0
url=
while [ $# -gt 0 ]; do
    arg=$1
    shift
    case $arg in
        --fail | --location) ;;
        --silent) quiet=1 ;;
        --show-error) show=1 ;;
        --output | --max-time | --connect-timeout)
            [ $# -gt 0 ] || refuse "$arg without a value"
            option "$arg" "$1"
            shift
            ;;
        --help) usage ;;
        --version) version ;;
        --*) refuse "$arg" ;;
        -?*)
            flags=${arg#-}
            while [ -n "$flags" ]; do
                flag=${flags%"${flags#?}"}
                flags=${flags#?}
                case $flag in
                    f | L) ;;
                    s) quiet=1 ;;
                    S) show=1 ;;
                    h) usage ;;
                    V) version ;;
                    o | m)
                        if [ -z "$flags" ]; then
                            [ $# -gt 0 ] || refuse "-$flag without a value"
                            flags=$1
                            shift
                        fi
                        option "-$flag" "$flags"
                        flags=
                        ;;
                    *) refuse "-$flag" ;;
                esac
            done
            ;;
        *)
            [ -z "$url" ] || refuse "a second URL"
            url=$arg
            ;;
    esac
done

[ -n "$url" ] || refuse "a command without a URL"
case $url in
    http://*) ;;
    *://*)
        echo "curl: (1) the HTTP GET probe of this image speaks only http" >&2
        exit 1
        ;;
    *) url=http://$url ;;
esac

set -- /usr/bin/busybox wget -q -Y off -O "$out"
[ "$idle" -eq 0 ] || set -- "$@" -T "$idle"
set -- "$@" "$url"
[ "$total" -eq 0 ] || set -- /usr/bin/busybox timeout "$total" "$@"

# The body goes to standard output, the message of wget into $message.
exec 3>&1
message=$("$@" 2>&1 >&3)
status=$?
exec 3>&-
[ "$status" -eq 0 ] && exit 0

# The exit statuses of curl for these failures.
case $message in
    *"server returned error"*) code=22 ;;
    *"timed out"*) code=28 ;;
    *"bad address"*) code=6 ;;
    *) code=7 ;;
esac
# 143: busybox timeout ended the request.
[ "$status" -ne 143 ] || code=28
if [ "$quiet" -eq 0 ] || [ "$show" -eq 1 ]; then
    echo "curl: ($code) ${message:-request failed}" >&2
fi
exit "$code"
