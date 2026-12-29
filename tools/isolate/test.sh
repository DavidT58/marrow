#!/usr/bin/env bash
# Positive and negative proof of isolate.py with system binaries and one compiled probe.
# Needs cc (build environment). Takes a few seconds.
set -euo pipefail
iso=$(cd "$(dirname "$0")" && pwd)/isolate.py
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir tmp data
export TMPDIR=$work/tmp
echo input >data/input.txt
echo secret >secret

fail() { echo "FAIL: $*" >&2; exit 1; }
expect() { # expect STATUS CMD...: run CMD into out and err, require exit status STATUS
  local want=$1 got=0
  shift
  "$@" >out 2>err || got=$?
  [[ $got == "$want" ]] || fail "exit $got, want $want: $*: $(cat err)"
}

# The runtime holds exactly the program, its libraries, the data and two devices (plus /proc).
expect 0 "$iso" run --data data -- /usr/bin/find / -path /proc -prune -o ! -type d -print
{ sed -n 's|^isolate: \(/[^ ]*\) <- .* sha256=.*|\1|p' err; printf '%s\n' /data/input.txt /dev/null /dev/urandom; } |
  sort >want
sort out | diff want - || fail "unexpected content in the runtime"
sed -n 's/^isolate: //p' err
for path in "$work/secret" /etc/passwd /usr/bin/gcc "$iso"; do
  expect 1 "$iso" run -- /usr/bin/cat "$path"
  grep -q 'No such file or directory' err || fail "$path: $(cat err)"
done

expect 0 env SECRET_TOKEN=leak "$iso" run --env MODE=proof -- /usr/bin/env
printf '%s\n' PATH=/app HOME=/tmp TMPDIR=/tmp LD_LIBRARY_PATH=/lib MODE=proof | diff - out || fail environment

# Status, signals and a bounded stop.
expect 0 env SECRET_TOKEN=leak LD_LIBRARY_PATH="$work" "$iso" run --env MODE=proof -- /usr/bin/env
printf '%s\n' PATH=/app HOME=/tmp TMPDIR=/tmp LD_LIBRARY_PATH=/lib MODE=proof | diff - out || fail environment
expect 124 timeout -k 5 1 "$iso" run -- /usr/bin/sleep 30

# Offline keeps the host files but only its own loopback.
[[ $(tail -n +3 /proc/net/dev | wc -l) -gt 1 ]] || fail "the host has only loopback: offline proves nothing"
expect 0 "$iso" offline -- cat /proc/net/dev
[[ $(tail -n +3 out | cut -d: -f1 | tr -d ' ') == lo ]] || fail "offline interfaces: $(cat out)"
expect 1 "$iso" offline -- bash -c 'exec 3<>/dev/tcp/192.0.2.1/80'
grep -q 'Network is unreachable' err || fail "off-host connect: $(cat err)"
expect 0 env -i FOO=bar "$iso" offline -- /usr/bin/env
[[ $(cat out) == FOO=bar ]] || fail "offline environment: $(cat out)"

# Own binary: a library found through a host RPATH, a dlopen-only library, local sockets.
echo 'int dep(void) { return 7; }' >dep.c
echo 'int extra(void) { return 9; }' >extra.c
cat >probe.c <<'C'
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define CHECK(x) if (!(x)) return fprintf(stderr, "probe: %s: %s\n", #x, strerror(errno)), 1

int dep(void);

int main(int argc, char **argv) {
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t length = sizeof local;
    int server = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bind(server, (void *)&local, length) == 0 && listen(server, 1) == 0);
    CHECK(getsockname(server, (void *)&local, &length) == 0);
    CHECK(connect(client, (void *)&local, length) == 0);

    struct sockaddr_in remote = {.sin_family = AF_INET, .sin_port = htons(80)};
    inet_pton(AF_INET, "192.0.2.1", &remote.sin_addr); /* TEST-NET-1 */
    CHECK(connect(socket(AF_INET, SOCK_STREAM, 0), (void *)&remote, sizeof remote) == -1);
    CHECK(errno == ENETUNREACH);

    struct sockaddr_un name = {.sun_family = AF_UNIX, .sun_path = "probe.sock"};
    int listener = socket(AF_UNIX, SOCK_STREAM, 0), peer = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(listener, (void *)&name, sizeof name) == 0 && listen(listener, 1) == 0);
    CHECK(connect(peer, (void *)&name, sizeof name) == 0 && unlink("probe.sock") == 0);

    CHECK(fcntl(9, F_GETFD) == -1); /* the test passes a host file as descriptor 9 */
    CHECK(dep() == 7);
    if (argc > 1) { /* sealed runtime: no compiler to run, init of the PID namespace hidden */
        CHECK(execl("/usr/bin/gcc", "gcc", "--version", (char *)0) == -1 && errno == ENOENT);
        CHECK(access("/proc/self/maps", R_OK) == 0 && access("/proc/1", F_OK) == -1);
        puts(dlopen("libextra.so", RTLD_NOW) ? "extra" : "no extra");
    }
    puts("ok");
    return 0;
}
C
cc -shared -fPIC -Wl,-soname,libdep.so -o libdep.so dep.c
cc -shared -fPIC -Wl,-soname,libextra.so -o libextra.so extra.c
cc -o probe probe.c -L. -ldep -Wl,-rpath,"$work"
cc -o unresolved probe.c -L. -ldep
# The staging loader finds a library through the caller's LD_LIBRARY_PATH alone.
mkdir libs && cp libdep.so libs/
exec 9<secret

expect 0 "$iso" offline -- ./probe
[[ $(cat out) == ok ]] || fail "offline probe: $(cat out)"
expect 0 "$iso" run -- ./probe sealed
[[ $(cat out) == $'no extra\nok' ]] || fail "sealed probe: $(cat out)"
expect 0 "$iso" offline -- "$iso" run --lib libextra.so -- ./probe sealed
[[ $(cat out) == $'extra\nok' ]] || fail "sealed probe with --lib: $(cat out)"

# Clear failures: nothing runs.
expect 125 "$iso" run -- ./unresolved
grep -q 'libdep.so: cannot open shared object file' err || fail "missing library: $(cat err)"
for mode in offline run; do
  # A throwaway namespace with a zero namespace limit makes user namespaces unavailable.
  expect 125 unshare -r sh -c 'echo 0 >/proc/sys/user/max_user_namespaces && exec "$0" "$1" -- /usr/bin/id' \
    "$iso" "$mode"
  grep -q 'user namespaces are not available' err || fail "unavailable $mode: $(cat err)"
  [[ ! -s out ]] || fail "$mode ran without isolation: $(cat out)"
done

[[ -z $(ls -A "$TMPDIR") ]] || fail "temporary runtime left behind: $(ls "$TMPDIR")"
echo "isolate: all checks passed"
