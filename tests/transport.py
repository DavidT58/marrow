#!/usr/bin/env python3
"""Black-box proof of pkg/transport: drives pkg/transportcheck's release server as an independent
TCP and Unix client.

    python3 tests/transport.py PATH/TO/transportcheck

Every wait is on an event: bytes, a server line or process exit. Timeouts only end a hung run.
Linux only: it reads /proc/PID/fd to count the server's descriptors. Python stdlib only.
"""

import functools
import os
import resource
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

PATIENCE = 20.0
DEADLINE_MS = 500
MAX_PAYLOAD = 40_000
# Bounds of the server's default limits (pkg/transport/reactor.blood).
MAX_IN, OUT_HIGH = 131_072, 262_144

TCP, UNIX = socket.AF_INET, socket.AF_UNIX


def frame(payload):
    return struct.pack(">IHH", 0, 2, len(payload)) + payload


@functools.lru_cache(maxsize=None)
def stream_of(total, seed):
    """Frames with varied sizes and contents, `total` bytes or a little more."""
    parts, size, i = [], 0, 0
    pattern = bytes((seed + i * 7) & 0xFF for i in range(32_000))
    while size < total:
        payload = pattern[: (i * 7919 + seed) % len(pattern)]
        parts.append(frame(payload))
        size += len(parts[-1])
        i += 1
    return b"".join(parts)


class Server:
    running = []

    def __init__(self, binary, *args, fd_limit=None, env=None):
        def limit():
            resource.setrlimit(resource.RLIMIT_NOFILE, (fd_limit, fd_limit))

        self.proc = subprocess.Popen(
            [binary, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=limit if fd_limit else None,
            env=env,
        )
        os.set_blocking(self.proc.stdout.fileno(), False)
        self.partial = b""
        self.lines = []
        self.used = set()
        Server.running.append(self)

    def pump(self):
        """Takes what stdout holds. False at end of file."""
        try:
            chunk = os.read(self.proc.stdout.fileno(), 65_536)
        except BlockingIOError:
            return True
        *full, self.partial = (self.partial + chunk).split(b"\n")
        self.lines += [line.decode() for line in full]
        return bool(chunk)

    def matching(self, kind, **want):
        for index, line in enumerate(self.lines):
            word, _, rest = line.partition(" ")
            fields = dict(part.split("=", 1) for part in rest.split() if "=" in part)
            if word == kind and all(fields.get(k) == str(v) for k, v in want.items()):
                yield index, fields

    def expect(self, kind, **want):
        """The fields of the first unused `kind` line that has `want`, waiting for it."""
        deadline = time.monotonic() + PATIENCE
        eof = False
        while True:
            for index, fields in self.matching(kind, **want):
                if index not in self.used:
                    self.used.add(index)
                    return fields
            left = deadline - time.monotonic()
            if eof or left <= 0:
                self.proc.kill()
                err = self.proc.communicate()[1].decode()
                raise AssertionError(f"no '{kind}' {want}; stdout {self.lines[-20:]} stderr {err!r}")
            select.select([self.proc.stdout], [], [], left)
            eof = not self.pump()

    def ready(self):
        fields = self.expect("ready")
        self.port = int(fields["tcp"])
        self.unix = fields["unix"]
        return self

    def address(self, family):
        return ("127.0.0.1", self.port) if family == TCP else self.unix

    def fds(self):
        return len(os.listdir(f"/proc/{self.proc.pid}/fd"))

    def stop(self, sig=signal.SIGTERM, drain=()):
        """Signals the server, keeps reading `drain` and stdout until it exits.
        Answers the exit status and the seconds from the signal to the exit."""
        socks = list(drain)
        started = time.monotonic()
        self.proc.send_signal(sig)
        deadline = started + PATIENCE
        while True:
            readable = select.select([self.proc.stdout, *socks], [], [], deadline - time.monotonic())[0]
            assert readable, "server did not exit"
            for sock in [s for s in readable if s in socks]:
                try:
                    if not sock.recv(65_536):
                        socks.remove(sock)
                except (BlockingIOError, ConnectionResetError):
                    socks.remove(sock)
            if self.proc.stdout in readable and not self.pump():
                break
        code = self.proc.wait(PATIENCE)
        return code, time.monotonic() - started

    def finish(self, **stop):
        """A clean stop: exit 0, endpoints bound again, every descriptor returned and nothing that
        could not be cleaned up."""
        code, seconds = self.stop(**stop)
        assert code == 0, f"exit {code}: {self.proc.stderr.read().decode()!r}"
        self.expect("rebound")
        count = self.expect("descriptors")
        assert count["before"] == count["after"] == count["end"], count
        stopped = self.expect("stopped")
        assert stopped["cleanup_failures"] == "0", stopped
        return stopped, seconds

    def refused(self):
        """Waits for a start that must fail. Answers the message."""
        out, err = self.proc.communicate(timeout=PATIENCE)
        assert self.proc.returncode == 1, (self.proc.returncode, out, err)
        assert b"ready" not in out, out
        return err.decode()


def connect(server, family, rcvbuf=None):
    """A connected client and the server's id for it."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    if rcvbuf:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    sock.settimeout(PATIENCE)
    sock.connect(server.address(family))
    return sock, server.expect("accept")["conn"]


def recv_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        assert chunk, f"closed after {len(data)} of {count} bytes"
        data += chunk
    return bytes(data)


def read_to_end(sock):
    data = bytearray()
    while chunk := sock.recv(65_536):
        data += chunk
    return bytes(data)


def exchange(server, sock, data, expect=None):
    """Sends `data` while reading the reply, so full buffers on both sides cannot deadlock."""
    expect = len(data) if expect is None else expect
    view, got = memoryview(data), bytearray()
    sock.setblocking(False)
    deadline = time.monotonic() + PATIENCE
    while view or len(got) < expect:
        readable, writable, _ = select.select(
            [sock, server.proc.stdout], [sock] if view else [], [], deadline - time.monotonic()
        )
        assert readable or writable, f"exchange stalled at {len(got)} of {expect}"
        if server.proc.stdout in readable:
            server.pump()
        if sock in writable:
            view = view[sock.send(view[:65_536]) :]
        if sock in readable:
            chunk = sock.recv(65_536)
            assert chunk, f"closed after {len(got)} of {expect} bytes"
            got += chunk
    sock.settimeout(PATIENCE)
    return bytes(got)


def echo(server, sock, payload):
    data = frame(payload)
    assert exchange(server, sock, data) == data


def stall(server, sock, conn, data, other):
    """Sends `data` on a client that never reads until the server pauses it and it takes no more,
    while `other` keeps getting replies. Answers the number of bytes sent."""
    sent, stalled = 0, 0
    sock.setblocking(False)
    while True:
        try:
            sent += sock.send(data[sent : sent + 65_536])
            stalled = 0
        except BlockingIOError:
            stalled += 1
        echo(server, other, b"progress" * 16)
        state = [line.split()[0] for line in server.lines if line.endswith(f" conn={conn}")]
        if stalled >= 3 and state[-1:] == ["pause"]:
            return sent
        assert sent < len(data), "the server took everything from a peer that does not read"


def framing(binary, directory):
    """Split, coalesced and EOF cases on both socket kinds, rejection, reset, descriptors."""
    server = Server(
        binary, "--tcp", "0", "--unix", f"{directory}/s", "--max-payload", str(MAX_PAYLOAD)
    ).ready()
    warm, warm_id = connect(server, TCP)
    echo(server, warm, b"warm")
    warm.close()
    server.expect("close", conn=warm_id, why="eof")
    baseline = server.fds()

    for family in (TCP, UNIX):
        sock, conn = connect(server, family)
        pinger, ping = connect(server, family)
        assert server.fds() == baseline + 2

        # Header byte by byte, then the payload in pieces. Two round trips on another peer between
        # pieces make sure that the server read each piece on its own.
        data = frame(os.urandom(3_000))
        cuts = [0, 1, 2, 5, 7, 8, 9, 100, 2_000, len(data)]
        for start, end in zip(cuts, cuts[1:]):
            sock.sendall(data[start:end])
            echo(server, pinger, b"ping")
            echo(server, pinger, b"ping")
        assert recv_exact(sock, len(data)) == data

        batch = b"".join(frame(os.urandom(i * 7919 % 4_000)) for i in range(200))
        assert exchange(server, sock, batch) == batch

        # Replies still go out after the peer half-closes.
        tail = frame(b"first") + frame(b"last")
        sock.sendall(tail)
        sock.shutdown(socket.SHUT_WR)
        assert read_to_end(sock) == tail
        server.expect("close", conn=conn, why="eof")

        half, half_id = connect(server, family)
        half.sendall(frame(b"whole") + frame(b"cut")[:5])
        half.shutdown(socket.SHUT_WR)
        assert read_to_end(half) == frame(b"whole")
        server.expect("close", conn=half_id, why="truncated")

        bad, bad_id = connect(server, family)
        bad.sendall(struct.pack(">IHH", 0, 2, MAX_PAYLOAD + 1))
        assert read_to_end(bad) == b""
        server.expect("close", conn=bad_id, why="rejected")

        echo(server, pinger, b"still here")
        for client in (sock, half, bad, pinger):
            client.close()
        server.expect("close", conn=ping, why="eof")
        assert server.fds() == baseline, (server.fds(), baseline)

    # A reset peer is closed as failed; others go on.
    reset, reset_id = connect(server, TCP)
    other, _ = connect(server, TCP)
    reset.sendall(frame(b"partial")[:6])
    echo(server, other, b"ping")
    reset.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    reset.close()
    server.expect("close", conn=reset_id, why="failed")
    echo(server, other, b"ping")

    stopped, _ = server.finish(sig=signal.SIGINT)
    assert int(stopped["split_frames"]) >= 2 * (len(cuts) - 2), stopped
    assert int(stopped["peak_in"]) <= MAX_IN, stopped
    assert stopped["forced"] == "0", stopped
    assert not os.path.exists(f"{directory}/s")


def backpressure(binary, directory, family):
    """A peer that does not read is paused while others go on, then gets everything back."""
    server = Server(binary, "--tcp", "0", "--unix", f"{directory}/b", "--max-payload", str(MAX_PAYLOAD)).ready()
    slow, slow_id = connect(server, family, rcvbuf=4_096)
    busy, _ = connect(server, family)
    idle, _ = connect(server, family)
    partial, _ = connect(server, family)
    partial.sendall(frame(b"partial")[:3])

    data = stream_of(32 << 20, seed=1)
    sent = stall(server, slow, slow_id, data, busy)
    for i in range(50):
        echo(server, busy, os.urandom(i * 397 % 30_000))
    # The paused peer now reads: every frame comes back, in order.
    assert exchange(server, slow, data[sent:], expect=len(data)) == data
    server.expect("resume", conn=slow_id)

    echo(server, idle, b"idle peer")
    partial.sendall(frame(b"partial")[3:])
    assert recv_exact(partial, len(frame(b"partial"))) == frame(b"partial")
    for client in (slow, busy, idle, partial):
        client.close()
    stopped, _ = server.finish()
    assert int(stopped["pauses"]) >= 1 and int(stopped["short_writes"]) >= 1, stopped
    assert int(stopped["peak_out"]) <= OUT_HIGH + len(frame(bytes(MAX_PAYLOAD))), stopped


def cancellation(binary, directory, family):
    """SIGTERM with a blocked, an idle, a half-sent and a busy peer: exit within the deadline."""
    server = Server(
        binary, "--tcp", "0", "--unix", f"{directory}/c", "--deadline-ms", str(DEADLINE_MS)
    ).ready()
    blocked, blocked_id = connect(server, family, rcvbuf=4_096)
    idle, idle_id = connect(server, family)
    partial, partial_id = connect(server, family)
    busy, _ = connect(server, family)
    partial.sendall(frame(b"partial")[:3])
    stall(server, blocked, blocked_id, stream_of(32 << 20, seed=2), busy)
    # The busy peer is in the middle of a transfer when the signal arrives.
    busy.setblocking(False)
    busy.send(stream_of(4 << 20, seed=3))
    busy.setblocking(True)
    recv_exact(busy, 1_000)

    stopped, seconds = server.finish(drain=[busy])
    assert stopped["forced"] == "1", stopped
    assert DEADLINE_MS <= int(stopped["ms"]) <= DEADLINE_MS + 250, stopped
    assert seconds <= DEADLINE_MS / 1000 + 1.0, seconds
    server.expect("close", conn=blocked_id, why="deadline")
    for conn in (idle_id, partial_id):
        server.expect("close", conn=conn, why="shutdown")
    assert read_to_end(idle) == b"" and read_to_end(partial) == b""
    for client in (blocked, idle, partial, busy):
        client.close()
    assert not os.path.exists(f"{directory}/c")
    return seconds


def idle_shutdown(binary, directory):
    """Without pending output, shutdown does not wait for the deadline."""
    server = Server(binary, "--unix", f"{directory}/i", "--deadline-ms", "5000").ready()
    peers = [connect(server, UNIX)[0] for _ in range(3)]
    stopped, seconds = server.finish()
    assert stopped["forced"] == "0" and int(stopped["ms"]) < 100 and seconds < 1.0, (stopped, seconds)
    for peer in peers:
        assert read_to_end(peer) == b""
        peer.close()


def limits(binary, directory):
    """Peers above --max-conns or the descriptor limit wait and are served when others leave."""
    server = Server(binary, "--unix", f"{directory}/m", "--max-conns", "2").ready()
    first, _ = connect(server, UNIX)
    second, _ = connect(server, UNIX)
    third = socket.socket(UNIX)
    third.settimeout(PATIENCE)
    third.connect(server.unix)
    third.sendall(frame(b"waiting"))
    echo(server, second, b"ping")
    echo(server, second, b"ping")
    accepted = len(list(server.matching("accept")))
    assert accepted == 2, accepted
    first.close()
    server.expect("accept")
    assert recv_exact(third, len(frame(b"waiting"))) == frame(b"waiting")
    second.close()
    third.close()
    server.finish()

    server = Server(binary, "--tcp", "0", fd_limit=24).ready()
    waiting = []
    for i in range(40):
        sock = socket.create_connection(("127.0.0.1", server.port), timeout=PATIENCE)
        sock.sendall(frame(b"%d" % i))
        waiting.append((sock, frame(b"%d" % i)))
    first_wave = None
    while waiting:
        readable = select.select([s for s, _ in waiting] + [server.proc.stdout], [], [], PATIENCE)[0]
        assert readable, f"{len(waiting)} peers never served"
        if server.proc.stdout in readable:
            server.pump()
        done = [(s, f) for s, f in waiting if s in readable]
        if done and first_wave is None:
            first_wave = len(list(server.matching("accept")))
        for sock, expected in done:
            assert recv_exact(sock, len(expected)) == expected
            sock.close()
            waiting.remove((sock, expected))
    assert first_wave < 40, "the descriptor limit was never reached"
    server.finish()
    return first_wave


def ownership(binary, directory):
    """One owner per Unix path, stale files reclaimed, other files kept, restart and rebind."""
    path = f"{directory}/o"
    first = Server(binary, "--tcp", "0", "--unix", path).ready()
    assert os.stat(path).st_mode & 0o777 == 0o660
    assert "holds its lock" in Server(binary, "--unix", path).refused()
    assert "Address already in use" in Server(binary, "--tcp", str(first.port)).refused()
    client, _ = connect(first, UNIX)
    echo(first, client, b"still the owner")
    first.proc.kill()
    first.proc.wait(PATIENCE)
    client.close()
    assert os.path.exists(path), "a killed server leaves its socket file"

    # Reclaims the stale file, then stops while a TCP peer is connected, so the port is in TIME_WAIT.
    second = Server(binary, "--tcp", "0", "--unix", path).ready()
    unix_peer, _ = connect(second, UNIX)
    tcp_peer, _ = connect(second, TCP)
    echo(second, unix_peer, b"reclaimed")
    echo(second, tcp_peer, b"tcp")
    second.finish(drain=[tcp_peer])
    assert not os.path.exists(path)
    unix_peer.close()
    tcp_peer.close()

    env = dict(os.environ, BLOOD_THREADS="1")
    third = Server(binary, "--tcp", str(second.port), "--unix", path, env=env).ready()
    again, _ = connect(third, TCP)
    echo(third, again, b"same port")
    again.close()
    third.finish()

    listener = socket.socket(UNIX)
    listener.bind(f"{directory}/f")
    listener.listen()
    assert "listening" in Server(binary, "--unix", f"{directory}/f").refused()
    probe = socket.socket(UNIX)
    probe.connect(f"{directory}/f")
    probe.close()
    listener.close()

    with open(f"{directory}/g", "w") as file:
        file.write("keep")
    assert "not a socket" in Server(binary, "--unix", f"{directory}/g").refused()
    with open(f"{directory}/g") as file:
        assert file.read() == "keep"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    binary = os.path.abspath(sys.argv[1])
    directory = tempfile.mkdtemp(prefix="mt-", dir="/tmp")
    try:
        framing(binary, directory)
        print("ok framing: split, coalesced, eof, truncated, rejected, reset, descriptors")
        for family, name in ((TCP, "tcp"), (UNIX, "unix")):
            backpressure(binary, directory, family)
            print(f"ok backpressure {name}: paused peer, busy/idle/partial peers go on, full replay")
            seconds = cancellation(binary, directory, family)
            print(f"ok cancellation {name}: exit {seconds:.3f} s after SIGTERM, deadline {DEADLINE_MS} ms")
        idle_shutdown(binary, directory)
        print("ok idle shutdown: no wait for the deadline")
        served = limits(binary, directory)
        print(f"ok limits: --max-conns and descriptor limit (first wave {served} of 40 peers)")
        ownership(binary, directory)
        print("ok ownership: lock, stale reclaim, foreign listener, regular file, restart and rebind")
    finally:
        for server in Server.running:
            if server.proc.poll() is None:
                server.proc.kill()
                server.proc.wait()
        shutil.rmtree(directory, ignore_errors=True)


if __name__ == "__main__":
    main()
