"""Pass a frozen reference peer to one benchmark on a different machine.

Both nodes stay in their own loopback-only network namespaces. bridge hands
this process connected, authenticated sockets. A control channel carries one
fixed manifest, CPU samples and requests to attach a node-to-node stream. It
never names a file, process or address. No local node socket crosses the link.
"""

import contextlib
import json
import os
import socket
import struct
import threading
import time

import bridge
import nodes
import reference

SCHEMA = "marrow-frozen-peer/5"
MAX_RECORD = 256 << 20
MAX_CHANNELS = 4
CONNECT_SECONDS = 15
# A controller host or link that is gone sends no end of stream. These probes find it in about
# six minutes, longer than the default stall limit; an idle controller's kernel answers them.
KEEPALIVE = ((socket.TCP_KEEPIDLE, 60), (socket.TCP_KEEPINTVL, 30), (socket.TCP_KEEPCNT, 10))
STATS = struct.Struct("!dddddQ")  # four CPU times, bytes of other disk traffic, streams


def identity(plan):
    return {key: plan[key] for key in ("network", "chunks", "served_chunks", "state", "harness")}


def exact(sock, size):
    data = bytearray(size)
    view = memoryview(data)
    while view:
        count = sock.recv_into(view)
        if not count:
            raise reference.Failure("the private source closed during a record")
        view = view[count:]
    return data


def send_record(sock, message):
    data = json.dumps(message, separators=(",", ":"), allow_nan=False).encode()
    if len(data) > MAX_RECORD:
        raise reference.Failure("the frozen peer manifest exceeds the transfer limit")
    sock.sendall(struct.pack("!I", len(data)))
    sock.sendall(data)


def receive_record(sock, plan):
    (size,) = struct.unpack("!I", exact(sock, 4))
    if size > MAX_RECORD:
        raise reference.Failure("oversized frozen peer manifest")
    record = json.loads(exact(sock, size))
    if record["schema"] != SCHEMA or record["identity"] != identity(plan):
        raise reference.Failure("the peer and the benchmark require different inputs")
    info = record["info"]
    if info["profile"] != plan["network"] or info["magic"] != plan["magic"] or \
            info["chunks"] != plan["served_chunks"] or info["node"] != plan["stock"]:
        raise reference.Failure("the reference started with a different network, release or prefix")
    if plan["chunks"] == plan["served_chunks"] and info["tip"] != record["target"]["tip"]:
        raise reference.Failure("the peer does not serve the measured end block")
    return record


def copy(source, destination):
    """Only one bounded buffer per direction. Let TCP propagate backpressure."""
    chunk = memoryview(bytearray(128 << 10))
    try:
        while count := source.recv_into(chunk):
            destination.sendall(chunk[:count])
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
        # The harness kills the candidate as soon as the end block is durable.
        pass
    finally:
        with contextlib.suppress(OSError):
            destination.shutdown(socket.SHUT_WR)


class Streams:
    """The only destination of a stream is the fixed source peer of this run."""

    def __init__(self):
        self.active = []
        self.count = 0

    def attach(self, left, right):
        with contextlib.ExitStack() as sockets:
            sockets.enter_context(left)
            sockets.enter_context(right)
            self.reap()
            if len(self.active) >= MAX_CHANNELS:
                raise reference.Failure("too many simultaneous peer sessions")
            for s in (left, right):
                s.settimeout(None)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threads = [threading.Thread(target=copy, args=pair, daemon=True)
                       for pair in ((left, right), (right, left))]
            self.active.append(((left, right), threads))
            for thread in threads:
                thread.start()
            sockets.pop_all()
            self.count += 1

    def reap(self, closing=False):
        keep = []
        for pair, threads in self.active:
            if not closing and any(t.is_alive() for t in threads):
                keep.append((pair, threads))
                continue
            for s in pair:
                with contextlib.suppress(OSError):
                    s.shutdown(socket.SHUT_RDWR)
            for t in threads:
                if t.ident is not None:
                    t.join(2)
            for s in pair:
                s.close()
        self.active = keep


def next_request(control, timeout):
    """The next request byte, or b"" once the controller closed the channel. Only this wait has
    no time limit: the controller says nothing for a whole sync or recovery."""
    control.settimeout(None)
    command = control.recv(1)
    control.settimeout(timeout)  # for the reply
    return command


def publish(path, plan, info, target, source_pid):
    """Service exactly one client. A dropped control channel ends the lab."""
    streams = Streams()
    cpus, unit = plan["source_cpus"], nodes.lab_unit(nodes.cgroup_of("self"))
    disk = nodes.disk_of(os.environ["REFERENCE_IMMUTABLE"])
    metadata = {key: info[key] for key in ("node", "profile", "magic", "chunks", "tip")}
    print("sync: frozen source ready for a private benchmark", flush=True)
    with bridge.accept(path, plan["source_timeout"]) as control:
        control.settimeout(plan["timeout"])
        send_record(control, {"schema": SCHEMA, "identity": identity(plan), "info": metadata,
                              "target": target, "host": plan["host"], "cpus": cpus,
                              "available_chunks": plan["available_chunks"]})
        control.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for option, value in KEEPALIVE:
            control.setsockopt(socket.IPPROTO_TCP, option, value)
        try:
            while command := next_request(control, plan["timeout"]):
                if command == b"S":
                    control.sendall(STATS.pack(nodes.cpu_seconds(source_pid), time.process_time(),
                                               nodes.busy_seconds(cpus), nodes.other_cpu_seconds(unit),
                                               nodes.other_disk_bytes(unit, disk), streams.count))
                elif command == b"P":
                    peer = bridge.accept(path, CONNECT_SECONDS)
                    try:
                        stock = socket.create_connection(("127.0.0.1", info["port"]), CONNECT_SECONDS)
                    except OSError:
                        peer.close()
                        raise
                    streams.attach(stock, peer)
                elif command == b"Q":
                    print(f"sync: served {streams.count} private peer streams", flush=True)
                    return 0
                else:
                    raise reference.Failure("unknown private benchmark request")
            raise reference.Failure("benchmark lost its control channel")
        finally:
            streams.reap(closing=True)


class Source:
    """Expose only the peer protocol inside the candidate network namespace."""

    def __init__(self, path, control, listener, record):
        self.path, self.control, self.listener = path, control, listener
        self.record = record
        self.streams = Streams()
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.failure = None

    def sample(self):
        if self.failure:
            raise reference.Failure(f"private peer stream: {self.failure}")
        with self.lock:
            self.control.sendall(b"S")
            return STATS.unpack(exact(self.control, STATS.size))

    def serve(self):
        while not self.stopping.is_set():
            try:
                conn, _ = self.listener.accept()
            except TimeoutError:
                continue
            try:
                with self.lock:
                    self.control.sendall(b"P")
                    other = bridge.connect(self.path, CONNECT_SECONDS)
                self.streams.attach(conn, other)
            except Exception as error:
                conn.close()
                self.failure = error
                return


@contextlib.contextmanager
def connect(path, plan, port):
    with bridge.connect(path, plan["source_timeout"]) as control:
        control.settimeout(plan["source_timeout"])
        record = receive_record(control, plan)
        with socket.create_server(("127.0.0.1", port)) as listener:
            listener.settimeout(0.25)
            source = Source(path, control, listener, record)
            worker = threading.Thread(target=source.serve, daemon=True)
            worker.start()
            try:
                yield source
            finally:
                source.stopping.set()
                worker.join(CONNECT_SECONDS + 1)
                source.streams.reap(closing=True)
                with contextlib.suppress(OSError):
                    control.sendall(b"Q")
