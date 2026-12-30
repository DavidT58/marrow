"""A lab-only authenticated channel between the stock source host and the candidate host
over their existing WireGuard link, for one finite test. Linux; it changes no settings.

    with bridge.source(bind_ip, peer_ip, port, token_file) as path:   # source host
        channel = bridge.accept(path, timeout)    # in the source's network namespace
    with bridge.client(bind_ip, peer_ip, port, token_file) as path:   # candidate host
        channel = bridge.connect(path, timeout)   # in the candidate's network namespace

source() and client() run on the host, outside unshare. Both require two RFC 1918 literals
and one WireGuard interface that holds bind_ip and routes to peer_ip (`ip -j route` and
`link`, read only). Their TCP sockets use only that interface (SO_BINDTODEVICE, which an
unprivileged holder cannot change), and the source greets only peer_ip. Each end proves
the 32-byte token against fresh nonces (HMAC-SHA256); WireGuard protects the bytes.

accept() and connect() ask over `path`, a Unix socket in a private folder, and receive one
connected, blocking, non-inheritable TCP socket with TCP_NODELAY. connect() returns when
an accept() takes its connection; each timeout covers the whole call. A bridge sets up at
most four channels at once and keeps no copy of them, so they outlive it. Its errors name
no address and no token.
"""

import contextlib
import errno
import functools
import hmac
import ipaddress
import json
import math
import os
import select
import shutil
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time

REQUEST = struct.Struct("!cd")  # the operation, b"A" or b"C", and its timeout in seconds
LIMIT = 4  # channels in setup at once
SETUP_SECONDS = 10  # for one control request, and for one proof of a connected peer
MAX_SECONDS = 86400
BACKLOG = 16
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


class Error(OSError):
    """A refused or failed setup."""


def private(address):
    try:
        parsed = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return str(parsed) == address and any(parsed in network for network in PRIVATE)


def ip_json(*arguments):
    """The answer of one read-only `ip` command."""
    try:
        done = subprocess.run(["ip", "-j", *arguments], stdin=subprocess.DEVNULL,
                              capture_output=True, check=True, timeout=SETUP_SECONDS)
        return json.loads(done.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):  # these name the addresses
        raise Error("bridge: an ip query failed: is the peer routed from the bind "
                    "address?") from None


def wireguard(bind_ip, peer_ip):
    """The WireGuard interface that holds bind_ip and routes to peer_ip."""
    if not private(bind_ip) or not private(peer_ip) or bind_ip == peer_ip:
        raise Error("bridge: bind and peer must be two private IPv4 literals")
    holders = [route.get("dev") for route in ip_json("-4", "route", "show", "table", "local")
               if route.get("type") == "local" and route.get("dst") == bind_ip]
    routes = ip_json("-4", "route", "get", peer_ip, "from", bind_ip)
    if len(holders) == 1 and [route.get("dev") for route in routes] == holders:
        link = ip_json("-d", "link", "show", "dev", holders[0])[0]
        if link.get("linkinfo", {}).get("info_kind") == "wireguard" and "UP" in link["flags"]:
            return holders[0]
    raise Error("bridge: no WireGuard interface holds the bind address and routes to the peer")


def read_token(path):
    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Error("bridge: the token file must be a regular file of this user alone")
        token = file.read(33)
    if len(token) != 32:
        raise Error("bridge: the token file must hold 32 bytes")
    return token


def checked(bind_ip, peer_ip, port, token_file):
    """(interface, token) of an allowed bridge."""
    if type(port) is not int or not 1024 <= port <= 65535:
        raise Error("bridge: the port must be from 1024 to 65535")
    return wireguard(bind_ip, peer_ip), read_token(token_file)


def wait(sock, events, deadline, cancel):
    """Until sock has one of `events`. Error when a descriptor in `cancel` turns readable
    (the bridge closes, or the requester left); TimeoutError at the monotonic `deadline`."""
    timeout = None
    if deadline is not None:
        if (left := deadline - time.monotonic()) <= 0:
            raise TimeoutError("bridge: timed out")
        timeout = math.ceil(left * 1000)
    poller = select.poll()
    poller.register(sock, events)
    for descriptor in cancel:
        poller.register(descriptor, select.POLLIN)
    ready = poller.poll(timeout)
    if any(descriptor != sock.fileno() for descriptor, _ in ready):
        raise Error("bridge: closed")
    if not ready:
        raise TimeoutError("bridge: timed out")


def read(sock, size, deadline, cancel):
    """Exactly `size` bytes: nothing of what follows them is consumed."""
    data = bytearray()
    while len(data) < size:
        wait(sock, select.POLLIN, deadline, cancel)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise Error("bridge: the peer closed the connection")
        data += chunk
    return bytes(data)


def proof(token, role, nonces):
    return hmac.digest(token, b"marrow-bridge-1 " + role + nonces, "sha256")


def greet(sock, token, deadline, cancel):
    """The source's side: challenge, check the candidate's proof, then prove the token."""
    challenge = os.urandom(32)
    sock.sendall(challenge)
    answer = read(sock, 64, deadline, cancel)
    nonces = challenge + answer[:32]
    if not hmac.compare_digest(answer[32:], proof(token, b"client", nonces)):
        raise Error("bridge: authentication failed")
    sock.sendall(proof(token, b"source", nonces))


def respond(sock, token, deadline, cancel):
    """The candidate's side of greet()."""
    challenge, nonce = read(sock, 32, deadline, cancel), os.urandom(32)
    nonces = challenge + nonce
    sock.sendall(nonce + proof(token, b"client", nonces))
    if not hmac.compare_digest(read(sock, 32, deadline, cancel), proof(token, b"source", nonces)):
        raise Error("bridge: authentication failed")


def tcp(device, address):
    """A TCP socket at `address` that uses `device` only, without Nagle's delay."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(address)
    except OSError:
        sock.close()
        raise
    return sock


def next_peer(listener, peer_ip, token, deadline, cancel):
    """The next connection from peer_ip that proves the token; others are closed."""
    while True:
        wait(listener, select.POLLIN, deadline, cancel)
        try:
            sock, (host, _) = listener.accept()
        except BlockingIOError:  # another request took it
            continue
        try:
            if host == peer_ip:
                greet(sock, token, min(deadline, time.monotonic() + SETUP_SECONDS), cancel)
                return sock
        except OSError:
            pass  # the next wait() reports a closed bridge or the end of the time
        sock.close()


def dial(device, bind_ip, peer, token, deadline, cancel):
    """A new connection from bind_ip to the source, after both proofs."""
    sock = tcp(device, (bind_ip, 0))
    try:
        sock.setblocking(False)
        code = sock.connect_ex(peer)
        if code == errno.EINPROGRESS:
            wait(sock, select.POLLOUT, deadline, cancel)
            code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if code:
            raise OSError(code, os.strerror(code))
        respond(sock, token, deadline, cancel)
    except BaseException:
        sock.close()
        raise
    return sock


def reply(connection, message):
    with contextlib.suppress(OSError):  # the requester has left
        connection.sendall(message)


def handle(connection, operation, open_channel, slots, stop):
    """Answer one control request with the descriptor of a new channel."""
    with connection:
        try:
            request_deadline = time.monotonic() + SETUP_SECONDS
            asked, seconds = REQUEST.unpack(
                read(connection, REQUEST.size, request_deadline, (stop,)))
            if asked != operation or not 0 < seconds <= MAX_SECONDS:
                raise Error("bridge: refused request")
            if not slots.acquire(blocking=False):
                raise Error("bridge: too many requests at once")
            try:  # the requester sends nothing more: readable means that it left
                channel = open_channel(time.monotonic() + seconds, (stop, connection.fileno()))
            finally:
                slots.release()  # before the reply, which may bring the next request
            with channel:
                channel.setblocking(True)
                socket.send_fds(connection, [b"K"], [channel.fileno()])
        except TimeoutError:
            reply(connection, b"T")
        except OSError as error:
            reply(connection, b"E" + str(error).encode()[:200])


def serve(server, operation, open_channel, stop):
    """A thread for each control request, until the bridge closes."""
    slots, workers = threading.BoundedSemaphore(LIMIT), []
    try:
        while True:
            wait(server, select.POLLIN, None, (stop,))
            connection, _ = server.accept()
            workers = [worker for worker in workers if worker.is_alive()]
            workers.append(threading.Thread(
                target=handle, args=(connection, operation, open_channel, slots, stop)))
            workers[-1].start()
    except Error:  # closed
        pass
    finally:
        for worker in workers:
            worker.join()


@contextlib.contextmanager
def control(operation, open_channel):
    """A Unix socket in a private folder that answers `operation` until the context ends."""
    folder = tempfile.mkdtemp(prefix="marrow-bridge.")  # mode 0700
    stop = os.eventfd(0)
    try:
        path = os.path.join(folder, "control")
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(path)
            server.listen(BACKLOG)
            thread = threading.Thread(target=serve, args=(server, operation, open_channel, stop))
            thread.start()
            try:
                yield path
            finally:
                os.eventfd_write(stop, 1)
                thread.join()
    finally:
        os.close(stop)
        shutil.rmtree(folder)


@contextlib.contextmanager
def source(bind_ip, peer_ip, port, token_file):
    """The source host's side: listens on bind_ip:port; yields the path for accept()."""
    device, token = checked(bind_ip, peer_ip, port, token_file)
    with tcp(device, (bind_ip, port)) as listener:
        listener.listen(BACKLOG)
        listener.setblocking(False)  # several requests may wait for one connection
        with control(b"A", functools.partial(next_peer, listener, peer_ip, token)) as path:
            yield path


@contextlib.contextmanager
def client(bind_ip, peer_ip, port, token_file):
    """The candidate host's side: dials peer_ip:port on request; yields the path for
    connect()."""
    device, token = checked(bind_ip, peer_ip, port, token_file)
    with control(b"C", functools.partial(dial, device, bind_ip, (peer_ip, port), token)) as path:
        yield path


def request(path, operation, timeout):
    if not 0 < timeout <= MAX_SECONDS:
        raise ValueError(f"bridge: a timeout is more than 0 and at most {MAX_SECONDS} s")
    with socket.socket(socket.AF_UNIX) as unix:
        unix.settimeout(timeout + SETUP_SECONDS)  # the bridge applies the timeout
        unix.connect(os.fspath(path))
        unix.sendall(REQUEST.pack(operation, timeout))
        message, descriptors, _, _ = socket.recv_fds(unix, 256, 1)
    if message == b"K" and len(descriptors) == 1:
        channel = socket.socket(fileno=descriptors[0])
        channel.set_inheritable(False)  # recv_fds leaves it inheritable
        channel.setblocking(True)  # whatever socket.setdefaulttimeout() says
        return channel
    for descriptor in descriptors:
        os.close(descriptor)
    if message == b"T":
        raise TimeoutError("bridge: no channel within the timeout")
    raise Error(message[1:].decode(errors="replace") or "bridge: closed")


def accept(path, timeout):
    """In the source's namespace: the next channel from the candidate."""
    return request(path, b"A", timeout)


def connect(path, timeout):
    """In the candidate's namespace: a new channel to the source."""
    return request(path, b"C", timeout)
