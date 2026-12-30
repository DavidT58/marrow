"""Pinned external Ogmios releases, their processes and a minimal JSON-RPC client.

Linux x86-64. Python standard library only.
"""
import base64
import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import tarfile
import time
import zipfile

import reference

# Official release assets for Linux x86-64 and their SHA-256. CardanoSolutions publishes no
# digests for 6.8.0 and 6.10.0: those are the digests of the assets as downloaded. The 6.15.0
# digest is the one in its release's ogmios-sha256sums.txt.
RELEASES = {
    "6.8.0": ("https://github.com/CardanoSolutions/ogmios/releases/download/v6.8.0/"
              "ogmios-v6.8.0-x86_64-linux.zip",
              "7006817d35362dd2bc35e1fded61dcb3b7e6155b18bb6967508ef14c3e6cc171"),
    "6.10.0": ("https://github.com/CardanoSolutions/ogmios/releases/download/v6.10.0/"
               "ogmios-v6.10.0-x86_64-linux.zip",
               "de1a7c25aaa1555705b62b6fd5ebc411535bfcb8e7da2995812e9cfc668f460b"),
    "6.15.0": ("https://github.com/IntersectMBO/ogmios/releases/download/v6.15.0/"
               "ogmios-v6.15.0-x86_64-linux.tar.gz",
               "d7458e74cafe409d8b3630e100dfd9a8c2a6c5febcddb1c16d5cfeee398522f6"),
}
# The Ogmios of each launch fixture: the Apex Compose files pin 6.8.0 for Vector and 6.10.0
# for Prime, and Intersect names 6.15.0 for cardano-node 11.2.
OF_NETWORK = {"vector-mainnet": "6.8.0", "vector-testnet": "6.8.0",
              "prime-mainnet": "6.10.0", "prime-testnet": "6.10.0",
              "cardano-mainnet": "6.15.0", "cardano-preprod": "6.15.0"}
# The query and mempool methods of each release, from its docs/static/ogmios.json.
ADDED = {"6.10.0": ("queryLedgerState/dump",),
         "6.15.0": ("queryLedgerState/dump", "queryLedgerState/delegateRepresentatives",
                    "queryLedgerState/nonces", "queryLedgerState/operationalCertificates",
                    "queryLedgerState/stakePoolsPerformances")}
REMOVED = {"6.15.0": ("queryLedgerState/proposedProtocolParameters",)}


class ClientError(Exception):
    """The client did not work: it did not start, stopped, or broke the protocol."""


def binary(root, version, fetch):
    """The verified ogmios executable of a pinned release."""
    url, digest = RELEASES[version]
    folder = root / "clients" / f"ogmios-{version}-{digest[:8]}"
    target = folder / "ogmios"
    if target.is_file():
        return target
    if not fetch:
        raise ClientError(f"ogmios {version} is not fetched: run tools/clients/check.py --fetch")
    name = url.rsplit("/", 1)[1]
    (root / "clients/downloads").mkdir(parents=True, exist_ok=True)
    archive = reference.pinned(url, digest, root / "clients/downloads" / name,
                               root / "profiles/releases" / name)
    stage = root / "clients" / f"unpack.{os.getpid()}"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir()
    if name.endswith(".zip"):
        with zipfile.ZipFile(archive) as bundle, bundle.open("bin/ogmios") as source:
            with open(stage / "ogmios", "wb") as out:
                shutil.copyfileobj(source, out, 1 << 20)
    else:
        with tarfile.open(archive, "r:gz") as bundle:
            with bundle.extractfile("bin/ogmios") as source, open(stage / "ogmios", "wb") as out:
                shutil.copyfileobj(source, out, 1 << 20)
    (stage / "ogmios").chmod(0o755)
    stage.rename(folder)
    return target


class Server:
    """An Ogmios process on a loopback port, connected to a node socket."""

    def __init__(self, executable, node_socket, config, port, log):
        self.port, self.log = port, log
        with open(log, "wb") as out:
            self.process = subprocess.Popen(
                ["setpriv", "--pdeathsig", "KILL", "--", str(executable),
                 "--node-socket", str(node_socket), "--node-config", str(config),
                 "--host", "127.0.0.1", "--port", str(port)],
                stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)

    def health(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request("GET", "/health")
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def wait(self, tip_slot, timeout):
        """Wait until Ogmios is connected to the node and follows it to its tip."""
        deadline, last = time.monotonic() + timeout, None
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise ClientError(f"ogmios stopped with status {self.process.returncode}")
            try:
                _, last = self.health()
                tip = last.get("lastKnownTip") or {}
                if last.get("connectionStatus") == "connected" and tip.get("slot") == tip_slot:
                    return last
            except (OSError, ValueError, http.client.HTTPException):
                pass
            time.sleep(0.2)
        raise ClientError(f"ogmios did not reach slot {tip_slot} in {timeout} s: {last}")

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()


class Session:
    """One WebSocket connection, so one node-to-client connection of Ogmios."""

    def __init__(self, port, timeout=30, *, max_bytes=0, max_frames=0):
        self.max_bytes = max_bytes
        self.max_frames = max_frames
        self.socket = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.socket.sendall((f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                             "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                             f"Sec-WebSocket-Key: {key}\r\n"
                             "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        self.stream = self.socket.makefile("rb")
        status = self.stream.readline()
        headers = {}
        while (line := self.stream.readline()) not in (b"\r\n", b""):
            name, _, value = line.decode().partition(":")
            headers[name.strip().lower()] = value.strip()
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        if b" 101 " not in status or headers.get("sec-websocket-accept") != accept:
            raise ClientError(f"ogmios refused the WebSocket upgrade: {status!r}")
        self.requests = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        try:
            self.frame(8, b"\x03\xe8")
        except OSError:
            pass
        self.stream.close()
        self.socket.close()

    def frame(self, opcode, payload):
        mask, head, length = os.urandom(4), bytearray([0x80 | opcode]), len(payload)
        if length < 126:
            head.append(0x80 | length)
        elif length < 1 << 16:
            head += bytes([0x80 | 126]) + length.to_bytes(2, "big")
        else:
            head += bytes([0x80 | 127]) + length.to_bytes(8, "big")
        key = int.from_bytes(mask * (length // 4 + 1), "big") >> 8 * (4 - length % 4)
        masked = (int.from_bytes(payload, "big") ^ key).to_bytes(length, "big") if length else b""
        self.socket.sendall(bytes(head) + mask + masked)

    def read(self, count):
        data = self.stream.read(count)
        if len(data) != count:
            raise ClientError("ogmios closed the connection")
        return data

    def receive(self):
        """Read one message. Check any limits before reading the next frame payload."""
        message = bytearray()
        frames = 0
        while True:
            if self.max_frames and frames == self.max_frames:
                raise ClientError(f"a reply of over {self.max_frames} frames")
            frames += 1
            first, second = self.read(2)
            length = second & 0x7f
            if length >= 126:
                length = int.from_bytes(self.read(2 if length == 126 else 8), "big")
            if self.max_bytes and len(message) + length > self.max_bytes:
                raise ClientError(f"a reply of over {self.max_bytes} bytes")
            payload = self.read(length)
            if first & 0x0f == 8:
                raise ClientError(f"ogmios closed the connection: {payload[2:][:200]!r}")
            if first & 0x0f == 9:
                self.frame(10, payload)
                continue
            if first & 0x0f == 10:
                continue
            message += payload
            if first & 0x80:
                return json.loads(message)

    def call(self, method, params=None):
        """The JSON-RPC response to one request."""
        self.requests += 1
        request = {"jsonrpc": "2.0", "method": method, "id": self.requests}
        if params is not None:
            request["params"] = params
        self.frame(1, json.dumps(request).encode())
        response = self.receive()
        if response.get("id") != self.requests or response.get("jsonrpc") != "2.0":
            raise ClientError(f"{method}: the response does not match the request")
        return response
