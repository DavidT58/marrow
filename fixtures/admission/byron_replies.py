#!/usr/bin/env python3
"""Records the replies of stock cardano-node to Byron payments (byron-replies.json).

    python3 fixtures/admission/byron_replies.py [--out FILE] [NETWORK...]

For each network (default cardano-mainnet, vector-mainnet and prime-mainnet: cardano-node
11.2.4, 10.5.3 and 10.1.4) it starts the pinned stock node on an empty database, inside a
new user and network namespace with only the loopback, with the network's configuration
and a Byron genesis that also gives two AVVM vouchers to disposable keys with fixed
seeds. It submits payments of them over node-to-client LocalTxSubmission, one after the
other, and writes each TxAux with the reply. The replies of the networks must be equal.
"""
import argparse
import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools/reference"), str(ROOT / "tools/state")]
import reference  # noqa: E402  the pinned stock releases
from n2c import Scanner  # noqa: E402  finds the end of a CBOR item

NETWORKS = ["cardano-mainnet", "vector-mainnet", "prime-mainnet"]
LIMIT = 45_000_000_000_000_000  # maxLovelaceVal


def head(major, value, width=None):
    if width is None:
        if value < 24:
            return bytes([major << 5 | value])
        width = next(w for w in (1, 2, 4, 8) if value < 1 << 8 * w)
    return bytes([major << 5 | {1: 24, 2: 25, 4: 26, 8: 27}[width]]) + value.to_bytes(width, "big")


def uint(value, width=None):
    return head(0, value, width)


def bstr(data):
    return head(2, len(data)) + data


def array(*items):
    return head(4, len(items)) + b"".join(items)


def indefinite(items):
    return b"\x9f" + b"".join(items) + b"\xff"


def attributes(pairs):
    return head(5, len(pairs)) + b"".join(uint(k) + bstr(v) for k, v in pairs)


def tag24(inner):
    return b"\xd8\x18" + bstr(inner)


def blake(data, size=32):
    return hashlib.blake2b(data, digest_size=size).digest()


class Key:
    """A disposable Ed25519 key from a fixed seed, for private chains only."""

    def __init__(self, folder, name):
        self.der = folder / f"{name}.der"
        self.message = folder / "message"
        seed = blake(b"marrow disposable byron test key " + name.encode())
        self.der.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + seed)
        public = subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", self.der, "-pubout",
                                 "-outform", "DER"], check=True, capture_output=True).stdout
        self.pk = public[-32:]
        self.xpub = self.pk + bytes(32)

    def sign(self, data):
        self.message.write_bytes(data)
        return subprocess.run(["openssl", "pkeyutl", "-sign", "-keyform", "DER", "-inkey", self.der,
                               "-rawin", "-in", self.message], check=True, capture_output=True).stdout


def address(kind, public, attrs=()):
    """A Byron address: kind 0 for a verification key, 2 for a redeem key."""
    spending = array(uint(kind), array(uint(kind), bstr(public)), attributes(attrs))
    root = blake(hashlib.sha3_256(spending).digest(), 28)
    payload = array(bstr(root), attributes(attrs), uint(kind))
    return array(tag24(payload), uint(zlib.crc32(payload)))


class Payment:
    """A TxAux. `widths` forces the CBOR width of an output value, which is not canonical."""

    def __init__(self, magic, inputs, outputs, attrs=(), widths=None):
        self.magic = magic
        ins = [array(uint(0), tag24(array(bstr(t), uint(i)))) for t, i in inputs]
        widths = widths or [None] * len(outputs)

        def body(forced):
            outs = [array(a, uint(v, w if forced else None)) for (a, v), w in zip(outputs, widths)]
            return array(indefinite(ins), indefinite(outs), attributes(attrs))

        self.body = body(True)
        self.signed_bytes = blake(self.body)
        self.id = blake(body(False))
        self.witnesses = []

    def signed(self, key, redeem=False, over=None, flip=False):
        kind, tag = (2, 2) if redeem else (0, 1)
        signature = bytearray(key.sign(bytes([tag]) + uint(self.magic) + bstr(over or self.id)))
        if flip:
            signature[0] ^= 1
        public = key.pk if redeem else key.xpub
        self.witnesses.append(array(uint(kind), tag24(array(bstr(public), bstr(bytes(signature))))))
        return self

    def bytes(self):
        return array(self.body, array(*self.witnesses))


def vectors(magic, keys, fee_policy):
    """The payments in the order of submission; the accepted ones stay in the node's mempool.
    Each one has exactly one witness for each input."""
    r1, r2, r3, k, k2 = keys
    own = address(0, k.xpub)
    voucher = [(blake(address(2, r.pk)), 0) for r in (r1, r3)]

    def pay(inputs, outputs, **kwargs):
        return Payment(magic, inputs, outputs, **kwargs)

    first = pay([voucher[0]], [(own, 400_000_000_000), (own, 500_000_000_000)]).signed(r1, redeem=True)
    a, b = (first.id, 0), (first.id, 1)
    big = 400_000_000_000
    low = pay([a], [(own, 399_000_000_000)])
    # The minimum fee of the policy at the size of the payment that pays it.
    fee = 0
    for _ in range(4):
        exact = pay([a], [(own, big - fee)]).signed(k)
        summand, multiplier = fee_policy
        fee = summand + -(-multiplier * len(exact.bytes()) // 10**9)
    dependent = pay([(exact.id, 0)], [(own, 1_000_000)]).signed(k)
    wide_signed = pay([voucher[1]], [(own, 3_000_000)], widths=[8])
    wide_signed.signed(r3, redeem=True, over=wide_signed.signed_bytes)
    wide = pay([b], [(own, 1_000_000)], widths=[8]).signed(k)
    testnet = address(0, k.xpub, [(2, uint(1097911063))])
    return [
        ("accept-redeem", first),
        ("missing-input", pay([voucher[0]], [(own, 1)]).signed(r1, redeem=True)),
        ("wrong-signature", low.signed(k, flip=True)),
        ("wrong-key-redeem", pay([a], [(own, 399_000_000_000)]).signed(r2, redeem=True)),
        ("wrong-key", pay([a], [(own, 399_000_000_000)]).signed(k2)),
        ("fee-too-small", pay([a], [(own, big - 1)]).signed(k)),
        ("unbalanced", pay([a], [(own, big + 1)]).signed(k)),
        ("outputs-too-large", pay([a], [(own, LIMIT), (own, LIMIT)]).signed(k)),
        ("network-magic", pay([a], [(testnet, 1)]).signed(k)),
        ("unknown-attributes", pay([a], [(own, 1)], attrs=[(3, bytes(128))]).signed(k)),
        ("unknown-address-attributes",
         pay([a], [(address(0, k.xpub, [(3, bytes(128))]), 1)]).signed(k)),
        ("too-large", pay([a], [(own, 1)] * 100).signed(k)),
        ("missing-before-signature",
         pay([a, (bytes(32), 7)], [(own, 1)]).signed(k, flip=True).signed(k)),
        ("signature-before-fee", pay([a], [(own, big - 1)]).signed(k, flip=True)),
        ("fee-one-short", pay([a], [(own, big - fee + 1)]).signed(k)),
        ("fee-exact", exact),
        ("resubmitted", exact),
        ("accept-dependent", dependent),
        ("wide-value-signed-as-sent", wide_signed),
        ("accept-wide-value", wide),
        ("wide-value-resubmitted", wide),
    ]


class Submitter:
    """Node-to-client LocalTxSubmission on a Unix socket."""

    def __init__(self, path, magic):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(60)
        self.sock.connect(str(path))
        self.buffers = {0: bytearray(), 6: bytearray()}
        offered = head(5, 8) + b"".join(uint(0x8000 | v) + array(uint(magic), b"\xf4")
                                        for v in range(16, 24))
        self.send(0, array(uint(0), offered))
        reply = self.receive(0)
        if reply[:2] != b"\x83\x01":
            raise RuntimeError(f"handshake refused: {reply.hex()}")

    def send(self, protocol, data):
        self.sock.sendall(struct.pack(">IHH", 0, protocol, len(data)) + data)

    def exactly(self, size):
        data = bytearray()
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if not chunk:
                raise RuntimeError("the node closed the connection")
            data += chunk
        return data

    def receive(self, protocol):
        buffer, scanner = self.buffers[protocol], Scanner()
        while (end := scanner.end(buffer)) is None:
            _, number, size = struct.unpack(">IHH", self.exactly(8))
            if number != 0x8000 | protocol:
                raise RuntimeError(f"unexpected protocol {number:#x}")
            buffer += self.exactly(size)
        message = bytes(buffer[:end])
        del buffer[:end]
        return message

    def submit(self, aux):
        """MsgSubmitTx of `[era 0, [kind 0, aux]]`; the reply bytes."""
        self.send(6, array(uint(0), array(uint(0), array(uint(0), aux))))
        return self.receive(6)


def record(run, manifest, root, network, keys):
    profile = next(p for p in manifest["profiles"] if p["name"] == network)
    tools, files, _ = reference.inputs(root, manifest, "cardano-node", profile, None, 1)
    for relative, path in files:
        target = run / "config" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
    config = run / "config" / profile["config"]["path"]
    text = config.read_text()
    byron = config.parent / next(line for line in text.replace(",", "\n").splitlines()
                                 if "ByronGenesisFile" in line).split(":", 1)[1].strip(' "')

    def genesis_hash():
        return subprocess.run([tools["cli"], "byron", "genesis", "print-genesis-hash",
                               "--genesis-json", byron], check=True, capture_output=True,
                              text=True).stdout.strip()

    before = genesis_hash()
    genesis = json.loads(byron.read_text())
    holders, values = [keys[0], keys[2]], [1_000_000_000_000, 3_000_000_000_000]
    for key, value in zip(holders, values):
        genesis["avvmDistr"][base64.urlsafe_b64encode(key.pk).decode()] = str(value)
    byron.write_text(json.dumps(genesis))
    config.write_text(reference.lab_config(text.replace(before, genesis_hash())))
    magic = genesis["protocolConsts"]["protocolMagic"]
    fee = genesis["blockVersionData"]["txFeePolicy"]
    fee_policy = (int(fee["summand"]) // 10**9, int(fee["multiplier"]))
    topology = reference.EMPTY_TOPOLOGY if profile["peers"] == "p2p" else {"Producers": []}
    (run / "topology.json").write_text(json.dumps(topology))
    reader, writer = os.pipe()  # the node shuts down cleanly when this closes
    with open(run / "node.log", "wb") as log:
        node = subprocess.Popen(
            [tools["node"], "run", "--config", config, "--topology", run / "topology.json",
             "--database-path", run / "db", "--socket-path", run / "node.socket",
             "--host-addr", "127.0.0.1", "--port", "3001", "--shutdown-ipc", str(reader)],
            cwd=run, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            pass_fds=(reader,))
    os.close(reader)
    try:
        deadline = time.monotonic() + 120
        while True:
            if node.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("no node socket:\n" + (run / "node.log").read_text()[-4000:])
            try:
                client = Submitter(run / "node.socket", magic)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.5)
        replies = []
        for name, payment in vectors(magic, keys, fee_policy):
            aux = payment.bytes()
            replies.append({"name": name, "aux": aux.hex(), "reply": client.submit(aux).hex()})
    finally:
        os.close(writer)
        try:
            node.wait(timeout=60)
        except subprocess.TimeoutExpired:
            node.kill()
    outputs = [{"txid": blake(address(2, k.pk)).hex(), "address": address(2, k.pk).hex(), "lovelace": v}
               for k, v in zip(holders, values)]
    return tools["node_version"], {"magic": magic, "genesis_outputs": outputs, "vectors": replies}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path(__file__).with_name("byron-replies.json"))
    parser.add_argument("networks", nargs="*", default=NETWORKS)
    args = parser.parse_args()
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    if os.environ.get("BYRON_REPLIES_NETNS") != "1":
        for network in args.networks:  # fetch the tools while there is a network
            profile = next(p for p in manifest["profiles"] if p["name"] == network)
            reference.inputs(root, manifest, "cardano-node", profile, None, 1)
        os.execvpe("unshare", [*reference.UNSHARE, "--", sys.executable, os.path.abspath(__file__),
                               *sys.argv[1:]], dict(os.environ, BYRON_REPLIES_NETNS="1"))
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("not in a private network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    results = {}
    with tempfile.TemporaryDirectory() as scratch:
        folder = Path(scratch) / "keys"
        folder.mkdir()
        keys = [Key(folder, n) for n in ("redeem-1", "redeem-2", "redeem-3", "key-1", "key-2")]
        for network in args.networks:
            run = Path(scratch) / network
            run.mkdir()
            results[network] = record(run, manifest, root, network, keys)
    first = results[args.networks[0]][1]
    for network, (_, result) in results.items():
        if result != first:
            raise RuntimeError(f"{network} answers differently from {args.networks[0]}")
    releases = ", ".join(f"cardano-node {release} ({network})" for network, (release, _) in results.items())
    args.out.write_text(json.dumps({"source": f"byron_replies.py: {releases}", **first}, indent=1) + "\n")


if __name__ == "__main__":
    main()
