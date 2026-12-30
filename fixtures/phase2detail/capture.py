#!/usr/bin/env python3
"""Record what a stock node answers to Plutus scripts that exceed the budget of their
redeemer: the MsgRejectTx reason, whose PlutusFailure carries the debug data that
pkg/phase2detail writes.

    python3 fixtures/phase2detail/capture.py 10.1.4|10.5.3|11.2.4 OUTPUT.json

One stock producer runs on loopback in private user, network, mount and pid namespaces (the
harness of tools/cluster), with disposable genesis keys on a private tmpfs. The stock
cardano-cli builds and signs every transaction: one funds outputs at always-succeeding scripts
from the genesis funds, then each case declares less than its scripts need and is submitted
over the node socket. A refused transaction spends nothing, so the cases share their inputs.
10.1.4 takes the Prime testnet parameters in Babbage, 10.5.3 the Vector testnet ones in Conway,
11.2.4 the Cardano preprod ones in Conway (their PlutusV2 cost model is not in the genesis).
"""
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools" / name) for name in ("cluster", "state")]

import cluster  # noqa: E402
import n2c  # noqa: E402
import peers  # noqa: E402

# (cardano-cli era, its index in the node protocols, pinned profile of the genesis parameters,
# protocol major, release whose CLI writes the test data: 10.1 writes no Byron genesis)
TARGETS = {"10.1.4": ("babbage", 5, "prime-testnet", 7, "10.5.3"),
           "10.5.3": ("conway", 6, "vector-testnet", 10, "10.5.3"),
           "11.2.4": ("conway", 6, "cardano-preprod", 10, "11.2.4")}
PORT = 4001
ADA = 1_000_000
FEE = 5 * ADA
UNITS = "(1000, 100)"  # (steps, memory), less than any of the scripts needs
TOKEN = "74657374"
# PlutusV1 to V3 programs that succeed: cardano-cli's text envelope wraps them once more.
SCRIPTS = {1: "4e4d01000033222220051200120011", 2: "4746010000222499", 3: "46450101002499"}
# A public PlutusV1 minting policy of Cardano mainnet (2 KB), from the evaluator vectors.
POLICY = ("plutus", "mainnet-v1-dc051733-mint0")
LONG = "ab" * 70  # a byte string that the reference writes in 64-byte chunks
REDEEMER = {"constructor": 1, "fields": [
    {"int": 42}, {"int": -1}, {"int": 123456789012345678901234567890},
    {"int": -98765432109876543210987}, {"bytes": LONG}, {"bytes": ""}, {"list": []},
    {"list": [{"int": 1}]}, {"map": []}, {"map": [{"k": {"int": 2}, "v": {"bytes": "ff"}},
                                                    {"k": {"int": 1}, "v": {"list": []}}]},
    {"constructor": 200, "fields": []}, {"constructor": 7, "fields": [{"int": 0}]}]}
DATUM = {"constructor": 0, "fields": [{"bytes": "cd" * 64}, {"int": 7}]}
SUBMISSION = 6


class Submitter(n2c.Client):
    """LocalTxSubmission on one node-to-client connection."""

    def __init__(self, path, magic):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(60)
        self.socket.connect(str(path))
        self.received = {n2c.HANDSHAKE: bytearray(), SUBMISSION: bytearray()}
        self.send(n2c.HANDSHAKE, [0, {0x8000 | v: [magic, False] for v in range(16, 24)}])
        reply = n2c.decode(self.receive(n2c.HANDSHAKE))
        if reply[0] != 1:
            raise n2c.Bad(f"node-to-client handshake refused: {reply}")

    def submit(self, era, tx):
        """None for MsgAcceptTx, else the reason bytes of MsgRejectTx."""
        message = b"\x82\x00\x82" + n2c.encode(era) + b"\xd8\x18" + n2c.encode(tx)
        for at in range(0, len(message), 12288):
            part = message[at:at + 12288]
            self.socket.sendall(struct.pack(">IHH", 0, SUBMISSION, len(part)) + part)
        reply = self.receive(SUBMISSION)
        if reply == b"\x81\x01":
            return None
        if reply[:2] != b"\x82\x02":
            raise n2c.Bad(f"LocalTxSubmission answered {reply[:32].hex()}")
        return reply[2:]


def failures(value):
    """Every `PlutusFailure` [1, text, data] of a decoded reason, in order."""
    if isinstance(value, list):
        if len(value) == 3 and value[0] == 1 and isinstance(value[1], str) \
                and isinstance(value[2], bytes):
            return [{"text": value[1], "data": value[2].decode()}]
        return [found for item in value for found in failures(item)]
    if isinstance(value, tuple):
        return failures(value[2])
    return []


class Capture(cluster.Cluster):
    def __init__(self, *args):
        super().__init__(*args)
        self.era, self.index, _, self.protocol, _ = TARGETS[self.release["node"]]

    def cli(self, *argv):
        # cardano-cli 10.1 has no `hash genesis-file` (the hash of the bytes), and the test data
        # of its run comes from the generator release.
        if self.release["node"] == "10.1.4" and argv[:2] == ("hash", "genesis-file"):
            return peers.blake2b(Path(argv[3]).read_bytes()).hex()
        if argv[1:3] not in (("genesis", "create-testnet-data"), ("stake-pool", "id")):
            return super().cli(*argv)
        own, self.cli_bin = self.cli_bin, self.args.generator
        try:
            return super().cli(*argv)
        finally:
            self.cli_bin = own

    def make_genesis(self):
        super().make_genesis()
        path = self.genesis["shelley"][0]
        genesis = json.loads(path.read_bytes())
        if genesis["protocolParams"]["protocolVersion"]["major"] != self.protocol:
            genesis["protocolParams"]["protocolVersion"]["major"] = self.protocol
            path.write_text(json.dumps(genesis))
            self.genesis["shelley"] = (path, self.cli("hash", "genesis-file", "--genesis", path)
                                       .strip())

    def hard_forks(self):
        forks = super().hard_forks()
        if self.era == "babbage":
            del forks["Conway"]
        return forks

    def node_cli(self, *argv):
        return self.cli(self.era, *argv, "--testnet-magic", self.args.magic,
                        "--socket-path", self.socket("producer1"))

    def query_utxo(self, address):
        return json.loads(self.node_cli("query", "utxo", "--address", address, "--output-json"))

    def file(self, name, value):
        path = self.work / name
        path.write_text(json.dumps(value))
        return path

    def sign(self, label, argv, key):
        """The bytes of the transaction of the `build-raw` arguments `argv`, signed by `key`."""
        body, signed = self.work / f"{label}.body", self.work / f"{label}.signed"
        self.cli(self.era, "transaction", "build-raw", *argv, "--out-file", body)
        self.cli(self.era, "transaction", "sign", "--tx-body-file", body, "--signing-key-file",
                 key, "--testnet-magic", self.args.magic, "--out-file", signed)
        return bytes.fromhex(json.loads(signed.read_text())["cborHex"])

    def execute(self):
        self.make_genesis()
        keys = self.run / "testnet/pools-keys/pool1"
        self.stock_node("producer1", PORT, [],
                        ["--shelley-kes-key", keys / "kes.skey",
                         "--shelley-vrf-key", keys / "vrf.skey",
                         "--shelley-operational-certificate", keys / "opcert.cert"])
        self.nodes["producer1"].start()
        self.listening("producer1", PORT)
        self.capture()
        return {}, {"every case is refused": True}

    def until(self, what, ready, limit=60):
        deadline = time.monotonic() + limit
        while True:
            self.check_alive()
            try:
                if value := ready():
                    return value
            except cluster.Failure:
                pass  # the node has no tip yet
            if time.monotonic() > deadline:
                raise cluster.Failure(f"not within {limit} s: {what}")
            time.sleep(0.2)

    def capture(self):
        self.work = self.run / "work"
        self.work.mkdir()
        self.until("a block", lambda: json.loads(self.node_cli("query", "tip")).get("block", 0))
        genesis_key = self.run / "testnet/utxo-keys/utxo1"
        genesis = self.cli(self.era, "address", "build", "--payment-verification-key-file",
                           genesis_key / "utxo.vkey", "--testnet-magic", self.args.magic).strip()
        funds = self.query_utxo(genesis)
        ref = max(funds, key=lambda point: funds[point]["value"]["lovelace"])

        key, vkey = self.work / "wallet.skey", self.work / "wallet.vkey"
        self.cli(self.era, "address", "key-gen", "--verification-key-file", vkey,
                 "--signing-key-file", key)
        wallet = self.cli(self.era, "address", "build", "--payment-verification-key-file", vkey,
                          "--testnet-magic", self.args.magic).strip()
        pparams = self.work / "pparams.json"
        self.node_cli("query", "protocol-parameters", "--out-file", pparams)
        parameters = json.loads(pparams.read_bytes())
        datum = self.file("datum.json", DATUM)
        redeemer = self.file("redeemer.json", REDEEMER)

        languages = [1, 2] if self.era == "babbage" else [1, 2, 3]
        if self.release["node"] == "11.2.4":
            languages = [1, 3]  # the preprod genesis has no PlutusV2 cost model
        scripts, policies, locks = {}, {}, {}
        real = bytes.fromhex(json.loads((ROOT / "fixtures" / POLICY[0] / "vectors.json")
                                        .read_text())["scripts"][POLICY[1]]["script"])
        for name, language, envelope in (*((v, v, SCRIPTS[v]) for v in languages),
                                         ("large", 1, (peers.prefix(2, len(real)) + real).hex())):
            path = self.file(f"{name}.plutus", {"type": f"PlutusScriptV{language}",
                                                "description": "", "cborHex": envelope})
            scripts[name] = path
            policies[name] = self.cli("hash", "script", "--script-file", path).strip()
            if name in languages:
                locks[name] = self.cli(self.era, "address", "build", "--payment-script-file",
                                       path, "--testnet-magic", self.args.magic).strip()

        # The funding transaction: outputs 0 (source), 1 (collateral), then one per language.
        total = funds[ref]["value"]["lovelace"]
        argv = ["--tx-in", ref, "--tx-out", f"{wallet}+{1000 * ADA}",
                "--tx-out", f"{wallet}+{100 * ADA}"]
        for language in languages:
            argv += ["--tx-out", f"{locks[language]}+{50 * ADA}",
                     "--tx-out-datum-hash-file" if language == 1 else
                     "--tx-out-inline-datum-file", datum]
        change = total - 1100 * ADA - 50 * ADA * len(languages) - FEE
        argv += ["--tx-out", f"{genesis}+{change}", "--fee", FEE]
        argv = [str(a) for a in argv]
        fund = self.sign("fund", argv, genesis_key / "utxo.skey")
        start, end = peers.elements(fund)[0]
        fund_id = peers.blake2b(fund[start:end]).hex()
        body = fund[start:end]
        outputs = body_outputs(body)
        submitter = Submitter(self.socket("producer1"), self.args.magic)
        if (reason := submitter.submit(self.index, fund)) is not None:
            raise cluster.Failure(f"the funding transaction is refused: {reason.hex()}")
        self.until("the funding outputs", lambda: f"{fund_id}#1" in self.query_utxo(wallet))

        source, collateral = f"{fund_id}#0", f"{fund_id}#1"
        at_script = {language: f"{fund_id}#{2 + i}" for i, language in enumerate(languages)}
        resolved = {f"{fund_id}#{i}": out.hex() for i, out in enumerate(outputs)}

        def spend(language):
            argv = ["--tx-in", at_script[language], "--tx-in-script-file", scripts[language]]
            argv += (["--tx-in-datum-file", datum] if language == 1
                     else ["--tx-in-inline-datum-present"])
            return argv + ["--tx-in-redeemer-file", redeemer, "--tx-in-execution-units", UNITS]

        def mint(minted):
            tokens = [f"1 {policies[language]}.{TOKEN}" for language in minted]
            argv = ["--tx-out", "+".join([wallet, str(2 * ADA), *tokens]),
                    "--mint", "+".join(tokens)]
            for language in minted:
                argv += ["--mint-script-file", scripts[language], "--mint-redeemer-file",
                         redeemer, "--mint-execution-units", UNITS]
            return argv

        cases = [(f"mint V{language}", [], [language]) for language in languages]
        cases += [(f"spend V{language}", [language], []) for language in languages]
        second = 2 if 2 in languages else 3
        cases += [("mint a large V1 policy", [], ["large"]),
                  ("spend V1 and mint the next", [1], [second]),
                  ("mint V1 and the next", [], [1, second])]
        found = []
        for label, spent, minted in cases:
            # A spent script output gives 50 ADA, the source 1,000.
            value = 1000 * ADA + 50 * ADA * len(spent) - FEE
            argv = []
            for language in spent:
                argv += spend(language)
            argv += ["--tx-in", source, "--tx-in-collateral", collateral]
            if minted:
                argv += mint(minted)
                value -= 2 * ADA
            argv += ["--tx-out", f"{wallet}+{value}", "--fee", FEE,
                     "--protocol-params-file", pparams]
            tx = self.sign(label.replace(" ", "-"), [str(a) for a in argv], key)
            reason = submitter.submit(self.index, tx)
            if reason is None:
                raise cluster.Failure(f"{label}: accepted")
            details = failures(peers.decode(reason)[0])
            if len(details) != len(spent) + len(minted):
                raise cluster.Failure(f"{label}: {len(details)} failures in {reason.hex()}")
            start, end = peers.elements(tx)[0]
            inputs = body_inputs(tx[start:end])
            found.append({"name": label, "tx": tx.hex(),
                          "spent": [resolved[point] for point in inputs], "reason": reason.hex()})
            cluster.log(f"captured {label}: {len(details)} failures, {len(reason)} bytes")

        record = {"node": self.release["node"], "protocol": self.protocol,
                  "cost_models": [parameters["costModels"].get(f"PlutusV{v}") for v in (1, 2, 3)],
                  "cases": found}
        self.args.output.write_text(json.dumps(record, indent=1) + "\n")
        self.args.output.chmod(0o644)  # the cluster harness works with a umask of 077


def body_map(body):
    """(start, end) of the value of each key of a transaction body."""
    major, count, at = peers.head(body, 0)
    pairs = {}
    while len(pairs) < count if count is not None else body[at] != 0xFF:
        key, at = peers.decode(body, at)
        _, end = peers.decode(body, at)
        pairs[key] = (at, end)
        at = end
    return pairs


def body_outputs(body):
    start, _ = body_map(body)[1]
    return [body[a:b] for a, b in peers.elements(body, start)]


def body_inputs(body):
    """The spending inputs as `txid#index`, in the order of the ledger."""
    start, end = body_map(body)[0]
    value = peers.decode(body, start)[0]
    if isinstance(value, tuple):  # a set, tag 258
        value = value[2]
    return [f"{tx_id.hex()}#{index}" for tx_id, index in sorted(value)]


def main(argv):
    node, output = argv
    _, _, profile, _, generator = TARGETS[node]
    cluster.APEX_PROFILE, cluster.NODE_RELEASE = profile, generator
    generator_cli = cluster.pinned_inputs()[0] / "cardano-cli"
    cluster.NODE_RELEASE = node
    cluster.pinned_inputs()
    options = ["--no-tx", "--producers", "1",
               "--conway-epoch", "1" if node == "10.1.4" else "0"]
    settings = cluster.parse_args(options)
    settings.generator, settings.output = generator_cli, Path(output).resolve()
    cluster.Cluster = Capture
    if cluster.MOUNT_MARK in os.environ:
        return cluster.inside(settings, Path(os.environ.pop(cluster.MOUNT_MARK)))
    mount = tempfile.mkdtemp(prefix="marrow-phase2detail.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            cluster.log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, cluster.MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
