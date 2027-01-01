#!/usr/bin/env python3
"""A signed Plutus mint on a private chain whose node configuration forces Conway while the
protocol version is still 7 or 8, with the pinned stock 10.5.3 release.

    script_fork.py [--marrow PREFIX] [--relay marrow|stock] [--protocol 7|8]
                   [--conway-epoch 0|1] [--keep DIR]

The network is that of cluster.py with one producer: the relay under test is its only route to
the stock reader. The chain starts in Babbage at the protocol version, TestConwayHardForkAtEpoch
brings Conway, and Conway keeps the version. Once Conway is in force, the stock CLI builds
(`transaction build` computes the execution units and the fee), signs with disposable keys and
submits to the relay socket only:

- a payment from the genesis funds to a spending output and a collateral output of one key,
- a payment to another key that also mints one token under a PlutusV1 and one under a PlutusV2
  policy, both of a script that accepts any arguments.

Checks: the relay and the stock reference answer Conway, the version and the same parameters,
and the CLI builds the same body through each; the relay accepts both transactions and the stock
producer forges them, the mint as a valid script transaction; the reader gets that block through
the relay; the relay and the reference hold the same UTxO with the payment, the tokens and the
unspent collateral. With --marrow, `marrow replay` of the reader's immutable blocks validates the
mint block from genesis: two script runs at that version, and the UTxO count and coin total of
the reference. With --relay stock --marrow, only stock nodes built the chain that it judges.

stdout: one JSON report. Exit status: 0 all checks pass, 1 a check fails, 125 the harness fails.
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "txexercise")]

import cluster  # noqa: E402  the private stock network
import peers  # noqa: E402
import wallet  # noqa: E402
import wire  # noqa: E402

CONTROL = "reference"
NODES = ("relay", CONTROL)
ADA = 1_000_000
FUNDS, COLLATERAL, PAID, WITH_TOKENS = 100 * ADA, 5 * ADA, 25 * ADA, 5 * ADA
VALIDITY = 40  # slots from the tip: within the 3k/f = 60 slots that a node forecasts
SCRIPT = "4e4d01000033222220051200120011"  # accepts the arguments of V1 and of V2
TOKEN = "74657374"  # the asset name "test"
ACCEPTED = "the relay accepts the signed payment and the signed mint"
FORGED = "a stock producer forges the mint as a valid script transaction"
SPREAD = "the relay and the reader adopt the mint block and k more blocks"
SAME_UTXO = "the relay and the reference hold the same UTxO: payment, tokens, unspent collateral"
ANSWERS = "the relay and the reference answer Conway at the version, with equal parameters"
BODIES = "the stock CLI builds each transaction the same through the relay and the reference"


class ScriptFork(cluster.Cluster):
    def __init__(self, *args):
        super().__init__(*args)
        self.evidence = {"protocol_version": self.args.protocol, "transactions": {}}
        self.verdicts = dict.fromkeys((ANSWERS, BODIES, ACCEPTED, FORGED, SPREAD, SAME_UTXO), False)
        self.held = None  # the UTxO of the reference after the mint

    def make_genesis(self):
        super().make_genesis()
        path = self.genesis["shelley"][0]
        genesis = json.loads(path.read_bytes())
        genesis["protocolParams"]["protocolVersion"] = {"major": self.args.protocol, "minor": 0}
        path.write_text(json.dumps(genesis))
        self.genesis["shelley"] = (path, self.cli("hash", "genesis-file", "--genesis", path).strip())

    def on(self, name, *argv):
        """The output of a stock CLI command on the node socket of `name`."""
        return self.cli("conway", *argv, "--testnet-magic", self.args.magic,
                        "--socket-path", self.socket(name))

    def query(self, name, *argv):
        return json.loads(self.on(name, "query", *argv))

    def holds(self, name, block):
        return any(b["hash"] == block["hash"] for b in self.observers[name].snapshot())

    def transaction(self, label, argv, key):
        """Build `argv` through the relay and through the reference, sign the body with `key`,
        submit it to the relay and wait for its block: (id, block), or None."""
        facts = self.evidence["transactions"][label] = {}
        slot = self.query(CONTROL, "tip")["slot"]
        argv = [*argv, "--invalid-before", slot, "--invalid-hereafter", slot + VALIDITY]
        bodies = {}
        for name in NODES:
            body = self.folder / f"{label}-{name}.body"
            try:
                self.on(name, "transaction", "build", *argv, "--out-file", body)
                bodies[name] = json.loads(body.read_bytes())["cborHex"]
            except cluster.Failure as error:
                facts[f"build_through_{name}"] = str(error)
        facts["same_body"] = len(bodies) == 2 and bodies["relay"] == bodies[CONTROL]
        if CONTROL not in bodies:
            return None
        signed = self.folder / f"{label}.signed"
        self.cli("conway", "transaction", "sign", "--tx-body-file",
                 self.folder / f"{label}-{CONTROL}.body", "--signing-key-file", key,
                 "--testnet-magic", self.args.magic, "--out-file", signed)
        cbor = bytes.fromhex(json.loads(signed.read_bytes())["cborHex"])
        tx_id = wire.txid(cbor)
        view = json.loads(self.cli("debug", "transaction", "view", "--tx-file", signed))
        facts.update(id=tx_id, bytes=len(cbor), fee=view["fee"],
                     units=[r["redeemer"]["execution units"] for r in view.get("redeemers") or []])
        result = subprocess.run(
            [self.cli_bin, "conway", "transaction", "submit", "--tx-file", signed,
             "--testnet-magic", str(self.args.magic), "--socket-path", self.socket("relay")],
            capture_output=True, text=True, timeout=60)
        if result.returncode:
            facts["refused"] = result.stderr.strip()[-2000:]
            return None

        def forged():
            return next((b for b in self.observers[CONTROL].snapshot() if tx_id in b["txs"]), None)
        if not (block := self.wait(forged, VALIDITY + 20)):
            return None
        facts["block"] = {k: block[k] for k in ("block", "slot", "hash")}
        return tx_id, block

    def drive(self):
        try:
            self.exercise()
        except cluster.NodeExit:
            raise
        except cluster.Failure as error:  # a socket that does not answer is a failed check
            self.evidence["error"] = str(error)

    def exercise(self):
        def in_conway():
            chain = self.observers[CONTROL].snapshot()
            return (time.time() >= self.start + self.args.tx_after and chain
                    and cluster.reference.ERA_NAMES[chain[-1]["era"]] == "Conway"
                    and cluster.follows(cluster.relation(self.observers["relay"].snapshot(), chain)))
        if not self.wait(in_conway, self.args.tx_after + 60):
            self.evidence["error"] = "the relay did not follow the producer into Conway"
            return
        # The relay answers from the last block that it made durable, which its peers have before.
        if not self.wait(lambda: self.query("relay", "tip")["era"] == "Conway", 30):
            self.evidence["error"] = "the relay does not answer in Conway"
            return
        seen = {name: (self.query(name, "tip")["era"], self.query(name, "protocol-parameters"))
                for name in NODES}
        self.evidence["answers"] = {name: {"era": era, "version": params["protocolVersion"]}
                                    for name, (era, params) in seen.items()}
        self.verdicts[ANSWERS] = (
            seen["relay"] == seen[CONTROL] and seen[CONTROL][0] == "Conway"
            and seen[CONTROL][1]["protocolVersion"] == {"major": self.args.protocol, "minor": 0})

        self.folder = self.run / "wallet"
        keys = wallet.Wallet(self.cli, self.folder, self.args.magic, 0, "conway")
        payer, receiver = keys.address, keys.address_of(keys.other)
        genesis_key = self.run / "testnet/utxo-keys/utxo1/utxo.skey"
        genesis = keys.address_of(genesis_key)
        funds = self.query(CONTROL, "utxo", "--address", genesis, "--output-json")
        source = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        fund = self.transaction(
            "fund", ["--tx-in", source, "--tx-out", f"{payer}+{FUNDS}",
                     "--tx-out", f"{payer}+{COLLATERAL}", "--change-address", genesis], genesis_key)
        mint, policies = None, []
        if fund and self.wait(lambda: self.holds("relay", fund[1]), 30):
            argv = ["--tx-in", f"{fund[0]}#0", "--tx-in-collateral", f"{fund[0]}#1",
                    "--tx-out", f"{receiver}+{PAID}", "--change-address", payer]
            scripts = []
            for language in ("PlutusScriptV1", "PlutusScriptV2"):
                script = self.folder / f"{language}.plutus"
                script.write_text(json.dumps(
                    {"type": language, "description": "", "cborHex": SCRIPT}))
                policies.append(self.cli("hash", "script", "--script-file", script).strip())
                scripts += ["--mint-script-file", script, "--mint-redeemer-value", 1]
            tokens = "+".join(f"1 {policy}.{TOKEN}" for policy in policies)
            argv += ["--tx-out", f"{payer}+{WITH_TOKENS}+{tokens}", "--mint", tokens, *scripts]
            mint = self.transaction("mint", argv, keys.key)
        made = self.evidence["transactions"]
        self.verdicts[BODIES] = len(made) == 2 and all(t["same_body"] for t in made.values())
        self.verdicts[ACCEPTED] = len(made) == 2 and not any("refused" in t for t in made.values())
        if not mint:
            return

        tx_id, block = mint
        parts = peers.block_parts(self.observers[CONTROL].wire[block["hash"]])[1]
        made["mint"]["invalid_in_block"] = peers.decode(parts[4])[0]
        self.verdicts[FORGED] = (made["mint"]["invalid_in_block"] == []
                                 and len(made["mint"]["units"]) == 2)

        def buried():
            return (self.observers[CONTROL].snapshot()[-1]["block"] >= block["block"] + self.args.k + 2
                    and self.holds("relay", block) and self.holds("reader", block))
        self.verdicts[SPREAD] = bool(self.wait(buried, 90))
        utxo = {name: self.query(name, "utxo", "--whole-utxo", "--output-json") for name in NODES}
        self.held = utxo[CONTROL]

        def at(address):
            return [entry["value"] for entry in self.held.values() if entry["address"] == address]
        minted = {"lovelace": WITH_TOKENS, **{policy: {TOKEN: 1} for policy in policies}}
        self.verdicts[SAME_UTXO] = (
            utxo["relay"] == self.held and at(receiver) == [{"lovelace": PAID}]
            and minted in at(payer) and f"{fund[0]}#1" in self.held
            and f"{fund[0]}#0" not in self.held)
        self.evidence["utxo"] = {
            "outputs": len(self.held),
            "coin": sum(entry["value"]["lovelace"] for entry in self.held.values()),
            "of_the_mint": {ref: entry["value"] for ref, entry in self.held.items()
                            if ref.startswith(tx_id)}}

    def report(self):
        report, checks = super().report()
        report["script_fork"] = self.evidence
        checks.update(self.verdicts)
        return report, checks

    def replay(self):
        """The mint block, which is immutable by now, under Marrow's own validation."""
        result = super().replay()
        seen, mint = result.get("output", {}), self.evidence["transactions"].get("mint", {})
        result["pass"] = bool(
            result["pass"] and self.held and "block" in mint
            and seen["tip"]["slot"] >= mint["block"]["slot"] and seen["era"] == "Conway"
            and seen["protocol"] == [self.args.protocol, 0] and seen["script_runs"] == 2
            and seen["collateral_transactions"] == 0 and seen["utxo"] == len(self.held)
            and seen["coin"] == sum(entry["value"]["lovelace"] for entry in self.held.values()))
        return result


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--relay", choices=("marrow", "stock"), default="marrow")
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--protocol", type=int, choices=(7, 8), default=8)
    parser.add_argument("--conway-epoch", type=int, choices=(0, 1), default=1,
                        help="first Conway epoch (0: from genesis)")
    parser.add_argument("--keep", type=Path, help="copy configurations, logs and the report "
                        "to DIR (never keys or transaction files)")
    args = parser.parse_args(argv)
    if args.relay == "marrow" and not args.marrow:
        parser.error("--relay marrow needs --marrow")
    options = ["--relay", args.relay, "--producers", "1", "--no-tx",
               "--conway-epoch", str(args.conway_epoch)]
    if args.marrow:
        options += ["--marrow", str(args.marrow)]
    if args.keep:
        options += ["--keep", str(args.keep)]
    settings = cluster.parse_args(options)
    settings.protocol = args.protocol
    cluster.Cluster = ScriptFork  # inside() keeps the namespaces, the tmpfs and the cleanup
    if cluster.MOUNT_MARK in os.environ:
        return cluster.inside(settings, Path(os.environ.pop(cluster.MOUNT_MARK)))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-script-fork.")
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
