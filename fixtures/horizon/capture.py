#!/usr/bin/env python3
"""Record what a stock node answers to signed Plutus mints whose validity interval reaches past
the history that its tip supports: the MsgRejectTx reason, whose BadTranslation carries the text
that pkg/rejecttx/context_horizon.blood writes.

    python3 fixtures/horizon/capture.py 10.1.4|10.4.1|10.5.3|11.2.4 OUTPUT.json

The lab of fixtures/phase2detail/capture.py: one stock producer on loopback in private user,
network, mount and pid namespaces, with disposable genesis keys on a private tmpfs, and a block
in every slot (f = 1). It stops the producer after the block of a slot whose safe zone ends at
an epoch boundary, so that the history of the next slot would reach an epoch further, and starts
it again without its keys: the tip stays there. The stock cardano-cli signs every transaction
with the genesis key. Each one is refused, so none spends anything.

OUTPUT has the tip and its horizon, the message ("text", with "<slot>" for the queried slot),
and per case the bounds, the queried slot and the bytes of the reason around each message item.
"""
import json
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phase2detail"))
import capture  # noqa: E402

cluster, peers = capture.cluster, capture.peers
# Node 10.4.1, the release of Vector testnet, takes the Vector testnet parameters in Conway. The
# 10.5.3 CLI writes its test data, as for 10.1.4: the 10.4.1 CLI cannot name a pool for them.
capture.TARGETS["10.4.1"] = ("conway", 6, "vector-testnet", 10, "10.5.3")
LANGUAGES = {"10.1.4": [1, 2], "10.4.1": [1, 2, 3], "10.5.3": [1, 2, 3], "11.2.4": [1, 3]}
EPOCH = 40  # 4k/f with the k = 10 of the harness and f = 1
ZONE = 30  # 3k/f
FEE = 20 * capture.ADA  # above the least fee of two scripts at the Prime testnet prices


def text_item(text):
    data = text.encode()
    return peers.prefix(3, len(data)) + data


def messages(value):
    """Every `PastHorizon` text of a decoded reason, in order."""
    if isinstance(value, str):
        return [value] if value.startswith("PastHorizon ") else []
    if isinstance(value, list):
        return [found for item in value for found in messages(item)]
    if isinstance(value, tuple):
        return messages(value[2])
    return []


def queried_slot(text):
    """The slot that the query of a `PastHorizon` text names."""
    query = text.split("pastHorizonExpression = ", 1)[1].split(", pastHorizonSummary", 1)[0]
    slots = {int(part.split(")")[0]) for part in query.split("SlotNo ")[1:]}
    if len(slots) != 1:
        raise cluster.Failure(f"the query names the slots {slots}")
    return slots.pop()


class Horizon(capture.Capture):
    def make_genesis(self):
        self.args.f, self.args.epoch = 1.0, EPOCH
        super().make_genesis()

    def tip(self):
        return json.loads(self.node_cli("query", "tip")).get("slot")

    def stop_at_edge(self):
        """Stop the producer just after the block of a slot whose safe zone ends at an epoch
        boundary, and start it again without its keys."""
        edge = (EPOCH - ZONE - 1) % EPOCH

        def forged():
            elapsed = time.time() - self.start
            slot = int(elapsed)
            if elapsed < 0 or slot % EPOCH != edge or not 0.1 <= elapsed - slot < 0.6:
                return None
            return slot if self.tip() == slot else None

        tip = self.until("a block at the edge of the safe zone", forged, limit=200)
        node = self.nodes["producer1"]
        node.process.kill()
        node.process.wait()
        del node.argv[node.argv.index("--shelley-kes-key"):]
        node.start()
        self.listening("producer1", capture.PORT)
        if (kept := self.until("the tip again", self.tip)) != tip:
            raise cluster.Failure(f"the tip moved from {tip} to {kept}")
        return tip

    def capture(self):
        self.work = self.run / "work"
        self.work.mkdir()
        self.until("a block", self.tip)
        tip = self.stop_at_edge()
        horizon = tip + 1 + ZONE
        net = ["--testnet-magic", self.args.magic]
        keys = self.run / "testnet/utxo-keys/utxo1"
        address = self.cli(self.era, "address", "build", "--payment-verification-key-file",
                           keys / "utxo.vkey", *net).strip()
        funds = self.query_utxo(address)
        source = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        total = funds[source]["value"]["lovelace"]
        pparams = self.work / "pparams.json"
        self.node_cli("query", "protocol-parameters", "--out-file", pparams)
        redeemer = self.file("redeemer.json", {"int": 0})
        languages = LANGUAGES[self.release["node"]]
        real = bytes.fromhex(json.loads((capture.ROOT / "fixtures" / capture.POLICY[0]
                                         / "vectors.json").read_text())
                             ["scripts"][capture.POLICY[1]]["script"])
        scripts = {f"V{v}": (v, capture.SCRIPTS[v]) for v in languages}
        scripts["large V1"] = (1, (peers.prefix(2, len(real)) + real).hex())
        policies = {}
        for name, (language, envelope) in scripts.items():
            path = self.file(f"{len(policies)}.plutus", {"type": f"PlutusScriptV{language}",
                                                        "description": "", "cborHex": envelope})
            policies[name] = (path, self.cli("hash", "script", "--script-file", path).strip())

        far = horizon + 10 * EPOCH
        second = f"V{languages[1]}"
        cases = [("upper at the horizon", ["V1"], None, horizon),
                 ("upper past", ["V1"], None, far),
                 ("lower at the horizon", ["V1"], horizon, None),
                 ("lower before the horizon", ["V1"], horizon - 1, None),
                 ("lower and upper past", ["V1"], far, far + 1),
                 ("lower ahead, upper past", ["V1"], tip + 5, far),
                 ("lower behind, upper past", ["V1"], tip, far),
                 ("lower ahead, upper within", ["V1"], tip + 5, horizon - 1),
                 ("two V1 policies, upper past", ["V1", "large V1"], None, far),
                 (f"V1 and {second} policies, upper past", ["V1", second], None, far),
                 *((f"{name} policy, upper past", [name], None, far)
                   for name in (f"V{v}" for v in languages[1:]))]
        submitter = capture.Submitter(self.socket("producer1"), self.args.magic)
        found, template = [], None
        for number, (name, minted, lower, upper) in enumerate(cases):
            tokens = [f"1 {policies[script][1]}.{capture.TOKEN}" for script in minted]
            argv = ["--tx-in", source, "--tx-in-collateral", source,
                    "--tx-out", "+".join([address, str(2 * capture.ADA), *tokens]),
                    "--tx-out", f"{address}+{total - FEE - 2 * capture.ADA}",
                    "--mint", "+".join(tokens)]
            for script in minted:
                argv += ["--mint-script-file", policies[script][0], "--mint-redeemer-file",
                         redeemer, "--mint-execution-units", "(100000000, 1000000)"]
            if lower is not None:
                argv += ["--invalid-before", lower]
            if upper is not None:
                argv += ["--invalid-hereafter", upper]
            argv += ["--fee", FEE, "--protocol-params-file", pparams]
            tx = self.sign(f"case{number}", [str(a) for a in argv], keys / "utxo.skey")
            reason = submitter.submit(self.index, tx)
            if reason is None:
                raise cluster.Failure(f"{name}: accepted")
            value = peers.decode(reason)[0]
            cluster.log(f"{name}: refused with {len(reason)} bytes")
            slot, parts = None, [reason]
            for text in messages(value):
                if slot not in (None, queried_slot(text)):
                    raise cluster.Failure(f"{name}: two slots")
                slot = queried_slot(text)
                shape = text.replace(f"SlotNo {slot}))", "SlotNo <slot>))")
                if template not in (None, shape):
                    raise cluster.Failure(f"{name}: another text")
                template = shape
                head, tail = parts.pop().split(text_item(text), 1)
                parts += [head, tail]
            found.append({"name": name, "scripts": minted, "lower": lower, "upper": upper,
                          "slot": slot, "reason": [part.hex() for part in parts]})
        if self.tip() != tip:
            raise cluster.Failure("the tip moved during the cases")
        record = {"node": self.release["node"], "protocol": self.protocol, "era": self.era,
                  "k": self.args.k, "epoch": EPOCH, "tip": tip, "horizon": horizon,
                  "text": template, "cases": found}
        self.args.output.write_text(json.dumps(record, indent=1) + "\n")
        self.args.output.chmod(0o644)  # the cluster harness works with a umask of 077


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    # capture.main starts this file again inside the namespaces and runs `Capture` there.
    capture.Capture, capture.__file__ = Horizon, __file__
    try:
        sys.exit(capture.main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
