#!/usr/bin/env python3
"""A PlutusV3 mint at protocol 11, after the hard fork that vote_cycle.py votes for (M6).

    script_after_fork.py [--marrow PATH] [--slot SECONDS] [--keep DIR]

An optional scenario on vote_cycle.py's network: no default check runs it. All of vote_cycle.py
runs first, unchanged. Protocol 11 is in force from the first slot of epoch 7. In epoch 8, before
the final comparisons, the stock CLI mints a token under a PlutusV3 policy that returns unit:

- `transaction build` gives one body, with the same execution units, through the target's node
  socket and through the reference's. The transaction is valid from the activation slot on only.
- With one CPU unit less than that budget, both nodes refuse the mint with the same phase 2
  failure. Its text has the V3 context, the protocol version 11 and the overspent budget, so
  each node ran the script under the new rules.
- The target admits the mint and passes it on. The stock chain takes it as a valid script
  transaction in a block at or after the activation slot. k blocks follow it, the target serves
  them byte for byte, and both nodes hold the token and the unspent collateral.

vote_cycle.py's final comparisons and its restart with no peer then cover the state with the
mint: the ledger state, rewards and deposits of both nodes, before and after.

stdout: vote_cycle.py's JSON report; "mint" (in "points") has the facts of the mint. Exit
status: vote_cycle.py's.
"""
import json
import signal
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vote_cycle  # noqa: E402  the network, keys, transactions, comparisons and report
import cluster  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402

MAGIC, NODES = vote_cycle.MAGIC, vote_cycle.NODES
ADA = 1_000_000
ACTIVATION = 7 * vote_cycle.EPOCH_SLOTS  # protocol 11 is in force from this slot
# PlutusV3 `\_ -> ()` of fixtures/rejecttx/capture.py, as the CLI reads it.
SCRIPT = "46450100002499"
TOKEN = "74657374"  # the asset name "test"
FUNDS, COLLATERAL, PAID, FEE = 100 * ADA, 5 * ADA, 25 * ADA, ADA
PROTOCOL = {"major": 11, "minor": 0}


class ScriptAfterFork(vote_cycle.Lifecycle):
    def __init__(self, args, run, stock, release):
        super().__init__(args, run, stock, release)
        self.mint = {}

    def finish(self, expected):
        self.mint_after_fork()
        super().finish(expected)

    def execute(self):
        try:
            super().execute()
        finally:  # also a stopped run reports what the mint showed
            self.points["mint"] = self.mint

    def on(self, name, *argv):
        """A stock CLI command on the node socket of `name`."""
        return self.cli("conway", *argv, "--testnet-magic", MAGIC, "--socket-path",
                        self.socket(name))

    def sign(self, body):
        signed = body.with_suffix(".signed")
        self.cli("conway", "transaction", "sign", "--tx-body-file", body, "--signing-key-file",
                 self.skey("minter"), "--testnet-magic", MAGIC, "--out-file", signed)
        return signed

    def refusal(self, signed, name):
        """What the CLI reports when the node `name` refuses `signed`; None when it takes it."""
        result = subprocess.run(
            [self.cli_bin, "conway", "transaction", "submit", "--tx-file", signed,
             "--testnet-magic", str(MAGIC), "--socket-path", self.socket(name)],
            capture_output=True, text=True, timeout=60)
        return result.stderr.strip() if result.returncode else None

    def fetched(self, name, first, last):
        """The blocks of the node `name` from point `first` to `last`, over node-to-node."""
        with reference.Client(self.port(name), MAGIC) as client:
            client.find_intersect(first)
            return list(client.fetch(first, last))

    def mint_after_fork(self):
        self.new_key("minter", "address", "key-gen")
        minter = self.address("minter")
        self.transact("fund-mint", outputs=[f"{minter}+{FUNDS}", f"{minter}+{COLLATERAL}"])
        fund = self.transactions[-1]["id"]
        self.caught_up()
        versions = {name: json.loads(self.on(name, "query", "protocol-parameters"))
                    ["protocolVersion"] for name in NODES}
        self.expect("mint: the chain is at protocol 11", versions["reference"] == PROTOCOL,
                    versions)
        self.check("mint: the target is at protocol 11", versions["relay"] == PROTOCOL, versions)

        script = self.run / "files/unit.plutus"
        script.write_text(json.dumps(
            {"type": "PlutusScriptV3", "description": "", "cborHex": SCRIPT}))
        policy = self.cli("hash", "script", "--script-file", script).strip()
        token = f"1 {policy}.{TOKEN}"
        common = ["--tx-in", f"{fund}#0", "--tx-in-collateral", f"{fund}#1",
                  "--invalid-before", ACTIVATION, "--mint", token,
                  "--mint-script-file", script, "--mint-redeemer-value", 1]
        bodies = {}
        for name in NODES:  # the reference first: its failure is the harness's
            body = self.run / f"tx/mint-{name}.body"
            try:
                self.on(name, "transaction", "build", *common, "--tx-out",
                        f"{minter}+{PAID}+{token}", "--change-address", minter,
                        "--out-file", body)
            except cluster.Failure as error:
                if name == "reference":
                    raise
                self.check("mint: the stock CLI builds it through the target", False, str(error))
                raise vote_cycle.Stopped("no mint through the target") from error
            bodies[name] = json.loads(body.read_bytes())["cborHex"]
        self.check("mint: the stock CLI builds the same body through both nodes",
                   bodies["relay"] == bodies["reference"], bodies)
        signed = self.sign(self.run / "tx/mint-relay.body")
        view = json.loads(self.cli("debug", "transaction", "view", "--tx-file", signed))
        units = [r["redeemer"]["execution units"] for r in view.get("redeemers") or []]
        self.expect("mint: the CLI evaluates one script", len(units) == 1, units)
        self.mint.update(script="PlutusV3", policy=policy, units=units,
                         activation_slot=ACTIVATION)

        # A node that does not run the script cannot find that the budget is too small.
        pparams = self.run / "files/pparams.json"
        self.on("relay", "query", "protocol-parameters", "--out-file", pparams)
        short = self.run / "tx/mint-short.body"
        self.cli("conway", "transaction", "build-raw", *common, "--mint-execution-units",
                 f"({units[0]['steps'] - 1}, {units[0]['memory']})", "--tx-out",
                 f"{minter}+{FUNDS - FEE}+{token}", "--fee", FEE, "--protocol-params-file",
                 pparams, "--out-file", short)
        short = self.sign(short)
        refused = {name: self.refusal(short, name) for name in NODES}
        self.mint["one_step_short"] = refused
        self.expect("mint: the stock node refuses one CPU unit less at protocol 11",
                    refused["reference"] is not None and all(
                        part in refused["reference"] for part in (
                            "PlutusV3 script failed", "overspending the budget",
                            "The protocol version is: Version 11")), refused["reference"])
        self.check("mint: the target refuses one CPU unit less as the stock node does",
                   refused["relay"] == refused["reference"], refused)

        txid = self.cli("conway", "transaction", "txid", "--tx-file", signed,
                        "--output-text").strip()
        txid = json.loads(txid)["txhash"] if txid.startswith("{") else txid
        before = self.tip("reference")[0]
        self.submit("mint-11", signed, txid, "relay")
        self.expect("mint: it is submitted to the target",
                    self.transactions[-1]["through"] == "relay")
        included = self.tip("reference")[1]
        if not self.wait(lambda: (tip := self.tip("reference")) and tip[1] >= included
                         + self.args.k, 60):
            raise cluster.Failure("the chain has no k blocks after the mint")
        end = self.caught_up()
        chain = self.fetched("reference", before, end)
        holding = [block for block in chain if txid in peers.block_info(block)["txs"]]
        info = peers.block_info(holding[0]) if holding else {}
        self.mint.update(id=txid, block={k: info.get(k) for k in ("slot", "block", "hash")})
        self.check("mint: the stock chain holds it as a valid script transaction of protocol 11",
                   len(holding) == 1 and info["slot"] >= ACTIVATION
                   and peers.decode(peers.block_parts(holding[0])[1][4])[0] == [], self.mint)
        try:
            served = self.fetched("relay", before, end)
        except (OSError, reference.Failure) as error:
            served = str(error)
        self.check("mint: the target serves those blocks byte for byte", served == chain,
                   served if isinstance(served, str) else [len(served), len(chain)])
        refs = [f"{txid}#0", f"{fund}#0", f"{fund}#1"]
        held = {name: json.loads(self.on(name, "query", "utxo",
                                         *vote_cycle.flagged("--tx-in", refs), "--output-json"))
                for name in NODES}
        self.check("mint: both nodes hold the token and the unspent collateral, not the input",
                   held["relay"] == held["reference"]
                   and sorted(held["reference"]) == sorted((refs[0], refs[2]))
                   and held["reference"][refs[0]]["value"].get(policy) == {TOKEN: 1}, held)


def main(argv):
    vote_cycle.__doc__ = __doc__  # parse_args describes this scenario
    return vote_cycle.main(argv, ScriptAfterFork, __file__)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
