#!/usr/bin/env python3
"""Blockfrost v0's script, datum, asset, policy and address data against the stock ledger.

    api_assets.py --marrow PATH [--mode run|serve] [--keep DIR] [--samples DIR]

The private network of api_payments: loopback only, disposable keys on a tmpfs, the pinned
cardano-node 10.5.3, Conway from genesis, one stock producer, Marrow with its built-in APIs and
a stock control node. The stock CLI builds, signs and submits every transaction to the producer;
none goes through Marrow. Marrow and the control hold each one in a block before the next one.

- Assets: a native-script policy mints "test" (with CIP-25 metadata), then "test" again with the
  empty name, and burns a part of "test" and all of the empty name. A Plutus V2 policy mints
  "nft".
- Holders: a wallet, an address with a stake credential, a second wallet, a script address, and
  a wallet that spends all it got again.
- Scripts and datums: a native, a Plutus V2 and a Plutus V3 script, as witnesses and reference
  scripts; outputs with an inline datum, a datum hash and an embedded datum; a spend of two of
  them through a reference script with a redeemer each; a spent reference script output.

The checks run once with the outputs locked and once after they are spent. The expected values
come from the stock CLI, the signed transactions and the stock blocks. Where openapi leaves an
order or a choice open, they follow the queries of blockfrost-backend-ryo (97ed2674) over
db-sync. Every answer must also fit the pinned openapi v0.1.93 contract of tools/apilab.

stdout: one JSON report. Exit status: 0 all checks pass, 1 a check fails, 2 inconclusive (the
producer did not take a forging switch), 125 the harness fails.
"""

import argparse
import ctypes
from decimal import Decimal
from fractions import Fraction
import http.client
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import traceback
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.append(str(HERE.parent / "apilab"))

import api_payments  # noqa: E402  the network and the HTTP client; it puts the tools on the path
import clients_flow  # noqa: E402
import cluster  # noqa: E402
import contracts  # noqa: E402  the pinned openapi v0.1.93
import forkproof  # noqa: E402
import peers  # noqa: E402
from chain import bech32  # noqa: E402  of tools/clients

ADA = api_payments.ADA
TEST, NFT = api_payments.TOKEN, "6e6674"  # the asset names "test" and "nft"
CIP25 = {"name": "Marrow test token", "image": "ipfs://marrow-test"}
PURPOSES = ("spend", "mint")  # by redeemer tag
DATUM_FLAGS = {"inline": "--tx-out-inline-datum-cbor-file",
               "hash": "--tx-out-datum-hash-cbor-file",
               "embed": "--tx-out-datum-embed-cbor-file"}
# The datums, and as "1" to "3" the redeemer data, of the run: CBOR and detailed JSON schema.
DATA = {
    "inline": ("d8799f0742cafeff", {"constructor": 0, "fields": [{"int": 7}, {"bytes": "cafe"}]}),
    "hashed": ("1a0012d687", {"int": 1234567}),
    "embedded": ("9f0102ff", {"list": [{"int": 1}, {"int": 2}]}),
    "1": ("01", {"int": 1}),
    "2": ("02", {"int": 2}),
    "3": ("03", {"int": 3}),
}
INLINE_JSON = {cbor: value for cbor, value in DATA.values()}
AMOUNTS = ("amount", "output_amount", "received_sum", "sent_sum")


class Out(NamedTuple):
    """An output that a transaction declares; the CLI adds the change output after these."""
    address: str
    ada: int
    assets: dict = {}  # {unit: quantity}, never changed
    datum: tuple = None  # ("inline", "hash" or "embed", a name in DATA)
    script: str = None  # the name of a reference script


class Output(NamedTuple):
    """An output as a stock block holds it and the stock CLI reads it."""
    ref: str
    tx: str
    index: int
    address: str
    units: dict  # {unit: quantity}
    block: dict
    data_hash: str
    inline: str
    script: str  # hash of the reference script


class Tx(NamedTuple):
    id: str
    block: dict  # of the stock chain
    spends: list
    collateral: list
    references: list
    outputs: list  # output references
    mint: dict  # {unit: quantity}
    redeemers: list  # by purpose and pointer index


class Script(NamedTuple):
    hash: str
    type: str  # as Blockfrost names it
    file: Path
    json: dict = None  # of a native script
    cbor: str = None  # the program of a Plutus script


def data_hash(name):
    return peers.blake2b(bytes.fromhex(DATA[name][0])).hex()


def cli_unit(unit):
    """A unit as the values of --mint and --tx-out write it."""
    return f"{unit[:56]}.{unit[56:]}" if unit[56:] else unit


def total(outputs):
    """{unit: quantity} that `outputs` hold together, lovelace even when zero."""
    found = {"lovelace": 0}
    for output in outputs:
        for unit, quantity in output.units.items():
            found[unit] = found.get(unit, 0) + quantity
    return found


def tidy(body):
    """`body` with each amount list as {unit: quantity}. A list whose first unit is not lovelace,
    or that names a unit twice, stays a list."""
    if isinstance(body, list):
        return [tidy(item) for item in body]
    if not isinstance(body, dict):
        return body
    out = {}
    for key, value in body.items():
        out[key] = tidy(value)
        if (key in AMOUNTS and isinstance(value, list) and value
                and all(isinstance(e, dict) and e.keys() == {"unit", "quantity"} for e in value)
                and value[0]["unit"] == "lovelace"):
            found = api_payments.amounts(value)
            out[key] = value if found is None else found
    return out


def by_unit(body):
    """An /extended answer with the assets after lovelace by unit."""
    return {**body, "amount": body["amount"][:1] + sorted(body["amount"][1:],
                                                          key=lambda e: e["unit"])}


def input_key(entry):
    return entry["tx_hash"], entry["output_index"], entry["collateral"], entry["reference"]


def tx_entries(body):
    """An answer of /txs/{hash}/utxos without a collateral return, its inputs in one order."""
    return {"hash": body["hash"], "inputs": sorted(tidy(body["inputs"]), key=input_key),
            "outputs": tidy([e for e in body["outputs"] if not e["collateral"]])}


def middle(rows, positions):
    """A from/to query over the middle third of `rows`, and the rows that it selects. With
    `positions` it names the transaction in the block too."""
    first, last = rows[len(rows) // 3], rows[-1 - len(rows) // 3]

    def point(row):
        return f"{row['block_height']}:{row['tx_index']}" if positions else row["block_height"]
    return (f"from={point(first)}&to={point(last)}",  # each transaction has a block of its own
            [r for r in rows if first["block_height"] <= r["block_height"] <= last["block_height"]])


class Assets(api_payments.Payments):
    """api_payments's network, with script, datum and asset transactions as its load."""

    not_covered = ["CIP-68 and registry metadata; Byron, pointer and payment-credential addresses",
                   "a failing script; cert, reward, vote and propose redeemers; Plutus V1",
                   "lists of more than 100; rollbacks and an index rebuild: api_switch.py"]

    def __init__(self, args, run, stock, release, apex):
        super().__init__(args, run, stock, release, apex)
        document = contracts.pinned(contracts.cache_root(None), contracts.load_pins(),
                                    "blockfrost", "openapi.json")
        self.spec = contracts.Blockfrost(json.loads(document))
        self.answered, self.nonconforming = 0, []
        self.asset_cases = {}
        self.ledger, self.spent, self.txs, self.known = {}, {}, [], set()

    def drive(self):
        self.prepare_keys()
        self.prepare_data()
        self.warm_up()
        self.apis_ready()
        # Use actual mint and address facts for cases a quiet archive may lack.
        unit = self.units[0]
        values = {"asset": unit, "policy_id": unit[:56], "address": self.actors["alice"],
                  "unused_address": self.nobody}
        for case in contracts.build_cases(contracts.load_pins(), self.spec, values)["cases"]:
            if case["api"] != "blockfrost":
                continue
            if (case["entry"].startswith("GET /assets/") or
                    case["entry"] == "GET /addresses/{address}/utxos/{asset}"):
                step, = case["steps"]
                path = step["path"] + ("?" + step["query"] if step["query"] else "")
                self.asset_cases[path] = case
        self.lock_outputs()
        self.prove("locked")
        self.spend_outputs()
        self.prove("spent")
        self.results["api_answers"] = self.answered
        self.check("every Blockfrost answer fits the pinned openapi v0.1.93 contract",
                   not self.nonconforming, self.nonconforming[:3])
        self.check("Marrow is still running", self.nodes["relay"].process.poll() is None)

    # Facts

    def prepare_data(self):
        """The actors, scripts and datum files, and what the stock CLI says of them."""
        folder, net = self.folder, ["--testnet-magic", self.args.magic]

        def address(*argv):
            return self.cli("conway", "address", "build", *argv, *net).strip()

        def payment(name):
            return ["--payment-verification-key-file", folder / f"{name}.vkey"]

        for name in ("alice", "keeper", "nobody"):
            self.key_pair(folder / name, "address")
        self.actors = {
            "issuer": self.addresses["wallet"],
            "alice": address(*payment("alice"), "--stake-verification-key-file",
                             folder / "wallet-stake.vkey"),
            "bob": self.addresses["other"],
            "courier": self.addresses["receiver"],
            "locker": address("--payment-script-file", self.script),
            "keeper": address(*payment("keeper"))}
        self.stake = {"alice": self.stake_address(folder / "wallet")}
        self.nobody = address(*payment("nobody"))

        signers = [self.cli("conway", "address", "key-hash", *payment(name)).strip()
                   for name in ("wallet", "other")]
        native = {"type": "atLeast", "required": 1,
                  "scripts": [{"type": "sig", "keyHash": signer} for signer in signers]}
        files = {"native": folder / "native.json", "plutus": self.script,
                 "v3": folder / "accepts-v3.plutus"}
        files["native"].write_text(json.dumps(native))
        files["v3"].write_text(json.dumps(
            {"type": "PlutusScriptV3", "description": "", "cborHex": clients_flow.SCRIPT}))
        program = peers.decode(bytes.fromhex(clients_flow.SCRIPT))[0]  # the ledger's bytes
        hashes = {name: self.cli("hash", "script", "--script-file", path).strip()
                  for name, path in files.items()}
        self.scripts = {
            "native": Script(hashes["native"], "timelock", files["native"], json=native),
            "plutus": Script(hashes["plutus"], "plutusV2", files["plutus"], cbor=program.hex()),
            "v3": Script(hashes["v3"], "plutusV3", files["v3"], cbor=program.hex())}
        self.check("the stock CLI hashes each Plutus program under its language tag",
                   all(peers.blake2b(bytes([tag]) + program, 28).hex() == hashes[name]
                       for name, tag in (("plutus", 2), ("v3", 3))) and hashes["plutus"]
                   == self.policy, hashes)

        self.files, found = {}, {}
        for name, (cbor, _) in DATA.items():
            self.files[name] = folder / f"{name}.cbor"
            self.files[name].write_bytes(bytes.fromhex(cbor))
            found[name] = self.cli("conway", "transaction", "hash-script-data",
                                   "--script-data-cbor-file", self.files[name]).strip()
        self.check("the stock CLI hashes each datum's bytes with blake2b-256",
                   found == {name: data_hash(name) for name in DATA}, found)

        issued = self.scripts["native"].hash
        self.units = (issued + TEST, self.policy + NFT, issued)  # test, nft, the empty name
        self.metadata = folder / "cip25.json"
        self.metadata.write_text(json.dumps({"721": {issued: {"test": CIP25}}}))
        self.results["facts"] = {
            "scripts": {name: {"hash": s.hash, "type": s.type} for name, s in self.scripts.items()},
            "assets": dict(zip(("test", "nft", "unnamed"), self.units)),
            "datums": {name: data_hash(name) for name in DATA}}

    def tx_out(self, out):
        """The --tx-out arguments of a declared output."""
        value = "+".join([str(out.ada * ADA),
                          *(f"{quantity} {cli_unit(unit)}" for unit, quantity in out.assets.items())])
        found = [f"{out.address}+{value}"]
        if out.datum:
            found += [DATUM_FLAGS[out.datum[0]], self.files[out.datum[1]]]
        if out.script:
            found += ["--tx-out-reference-script-file", self.scripts[out.script].file]
        return tuple(found)

    def place(self, label, inputs, outs, keys=None, mint=None, extra=(), change=None, reveals=()):
        """One transaction of the stock CLI, submitted to the producer, in a block that Marrow and
        the control hold. `inputs` are (reference, witness arguments); `reveals` names the datums
        that the witness set adds."""
        (spend, witness), *others = inputs
        witness = [*witness, *(a for ref, more in others for a in ("--tx-in", ref, *more))]
        if mint:
            value = "+".join(f"{quantity} {cli_unit(unit)}" for unit, quantity in mint.items())
            extra = [*extra, f"--mint={value}"]
        tx = self.make_tx(label, spend, [self.tx_out(out) for out in outs],
                          change or self.addresses["wallet"], keys or [self.wallet_key], extra,
                          witness)
        self.cli("conway", "transaction", "submit", "--tx-file", self.folder / f"{label}.signed",
                 "--testnet-magic", self.args.magic, "--socket-path",
                 self.socket(self.producers[0]))

        def included():
            block = self.block_of("control", tx["id"])
            return block if block and block == self.block_of("relay", tx["id"]) else None
        block = self.wait(included, 90)
        self.require(f"{label}: Marrow and the control hold one block with it", block,
                     {name: self.tip(name) for name in ("relay", "control")})
        self.record(label, tx, block, outs, reveals)
        return tx["id"]

    def record(self, label, tx, block, outs, reveals):
        """The facts of a transaction from its signed bytes, and its outputs as the stock CLI
        reads them from the control."""
        body, witnesses = peers.decode(bytes.fromhex(tx["cbor"]))[0][:2]

        def refs(key):
            found = body.get(key, [])
            found = found[2] if isinstance(found, tuple) else found  # a set, tag 258
            return [f"{txid.hex()}#{index}" for txid, index in found]

        txid, spends = tx["id"], refs(0)
        outputs = [f"{txid}#{index}" for index in range(len(body[1]))]
        found = json.loads(self.cli(
            "conway", "query", "utxo", *[a for ref in outputs for a in ("--tx-in", ref)],
            "--output-json", "--testnet-magic", self.args.magic, "--socket-path",
            self.socket("control")))
        wrong = []
        for ref, out in zip(outputs, outs):
            entry = found.get(ref, {})
            kind, name = out.datum or (None, None)
            wanted = (out.address, {"lovelace": out.ada * ADA, **out.assets},
                      name and data_hash(name), DATA[name][1] if kind == "inline" else None,
                      bool(out.script))
            got = (entry.get("address"), api_payments.units_of(entry.get("value", {})),
                   entry.get("inlineDatumhash") or entry.get("datumhash"),
                   entry.get("inlineDatum"), entry.get("referenceScript") is not None)
            if got != wanted:
                wrong.append({"output": ref, "got": got, "wanted": wanted})
        self.check(f"{label}: the stock ledger holds the outputs as declared",
                   set(found) == set(outputs) and not wrong, wrong or sorted(found))
        for index, ref in enumerate(outputs):
            out = outs[index] if index < len(outs) else Out(None, 0)  # the change
            kind, name = out.datum or (None, None)
            entry = found[ref]
            self.ledger[ref] = Output(
                ref, txid, index, entry["address"], api_payments.units_of(entry["value"]), block,
                name and data_hash(name), DATA[name][0] if kind == "inline" else None,
                out.script and self.scripts[out.script].hash)
            if kind in ("inline", "embed"):
                self.known.add(name)
        self.known.update(reveals)

        policies = sorted(body.get(9, {}))
        mint = {policy.hex() + name.hex(): quantity for policy in policies
                for name, quantity in body[9][policy].items()}
        held = witnesses.get(5, {})  # a map of [tag, index], or the list form
        if isinstance(held, list):
            held = {(tag, index): (data, units) for tag, index, data, units in held}
        redeemers = []
        for (tag, index), (data, (memory, steps)) in sorted(held.items()):
            item = peers.encode(data)
            digest = peers.blake2b(item).hex()
            self.known.add(str(data))  # the datum routes answer redeemer data too
            redeemers.append({
                "tx_index": index, "purpose": PURPOSES[tag],
                # The only script address of the run is that of the Plutus V2 script.
                "script_hash": policies[index].hex() if tag else self.scripts["plutus"].hash,
                "redeemer_data_hash": digest, "datum_hash": digest, "unit_mem": str(memory),
                "unit_steps": str(steps),
                "fee": str(math.ceil(self.prices[0] * memory + self.prices[1] * steps))})
        self.spent.update(dict.fromkeys(spends, txid))
        self.txs.append(Tx(txid, block, spends, refs(13), refs(18), outputs, mint, redeemers))
        self.results["transactions"][label]["block"] = {
            "hash": block["hash"], "height": block["block"], "slot": block["slot"],
            "index": block["txs"].index(txid)}

    # The transactions

    def lock_outputs(self):
        """Fund, mint, hand out and burn assets; then lock outputs and put out the scripts."""
        prices = json.loads(self.cli(
            "conway", "query", "protocol-parameters", "--testnet-magic", self.args.magic,
            "--socket-path", self.socket("control")), parse_float=Decimal)["executionUnitPrices"]
        self.prices = Fraction(prices["priceMemory"]), Fraction(prices["priceSteps"])
        issuer, alice, bob, courier, locker, keeper = self.actors.values()
        test, nft, unnamed = self.units
        fund = self.place("fund", [(self.genesis_input(), [])],
                          [Out(issuer, 100)] * 5 + [Out(issuer, 10)], [self.genesis_key],
                          change=self.genesis_address)
        funds = [(f"{fund}#{index}", []) for index in range(5)]
        self.collateral = ["--tx-in-collateral", f"{fund}#5"]
        native = ["--mint-script-file", self.scripts["native"].file, "--witness-override", "3"]
        first = self.place("mint-test", [funds[0]], [Out(issuer, 80, {test: 1000})],
                           mint={test: 1000},
                           extra=[*native, "--metadata-json-file", self.metadata])
        self.place("mint-nft", [funds[1]], [Out(bob, 10, {nft: 1})], mint={nft: 1},
                   extra=[*self.collateral, "--mint-script-file", self.script,
                          "--mint-redeemer-value", "3"])
        more = self.place("mint-more", [funds[2]],
                          [Out(issuer, 10, {test: 5}), Out(issuer, 10, {unnamed: 7})],
                          mint={test: 5, unnamed: 7}, extra=native)
        # Each holder's oldest unspent output is in a block of its own: that orders the holders.
        given = self.place("give-alice", [(f"{first}#0", [])], [Out(alice, 10, {test: 300})])
        passed = self.place("give-courier", [(f"{given}#1", [])], [Out(courier, 10, {test: 10})])
        given = self.place("give-bob", [(f"{passed}#1", [])], [Out(bob, 10, {test: 100})])
        self.place("burn-test", [(f"{passed}#0", []), funds[3]], [],
                   [self.folder / "receiver.skey", self.wallet_key], mint={test: -10},
                   extra=native)
        self.place("burn-unnamed", [(f"{more}#1", [])], [], mint={unnamed: -7}, extra=native)
        self.locked = self.place("lock", [(f"{given}#1", []), funds[4]], [
            Out(locker, 20, {test: 20}, datum=("inline", "inline")),
            Out(locker, 5, datum=("hash", "hashed")),
            Out(locker, 5, datum=("embed", "embedded")),
            Out(keeper, 10, script="plutus"),
            Out(keeper, 10, script="v3"),
            Out(keeper, 10, script="native")])

    def spend_outputs(self):
        """Spend two locked outputs through the reference script, and one reference script."""
        reference = ["--spending-tx-in-reference", f"{self.locked}#3",
                     "--spending-plutus-script-v2"]
        self.place("spend", [
            (f"{self.locked}#0", [*reference, "--spending-reference-tx-in-inline-datum-present",
                                  "--spending-reference-tx-in-redeemer-value", "1"]),
            (f"{self.locked}#1", [*reference, "--spending-reference-tx-in-datum-cbor-file",
                                  self.files["hashed"],
                                  "--spending-reference-tx-in-redeemer-value", "2"])],
            [Out(self.actors["bob"], 10, {self.units[0]: 20})], extra=self.collateral,
            reveals=["hashed"])
        self.place("retire", [(f"{self.locked}#4", [])], [], [self.folder / "keeper.skey"])

    # Rows that Blockfrost must give

    def live(self):
        """The unspent outputs, in chain order."""
        return [output for ref, output in self.ledger.items() if ref not in self.spent]

    def output_row(self, output, **more):
        return {"address": output.address, "tx_hash": output.tx, "output_index": output.index,
                "amount": output.units, "block": output.block["hash"],
                "data_hash": output.data_hash, "inline_datum": output.inline,
                "reference_script_hash": output.script, **more}

    def tx_row(self, tx):
        return {"tx_hash": tx.id, "tx_index": tx.block["txs"].index(tx.id),
                "block_height": tx.block["block"], "block_time": self.start + tx.block["slot"]}

    def tx_utxos(self, tx):
        def entry(output):
            return {"address": output.address, "amount": output.units,
                    "data_hash": output.data_hash, "inline_datum": output.inline,
                    "reference_script_hash": output.script, "output_index": output.index}

        inputs = [{**entry(self.ledger[ref]), "tx_hash": self.ledger[ref].tx,
                   "collateral": collateral, "reference": reference}
                  for refs, collateral, reference in ((tx.spends, False, False),
                                                      (tx.collateral, True, False),
                                                      (tx.references, False, True))
                  for ref in refs]
        outputs = [{**entry(self.ledger[ref]), "collateral": False,
                    "consumed_by_tx": self.spent.get(ref)} for ref in tx.outputs]
        return {"hash": tx.id, "inputs": sorted(inputs, key=input_key), "outputs": outputs}

    # Checks

    def fetch(self, path, expected_status):
        """(status, JSON) of a Blockfrost GET once its index is at Marrow's tip; the answer is
        held against the contract."""
        def request():
            found = api_payments.exchange(api_payments.BLOCKFROST_PORT, "GET", f"/api/v0{path}")
            return found if found[0] != 503 else None
        status, kind, data = self.wait(request, 30) or api_payments.exchange(
            api_payments.BLOCKFROST_PORT, "GET", f"/api/v0{path}")
        duplicates = []
        sample = {"path": f"/api/v0{path}", "status": status, "content_type": kind,
                  "body_text": data.decode(errors="replace")}
        case = self.asset_cases.pop(path, None)
        if self.samples is not None:
            if case:
                self.samples.cases.append(case)
                sample["case"] = case["id"]
            else:
                sample["expect"] = {"status": expected_status}
            self.samples.record({"api": "blockfrost", "method": "GET", **sample})
        _, _, problems, facts = contracts.check_blockfrost(self.spec, sample, None, duplicates)
        if case:
            problems += contracts.expectation_problems(case["steps"][0]["expect"], facts)
        self.answered += 1
        if problems or duplicates:
            self.nonconforming.append({
                "path": path, "status": status, "duplicate_keys": duplicates,
                "problems": [f"{p.path}: {p.detail}" for p in problems[:3]]})
        return status, api_payments.decoded(kind, data)

    def expect_each(self, name, cases):
        """One check over (path, wanted[, view]): the GET gives 200 whose view (tidy() by default)
        is wanted, or, when wanted is an int, that error status."""
        wrong = []
        for path, wanted, *view in cases:
            status, body = self.fetch(path, wanted if isinstance(wanted, int) else 200)
            if isinstance(wanted, int):
                good = status == wanted and api_payments.shaped(
                    lambda: body["status_code"] == wanted)
            else:
                good = status == 200 and api_payments.shaped(
                    lambda: (view[0] if view else tidy)(body) == wanted)
            if not good:
                wrong.append({"path": path, "status": status, "got": body, "wanted": wanted})
        if wrong:
            self.results.setdefault("mismatches", {})[name] = wrong[:5]
        self.check(name, not wrong, wrong[:2])

    def prove(self, phase):
        """Every data route, with no block forged meanwhile."""
        with self.quiet():
            self.prove_scripts(phase)
            self.prove_datums(phase)
            self.prove_assets(phase)
            self.prove_addresses(phase)
            self.prove_txs(phase)
            if phase == "spent":
                self.prove_errors()
                # Existing value checks already exercised some cases. Send only the
                # remaining variants, including bad limits, ordering and empty pages.
                for path, case in list(self.asset_cases.items()):
                    self.fetch(path, case["steps"][0]["expect"]["status"])

    def prove_scripts(self, phase):
        rows = [{"script_hash": self.scripts[name].hash}  # by first appearance on the chain
                for name in ("native", "plutus", "v3")]
        self.expect_each(f"{phase}: /scripts lists them by first appearance, both ways, paged", [
            ("/scripts", rows), ("/scripts?order=desc", rows[::-1]),
            *((f"/scripts?count=1&page={page}", rows[page - 1:page])
              for page in range(1, len(rows) + 2))])
        for name, script in self.scripts.items():
            base = f"/scripts/{script.hash}"
            size = script.cbor and len(script.cbor) // 2
            self.expect_each(f"{phase}: /scripts gives the type, size and content of {name}", [
                (base, {"script_hash": script.hash, "type": script.type, "serialised_size": size}),
                (f"{base}/json", {"json": script.json}),
                (f"{base}/cbor", {"cbor": script.cbor})])
            held = [self.output_row(o) for o in self.live() if o.script == script.hash]
            used = [{"tx_hash": tx.id, **{k: v for k, v in r.items() if k != "script_hash"}}
                    for tx in self.txs for r in tx.redeemers if r["script_hash"] == script.hash]
            self.expect_each(f"{phase}: /scripts gives the reference outputs and redeemers of "
                             f"{name}", [
                                 (f"{base}/utxos", held), (f"{base}/utxos?order=desc", held[::-1]),
                                 (f"{base}/redeemers", used),
                                 (f"{base}/redeemers?order=desc", used[::-1]),
                                 (f"{base}/redeemers?count=1&page=2", used[1:2])])

    def prove_datums(self, phase):
        cases = []
        for name, (cbor, value) in DATA.items():
            path, shown = f"/scripts/datum/{data_hash(name)}", name in self.known
            cases += [(path, {"json_value": value} if shown else 404),
                      (f"{path}/cbor", {"cbor": cbor} if shown else 404)]
        self.expect_each(f"{phase}: /scripts/datum gives what the chain showed, else 404", cases)

    def prove_assets(self, phase):
        test, nft, unnamed = self.units
        minted = {unit: [(tx, tx.mint[unit]) for tx in self.txs if unit in tx.mint]
                  for unit in self.units}
        listed = {unit: {"asset": unit, "quantity": str(sum(q for _, q in minted[unit]))}
                  for unit in self.units}
        every = [listed[test], listed[nft], listed[unnamed]]  # by first mint
        issued = [listed[test], listed[unnamed]]
        policy = self.scripts["native"].hash
        self.expect_each(f"{phase}: /assets and /assets/policy list by first mint with supply", [
            ("/assets", every), ("/assets?order=desc", every[::-1]),
            *((f"/assets?count=1&page={page}", every[page - 1:page])
              for page in range(1, len(every) + 2)),
            (f"/assets/policy/{policy}", issued),
            (f"/assets/policy/{policy}?order=desc", issued[::-1]),
            (f"/assets/policy/{self.policy}", [listed[nft]])])
        for name, unit in zip(("test", "nft", "unnamed"), self.units):
            self.prove_asset(phase, name, unit, minted[unit], listed[unit]["quantity"])

    def prove_asset(self, phase, name, unit, minted, supply):
        base, described = f"/assets/{unit}", unit == self.units[0]
        detail = {
            "asset": unit, "policy_id": unit[:56], "asset_name": unit[56:] or None,
            "fingerprint": bech32("asset", peers.blake2b(bytes.fromhex(unit), 20)),
            "quantity": supply, "initial_mint_tx_hash": minted[0][0].id,
            "mint_or_burn_count": len(minted),
            "onchain_metadata": CIP25 if described else None,
            "onchain_metadata_standard": "CIP25v1" if described else None,
            "onchain_metadata_extra": None, "metadata": None}
        history = [{"tx_hash": tx.id, "action": "minted" if quantity > 0 else "burned",
                    "amount": str(quantity)} for tx, quantity in minted]
        self.expect_each(f"{phase}: /assets gives the detail and mint history of {name}", [
            (base, detail), (f"{base}/history", history),
            (f"{base}/history?order=desc", history[::-1]),
            (f"{base}/history?count=1&page=2", history[1:2])])
        # As in db-sync, the transactions of an asset are those with an output that holds it.
        rows = [self.tx_row(tx) for tx in self.txs
                if any(unit in self.ledger[ref].units for ref in tx.outputs)]
        hashes = [row["tx_hash"] for row in rows]
        window, selected = middle(rows, positions=True)
        self.expect_each(f"{phase}: /assets gives the transactions that pay {name}", [
            (f"{base}/txs", hashes), (f"{base}/txs?order=desc", hashes[::-1]),
            (f"{base}/transactions", rows),
            (f"{base}/transactions?order=desc&count=2", rows[::-1][:2]),
            (f"{base}/transactions?{window}", selected)])
        unspent = [o for o in self.live() if unit in o.units]
        holders = {}  # by the oldest unspent output of each, as db-sync orders them
        for output in unspent:
            holders[output.address] = holders.get(output.address, 0) + output.units[unit]
        holders = [{"address": a, "quantity": str(q)} for a, q in holders.items()]
        held = [self.output_row(o, block_height=o.block["block"],
                                block_time=self.start + o.block["slot"],
                                inline_datum_json=INLINE_JSON.get(o.inline)) for o in unspent]
        cases = [(f"{base}/addresses", holders), (f"{base}/addresses?order=desc", holders[::-1]),
                 (f"{base}/addresses?count=1&page=2", holders[1:2]), (f"{base}/utxos", held),
                 (f"{base}/utxos?order=desc", held[::-1])]
        if held:
            window, selected = middle(held, positions=False)
            cases.append((f"{base}/utxos?{window}", selected))
        self.expect_each(f"{phase}: /assets gives the holders and unspent outputs of {name}",
                         cases)

    def prove_addresses(self, phase):
        for name, address in self.actors.items():
            base = f"/addresses/{address}"
            made = [o for o in self.ledger.values() if o.address == address]
            now = [o for o in self.live() if o.address == address]
            common = {"address": address, "stake_address": self.stake.get(name),
                      "type": "shelley", "script": name == "locker"}
            amount = total(now)
            extended = [{"unit": unit, "quantity": str(quantity),
                         "decimals": 6 if unit == "lovelace" else None,
                         "has_nft_onchain_metadata": unit == self.units[0]}
                        for unit, quantity in sorted(
                            amount.items(), key=lambda held: (held[0] != "lovelace", held[0]))]
            rows = [self.output_row(o, tx_index=o.index) for o in now]
            cases = [(base, {**common, "amount": amount}),
                     (f"{base}/extended", {**common, "amount": extended}, by_unit),
                     (f"{base}/utxos", rows), (f"{base}/utxos?order=desc", rows[::-1]),
                     (f"{base}/utxos?count=2&page=2", rows[2:4])]
            units = {unit for o in made for unit in o.units} | {"lovelace", self.units[0]}
            for unit in sorted(units):  # "lovelace" selects the outputs without assets
                cases.append((f"{base}/utxos/{unit}", [
                    row for row, o in zip(rows, now)
                    if (o.units.keys() == {"lovelace"} if unit == "lovelace" else unit in o.units)]))
            self.expect_each(f"{phase}: /addresses gives the amounts and outputs of {name}", cases)

            touching = [tx for tx in self.txs
                        if any(ref in self.ledger and self.ledger[ref].address == address
                               for ref in (*tx.spends, *tx.outputs))]
            history = [self.tx_row(tx) for tx in touching]
            hashes = [row["tx_hash"] for row in history]
            window, selected = middle(history, positions=True)
            sums = {"address": address, "received_sum": total(made),
                    "sent_sum": total(o for o in made if o.ref in self.spent),
                    "tx_count": len(touching)}
            self.expect_each(f"{phase}: /addresses gives the transactions and totals of {name}", [
                (f"{base}/txs", hashes), (f"{base}/txs?order=desc", hashes[::-1]),
                (f"{base}/transactions", history),
                (f"{base}/transactions?order=desc&count=2", history[::-1][:2]),
                (f"{base}/transactions?{window}", selected), (f"{base}/total", sums)])

    def prove_txs(self, phase):
        counts, redeemed, moved = [], [], []
        for tx in self.txs:
            base = f"/txs/{tx.id}"
            facts = {"hash": tx.id, "block": tx.block["hash"], "block_height": tx.block["block"],
                     "slot": tx.block["slot"], "index": tx.block["txs"].index(tx.id),
                     "output_amount": total(self.ledger[ref] for ref in tx.outputs),
                     "asset_mint_or_burn_count": len(tx.mint),
                     "redeemer_count": len(tx.redeemers), "valid_contract": True}
            counts.append((base, facts,
                           lambda body, keys=tuple(facts): tidy({key: body[key] for key in keys})))
            redeemed.append((f"{base}/redeemers", tx.redeemers, lambda body: sorted(
                body, key=lambda r: (PURPOSES.index(r["purpose"]), r["tx_index"]))))
            if all(ref in self.ledger for ref in tx.spends):  # not the genesis input
                moved.append((f"{base}/utxos", self.tx_utxos(tx), tx_entries))
        self.expect_each(f"{phase}: /txs gives each block, position, amount and count", counts)
        self.expect_each(f"{phase}: /txs/redeemers gives each purpose, data, units and fee",
                         redeemed)
        self.expect_each(f"{phase}: /txs/utxos gives inputs, datums, scripts and spenders", moved)

    def prove_errors(self):
        unminted, issuer = self.policy + "ff", self.actors["issuer"]
        nobody, script, datum = f"/addresses/{self.nobody}", "cd" * 28, "ef" * 32
        self.expect_each("what the chain never held is 404", [(path, 404) for path in (
            nobody, f"{nobody}/extended", f"{nobody}/total", f"{nobody}/utxos",
            f"{nobody}/utxos/{self.units[0]}", f"{nobody}/txs", f"{nobody}/transactions",
            f"/addresses/{issuer}/utxos/{unminted}",
            *(f"/assets/{unminted}{end}" for end in ("", "/history", "/txs", "/transactions",
                                                     "/addresses", "/utxos")),
            f"/assets/policy/{'ab' * 28}",
            *(f"/scripts/{script}{end}" for end in ("", "/json", "/cbor", "/utxos",
                                                    "/redeemers")),
            f"/scripts/datum/{datum}", f"/scripts/datum/{datum}/cbor")])
        self.expect_each("malformed requests are 400", [(path, 400) for path in (
            "/assets/zz", "/assets?count=101", "/assets?page=0", "/scripts?order=sideways",
            "/addresses/nothing", f"/addresses/{issuer}/utxos/zz")])


def inside(args, run):
    """Runs in the private namespaces: loopback only, disposable keys on a tmpfs."""
    isolation = forkproof.isolation()
    if isolation["routes"]:
        cluster.log(f"not a private network namespace: {isolation}")
        return 125
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=4g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the nodes get no capabilities
    os.umask(0o077)
    network = argparse.Namespace(
        name="api-assets", producers=1, relay="marrow", marrow=args.marrow, mode=args.mode,
        scenario="api-assets", k=10, f=0.5, epoch=500, conway_epoch=0, magic=4242, delay=0.02,
        order="minority", depth="k", keep=args.keep, tx=False, reference_spend=False)
    flow = Assets(network, run, *cluster.pinned_inputs())
    if args.samples:
        import sample
        flow.samples = sample.Observations()
    header = {"mode": args.mode, "node": f"cardano-node {cluster.NODE_RELEASE}",
              "magic": network.magic, "k": network.k, "f": network.f,
              "epoch_slots": network.epoch, "isolation": isolation}
    report, status = {}, 125
    try:
        flow.execute()
        status = 0 if all(flow.checks.values()) else 1
    except forkproof.Inconclusive as error:
        status, report["inconclusive"] = 2, str(error)
    except forkproof.Stopped:
        status = 1
    except cluster.NodeExit as error:
        flow.log(str(error))
        flow.log_tails()
        if error.name == "relay":
            flow.checks["Marrow stays up"], status = False, 1
        report["error"] = str(error)
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except (http.client.HTTPException, ConnectionError, TimeoutError) as error:
        flow.log(f"failed: {traceback.format_exc()}")
        flow.log_tails()
        flow.checks["the built-in APIs answer every request"], status = False, 1
        report["error"] = f"{type(error).__name__}: {error}"
    except Exception as error:  # a harness failure still reports what it saw
        flow.log(f"failed: {traceback.format_exc()}")
        flow.log_tails()
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        flow.close()
    if flow.marrow_bin:
        report["marrow_warnings"] = flow.marrow_warnings()
    report = {"harness": header, **flow.results, "checks": flow.checks, **report,
              "not_covered": flow.not_covered, "pass": status == 0}
    if args.keep and flow.config.is_dir():
        flow.keep(args.keep.resolve(), report)
    if args.samples and flow.answered:
        flow.samples.save(args.samples, flow.marrow_bin)
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, required=True,
                        help="marrow binary or release prefix")
    parser.add_argument("--mode", choices=("run", "serve"), default="run",
                        help="marrow run (default) or marrow serve --storage-mode api")
    parser.add_argument("--keep", type=Path,
                        help="copy configurations, manifest, logs and report to DIR (never keys)")
    parser.add_argument("--samples", type=Path,
                        help="save distinct Blockfrost exchanges for tools/apilab/coverage.py")
    args = parser.parse_args(argv)
    args.marrow = args.marrow.resolve()
    binary = args.marrow / "bin/marrow" if args.marrow.is_dir() else args.marrow
    if not (binary.is_file() and os.access(binary, os.X_OK)):
        parser.error(f"no marrow executable at {binary}")
    return args


def main(argv):
    args = parse_args(argv)
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    # The pinned releases and contract, fetched and checked while there is a network.
    cluster.pinned_inputs()
    pins = contracts.load_pins()
    contracts.fetch(contracts.cache_root(None),
                    {"sources": {"blockfrost": pins["sources"]["blockfrost"]}})
    mount = tempfile.mkdtemp(prefix="marrow-apiassets.")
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
