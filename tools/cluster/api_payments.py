#!/usr/bin/env python3
"""Private payments through Marrow's built-in Ogmios 7 and Blockfrost v0 APIs (A3).

    api_payments.py --marrow PATH [--mode run|serve] [--paired-values] [--keep DIR]
                    [--samples DIR]

The private network of clients_flow with one producer: loopback only, disposable keys on a
tmpfs, the pinned cardano-node 10.5.3, Conway from genesis. Marrow is the node under test,
`marrow run` (or `marrow serve --storage-mode api` with --mode serve) with `--ogmios-port 1337
--blockfrost-port 3030`, and a stock control node follows the same producer. The pinned stock
CLI builds and signs every transaction; each one goes to Marrow through its own APIs only.

1. Both APIs listen on 127.0.0.1 only; Ogmios /health and /metrics answer.
2. Ogmios submits a funding transaction: an input for each payment and the collateral.
3. While the producer does not forge, the CLI builds two payments that mint a token with a
   Plutus V2 script, and a double spend of the first one's input. Each evaluation (Ogmios over
   HTTP and WebSocket; Blockfrost evaluate, version 5 and 6, and evaluate/utxos) gives the
   CLI's execution units. So do evaluateTransaction and evaluate/utxos (version 5 and 6) with
   the outputs of the first payment's inputs, which the CLI reads from the control, as
   additional UTxO; a given output that differs from the chain's is refused as overlapping.
   Ogmios submits the first payment, Blockfrost the second, while an acquireMempool waits for
   it. Ogmios's mempool snapshots (hasTransaction, nextTransaction, sizeOfMempool) and
   /mempool hold exactly them; both APIs refuse a duplicate and the double spend.
4. The producer forges: the payments leave the mempool, Marrow and the control hold them in a
   block, and Blockfrost, Ogmios and the CLI give the same transactions, outputs and redeemer
   budgets. Both APIs then refuse the duplicates and the spend of the spent input. Like the
   CLI, no evaluation of the included first payment resolves its spent input; given that
   output as additional UTxO, each evaluation and the CLI give the same units again.

The pinned contracts of tools/apilab/contracts.py (`contracts.py fetch` once) judge the
answers to the evaluations with additional UTxO.

--paired-values checks the extra outputs of @lucid-evolution/provider 0.4.8 and
@meshsdk/provider 1.9.2. Both use evaluate/utxos without a version and put the policy maps
beside the base amount. Lucid writes ada.lovelace. Mesh writes coins. A policy must affect
the overlap check. Mixing these maps with flat assets must fail. The published schema uses
coins and assets. The contract checker and --samples omit the two client extensions.

--samples DIR writes the Ogmios HTTP submitTransaction and evaluateTransaction calls and the
Blockfrost POST /tx/submit, evaluations and pending GET /mempool/{hash}, each with its raw
answer, as a capture folder of tools/apilab/sample.py:
contracts.py check DIR/samples.jsonl --cases DIR/cases.json. DIR must not exist. A request holds
only the lab's signed transaction (request_text is base16 for the bytes of /tx/submit) and, as
additional UTxO, outputs of the lab: no header and no key.

stdout: one JSON report. Exit status: 0 all checks pass, 1 a check fails, 2 inconclusive (the
producer did not take a forging switch), 125 the harness fails.
"""

import argparse
import ctypes
import http.client
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import traceback

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "apilab")]

import clients_flow  # noqa: E402  the network and the CLI helpers; it puts the tools on the path
import cluster  # noqa: E402
import forkproof  # noqa: E402
import contracts  # noqa: E402
import ogmios  # noqa: E402
import peers  # noqa: E402

ADA = clients_flow.ADA
TOKEN = clients_flow.TOKEN
OGMIOS_PORT, BLOCKFROST_PORT = 1337, 3030
CONTROL_PORT = 3040  # forkproof puts its control on 3030, Marrow's Blockfrost port here
REFUSED = (3117, 3997)  # Ogmios: unknown output references; refused by the mempool


def exchange(port, method, path, body=None, content_type=None):
    """(status, content type, body) of one HTTP request to a built-in API on loopback."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        headers = {"Content-Type": content_type} if content_type else {}
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, response.getheader("Content-Type") or "", response.read()
    finally:
        connection.close()


def decoded(content_type, data):
    """The JSON of an API answer; else what came instead, for a failed check to show."""
    if content_type.startswith("application/json"):
        try:
            return json.loads(data)
        except ValueError:
            pass
    return {"content_type": content_type, "body": data[:300].decode(errors="replace")}


def observe(samples, sample, content_type, field, data):
    """Give `samples` the `sample` of tools/apilab/contracts.py with the raw answer `data`."""
    if content_type:
        sample["content_type"] = content_type
    sample[field] = data.decode(errors="replace")
    samples.record(sample)


def ogmios_post(method, params=None, samples=None):
    """(status, reply) of one JSON-RPC request to the built-in Ogmios over HTTP; `samples`, a
    sample.Observations, records it."""
    request = {"jsonrpc": "2.0", "method": method, "id": method}
    if params is not None:
        request["params"] = params
    status, kind, data = exchange(OGMIOS_PORT, "POST", "/", json.dumps(request),
                                  "application/json")
    if samples is not None:
        observe(samples, {"api": "ogmios", "request": request, "status": status}, kind,
                "response_text", data)
    return status, decoded(kind, data)


def blockfrost(path, body=None, content_type="application/cbor", samples=None, *, case=None):
    """(status, JSON) of one request to the built-in Blockfrost: a POST of `body`, or a GET;
    `samples`, a sample.Observations, records it."""
    method = "GET" if body is None else "POST"
    status, kind, data = exchange(BLOCKFROST_PORT, method, f"/api/v0{path}", body,
                                  None if body is None else content_type)
    if samples is not None:
        route, _, query = path.partition("?")
        sample = {"api": "blockfrost", "method": method, "path": route, "query": query,
                  "status": status}
        if case is not None:
            samples.cases.append(case)
            sample["case"] = case["id"]
        if body is not None:  # /tx/submit takes bytes, the evaluations take text
            sample["request_content_type"] = content_type
            sample["request_text"] = body.hex() if route == "/tx/submit" else body.decode()
        observe(samples, sample, kind, "body_text", data)
    return status, decoded(kind, data)


def error_code(reply):
    """The error code of a JSON-RPC reply, or None."""
    error = reply.get("error") if isinstance(reply, dict) else None
    return error.get("code") if isinstance(error, dict) else None


def shaped(condition):
    """`condition()` of an API answer; False for an answer of another shape."""
    try:
        return bool(condition())
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return False


def budgets(reply, version):
    """{"purpose:index": (memory, cpu)} of an evaluation of Blockfrost version 5, or of Ogmios 7,
    which Blockfrost version 6 gives too; None for any other answer."""
    try:
        if version == 5:
            return {pointer: (units["memory"], units["steps"])
                    for pointer, units in reply["result"]["EvaluationResult"].items()}
        return {f"{entry['validator']['purpose']}:{entry['validator']['index']}":
                (entry["budget"]["memory"], entry["budget"]["cpu"]) for entry in reply["result"]}
    except (KeyError, TypeError, AttributeError):
        return None


def units_of(value):
    """{unit: quantity}, with Blockfrost's unit names, of a value of the stock CLI
    ({"lovelace": n, policy: {name: q}}) or of Ogmios ({"ada": {"lovelace": n}, ...})."""
    found = {}
    for policy, held in value.items():
        if policy == "lovelace":
            found["lovelace"] = held
            continue
        for name, quantity in held.items():
            found["lovelace" if policy == "ada" else policy + name] = quantity
    return found


def amounts(listed):
    """{unit: quantity} of a Blockfrost amount list; None for a unit listed twice or a quantity
    that is no decimal string."""
    found = {}
    for entry in listed:
        quantity = entry["quantity"]
        if entry["unit"] in found or not (isinstance(quantity, str) and quantity.isdigit()):
            return None
        found[entry["unit"]] = int(quantity)
    return found


def cli_utxo(found):
    """{"txid#index": (address, units)} of `query utxo --output-json`."""
    return {ref: (entry["address"], units_of(entry["value"])) for ref, entry in found.items()}


def ogmios_utxo(rows):
    """{"txid#index": (address, units)} of a queryLedgerState/utxo result."""
    return {f"{row['transaction']['id']}#{row['index']}": (row["address"], units_of(row["value"]))
            for row in rows}


def blockfrost_utxo(rows):
    """{"txid#index": (address, units)} of /addresses/{address}/utxos."""
    return {f"{row['tx_hash']}#{row['output_index']}": (row["address"], amounts(row["amount"]))
            for row in rows}


def blockfrost_made(txid, rows):
    """{"txid#index": (address, units)} of the outputs that a valid transaction makes, from the
    outputs of /txs/{hash}/utxos or /mempool/{hash}: all but the collateral return."""
    return {f"{txid}#{row['output_index']}": (row["address"], amounts(row["amount"]))
            for row in rows if not row["collateral"]}


def blockfrost_inputs(rows):
    """[(ref, collateral, reference)] of the inputs of /txs/{hash}/utxos or /mempool/{hash}."""
    return sorted((f"{row['tx_hash']}#{row['output_index']}", row["collateral"],
                   row.get("reference", False)) for row in rows)


def redeemers(rows):
    return [(row["purpose"], row["tx_index"], row["unit_mem"], row["unit_steps"]) for row in rows]


def body_of(cbor):
    """The body map of a serialized transaction."""
    return peers.decode(bytes.fromhex(cbor))[0][0]


def ogmios_output(ref, entry):
    """The `additionalUtxo` entry of Ogmios 7 for the output `entry` of `query utxo
    --output-json`, one without datum or script."""
    value = dict(entry["value"])
    return {**clients_flow.output_reference(ref), "address": entry["address"],
            "value": {"ada": {"lovelace": value.pop("lovelace")}, **value}}


def blockfrost_output(ref, entry):
    """The [TxIn, TxOut] pair of Blockfrost's `additionalUtxoSet` for the output `entry` of
    `query utxo --output-json`, one without datum or script."""
    txid, index = ref.split("#")
    value = dict(entry["value"])
    coins = value.pop("lovelace")
    assets = {f"{policy}.{name}" if name else policy: quantity
              for policy, held in value.items() for name, quantity in held.items()}
    return [{"txId": txid, "index": int(index)},
            {"address": entry["address"], "value": {"coins": coins, "assets": assets}}]


def paired_output(ref, entry, provider):
    """A pair with policy maps in the provider's wire format."""
    txid, index = ref.split("#")
    value = dict(entry["value"])
    coins = value.pop("lovelace")
    if provider == "Mesh":
        value["coins"] = coins
    else:
        value["ada"] = {"lovelace": coins}
    return [{"txId": txid, "index": int(index)}, {"address": entry["address"], "value": value}]


def listeners(port):
    """The local addresses, as /proc/net/tcp writes them, that listen on `port`."""
    found = []
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in Path(table).read_text().splitlines()[1:]:
            fields = line.split()
            address, _, number = fields[1].partition(":")
            if fields[3] == "0A" and int(number, 16) == port:
                found.append(address)
    return found


class Exchanges:
    """What ogmios_post and blockfrost record, for the contracts and, with `samples` of
    --samples, for the capture folder too."""

    def __init__(self, samples):
        self.samples, self.records = samples, []

    def record(self, sample):
        self.records.append(sample)
        if self.samples is not None:
            self.samples.record(sample)


class Session(ogmios.Session):
    """A WebSocket on the built-in Ogmios that can leave a request unanswered for a while."""

    def __init__(self):
        super().__init__(OGMIOS_PORT, timeout=60)

    def send(self, method):
        """Send a request without parameters; receive() reads its reply."""
        self.requests += 1
        self.frame(1, json.dumps({"jsonrpc": "2.0", "method": method,
                                  "id": self.requests}).encode())

    def silent(self, seconds):
        """Whether no reply comes for `seconds`; pings are answered meanwhile."""
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            if not select.select([self.socket], [], [], left)[0]:
                break
            if self.stream.peek(1)[:1] != b"\x89":
                return False
            length = self.read(2)[1] & 0x7f  # a control frame holds at most 125 bytes
            self.frame(10, self.read(length))
        return True


class Payments(clients_flow.Flow):
    """One stock producer, Marrow with its built-in APIs and a stock control node."""

    not_covered = ["a chain switch: clients_flow.py and tools/forkproof",
                   "a failing script, a spend from a script, reference inputs",
                   "additional UTxO with assets, datums or scripts",
                   "mempool capacity and eviction, the other reads: tests/builtin_api.py"]
    samples = None  # sample.Observations of the calls, with --samples

    def __init__(self, args, run, stock, release, apex):
        super().__init__(args, run, stock, release, apex, None)  # no external Ogmios

    # Network

    def run_argv(self, binary, name, port, config, topology):
        argv = super().run_argv(binary, name, port, config, topology)
        if binary != self.marrow_bin:
            return argv
        if self.args.mode == "serve":
            argv[argv.index("--storage-mode") + 1] = "api"
        return [*argv, "--ogmios-port", str(OGMIOS_PORT), "--blockfrost-port",
                str(BLOCKFROST_PORT)]

    def plan(self):
        """The producer, Marrow and the control, each link through a delay proxy."""
        producer, port, delay = self.producers[0], cluster.RELAY_PORT + 1, self.args.delay
        self.links[producer] = [peers.Link(4001, port, delay),
                                peers.Link(4101, cluster.RELAY_PORT, delay),
                                peers.Link(4201, port, delay),
                                peers.Link(4301, CONTROL_PORT, delay)]
        keys = self.run / "testnet/pools-keys/pool1"
        self.stock_node(producer, port, [4101, 4301],
                        ["--shelley-kes-key", keys / "kes.skey",
                         "--shelley-vrf-key", keys / "vrf.skey",
                         "--shelley-operational-certificate", keys / "opcert.cert"])
        config, topology = self.write_node("relay", [4001])
        argv = self.run_argv(self.marrow_bin, "relay", cluster.RELAY_PORT, config, topology)
        self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv, self.marrow_env)
        self.stock_node("control", CONTROL_PORT, [4201])

    def drive(self):
        self.pinned = contracts.load(contracts.cache_root(None), contracts.load_pins())
        self.unfit = []  # what self.pinned finds wrong in answers with additional UTxO
        self.prepare_keys()
        self.warm_up()
        self.apis_ready()
        self.payments(self.fund())

    # Reading

    def apis_ready(self):
        for name, port in (("Ogmios", OGMIOS_PORT), ("Blockfrost", BLOCKFROST_PORT)):
            self.require(f"the built-in {name} listens on 127.0.0.1:{port} only",
                         self.wait(lambda: listeners(port) == ["0100007F"], 30), listeners(port))
        status, kind, data = exchange(OGMIOS_PORT, "GET", "/health")
        health = decoded(kind, data)
        self.check("Ogmios /health: connected, in Conway",
                   status in (200, 202) and shaped(lambda: health["connectionStatus"] == "connected"
                                                   and health["currentEra"] == "conway"),
                   [status, health])
        status, kind, data = exchange(OGMIOS_PORT, "GET", "/metrics")
        self.check("Ogmios /metrics answers text",
                   status == 200 and kind.startswith("text/plain") and bool(data), [status, kind])

        def latest():
            found = self.indexed("/blocks/latest")
            return found and shaped(lambda: found[0]["hash"] in
                                    {b["hash"] for b in self.chain("control")})
        self.require("Blockfrost's history index reaches the control's chain",
                     self.wait(latest, 60))

    def current(self, path, samples=None):
        """(status, JSON) of a Blockfrost GET once its history index is at Marrow's tip: it
        answers 503 while it is not."""
        def answered():
            found = blockfrost(path, samples=samples)
            return found if found[0] != 503 else None
        return self.wait(answered, 30) or blockfrost(path, samples=samples)

    def indexed(self, path):
        """(answer,) of a history route once Blockfrost's index holds it; None while it answers
        404 or 503."""
        status, body = blockfrost(path)
        if status == 200:
            return (body,)
        if status not in (404, 503):
            self.require(f"GET {path} answers 200, 404 or 503", False, [status, body])
        return None

    def stock_utxo(self, *selection):
        """{"txid#index": (address, units)} that the stock CLI reads from the control."""
        return cli_utxo(json.loads(self.cli(
            "conway", "query", "utxo", *selection, "--output-json", "--testnet-magic",
            self.args.magic, "--socket-path", self.socket("control"))))

    def block_of(self, name, txid):
        """The block of the chain of `name` that holds `txid` and has a block on it, or None."""
        return next((b for b in self.chain(name)[:-1] if txid in b["txs"]), None)

    def holdings(self, label, names, expected):
        """The addresses of `names` hold the outputs `expected`, the same for the stock CLI,
        Ogmios and Blockfrost."""
        addresses = [self.addresses[name] for name in names]
        stock = self.stock_utxo(*[a for address in addresses for a in ("--address", address)])
        self.check(f"{label}: the stock CLI finds the expected outputs and no other",
                   set(stock) == expected, sorted(stock))
        status, reply = ogmios_post("queryLedgerState/utxo", {"addresses": addresses})
        self.check(f"{label}: Ogmios gives these outputs as the stock CLI",
                   status == 200 and shaped(lambda: ogmios_utxo(reply["result"]) == stock), reply)
        for name, address in zip(names, addresses):
            found = self.wait(lambda: self.indexed(f"/addresses/{address}/utxos"), 30)
            rows = found[0] if found else []
            held = {ref: entry for ref, entry in stock.items() if entry[0] == address}
            self.check(f"{label}: Blockfrost gives the {name} outputs as the stock CLI",
                       shaped(lambda: blockfrost_utxo(rows) == held), rows)

    def confirmed(self, label, tx):
        """The block with `tx` on Marrow and the control, and what Blockfrost says of it."""
        def found():
            block = self.block_of("control", tx["id"])
            return block if block and block == self.block_of("relay", tx["id"]) else None
        block = self.wait(found, 90)
        self.require(f"{label}: Marrow and the control hold one block with it", block,
                     {name: self.tip(name) for name in ("relay", "control")})
        path = f"/txs/{tx['id']}"
        found = self.wait(lambda: self.indexed(path), 30)
        self.require(f"{label}: Blockfrost's index holds it", found)
        facts = found[0]
        wanted = {"hash": tx["id"], "block": block["hash"], "block_height": block["block"],
                  "slot": block["slot"], "index": block["txs"].index(tx["id"]),
                  "fees": str(body_of(tx["cbor"])[2]), "valid_contract": True,
                  "redeemer_count": len(tx["units"])}
        self.check(f"{label}: Blockfrost /txs gives its block, position and fee",
                   shaped(lambda: {key: facts[key] for key in wanted} == wanted), facts)
        count = len(body_of(tx["cbor"])[1])
        made = self.stock_utxo(*[a for i in range(count) for a in ("--tx-in", f"{tx['id']}#{i}")])
        status, body = self.current(f"{path}/utxos")
        self.check(f"{label}: /txs/utxos gives its inputs, and its outputs as the stock CLI",
                   status == 200 and len(made) == count
                   and shaped(lambda: blockfrost_made(tx["id"], body["outputs"]) == made
                              and blockfrost_inputs(body["inputs"]) == sorted(tx["inputs"])),
                   [made, body])
        status, listed = self.current(f"/blocks/{block['hash']}/txs")
        self.check(f"{label}: /blocks/txs lists the block's transactions",
                   status == 200 and listed == block["txs"], [status, listed])
        if tx["units"]:
            units = tx["units"][0]
            status, body = self.current(f"{path}/redeemers")
            self.check(f"{label}: /txs/redeemers gives the CLI's budget of its mint",
                       status == 200 and shaped(lambda: redeemers(body) == [
                           ("mint", 0, str(units["memory"]), str(units["steps"]))]
                           and body[0]["script_hash"] == self.policy), [status, body])
        self.results["transactions"][label]["block"] = {
            "hash": block["hash"], "height": block["block"], "slot": block["slot"]}

    # Submitting

    def submit_ogmios(self, label, tx):
        status, reply = ogmios_post("submitTransaction", {"transaction": {"cbor": tx["cbor"]}},
                                    samples=self.samples)
        self.require(f"{label}: Ogmios submits it and gives its id",
                     status == 200 and reply.get("result") == {"transaction": {"id": tx["id"]}},
                     [status, reply])

    def submit_blockfrost(self, label, tx):
        for case in contracts.submission_cases(tx["cbor"]):
            step, = case["steps"]
            status, body = blockfrost(step["path"], bytes.fromhex(step["body_hex"]),
                                      step["content_type"], self.samples, case=case)
            if step["expect"]["status"] == 200:
                self.require(f"{label}: Blockfrost submits it and gives its id",
                             status == 200 and body == tx["id"], [status, body])
            else:
                self.check(f"{case['id']}: Blockfrost refuses the request",
                           status == 400 and shaped(lambda: body["status_code"] == 400
                                                   and body["error"] == "Bad Request"
                                                   and body["message"]), [status, body])

    def refuse(self, label, tx):
        """Both APIs refuse `tx`, whose input is spent on chain or by a pending transaction."""
        params = {"transaction": {"cbor": tx["cbor"]}}
        status, reply = ogmios_post("submitTransaction", params, samples=self.samples)
        with Session() as session:
            again = session.call("submitTransaction", params)
        self.check(f"{label}: Ogmios refuses it over HTTP and WebSocket",
                   status == 400 and error_code(reply) in REFUSED and error_code(again) in REFUSED,
                   [status, reply, again])
        status, body = blockfrost("/tx/submit", bytes.fromhex(tx["cbor"]), samples=self.samples)
        self.check(f"{label}: Blockfrost refuses it with 400",
                   status == 400 and shaped(lambda: body["status_code"] == 400
                                            and body["error"] == "Bad Request" and body["message"]),
                   [status, body])
        self.results.setdefault("refusals", {})[label] = {
            "ogmios": [error_code(reply), error_code(again)], "blockfrost": body}

    def evaluate(self, label, tx):
        """Every built-in evaluation gives the execution units that the stock CLI computed."""
        self.require(f"{label}: the stock CLI computed the units of one Plutus script",
                     len(tx["units"]) == 1, tx["units"])
        wanted = {"mint:0": (tx["units"][0]["memory"], tx["units"][0]["steps"])}
        params = {"transaction": {"cbor": tx["cbor"]}}
        status, reply = ogmios_post("evaluateTransaction", params, samples=self.samples)
        with Session() as session:
            answers = {"Ogmios HTTP": (status, reply, 6),
                       "Ogmios WebSocket": (200, session.call("evaluateTransaction", params), 6)}
        hexed = tx["cbor"].encode()
        utxos = json.dumps({"cbor": tx["cbor"], "additionalUtxoSet": []}).encode()
        for name, path, body, content_type, version in (
                ("Blockfrost evaluate", "", hexed, "application/cbor", 5),
                ("Blockfrost evaluate, version 6", "?version=6", hexed, "application/cbor", 6),
                ("Blockfrost evaluate/utxos, version 6", "/utxos?version=6", utxos,
                 "application/json", 6)):
            answers[name] = (*blockfrost(f"/utils/txs/evaluate{path}", body, content_type,
                                         samples=self.samples), version)
        for name, (status, reply, version) in answers.items():
            self.check(f"{label}: {name} gives the stock CLI's execution units",
                       status == 200 and budgets(reply, version) == wanted, [status, reply])
        self.results["transactions"][label]["evaluation"] = answers["Ogmios HTTP"][1].get("result")

    # Additional UTxO

    def evaluate_given(self, label, tx, given):
        """{name: (status, reply, version)} of Ogmios's evaluateTransaction over HTTP and
        WebSocket and of Blockfrost's evaluate/utxos, version 5 and 6, each of `tx` with the
        outputs `given`, {"txid#index": entry of `query utxo --output-json`}, as additional UTxO.
        The pinned contracts judge every answer."""
        params = {"transaction": {"cbor": tx["cbor"]}}
        if given:
            params["additionalUtxo"] = [ogmios_output(*item) for item in given.items()]
        body = json.dumps({"cbor": tx["cbor"], "additionalUtxoSet": [
            blockfrost_output(*item) for item in given.items()]}).encode()
        kept = Exchanges(self.samples)
        answers = {"Ogmios HTTP": (*ogmios_post("evaluateTransaction", params, samples=kept), 6)}
        with Session() as session:
            answers["Ogmios WebSocket"] = (200, session.call("evaluateTransaction", params), 6)
        for version in (5, 6):
            answers[f"Blockfrost evaluate/utxos, version {version}"] = (*blockfrost(
                f"/utils/txs/evaluate/utxos?version={version}", body, "application/json",
                samples=kept), version)
        self.unfit += contracts.check(*self.pinned, [
            (f"{label}: {sample['api']} HTTP", sample, []) for sample in kept.records])["findings"]
        for name in ("Ogmios WebSocket", "Blockfrost evaluate/utxos, version 6"):
            # A WebSocket reply and the JSON-RPC reply in Blockfrost's version 6 answer.
            self.unfit += [(f"{label}: {name}", problem) for problem in self.pinned[0]
                           .response_problems(answers[name][1], "evaluateTransaction")[2]]
        self.results.setdefault("additional_utxo", {})[label] = {
            name: reply for name, (_, reply, _) in answers.items()}
        return answers

    def given_units(self, label, tx, given):
        """With `given` as additional UTxO, every evaluation gives the execution units that the
        stock CLI computed."""
        wanted = {"mint:0": (tx["units"][0]["memory"], tx["units"][0]["steps"])}
        for name, (status, reply, version) in self.evaluate_given(label, tx, given).items():
            self.check(f"{label}: {name} gives the stock CLI's execution units",
                       status == 200 and budgets(reply, version) == wanted, [status, reply])
        if self.args.paired_values:
            self.paired_units(label, tx, given)

    def given_overlap(self, tx, ref, entry):
        """A given output that differs from the chain's output of its reference is refused."""
        label = f"{tx['name']} with a given output that differs from the chain's"
        value = {**entry["value"], "lovelace": entry["value"]["lovelace"] - 1}
        reference = clients_flow.output_reference(ref)
        version5 = {"EvaluationFailure": {"AdditionalUtxoOverlap": [
            {"txId": reference["transaction"]["id"], "index": reference["index"]}]}}
        answers = self.evaluate_given(label, tx, {ref: {**entry, "value": value}})
        for name, (status, reply, version) in answers.items():
            if version == 5:
                refused = shaped(lambda: reply["result"] == version5)
            else:
                refused = error_code(reply) == 3002 and shaped(lambda: reply["error"]["data"] == {
                    "overlappingOutputReferences": [reference]})
            self.check(f"{label}: {name} refuses it as overlapping the chain",
                       refused and status == (400 if name == "Ogmios HTTP" else 200),
                       [status, reply])

    # Paired values (--paired-values), an extension of the published schema: the pinned contracts
    # do not judge these answers, and --samples does not record them.

    def evaluate_paired(self, label, tx, pairs):
        """Call without a version, as both providers do; the version 5 envelope answers."""
        body = json.dumps({"cbor": tx["cbor"], "additionalUtxoSet": pairs}).encode()
        status, reply = blockfrost("/utils/txs/evaluate/utxos", body, "application/json")
        self.results.setdefault("paired_values", {})[label] = [status, reply]
        return status, reply

    def paired_units(self, label, tx, given):
        """With `given` as paired values, evaluate/utxos gives the CLI's execution units."""
        wanted = {"mint:0": (tx["units"][0]["memory"], tx["units"][0]["steps"])}
        for provider in ("Lucid", "Mesh"):
            name = f"{provider}: {label}"
            status, reply = self.evaluate_paired(
                name, tx, [paired_output(ref, entry, provider) for ref, entry in given.items()])
            self.check(f"{name}: evaluate/utxos with paired values gives the stock CLI's execution "
                       "units", status == 200 and budgets(reply, 5) == wanted, [status, reply])

    def paired_refusals(self, tx, ref, entry):
        """The policies of a paired value count, and a value in both notations is refused."""
        txin, txout = blockfrost_output(ref, entry)
        lovelace, token = entry["value"]["lovelace"], {TOKEN: 1}

        def ask(label, value):
            return self.evaluate_paired(label, tx, [[txin, {**txout, "value": value}]])

        for provider, base in (("Lucid", {"ada": {"lovelace": lovelace}}), ("Mesh", {"coins": lovelace})):
            label = f"{provider}: {tx['name']} with a paired value that adds a token to the chain's output"
            status, reply = ask(label, {**base, self.policy: token})
            self.check(f"{label}: evaluate/utxos refuses it as overlapping the chain",
                       status == 200 and shaped(lambda: reply["result"] == {
                           "EvaluationFailure": {"AdditionalUtxoOverlap": [txin]}}), [status, reply])
        for notations, value in (
                ("coins and ada", {"coins": lovelace, "ada": {"lovelace": lovelace}}),
                ("assets and a policy", {"coins": lovelace, "assets": {}, self.policy: token}),
                ("ada and assets", {"ada": {"lovelace": lovelace},
                                    "assets": {f"{self.policy}.{TOKEN}": 1}})):
            label = f"{tx['name']} with a given value of {notations}"
            status, reply = ask(label, value)
            self.check(f"{label}: evaluate/utxos answers 400 Bad Request",
                       status == 400 and shaped(lambda: reply["status_code"] == 400
                                                and reply["error"] == "Bad Request"),
                       [status, reply])

    def script_costs(self, tx, *context):
        """The stock CLI's calculate-plutus-script-cost of `tx`; `context` is "online" or
        "offline" and its options."""
        return self.cli("conway", "transaction", "calculate-plutus-script-cost", *context,
                        "--tx-file", self.folder / f"{tx['name']}.signed")

    def spent_unresolved(self, tx, ref, collateral):
        """The spent input `ref` of the included `tx` resolves for neither the stock CLI nor a
        built-in evaluation without additional UTxO; they name it, not the `collateral`."""
        label = f"the included {tx['name']}"
        txid, index = ref.split("#")
        try:
            refusal = self.script_costs(tx, "online", "--testnet-magic", self.args.magic,
                                        "--socket-path", self.socket("control"))
        except cluster.Failure as error:
            refusal = str(error)
        self.check(f"{label}: the stock CLI cannot evaluate it: its spent input is unknown",
                   "TranslationLogicMissingInput" in refusal and txid in refusal
                   and f"unTxIx = {index}}}" in refusal, refusal[-600:])

        def names(reason):
            return ref in reason and collateral not in reason

        mint = {"index": 0, "purpose": "mint"}
        for name, (status, reply, version) in self.evaluate_given(label, tx, {}).items():
            if version == 5:  # Ogmios 5 has no per-script failure for a context it cannot build
                unresolved = shaped(
                    lambda: list(reply["result"]) == ["EvaluationFailure"]
                    and list(reply["result"]["EvaluationFailure"])
                    == ["CannotCreateEvaluationContext"]
                    and names(reply["result"]["EvaluationFailure"]
                              ["CannotCreateEvaluationContext"]["reason"]))
            else:
                unresolved = error_code(reply) == 3010 and shaped(lambda: [
                    (failure["validator"], failure["error"]["code"],
                     names(failure["error"]["data"]["reason"]))
                    for failure in reply["error"]["data"]] == [(mint, 3004, True)])
            self.check(f"{label}: {name} cannot resolve its spent input, and names it",
                       unresolved and status == (400 if name == "Ogmios HTTP" else 200),
                       [status, reply])

    def offline_units(self, tx, outputs):
        """The stock CLI, given the outputs in the file `outputs`, computes the same units off
        line for the included `tx`."""
        protocol, history = self.folder / "protocol.json", self.folder / "era-history.json"
        for query, out in (("protocol-parameters", protocol), ("era-history", history)):
            self.cli("conway", "query", query, "--testnet-magic", self.args.magic,
                     "--socket-path", self.socket("control"), "--out-file", out)
        costs = json.loads(self.script_costs(
            tx, "offline", "--start-time-posix", self.start, "--era-history-file", history,
            "--utxo-file", outputs, "--protocol-params-file", protocol))
        self.check(f"the included {tx['name']}: the stock CLI, given its inputs' outputs, computes "
                   "the same units off line",
                   shaped(lambda: [cost["executionUnits"] for cost in costs] == tx["units"]), costs)

    # The mempool

    def snapshot(self, session):
        """A new mempool snapshot at once: after a release, acquireMempool does not wait."""
        session.call("releaseMempool")  # an error before the first acquisition
        reply = session.call("acquireMempool")
        self.require("acquireMempool acquires a snapshot",
                     (reply.get("result") or {}).get("acquired") == "mempool", reply)

    def verify(self, session, label, txs):
        """The acquired snapshot holds exactly `txs`, oldest first."""
        has = [session.call("hasTransaction", {"id": tx["id"]}).get("result") for tx in txs]
        listed = [session.call("nextTransaction", {}).get("result") for _ in range(len(txs) + 1)]
        size = session.call("sizeOfMempool").get("result")
        self.check(f"{label}: Ogmios's snapshot holds exactly these, oldest first",
                   has == [True] * len(txs)
                   and listed == [*({"transaction": {"id": tx["id"]}} for tx in txs),
                                  {"transaction": None}]
                   and shaped(lambda: size["transactions"] == {"count": len(txs)}
                              and (size["currentSize"]["bytes"] > 0) == bool(txs)),
                   [has, listed, size])

    def described(self, tx, body):
        """Whether the /mempool/{hash} answer `body` describes the payment `tx`."""
        units = tx["units"][0]

        def check():
            made = blockfrost_made(tx["id"], body["outputs"])
            return (body["tx"]["hash"] == tx["id"]
                    and body["tx"]["fees"] == str(body_of(tx["cbor"])[2])
                    and body["tx"]["valid_contract"] is True and body["tx"]["redeemer_count"] == 1
                    and blockfrost_inputs(body["inputs"]) == sorted(tx["inputs"])
                    and sorted(made) == [f"{tx['id']}#0", f"{tx['id']}#1"]
                    and made[f"{tx['id']}#0"] == (tx["payee"], tx["paid"])
                    and made[f"{tx['id']}#1"][0] == self.addresses["wallet"]
                    and redeemers(body["redeemers"])
                    == [("mint", 0, str(units["memory"]), str(units["steps"]))])
        return shaped(check)

    def blockfrost_mempool(self, label, pending):
        """/mempool, /mempool/{hash} and /mempool/addresses/{address} with `pending` payments."""
        ids = [{"tx_hash": tx["id"]} for tx in pending]
        for order, wanted in (("asc", ids), ("desc", ids[::-1])):
            status, listed = self.current(f"/mempool?order={order}")
            self.check(f"{label}: Blockfrost /mempool lists them, {order}",
                       (status, listed) == (200, wanted), [status, listed])
        for tx in pending:
            status, body = self.current(f"/mempool/{tx['id']}", samples=self.samples)
            self.check(f"{label}: Blockfrost /mempool gives the {tx['name']}'s inputs, payment, "
                       "redeemer and fee", status == 200 and self.described(tx, body),
                       [status, body])
        for name in ("wallet", "receiver", "other"):
            address = self.addresses[name]
            wanted = [{"tx_hash": tx["id"]} for tx in pending
                      if name == "wallet" or tx["payee"] == address]
            status, listed = self.current(f"/mempool/addresses/{address}")
            self.check(f"{label}: Blockfrost /mempool/addresses lists the {name}'s payments",
                       (status, listed) == (200, wanted), [status, listed])

    # The scenario

    def fund(self):
        """Split the genesis funds: an input for each payment and one for collateral."""
        wallet = self.addresses["wallet"]
        with self.quiet():
            source = self.genesis_input()
            tx = self.make_tx("fund", source, [f"{wallet}+{100 * ADA}", f"{wallet}+{100 * ADA}",
                                               f"{wallet}+{10 * ADA}"],
                              self.genesis_address, [self.genesis_key])
            self.submit_ogmios("fund", tx)
        tx["inputs"] = [(source, False, False)]
        self.confirmed("fund", tx)
        self.holdings("after the funding", ["wallet"], {f"{tx['id']}#{i}" for i in range(3)})
        return tx

    def circulating(self, label):
        # No reward payments yet. Fees leave the circulating supply at
        # inclusion, not when the mempool reserves the two inputs.
        coins = sum(units["lovelace"] for _, units in self.stock_utxo("--whole-utxo").values())
        status, body = blockfrost("/network")
        self.check(f"{label}: /network gives the committed circulating supply on its first read",
                   status == 200 and shaped(lambda: body["supply"]["circulating"] == str(coins)),
                   [status, body, coins])
        return coins

    def payments(self, fund):
        wallet, receiver, other = (self.addresses[n] for n in ("wallet", "receiver", "other"))
        first_input, second_input, collateral = (f"{fund['id']}#{i}" for i in range(3))
        with Session() as session:
            with self.quiet():
                minting, token = self.minting(collateral)
                first, second = (
                    {**self.make_tx(name, source, [f"{payee}+{ada * ADA}+{token}"], wallet,
                                    [self.wallet_key], minting),
                     "name": name, "payee": payee,
                     "paid": {"lovelace": ada * ADA, self.policy + TOKEN: 1},
                     "inputs": [(source, False, False), (collateral, True, False)]}
                    for name, source, payee, ada in (
                        ("ogmios-payment", first_input, receiver, 25),
                        ("blockfrost-payment", second_input, other, 30)))
                double = self.make_tx("double-spend", first_input, [f"{other}+{7 * ADA}"], wallet,
                                      [self.wallet_key])
                self.evaluate(first["name"], first)
                self.evaluate(second["name"], second)
                inputs_file = self.folder / "first-inputs.json"  # before the chain spends them
                inputs_file.write_text(self.cli(
                    "conway", "query", "utxo", "--tx-in", first_input, "--tx-in", collateral,
                    "--output-json", "--testnet-magic", self.args.magic,
                    "--socket-path", self.socket("control")))
                inputs = json.loads(inputs_file.read_bytes())
                self.require("the stock CLI gives the outputs of the first payment's inputs",
                             set(inputs) == {first_input, collateral}, sorted(inputs))
                self.given_units(f"{first['name']} with its inputs' outputs given", first, inputs)
                self.given_overlap(first, first_input, inputs[first_input])
                if self.args.paired_values:
                    self.paired_refusals(first, first_input, inputs[first_input])

                reply = session.call("hasTransaction", {"id": first["id"]})
                self.check("Ogmios refuses a mempool query before acquireMempool (4000)",
                           error_code(reply) == 4000, reply)
                self.snapshot(session)
                self.verify(session, "before the payments", [])
                self.check("before the payments: Blockfrost /mempool is empty",
                           self.current("/mempool") == (200, []))
                self.submit_ogmios(first["name"], first)
                self.snapshot(session)
                self.verify(session, "after the Ogmios submission", [first])
                self.blockfrost_mempool("after the Ogmios submission", [first])
                self.refuse("duplicate of the pending ogmios-payment", first)
                self.refuse("double spend of a pending input", double)
                self.snapshot(session)
                self.verify(session, "after the refusals of the Ogmios payment", [first])

                session.send("acquireMempool")  # the snapshot is current: it waits
                self.require("acquireMempool waits while the mempool does not change",
                             session.silent(0.5))
                self.submit_blockfrost(second["name"], second)
                reply = session.receive()
                self.require("the waiting acquireMempool gets the new snapshot",
                             reply.get("id") == session.requests
                             and (reply.get("result") or {}).get("acquired") == "mempool", reply)
                self.verify(session, "after the Blockfrost submission", [first, second])
                self.blockfrost_mempool("after the Blockfrost submission", [first, second])
                before = self.circulating("two payments pending")
                self.refuse("duplicate of the pending blockfrost-payment", second)
                self.snapshot(session)
                self.verify(session, "after the refusals of the Blockfrost payment", [first, second])

                self.snapshot(session)
                full = (session.call("nextTransaction", {"fields": "all"}).get("result")
                        or {}).get("transaction") or {}
                wanted = {"id": first["id"], "spends": "inputs",
                          "inputs": [clients_flow.output_reference(first_input)],
                          "collaterals": [clients_flow.output_reference(collateral)],
                          "fee": {"ada": {"lovelace": body_of(first["cbor"])[2]}},
                          "mint": {self.policy: {TOKEN: 1}}}
                self.check("nextTransaction with all fields gives the first payment",
                           shaped(lambda: {key: full[key] for key in wanted} == wanted), full)
                session.send("acquireMempool")  # waits until blocks take the payments
            self.drain(session, [first, second])
            self.verify(session, "after inclusion", [])
        self.confirmed(first["name"], first)
        self.confirmed(second["name"], second)
        # No block changes the pool while the included payments are refused.
        with self.quiet():
            made = {f"{first['id']}#0", f"{first['id']}#1", f"{second['id']}#0",
                    f"{second['id']}#1", collateral}
            self.holdings("after the payments", ["wallet", "receiver", "other"], made)
            status, reply = ogmios_post("queryLedgerState/utxo", {"outputReferences": [
                clients_flow.output_reference(ref) for ref in (first_input, second_input)]})
            self.check("after the payments: the spent inputs are gone",
                       (status, reply.get("result")) == (200, []), reply)
            for label, tx in (("duplicate of the included ogmios-payment", first),
                              ("duplicate of the included blockfrost-payment", second),
                              ("spend of a spent input", double)):
                self.refuse(label, tx)
            with Session() as session:
                self.snapshot(session)
                self.verify(session, "after the refusals of spent inputs", [])
            self.check("Blockfrost no longer holds the payments as pending",
                       self.current("/mempool") == (200, [])
                       and all(self.current(f"/mempool/{tx['id']}")[0] == 404
                               for tx in (first, second)))
            after = self.circulating("both payments included")
            self.check("only the payment fees left circulation",
                       before - after == sum(body_of(tx["cbor"])[2] for tx in (first, second)),
                       [before, after])
            self.spent_unresolved(first, first_input, collateral)
            self.given_units(f"the included {first['name']} with its spent output given", first,
                             {first_input: inputs[first_input]})
            self.offline_units(first, inputs_file)
        self.check("every answer with additional UTxO fits the pinned Ogmios v7.0.0 and openapi "
                   "v0.1.93 contracts", not self.unfit, self.unfit[:3])
        held = [sum(b["txs"].count(tx["id"]) for b in self.chain("control"))
                for tx in (fund, first, second, double)]
        self.check("the control's chain holds each payment once and the double spend never",
                   held == [1, 1, 1, 0], held)
        self.check("Marrow is still running", self.nodes["relay"].process.poll() is None)

    def drain(self, session, txs):
        """Once blocks take the payments they leave Ogmios's mempool."""
        deadline = time.monotonic() + 90
        session.receive()  # the acquisition that waited
        while True:
            held = [session.call("hasTransaction", {"id": tx["id"]}).get("result") for tx in txs]
            if held == [False] * len(txs) or time.monotonic() > deadline:
                break
            session.call("acquireMempool")  # waits for the next change
        self.require("the payments leave the mempool once the producer forges",
                     held == [False] * len(txs), held)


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
        name="api-payments", producers=1, relay="marrow", marrow=args.marrow, mode=args.mode,
        scenario="api-payments", k=10, f=0.5, epoch=500, conway_epoch=0, magic=4242, delay=0.02,
        order="minority", depth="k", keep=args.keep, tx=False, reference_spend=False,
        paired_values=args.paired_values)
    flow = Payments(network, run, *cluster.pinned_inputs())
    if args.samples:
        import sample  # noqa: E402  only for --samples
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
    except (ogmios.ClientError, http.client.HTTPException, ConnectionError, TimeoutError) as error:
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
    print(json.dumps(report, indent=1, default=str), flush=True)
    if flow.samples is not None and flow.samples.lines:  # a run that fails early has none
        flow.samples.save(args.samples.resolve(), flow.marrow_bin)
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
                        help="write the submissions, evaluations and pending mempool reads with "
                        "their raw answers to the new folder DIR for tools/apilab")
    parser.add_argument("--paired-values", action="store_true",
                        help="also ask evaluate/utxos with Ogmios 7 values in its [TxIn, TxOut] "
                        "pairs, as Lucid Evolution 0.4.8 does")
    args = parser.parse_args(argv)
    args.marrow = args.marrow.resolve()
    binary = args.marrow / "bin/marrow" if args.marrow.is_dir() else args.marrow
    if not (binary.is_file() and os.access(binary, os.X_OK)):
        parser.error(f"no marrow executable at {binary}")
    if args.samples and args.samples.exists():
        parser.error(f"--samples needs a new folder: {args.samples} exists")
    return args


def main(argv):
    args = parse_args(argv)
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    cluster.pinned_inputs()  # fetches and checks the pinned release while there is a network
    mount = tempfile.mkdtemp(prefix="marrow-apipay.")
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
