#!/usr/bin/env python3
"""Capture answers of a private lab server as samples for `contracts.py check`.

    sample.py --values FILE --out DIR [--ogmios-port N] [--blockfrost-port N] [--cases FILE]
              [--timeout SECONDS] [--max-mib N] [--cache DIR] [--server-binary FILE]

The server is on 127.0.0.1; only the ports can be chosen. Blockfrost is under /api/v0, Ogmios
on / (HTTP and WebSocket), /health and /metrics. The driver only reads: it never calls
submitTransaction, queryLedgerState/dump (it writes a server file) or POST /tx/submit, sends no
credential and signs nothing. Evaluation is a read and runs when the values give tx_cbor.

It runs the cases of the first routes (from --cases, else built from the values), then one
request of every other method and route. A WebSocket session sends its requests in order on one
connection; an acquired ledger state or mempool is released, or the connection is closed.

--values is the JSON object of `contracts.py cases` (block_hash, block_number, slot, epoch,
epoch_slot, tx_hash, output_index, address, unused_address, asset, policy_id, lab_tx_cbor) plus,
for the other routes: stake_address, pool_id, drep_id, cc_id, gov_action_id, proposal_tx_hash,
proposal_index, metadata_label, script_hash, datum_hash, tx_cbor. A request without its facts is
skipped and listed.
When the lab starts the server it can give its executable to record the SHA-256 in run.json.
This identifies the file under test. It does not authenticate an endpoint.

DIR gets samples.jsonl (written after each answer), cases.json and run.json (skipped and failed
requests). Exit status: 0 every request got an answer, 1 some failed, 2 usage or input error.
Judge with: contracts.py check DIR/samples.jsonl --cases DIR/cases.json

A lab scenario that talks to the server itself records its exchanges with `Observations`, which
sends nothing. A scenario can include the exact cases it ran. coverage.py checks them too.
"""
import argparse
import base64
import contextlib
import hashlib
import http.client
import itertools
import json
import os
from pathlib import Path
import re
import signal
import socket
import sys

import contracts

HOST = "127.0.0.1"
PREFIX = "/api/v0"
RUN_SCHEMA = "marrow-api-run/1"
EXTRA_TYPES = {"stake_address": str, "pool_id": str, "drep_id": str, "cc_id": str,
               "gov_action_id": str, "proposal_tx_hash": str, "proposal_index": int,
               "metadata_label": str, "script_hash": str, "datum_hash": str, "tx_cbor": str}
# Blockfrost path parameter -> value; /blocks/epoch/{e}/slot/{s} takes epoch_slot.
PARAMETERS = {"hash_or_number": "block_hash", "slot_number": "slot", "epoch_number": "epoch",
              "number": "epoch", "hash": "tx_hash", "address": "address", "asset": "asset",
              "policy_id": "policy_id", "stake_address": "stake_address", "pool_id": "pool_id",
              "drep_id": "drep_id", "gov_action_id": "gov_action_id",
              "tx_hash": "proposal_tx_hash", "cert_index": "proposal_index", "cc_id": "cc_id",
              "label": "metadata_label", "script_hash": "script_hash",
              "datum_hash": "datum_hash"}
EVALUATE = {"POST /utils/txs/evaluate": "application/cbor",
            "POST /utils/txs/evaluate/utxos": "application/json"}
WRITES = {"submitTransaction": "state-changing: submits a transaction",
          "queryLedgerState/dump": "state-changing: writes a server file"}
ACQUIRES = {"acquireLedgerState": "releaseLedgerState", "acquireMempool": "releaseMempool"}
PATH = re.compile(r"/|(/[A-Za-z0-9_.-]+)+")
QUERY = re.compile(r"[A-Za-z0-9_.:=&-]*")
WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


@contextlib.contextmanager
def deadline(seconds):
    """Bound the whole exchange, however the server trickles its bytes."""
    def expire(*_):
        raise TimeoutError(f"no answer within {seconds} s")

    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class WebSocket:
    """An RFC 6455 client for one loopback connection with text messages."""

    def __init__(self, port, limit):
        self.limit = limit
        self.socket = socket.create_connection((HOST, port))
        try:
            self._handshake(port)
        except BaseException:
            self.socket.close()
            raise

    def _handshake(self, port):
        key = base64.b64encode(os.urandom(16)).decode()
        self.socket.sendall(f"GET / HTTP/1.1\r\nHost: {HOST}:{port}\r\nUpgrade: websocket\r\n"
                            "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                            f"Sec-WebSocket-Key: {key}\r\n\r\n".encode())
        self.reader = self.socket.makefile("rb")
        status = self.reader.readline(8192)
        headers = {}
        while (line := self.reader.readline(8192)) not in (b"\r\n", b""):
            name, _, value = line.decode("latin-1").partition(":")
            headers[name.strip().lower()] = value.strip()
        accept = base64.b64encode(hashlib.sha1((key + WEBSOCKET_GUID).encode()).digest())
        if status.split()[1:2] != [b"101"] or headers.get("sec-websocket-accept") != \
                accept.decode():
            raise ConnectionError(f"no WebSocket upgrade: {status.strip()!r}")

    def _send(self, opcode, payload):
        header, size = bytearray([0x80 | opcode]), len(payload)
        if size < 126:
            header.append(0x80 | size)
        elif size < 1 << 16:
            header += bytes([0x80 | 126]) + size.to_bytes(2, "big")
        else:
            header += bytes([0x80 | 127]) + size.to_bytes(8, "big")
        mask = os.urandom(4)
        self.socket.sendall(header + mask + bytes(b ^ mask[i & 3] for i, b in enumerate(payload)))

    def _read(self, size):
        data = self.reader.read(size)
        if len(data) != size:
            raise ConnectionError("the server closed the connection")
        return data

    def send(self, text):
        self._send(1, text.encode())

    def receive(self):
        message, started = bytearray(), False
        while True:
            first, second = self._read(2)
            opcode, size = first & 0x0F, second & 0x7F
            if second & 0x80 or first & 0x70:
                raise ConnectionError("a masked or extended server frame")
            if size >= 126:
                size = int.from_bytes(self._read(2 if size == 126 else 8), "big")
            if len(message) + size > self.limit:
                raise ConnectionError(f"a message over {self.limit} bytes")
            payload = self._read(size)
            if opcode == 9:
                self._send(10, payload)
                continue
            if opcode == 10:
                continue
            if opcode == 8:
                reason = payload[2:].decode("utf-8", "replace")
                raise ConnectionError(f"the server closed: {reason}")
            if opcode != (0 if started else 1):
                raise ConnectionError(f"an unexpected frame {opcode}")
            started = True
            message += payload
            if first & 0x80:
                return message.decode()

    def close(self):
        with contextlib.suppress(OSError):
            self._send(8, (1000).to_bytes(2, "big"))
        self.socket.close()


def exchange(port, method, target, body, content_type, limit, seconds):
    """(status, content type, text) of one HTTP request on the loopback port."""
    connection = http.client.HTTPConnection(HOST, port)
    try:
        with deadline(seconds):
            headers = {"Content-Type": content_type} if content_type else {}
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            data = response.read(limit + 1)
        if len(data) > limit:
            raise ConnectionError(f"a response over {limit} bytes")
        return response.status, response.getheader("content-type"), data.decode()
    finally:
        connection.close()


# The requests. A plan is (id, entry, transport, steps, needs, is a case).

def ogmios_plans(ogmios, values):
    get = values.get
    point = {"slot": get("slot"), "id": get("block_hash")}
    ids = itertools.count(1)

    def rpc(method, params=None):
        request = {"jsonrpc": "2.0", "method": method, "id": f"cov:{next(ids)}"}
        return request if params is None else request | {"params": params}

    def plan(name, method, steps, needs=(), transport="http"):
        return f"og-cov-{name}", method, transport, steps, needs, False

    def one(name, method, params=None, needs=()):
        return plan(name, method, [{"request": rpc(method, params)}], needs)

    for path in ("/health", "/metrics"):
        yield plan(path[1:], f"GET {path}", [{"path": path}], transport="get")
    for method in ogmios.requests:
        if method in WRITES:
            yield plan(method, method, [{"request": rpc(method)}])
        elif method == "queryNetwork/genesisConfiguration":
            for era in ("byron", "shelley", "alonzo", "conway"):
                yield one(f"genesis-{era}", method, {"era": era})
        elif method == "queryLedgerState/projectedRewards":
            yield one("projected-rewards", method, {"stake": [{"ada": {"lovelace": 10 ** 9}}]})
        elif method == "queryLedgerState/rewardAccountSummaries":
            yield one("reward-account", method, {"keys": [get("stake_address")]},
                      ("stake_address",))
        elif method == "queryLedgerState/utxo":
            yield one("utxo", method, {"addresses": [get("address")]}, ("address",))
        elif method == "evaluateTransaction":
            yield one("evaluate", method, {"transaction": {"cbor": get("tx_cbor")}}, ("tx_cbor",))
        elif ogmios.groups[method] in ("ledger-state", "network"):
            yield one(method, method)
            if method == "queryLedgerState/stakePools":
                yield one("stake-pool", method, {"stakePools": [{"id": get("pool_id")}],
                                                 "includeStake": True}, ("pool_id",))
    # From the origin both nextBlock answers exist at any tip; the point session stops at the
    # rollback to the point, so neither waits for a new block.
    yield plan("chain-sync", "findIntersection",
               [{"request": rpc("findIntersection", {"points": ["origin"]})},
                {"request": rpc("nextBlock")}, {"request": rpc("nextBlock")}],
               transport="websocket")
    yield plan("chain-sync-point", "findIntersection",
               [{"request": rpc("findIntersection", {"points": [point]})},
                {"request": rpc("nextBlock")}], ("slot", "block_hash"), "websocket")
    yield plan("acquired", "acquireLedgerState",
               [{"request": rpc("acquireLedgerState", {"point": point})},
                {"request": rpc("queryLedgerState/tip")},
                {"request": rpc("releaseLedgerState")}], ("slot", "block_hash"), "websocket")
    has = []
    if "tx_hash" in values:
        has.append({"request": rpc("hasTransaction", {"id": values["tx_hash"]})})
    else:
        yield plan("has-transaction", "hasTransaction", [], ("tx_hash",), "websocket")
    yield plan("mempool", "acquireMempool",
               [{"request": rpc("acquireMempool")}, {"request": rpc("nextTransaction", {})},
                {"request": rpc("nextTransaction", {"fields": "all"})}, *has,
                {"request": rpc("sizeOfMempool")}, {"request": rpc("releaseMempool")}],
               transport="websocket")
    yield plan("mempool-not-acquired", "nextTransaction",
               [{"request": rpc("nextTransaction", {}),
                 "expect": {"outcome": "error", "code": 4000}}], transport="websocket")


def blockfrost_plans(blockfrost, values):
    for key in blockfrost.operations:
        if blockfrost.excluded(key):
            continue
        verb, template = key.split(" ")
        params = {p: PARAMETERS[p] for p in re.findall(r"\{(\w+)\}", template)}
        if "/slot/{slot_number}" in template and "epoch_number" in params:
            params["slot_number"] = "epoch_slot"
        needs = tuple(params.values())
        path = template.format(**{p: values.get(v) for p, v in params.items()})
        step = {"method": verb, "path": path, "query": ""}
        if key in EVALUATE:
            needs += ("tx_cbor",)
            step["content_type"] = EVALUATE[key]
            cbor = values.get("tx_cbor")
            step["body"] = cbor if EVALUATE[key] == "application/cbor" else json.dumps(
                {"cbor": cbor, "additionalUtxoSet": []})
        yield "bf-cov" + template.replace("{", "").replace("}", "").replace("/", "-"), key, \
            "http", [step], needs, False


def fill(given, rebuilt):
    """The cases of a `contracts.py cases` file, its unfilled ones completed from the values."""
    filled = {case["id"]: case for case in rebuilt["cases"] if case["id"] in given["unfilled"]}
    return given | {"cases": given["cases"] + list(filled.values()),
                    "unfilled": {i: n for i, n in given["unfilled"].items() if i not in filled}}


def plans(ogmios, blockfrost, values, cases):
    """The filled cases, then one request of each method or route that no case calls."""
    covered = set()
    for case in cases["cases"]:
        covered.add(case["entry"])
        covered.update(step["request"].get("method") for step in case["steps"]
                       if isinstance(step.get("request"), dict))
        yield case["id"], case["entry"], case["transport"], case["steps"], (), True
    for case_id, needs in cases["unfilled"].items():
        yield case_id, None, None, [], tuple(needs), True
    for make, spec in ((ogmios_plans, ogmios), (blockfrost_plans, blockfrost)):
        for plan in make(spec, values):
            if plan[1] not in covered:
                yield plan


def refusal(ogmios, blockfrost, api, step):
    """Why the step must not be sent, or None."""
    if api == "blockfrost":
        method, path, query = step.get("method"), step.get("path", ""), step.get("query", "")
        if not (PATH.fullmatch(path) and QUERY.fullmatch(query)
                and not {".", ".."} & set(path.split("/"))):
            return "the path or query has characters that change the request"
        key, _ = blockfrost.match(method, path)
        if key is None or blockfrost.excluded(key):
            return f"{method} {path} is not a route of the node"
        if method != "GET" and key not in EVALUATE:
            return "state-changing route"
        return None
    if "path" in step:
        return None if step["path"] in ("/health", "/metrics") else "not an Ogmios HTTP route"
    if "request_text" in step:
        text = step["request_text"]
        with contextlib.suppress(ValueError):
            json.loads(text)
            return "raw text that is JSON; only a broken request is sent as text"
        return None if len(text) <= 16 else "raw text is over 16 characters"
    request = step.get("request")
    method = request.get("method") if isinstance(request, dict) else None
    reads = {name.lower() for name in ogmios.requests if name not in WRITES}
    if method in WRITES:
        return WRITES[method]
    if not isinstance(method, str) or method.lower() not in reads:
        return f"{method!r} is not a read of the node"
    return None


def executable_digest(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


class Run:
    def __init__(self, folder, binary=None):
        self.server = executable_digest(binary) if binary else None
        self.folder = folder
        self.samples = open(folder / "samples.jsonl", "x")
        self.count, self.skipped, self.failed = 0, [], []

    def sample(self, record):
        self.samples.write(json.dumps(record) + "\n")
        self.samples.flush()
        self.count += 1

    def skip(self, plan_id, reason):
        self.skipped.append({"id": plan_id, "reason": reason})

    def fail(self, plan_id, reason):
        self.failed.append({"id": plan_id, "reason": reason})

    def close(self):
        self.samples.close()
        record = {"schema": RUN_SCHEMA, "samples": self.count, "skipped": self.skipped,
                  "failed": self.failed}
        if self.server:
            record["server_sha256"] = self.server
        contracts.emit(record, self.folder / "run.json")


class Observations:
    """The exchanges that a lab scenario saw, each distinct one once, errors included. A record
    is a sample of `contracts.py check`; other fields are kept too, but never request headers."""

    def __init__(self):
        self.lines = {}  # the JSON of each record when it was recorded, in first-seen order
        self.cases = []

    def record(self, record):
        if "headers" in record:
            raise contracts.Failure("an observation has no headers: they can hold keys")
        self.lines[json.dumps(record, sort_keys=True)] = None

    def save(self, folder, binary=None):
        """Write the observations as a capture folder; never over one, never an empty one."""
        if not self.lines:
            raise contracts.Failure("no observation to save")
        sources = contracts.load_pins()["sources"]
        folder.mkdir(parents=True, exist_ok=True)
        for name in ("samples.jsonl", "cases.json", "run.json"):
            if (folder / name).exists():
                raise FileExistsError(f"{folder / name} exists")
        run = Run(folder, binary)
        for line in self.lines:
            run.sample(json.loads(line))
        contracts.emit({"schema": contracts.CASES_SCHEMA, "sources": sources, "cases": self.cases,
                        "unfilled": {}}, folder / "cases.json")
        run.close()


def capture(run, ogmios, blockfrost, ports, plan, limit, seconds):
    plan_id, transport, steps, is_case = plan
    api = "blockfrost" if plan_id.startswith("bf") else "ogmios"
    port = ports.get(api)
    if port is None:
        run.skip(plan_id, f"no --{api}-port")
        return
    for step in steps:
        if reason := refusal(ogmios, blockfrost, api, step):
            run.skip(plan_id, reason)  # the whole plan: its steps depend on each other
            return
    holding, blocked, session = None, False, None
    try:
        for number, step in enumerate(steps):
            record = {"api": api} | ({"case": plan_id, "step": number} if is_case else {})
            if "expect" in step and not is_case:
                record["expect"] = step["expect"]
            request = step.get("request")
            method = request.get("method") if request else None
            release = method in ACQUIRES.values()
            if (blocked and not release) or (release and holding != method):
                run.skip(f"{plan_id}#{number}", "its precondition failed")
                continue
            if api == "blockfrost":
                query = step["query"]
                target = PREFIX + step["path"] + (f"?{query}" if query else "")
                body = step.get("body")  # evaluation only; every other write is refused
                status, content_type, text = exchange(port, step["method"], target, body,
                                                      step.get("content_type"), limit, seconds)
                record |= {"method": step["method"], "path": step["path"], "query": query,
                           "status": status, "body_text": text}
            elif transport == "get":
                status, content_type, text = exchange(port, "GET", step["path"], None, None,
                                                      limit, seconds)
                record |= {"path": step["path"], "status": status, "body_text": text}
            else:
                text = step["request_text"] if "request_text" in step else json.dumps(request)
                record |= {k: step[k] for k in ("request", "request_text") if k in step}
                if transport == "http":
                    status, content_type, answer = exchange(port, "POST", "/", text,
                                                            "application/json", limit, seconds)
                    record["status"] = status
                else:
                    with deadline(seconds):
                        session = session or WebSocket(port, limit)
                        session.send(text)
                        answer = session.receive()
                    content_type = None
                record["response_text"] = answer
            if content_type:
                record["content_type"] = content_type
            run.sample(record)
            if method in ACQUIRES or method == "findIntersection":
                with contextlib.suppress(ValueError):
                    refused = "result" not in json.loads(record["response_text"])
                    blocked |= refused
                    if method in ACQUIRES and not refused:
                        holding = ACQUIRES[method]
            elif release:
                holding = None
    except (OSError, http.client.HTTPException, ValueError) as error:
        run.fail(plan_id, f"{type(error).__name__}: {error}")
    finally:
        if session:  # closing the connection releases whatever it still holds
            session.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0], epilog=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--values", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--cases")
    parser.add_argument("--ogmios-port", type=int)
    parser.add_argument("--blockfrost-port", type=int)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--max-mib", type=int, default=64)
    parser.add_argument("--cache")
    parser.add_argument("--server-binary", type=Path)
    args = parser.parse_args(argv)
    ports = {api: port for api, port in (("ogmios", args.ogmios_port),
                                         ("blockfrost", args.blockfrost_port)) if port is not None}
    if not ports or not all(0 < port < 1 << 16 for port in ports.values()) or args.timeout <= 0:
        parser.error("give --ogmios-port or --blockfrost-port from 1 to 65535 and a timeout")
    try:
        pins = contracts.load_pins()
        ogmios, blockfrost = contracts.load(contracts.cache_root(args.cache), pins)
        values = json.loads(Path(args.values).read_bytes())
        types = contracts.VALUE_TYPES | EXTRA_TYPES
        if not isinstance(values, dict) or values.keys() - types.keys():
            raise contracts.Failure(f"--values is a JSON object with names of {sorted(types)}")
        for name, value in values.items():
            if type(value) is not types[name]:
                raise contracts.Failure(f"value {name} needs a JSON {types[name].__name__}")
        subset = {k: v for k, v in values.items() if k in contracts.VALUE_TYPES}
        cases = contracts.build_cases(pins, blockfrost, subset)
        if args.cases:
            given = json.loads(Path(args.cases).read_bytes())
            if not isinstance(given, dict) or given.get("schema") != contracts.CASES_SCHEMA:
                raise contracts.Failure(f"{args.cases} is not the output of `contracts.py cases`")
            cases = fill(given, cases)
        folder = Path(args.out)
        folder.mkdir(parents=True, exist_ok=True)
        run = Run(folder, args.server_binary)  # refuses to overwrite an earlier run
        contracts.emit(cases, folder / "cases.json")
    except (contracts.Failure, OSError, ValueError) as error:
        print(f"sample: {error}", file=sys.stderr)
        return 2
    try:
        for plan_id, entry, transport, steps, needs, is_case in plans(ogmios, blockfrost, values,
                                                                      cases):
            missing = [name for name in needs if name not in values]
            if missing or not steps:
                run.skip(plan_id, f"missing values {missing or list(needs)}")
                continue
            capture(run, ogmios, blockfrost, ports, (plan_id, transport, steps, is_case),
                    args.max_mib << 20, args.timeout)
    finally:
        run.close()
        print(f"sample: {run.count} samples, {len(run.skipped)} skipped, "
              f"{len(run.failed)} failed, in {folder}", file=sys.stderr)
    return 1 if run.failed else 0


if __name__ == "__main__":
    sys.exit(main())
