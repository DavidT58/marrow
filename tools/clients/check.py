#!/usr/bin/env python3
"""Run stock external Ogmios and cardano-cli against a relay and check every answer.

    python3 tools/clients/check.py --fetch
    python3 tools/reference/reference.py --network NAME [--source DIR] [--chunks N] -- \\
        python3 tools/clients/check.py [--socket PATH] [--only REGEX] [--report FILE]
                                       [--ledger-dump]

--fetch downloads the pinned Ogmios releases and the cardano-cli of each launch fixture that the
reference does not run into $MARROW_CACHE (default ~/.cache/marrow/m0). It needs the network.

The check runs in the reference's private network. Each probe is one request, or one session of
dependent requests, of an external client, through a proxy that names the node-to-client messages
and query codes. The probe inputs come from the reference's own chain, never from fixed values.

Without --socket, the stock node answers: each probe must work, or be unavailable in the era of
the tip, or give its declared error. With --socket, the target (Marrow on the same prefix, for
example synced from REFERENCE_PORT in the same network) must reach the reference tip, and each
answer must equal the stock node's answer. An Ogmios that cannot start on the target counts as
a failure of each of its probes; the CLI probes still run.

--ledger-dump also asks for the whole ledger state: queryLedgerState/dump of Ogmios 6.10.0 (the
EpochState, base16 in the reply) or 6.15.0 (the NewEpochState, written to a file), and query
ledger-state of each cardano-cli. Ogmios 6.8.0 has no dump, 6.10.0 cannot decode a Conway one,
and cardano-cli 11 refuses the query before Conway. It is for short prefixes: the stdout of
cardano-cli, an Ogmios reply or the dump that Ogmios 6.15.0 writes (into a named pipe) is at
most DUMP_LIMIT bytes, and a reply at most DUMP_FRAMES WebSocket frames.

No transaction is submitted. Exit 0: all probes pass; 1: a probe fails or differs; 2: the check
could not run.
"""
import argparse
from datetime import datetime, timedelta
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "reference"), str(HERE.parent / "state")]
import chain  # noqa: E402
import n2c  # noqa: E402
import ogmios  # noqa: E402
import reference  # noqa: E402

ERAS = ("byron", "shelley", "allegra", "mary", "alonzo", "babbage", "conway", "dijkstra")
# What an Ogmios session does with the node before and after its requests.
IDLE = {"acquire tip", "mempool acquire", "mempool nextTx"}
# The era refusals of cardano-cli: 10.x names a mismatch, 10.1 a "different era".
ERA_ERROR = re.compile(r"mismatch|different era|Current ledger era|EraMismatch|"
                       r"not supported in|unsupported.*era|not available", re.IGNORECASE)
CRASH = re.compile(r"DeserialiseFailure|BearerClosed|bearer closed|CallStack|"
                   r"cardano-cli: |Uncaught", re.IGNORECASE)
# Answers that depend on the wall clock or on the client process, not on the node.
VOLATILE = {"health": ("startTime", "lastTipUpdate", "metrics", "networkSynchronization"),
            "query tip": ("syncProgress",)}
# Lists whose order carries no meaning.
UNORDERED = ("utxo", "rewardAccountSummaries", "delegateRepresentatives",
             "operationalCertificates", "constitutionalCommittee", "governanceProposals")
DUMP = "queryLedgerState/dump"
# The firm limits of --ledger-dump: the bytes of one dump (the stdout of cardano-cli, an Ogmios
# reply or the dump that Ogmios writes) and the WebSocket frames of one reply.
DUMP_LIMIT = 16 << 20
DUMP_FRAMES = 1024
NOT_PROBED = {
    "submitTransaction, transaction submit": "no submissions",
    "query leadership-schedule": "needs a pool VRF signing key",
    "query kes-period-info": "needs an operational certificate",
}


def dump_gap(version, era):
    """Why Ogmios `version` cannot give the ledger state at a tip of `era`, or None."""
    if DUMP not in ogmios.ADDED.get(version, ()):
        return f"Ogmios {version} has no ledger dump"
    # Its DeserialiseFailure for the EpochState of cardano-node 10.5.3 at a Conway tip.
    if version == "6.10.0" and ERAS.index(era.lower()) >= ERAS.index("conway"):
        return "Ogmios 6.10.0 cannot decode the Conway ledger state of cardano-node 10.5.3"


def not_probed(version, era, dump):
    """{request: why no probe asks it}, with Ogmios `version` at a tip of `era`."""
    if not dump:
        return {**NOT_PROBED, f"{DUMP}, query ledger-state": "the whole ledger; --ledger-dump asks"}
    why = dump_gap(version, era)
    return {**NOT_PROBED, DUMP: why} if why else NOT_PROBED


class Probe(NamedTuple):
    client: str
    name: str
    steps: list  # Ogmios (method, params) pairs, or the CLI arguments
    since: str = "byron"
    until: str = "dijkstra"
    errors: tuple = ()  # the error codes that a working node gives
    unavailable: tuple = (2001, 2002)  # era mismatch, unavailable in the current era
    verify: object = None  # an independent check of the stock answers
    limit: int = 0  # a ledger dump: at most this many bytes of the answer


def point(slot_hash):
    return {"slot": slot_hash[0], "id": slot_hash[1].hex()}


def spent_evaluation(answers, expected):
    """A consumed input leaves its spending redeemer with no script to run."""
    match answers:
        case [{"error": {"code": 3010, "data": list(failures)}}]:
            pass
        case _:
            return "expected a script evaluation failure"
    seen = set()
    for failure in failures:
        match failure:
            case {"validator": {"purpose": "spend", "index": index} as pointer,
                  "error": {"code": 3110, "data": {"extraneousRedeemers": [listed]}}} \
                    if type(index) is int and listed == pointer and index not in seen:
                seen.add(index)
            case _:
                return "the failure does not identify a distinct extraneous spending redeemer"
    if seen != expected:
        return "the reported spending redeemers differ from the consumed inputs"


def ogmios_probes(version, inputs, tip, dump=False):
    outputs = inputs.unspent_outputs(3)
    references = [{"transaction": {"id": t.hex()}, "index": i} for t, i, _ in outputs]
    missing = {"transaction": {"id": "00" * 32}, "index": 0}
    addresses = sorted({chain.address_text(a) for _, _, a in outputs})
    addresses.append(chain.address_text(inputs.address(0x60, bytes(28))))
    keys = [digest.hex() for kind, digest in inputs.stakes if kind == 0xe0][:3] or ["00" * 28]
    scripts = [digest.hex() for kind, digest in inputs.stakes if kind == 0xf0][:2]
    pools = [chain.bech32("pool", pool) for pool in inputs.pools[:2]] or [
        chain.bech32("pool", bytes(28))]
    p5, p3 = inputs.points[-6], inputs.points[-4]
    wrong = point((p5[0], bytes(32)))
    # The source loaded this prefix as immutable. The target may keep the
    # last k blocks volatile. Only the tip slot is in both acquisition windows.
    wrong_tip = point((tip["slot"], bytes(32)))
    newest = (inputs.newest or bytes(32)).hex()

    # Ogmios asks the current era before a state query and refuses all of them in Byron.
    def one(method, params=None, since="shelley", **options):
        name = options.pop("name", method)
        return Probe("ogmios", name, [(method, params)], since, **options)

    # Independent checks of the stock answers against the prefix.
    def forward(expected):
        def verify(answers):
            seen = [a["block"]["id"] for a in answers if a.get("direction") == "forward"]
            if seen != [h.hex() for _, h in expected]:
                return "the forward blocks are not the blocks of the prefix"

        return verify

    def at_tip(answers):
        if (answers[0].get("slot"), answers[0].get("id")) != (tip["slot"], tip["hash"]):
            return "the tip is not the reference tip"

    def next_blocks(count):
        return [("nextBlock", None)] * count

    probes = [
        Probe("ogmios", "health", [("health", None)]),
        one("queryNetwork/tip", verify=at_tip),
        one("queryNetwork/blockHeight"),
        one("queryNetwork/startTime"),
        *(one("queryNetwork/genesisConfiguration", {"era": era},
              name=f"queryNetwork/genesisConfiguration {era}")
          for era in ("byron", "shelley", "alonzo", "conway")),
        one("queryLedgerState/tip"),
        one("queryLedgerState/eraStart"),
        one("queryLedgerState/eraSummaries"),
        one("queryLedgerState/epoch"),
        one("queryLedgerState/protocolParameters"),
        one("queryLedgerState/proposedProtocolParameters", until="babbage"),
        one("queryLedgerState/utxo", {"outputReferences": references + [missing]},
            name="queryLedgerState/utxo by output reference"),
        one("queryLedgerState/utxo", {"addresses": addresses},
            name="queryLedgerState/utxo by address"),
        one("queryLedgerState/stakePools"),
        one("queryLedgerState/stakePools", {"stakePools": [{"id": i} for i in pools]},
            name="queryLedgerState/stakePools by id"),
        one("queryLedgerState/rewardAccountSummaries",
            {"keys": keys, **({"scripts": scripts} if scripts else {})}),
        one("queryLedgerState/liveStakeDistribution"),
        one("queryLedgerState/projectedRewards",
            {"stake": [{"ada": {"lovelace": 1_000_000_000}}], "keys": keys}),
        one("queryLedgerState/rewardsProvenance"),
        one("queryLedgerState/treasuryAndReserves"),
        one("queryLedgerState/constitution", since="conway"),
        one("queryLedgerState/constitutionalCommittee", since="conway"),
        one("queryLedgerState/governanceProposals", since="conway"),
        one("queryLedgerState/delegateRepresentatives", since="conway"),
        one("queryLedgerState/nonces"),
        one("queryLedgerState/operationalCertificates"),
        one("queryLedgerState/stakePoolsPerformances"),
        Probe("ogmios", "http queryLedgerState/tip", [("http", "queryLedgerState/tip")],
              since="shelley"),
        Probe("ogmios", "acquired tip point", [
            ("acquireLedgerState", {"point": point(inputs.points[-1])}),
            ("queryLedgerState/tip", None),
            ("queryLedgerState/eraSummaries", None),
            ("releaseLedgerState", None)],
            since="shelley", verify=lambda answers: None if answers[1] == point(inputs.points[-1])
            else "the acquired state is not at the requested point"),
        Probe("ogmios", "acquire a point that is not on the chain",
              [("acquireLedgerState", {"point": wrong_tip})], errors=(2000,)),
        Probe("ogmios", "mempool", [
            ("acquireMempool", None), ("sizeOfMempool", None), ("nextTransaction", {}),
            ("hasTransaction", {"id": newest}), ("releaseMempool", None)]),
        Probe("ogmios", "chainsync cursor from 5 blocks back",
              [("findIntersection", {"points": [point(p5)]}), *next_blocks(6)],
              verify=forward(inputs.points[-5:])),
        Probe("ogmios", "chainsync rollback", [
            ("findIntersection", {"points": [point(p3)]}), *next_blocks(3),
            ("findIntersection", {"points": [point(p5)]}), *next_blocks(2)],
            verify=forward(inputs.points[-3:-1] + inputs.points[-5:-4])),
        Probe("ogmios", "chainsync from origin",
              [("findIntersection", {"points": ["origin"]}), *next_blocks(3)],
              verify=forward(inputs.points[:2])),
        Probe("ogmios", "chainsync point that is not on the chain",
              [("findIntersection", {"points": [wrong]})], errors=(1000,)),
    ]
    if inputs.transaction:
        # selectEra in Ogmios 6 starts at Babbage. NodeTipTooOld (3003)
        # is a valid reply at an Alonzo tip, not a failed evaluation.
        spent = inputs.spent_redeemers() if tip["era"] in ("Babbage", "Conway") else set()
        probes.append(Probe("ogmios", "evaluateTransaction of a spent transaction", [
            ("evaluateTransaction", {"transaction": {"cbor": inputs.transaction[1].hex()}})],
            since="babbage", unavailable=(3003,) if tip["era"] == "Alonzo" else (3000, 3003),
            errors=(3010,) if spent else (),
            verify=(lambda answers: spent_evaluation(answers, spent)) if spent else None))
    if dump and not dump_gap(version, tip["era"]):
        # 6.15.0 writes the dump to a file of its server and replies null.
        probes.append(one(DUMP, {"to": None} if version == "6.15.0" else None, limit=DUMP_LIMIT))
    known = {m for added in ogmios.ADDED.values() for m in added}
    have = set(ogmios.ADDED.get(version, ()))
    gone = set(ogmios.REMOVED.get(version, ()))
    return [probe for probe in probes
            if not any((m in known and m not in have) or m in gone for m, _ in probe.steps)]


# cardano-cli 11 reads these only from Conway on (its supportedEra).
CLI11_CONWAY = {"stake-pools", "stake-distribution", "stake-address-info", "protocol-state",
                "stake-snapshot", "pool-state", "ledger-peer-snapshot", "ledger-state"}


def cli_probes(inputs, system_start, major, dump=False):
    outputs = inputs.unspent_outputs(3)
    tx_ins = [a for t, i, _ in outputs for a in ("--tx-in", f"{t.hex()}#{i}")]
    tx_ins += ["--tx-in", "00" * 32 + "#0"]
    addresses = sorted({chain.address_text(a) for _, _, a in outputs})
    addresses.append(chain.address_text(inputs.address(0x60, bytes(28))))
    by_address = [a for address in addresses for a in ("--address", address)]
    key = next(((k, d) for k, d in inputs.stakes), (0xe0, bytes(28)))
    stake = chain.address_text(inputs.address(*key))
    newest = (inputs.newest or bytes(32)).hex()
    when = (system_start + timedelta(seconds=100)).strftime("%Y-%m-%dT%H:%M:%SZ")
    queries = [
        ("tip", [], "byron"),
        ("protocol-parameters", [], "shelley"),
        ("utxo --tx-in", [*tx_ins, "--output-json"], "shelley"),
        ("utxo --address", [*by_address, "--output-json"], "shelley"),
        ("stake-pools", [], "shelley"),
        ("stake-distribution", [], "shelley"),
        ("stake-address-info", ["--address", stake], "babbage"),
        ("protocol-state", [], "shelley"),
        ("stake-snapshot", ["--all-stake-pools"], "babbage"),
        ("pool-state", ["--all-stake-pools"], "babbage"),
        ("tx-mempool info", [], "byron"),
        ("tx-mempool next-tx", [], "byron"),
        ("tx-mempool tx-exists", [newest], "byron"),
        ("slot-number", [when], "byron"),
        ("era-history", [], "byron"),
        ("ledger-peer-snapshot", [], "shelley"),
    ]
    if dump:
        queries.append(("ledger-state", [], "shelley"))
    probes = [Probe("cli", f"query {name}", ["query", *name.split(" --")[0].split(), *args],
                    since="conway" if major >= 11 and name in CLI11_CONWAY else since,
                    limit=DUMP_LIMIT if name == "ledger-state" else 0)
              for name, args, since in queries]
    for name, args in (("constitution", []), ("gov-state", []), ("committee-state", []),
                       ("drep-state", ["--all-dreps"]), ("treasury", [])):
        probes.append(Probe("cli", f"conway query {name}", ["conway", "query", name, *args],
                            since="conway"))
    return probes


def cli_commands(cli, group):
    """The query subcommands of a cardano-cli."""
    out = subprocess.run([cli, *group, "query", "--help"], capture_output=True, text=True,
                         timeout=30)
    listing = (out.stdout + out.stderr).partition("Available commands:")[2]
    return set(re.findall(r"^  ([a-z][a-z-]*)", listing, re.MULTILINE))


def short(text, limit=200):
    """An error message without addresses, identifiers or hashes."""
    text = re.sub(r"\b(addr|addr_test|stake|stake_test|pool|drep|script)1[0-9a-z]{20,}",
                  r"<\1>", text)
    text = re.sub(r"\b(Ae2|DdzFF)[1-9A-HJ-NP-Za-km-z]{20,}", "<address>", text)
    text = re.sub(r"(?<![0-9a-zA-Z])[0-9a-fA-F]{40,}", "<hex>", text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def normalize(probe, value):
    drop = VOLATILE.get(probe.name, ())
    if isinstance(value, dict) and drop:
        value = {k: v for k, v in value.items() if k not in drop}
    if isinstance(value, list) and any(word in probe.name for word in UNORDERED):
        value = sorted(value, key=lambda item: json.dumps(item, sort_keys=True))
    return value


def drain(pipe, limit, digest, size):
    """Add to `digest` and size[0] what a writer sends into the descriptor `pipe`, until its end
    or until over `limit` bytes. Then close the pipe, so that a longer write fails."""
    with open(pipe, "rb", buffering=0) as stream:
        while size[0] <= limit and (chunk := stream.read(1 << 16)):
            digest.update(chunk)
            size[0] += len(chunk)


def ledger_dump(session, params, limit):
    """The response to queryLedgerState/dump with the size and SHA-256 of the dump as its result:
    Ogmios 6.10.0 replies with it in base16, 6.15.0 writes it to "to" and replies null."""
    size, digest = [0], hashlib.sha256()
    if params is None:
        response = session.call(DUMP)
        if "result" in response:
            data = bytes.fromhex(response["result"])
            size, digest = [len(data)], hashlib.sha256(data)
    else:
        # "to" is a named pipe: the dump does not reach a disk.
        with tempfile.TemporaryDirectory(prefix="dump.") as folder:
            path = os.path.join(folder, "ledger-state.cbor")
            os.mkfifo(path)
            reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)  # the writer's open then works
            writer = os.open(path, os.O_WRONLY)  # no end of the pipe before the reply
            os.set_blocking(reader, True)
            thread = threading.Thread(target=drain, args=(reader, limit, digest, size),
                                      daemon=True)
            thread.start()
            try:
                response = session.call(DUMP, {"to": path})
            finally:
                os.close(writer)
                thread.join(10)
                if thread.is_alive():
                    raise ogmios.ClientError("the ledger dump did not finish")
                if size[0] > limit:  # also the cause when the write of Ogmios failed
                    raise ogmios.ClientError(f"a ledger dump of over {limit} bytes")
    if "result" in response:
        if not size[0]:
            raise ogmios.ClientError("an empty ledger dump")
        response["result"] = {"bytes": size[0], "sha256": digest.hexdigest()}
    return response


def run_ogmios(probe, port):
    """(status, answers or None, message) of the probe."""
    responses = []
    try:
        for method, params in probe.steps:
            if method == "health":
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                connection.request("GET", "/health")
                responses.append({"result": json.loads(connection.getresponse().read())})
                connection.close()
            elif method == "http":
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                connection.request("POST", "/", json.dumps(
                    {"jsonrpc": "2.0", "method": params}), {"Content-Type": "application/json"})
                responses.append(json.loads(connection.getresponse().read()))
                connection.close()
        steps = [(m, p) for m, p in probe.steps if m not in ("health", "http")]
        if steps:
            with ogmios.Session(port, timeout=60 if probe.limit else 30, max_bytes=probe.limit,
                                max_frames=DUMP_FRAMES if probe.limit else 0) as session:
                responses += [ledger_dump(session, params, probe.limit) if method == DUMP
                              else session.call(method, params) for method, params in steps]
    except (ogmios.ClientError, OSError, ValueError, http.client.HTTPException) as error:
        return "failed", None, short(f"{type(error).__name__}: {error}")
    errors = [r["error"] for r in responses if "error" in r]
    message = "; ".join(f"{e.get('code')}: {e.get('message', '')}" for e in errors)
    answers = [normalize(probe, r["result"] if "result" in r else
                         {"error": r["error"]}) for r in responses]
    status = "ok"
    if errors:
        status = "error"
        if {e.get("code") for e in errors} <= set(probe.unavailable):
            status = "unavailable"
        if tuple(e.get("code") for e in errors) == probe.errors:
            status = "ok"
    elif probe.errors:
        status, message = "error", f"no error, expected {probe.errors}"
    elif probe.limit:
        message = f"a dump of {answers[0]['bytes']} bytes"
    return status, answers, short(message)


def capped(command, limit):
    """subprocess.run with a text result of a command whose stdout is at most `limit` bytes, else
    None. The kernel refuses a larger file; SIGXFSZ stays ignored in the child (EFBIG)."""
    with tempfile.TemporaryFile() as out:
        done = subprocess.run(["prlimit", f"--fsize={limit + 1}", "--", *command], stdout=out,
                              stderr=subprocess.PIPE, timeout=60, restore_signals=False)
        if os.fstat(out.fileno()).st_size > limit:
            return None
        out.seek(0)
        return subprocess.CompletedProcess(command, done.returncode, out.read().decode(),
                                           done.stderr.decode(errors="replace"))


def run_cli(probe, cli, network, socket_path):
    command = [cli, *probe.steps, *network, "--socket-path", socket_path]
    try:
        done = (capped(command, probe.limit) if probe.limit else
                subprocess.run(command, capture_output=True, text=True, timeout=60))
    except subprocess.TimeoutExpired:
        return "failed", None, "no answer in 60 s"
    if done is None:
        return "failed", None, f"cardano-cli wrote over {probe.limit} bytes"
    if done.returncode < 0:
        return "failed", None, f"cardano-cli got signal {-done.returncode}"
    if done.returncode:
        text = done.stderr + done.stdout
        status = ("unavailable" if ERA_ERROR.search(text) else
                  "failed" if CRASH.search(text) else "error")
        text = text.replace(socket_path, "SOCKET").partition("Usage:")[0]
        # Compared exactly by digest; only the redacted text is shown or stored.
        return status, hashlib.sha256(text.encode()).hexdigest(), short(text)
    try:
        value = json.loads(done.stdout)
    except ValueError:
        value = done.stdout.split()
    message = f"a dump of {len(done.stdout)} characters" if probe.limit else ""
    return "ok", normalize(probe, value), message


def show(value):
    if value is None or isinstance(value, (bool, int, float)):
        return repr(value)
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    digest = hashlib.sha256(text.encode()).hexdigest()[:12]
    return f"{type(value).__name__}[{len(text)}] sha256:{digest}"


def expected_for_target(probe, value, pool_limit):
    """Only the capacity comes from the launch. Compare all other fields with stock."""
    if pool_limit is not None:
        if probe.name == "query tx-mempool info":
            return {**value, "capacityInBytes": pool_limit}
        if probe.name == "mempool":
            acquired, sizes, *rest = value
            return [acquired, {**sizes, "maxCapacity": {**sizes["maxCapacity"], "bytes": pool_limit}}, *rest]
    return value


def difference(stock, target, path="$"):
    """The first place where the two answers differ, without the values."""
    if type(stock) is not type(target):
        return f"{path}: stock {show(stock)}, target {show(target)}"
    if isinstance(stock, dict):
        if stock.keys() != target.keys():
            return (f"{path}: only stock {short(str(sorted(stock.keys() - target.keys())))}, "
                    f"only target {short(str(sorted(target.keys() - stock.keys())))}")
        pairs = ((f"{path}.{short(k, 60)}", stock[k], target[k]) for k in stock)
    elif isinstance(stock, list):
        if len(stock) != len(target):
            return f"{path}: stock {len(stock)} items, target {len(target)}"
        pairs = ((f"{path}[{i}]", a, b) for i, (a, b) in enumerate(zip(stock, target)))
    else:
        return None if stock == target else f"{path}: stock {show(stock)}, target {show(target)}"
    return next(filter(None, (difference(a, b, p) for p, a, b in pairs)), None)


class Target:
    """An Ogmios and the CLIs, pointed at one node socket through a tracing proxy."""

    def __init__(self, label, run, socket_path, executable, config, port):
        self.label, self.port = label, port
        self.proxy = n2c.Proxy(run / f"{label}.socket", socket_path)
        self.server = ogmios.Server(executable, self.proxy.path, config, port,
                                    run / f"{label}.ogmios.log")

    def run(self, probe, cli=None, network=None):
        mark = self.proxy.mark()
        if probe.client == "ogmios":
            status, value, message = run_ogmios(probe, self.port)
        else:
            status, value, message = run_cli(probe, cli, network, self.proxy.path)
        time.sleep(0.02)  # the proxy threads record the last messages
        trace = self.proxy.since(mark)
        return {"status": status, "value": value, "message": message, "trace": trace}

    def close(self):
        self.server.stop()
        self.proxy.close()


def judge(probe, result, era):
    """The verdict of a stock answer: does the client work here?"""
    if result["status"] == "ok":
        return "PASS"
    available = ERAS.index(probe.since) <= era <= ERAS.index(probe.until)
    if result["status"] == "unavailable" and not available:
        return "PASS"
    return "FAIL"


def render(trace):
    """The node-to-client messages of a probe's connections, without handshakes and without
    idle sessions."""
    seen = []
    for events in trace:
        events = [e for e in events if not e.startswith("handshake")]
        if not {e.split(" x")[0] for e in events} <= IDLE:
            seen.append("; ".join(events))
    return " | ".join(seen)


def handshakes(results, client, key):
    """The versions that a client offered and the node accepted in its probes."""
    seen = {event.removeprefix("handshake ") for r in results if r["client"] == client
            for events in r.get(key, []) for event in events if event.startswith("handshake")}
    return ", ".join(sorted(seen))


def fetch(root, manifest):
    for version in ogmios.RELEASES:
        log(f"ogmios {version}: {ogmios.binary(root, version, True)}")
    for profile in manifest["profiles"]:
        folder = fixture_cli(root, manifest, profile["name"], fetch=True)
        if folder:
            log(f"cardano-cli of the {profile['name']} fixture: {folder}")


def fixture_cli(root, manifest, network, fetch=False):
    """The cardano-cli of the launch fixture, when the reference node is another release."""
    version = next(p for p in manifest["profiles"] if p["name"] == network)["reference"]["node"]
    if version == reference.NODE_RELEASES[network]:
        return None
    pin = reference.release(manifest, version)
    folder = root / "reference" / f"cardano-cli-{version}-{pin['sha256'][:8]}"
    if not folder.is_dir() and not fetch:
        raise ogmios.ClientError(f"cardano-cli {version} is not fetched: run "
                                 "tools/clients/check.py --fetch")
    (root / "reference").mkdir(parents=True, exist_ok=True)
    return reference.unpacked(root, f"cardano-cli-{version}", pin["url"], pin["sha256"],
                              ["./bin/cardano-cli"]) / "cardano-cli"


def log(message):
    print(f"clients: {message}", file=sys.stderr, flush=True)


def wait_for_tip(cli, network, socket_path, tip, timeout):
    deadline, last = time.monotonic() + timeout, "no socket"
    while time.monotonic() < deadline:
        if os.path.exists(socket_path):
            done = subprocess.run([cli, "query", "tip", *network, "--socket-path", socket_path],
                                  capture_output=True, text=True, timeout=60)
            if done.returncode == 0:
                last = json.loads(done.stdout)
                if last.get("hash") == tip["hash"]:
                    return
            else:
                last = short(done.stderr)
        time.sleep(0.5)
    raise ogmios.ClientError(f"the target did not reach the reference tip in {timeout} s: {last}")


def check(args, root, manifest):
    env = os.environ
    if "REFERENCE_SOCKET" not in env:
        raise ogmios.ClientError("run it through tools/reference/reference.py")
    network_name = env["REFERENCE_PROFILE"]
    profile = next(p for p in manifest["profiles"] if p["name"] == network_name)
    ready = json.loads(Path(env["REFERENCE_READY"]).read_text())
    tip = ready["tip"]
    era = ERAS.index(tip["era"].lower())
    config = Path(env["REFERENCE_CONFIG"])
    version = args.ogmios or ogmios.OF_NETWORK[network_name]
    executable = ogmios.binary(root, version, False)
    clis = {"cli": env["REFERENCE_CLI"]}
    node = env.get("REFERENCE_NODE_RELEASE", reference.NODE_RELEASES[network_name])
    fixture = None if node == profile["reference"]["node"] else fixture_cli(root, manifest, network_name)
    if fixture:
        clis["fixture-cli"] = str(fixture)
    versions = {name: subprocess.run([path, "--version"], capture_output=True, text=True,
                                     check=True).stdout.split()[1] for name, path in clis.items()}
    inputs = chain.read(Path(env["REFERENCE_IMMUTABLE"]), ready["chunks"], profile, config.parent, tip["era"])
    genesis = json.loads((config.parent / profile["genesis"]["shelley"]["path"]).read_bytes())
    start = datetime.fromisoformat(genesis["systemStart"].replace("Z", "+00:00"))
    network = (["--mainnet"] if profile["network_id"] == "Mainnet"
               else ["--testnet-magic", env["REFERENCE_MAGIC"]])

    probes = [(probe, None) for probe in ogmios_probes(version, inputs, tip, args.ledger_dump)]
    absent = []
    for label, cli in clis.items():
        commands = {(): cli_commands(cli, []), ("conway",): cli_commands(cli, ["conway"])}
        for probe in cli_probes(inputs, start, int(versions[label].split(".")[0]),
                                args.ledger_dump):
            group = ("conway",) if probe.steps[0] == "conway" else ()
            command = probe.steps[len(group) + 1]
            if command in commands[group]:
                probes.append((probe._replace(client=label), cli))
            else:
                absent.append(f"cardano-cli {versions[label]} has no {probe.name}")
    if args.only:
        probes = [(p, c) for p, c in probes if re.search(args.only, f"{p.client} {p.name}")]

    data = [text for missing, text in (
        (not inputs.unspent_outputs(1), "no unspent output: UTxO probes ask for absent entries"),
        (not inputs.stakes, "no stake credential: reward probes ask for an absent one"),
        (not inputs.pools, "no genesis stake pool: pool probes ask for an absent one"),
        (not inputs.transaction, "no Shelley-based transaction readable at this tip: no evaluateTransaction probe"),
        (era < ERAS.index("conway"), f"the tip is in {tip['era']}: Conway queries are only "
                                     "checked as unavailable"),
        (args.ledger_dump and era < ERAS.index("conway")
         and any(v.startswith("11.") for v in versions.values()),
         "cardano-cli 11 reads no ledger state before Conway: only its refusal is checked"),
    ) if missing]
    data.append("older points: this reference holds only its immutable tip, so only the tip is "
                "acquired")

    run = Path(tempfile.mkdtemp(prefix="clients."))
    results, targets, errors, failures = [], [], [], 0
    try:
        stock = Target("stock", run, env["REFERENCE_SOCKET"], executable, config, args.port)
        targets.append(stock)
        stock.server.wait(tip["slot"], args.timeout)
        startup = render(stock.proxy.since(0))
        other, broken = None, None
        if args.socket:
            wait_for_tip(clis["cli"], network, args.socket, tip, args.timeout)
            other = Target("target", run, args.socket, executable, config, args.port + 1)
            targets.append(other)
            try:
                other.server.wait(tip["slot"], args.timeout)
            except ogmios.ClientError as error:
                broken = {"status": "failed", "value": None, "message": short(str(error)),
                          "trace": other.proxy.since(0)}
        print(f"# {network_name}: tip slot {tip['slot']} block {tip['block']} ({tip['era']}), "
              f"ogmios {version}, " + ", ".join(f"cardano-cli {v} ({k})" for k, v in
                                                versions.items()))
        print(f"# sha256: ogmios {version} {ogmios.RELEASES[version][1]}; cardano-node {node} "
              f"{reference.release(manifest, node)['sha256']}")
        print(f"ogmios startup: {startup}")
        for probe, cli in probes:
            expected = stock.run(probe, cli, network)
            verdict = judge(probe, expected, era)
            note = expected["message"]
            if verdict == "PASS" and expected["status"] == "ok" and probe.verify:
                if problem := probe.verify(expected["value"]):
                    verdict, note = "FAIL", problem
            record = {"client": probe.client, "probe": probe.name, "stock": expected["status"],
                      "message": note, "difference": "", "n2c": expected["trace"]}
            if other:
                actual = broken if broken and probe.client == "ogmios" else other.run(
                    probe, cli, network)
                record["target"] = actual["status"]
                if actual["status"] != expected["status"]:
                    verdict = "DIFF" if verdict == "PASS" else verdict
                    note = f"stock {expected['status']}, target {actual['status']}: " \
                           f"{actual['message']}"
                    record["difference"] = note
                elif problem := difference(expected_for_target(probe, expected["value"],
                                                               args.pool_limit if expected["status"] == "ok" else None),
                                           actual["value"]):
                    verdict, note = "DIFF" if verdict == "PASS" else verdict, problem
                    record["difference"] = problem
                record["target_message"] = actual["message"]
                record["target_n2c"] = actual["trace"]
            record["verdict"] = verdict
            results.append(record)
            failures += verdict != "PASS"
            status = record["stock"]
            detail = f" [{status}{': ' + note if note else ''}]" if status != "ok" or note else ""
            print(f"{verdict} {probe.client} {probe.name}{detail}: {render(expected['trace'])}",
                  flush=True)
        for target in targets:
            for error in target.proxy.errors:
                errors.append(f"{target.label} proxy: {short(str(error))}")
                log(errors[-1])
                failures += 1
    finally:
        for target in targets:
            target.close()
        if failures or sys.exc_info()[0]:
            for log_file in run.glob("*.ogmios.log"):
                tail = log_file.read_text(errors="replace").splitlines()[-5:]
                log(f"end of {log_file.name}:\n" + "\n".join(short(line, 300) for line in tail))
        shutil.rmtree(run, ignore_errors=True)

    print(f"summary: {sum(r['verdict'] == 'PASS' for r in results)} pass, "
          f"{sum(r['verdict'] == 'FAIL' for r in results)} fail, "
          f"{sum(r['verdict'] == 'DIFF' for r in results)} differ")
    for client in dict.fromkeys(r["client"] for r in results):
        print(f"node-to-client versions of {client}: {handshakes(results, client, 'n2c')}" +
              (f"; target: {handshakes(results, client, 'target_n2c')}" if args.socket else ""))
    for line in absent:
        print(f"absent command: {line}")
    for line in data:
        print(f"data: {line}")
    skipped = not_probed(version, tip["era"], args.ledger_dump)
    for name, why in skipped.items():
        print(f"not probed: {name} ({why})")
    if args.report:
        args.report.write_text(json.dumps({
            "profile": network_name, "tip": tip, "ogmios": version, "cardano_cli": versions,
            "target_pool_limit": args.pool_limit, "errors": errors,
            "absent": absent, "data": data, "not_probed": skipped, "probes": results,
        }, indent=1) + "\n")
    return 1 if failures else 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fetch", action="store_true", help="fetch the pinned clients, exit")
    parser.add_argument("--socket", help="the node-to-client socket of the target under test")
    parser.add_argument("--pool-limit", type=int, help="require this target mempool byte capacity instead of the stock default")
    parser.add_argument("--ogmios", choices=sorted(ogmios.RELEASES),
                        help="default: the launch fixture's release")
    parser.add_argument("--only", help="run the probes whose 'client name' matches")
    parser.add_argument("--report", type=Path, help="write the results as JSON")
    parser.add_argument("--ledger-dump", action="store_true",
                        help="also compare the whole ledger state; for short prefixes only")
    parser.add_argument("--port", type=int, default=1337, help="ogmios port (the next for --socket)")
    parser.add_argument("--timeout", type=float, default=120,
                        help="seconds for Ogmios and the target to reach the tip")
    args = parser.parse_args(argv)
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    try:
        if args.fetch:
            fetch(root, manifest)
            return 0
        return check(args, root, manifest)
    except (ogmios.ClientError, reference.Failure, OSError, subprocess.SubprocessError,
            ValueError, KeyError) as error:
        log(f"cannot run: {type(error).__name__}: {error}")
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
