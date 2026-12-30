#!/usr/bin/env python3
"""Check a serve-mode Prime relay against cardano-node 11.2.4, a second oracle of version 23.

    python3 tools/clients/prime11.py --fetch
    python3 tools/reference/reference.py --network NAME --source DIR [--chunks N] -- \\
        python3 tools/clients/prime11.py --marrow BINARY --out DIR

NAME is prime-mainnet or prime-testnet, on a prefix that ends in a Shelley-based era. The control
stays cardano-node 10.1.4, which offers at most local version 18; modern.py converts its answers
to version 23. In the reference's private network, this command also asks cardano-node 11.2.4,
with the unchanged launch configuration and genesis files:

- node 11 replays from genesis its own copy of the reference's immutable prefix;
- Marrow runs serve mode and syncs from the 10.1.4 reference;
- matrix.py compares node 11 with Marrow at version 23, byte for byte, and check.py with
  cardano-cli 11.7 and Ogmios 6.15.0;
- modern.py compares the converted 10.1.4 answers with Marrow (the control) and with node 11,
  which names the release of each difference where it can convert the answer;
- a second node 11 syncs from the reference, so it holds the same volatile blocks as Marrow,
  and matrix.py compares the acquisitions with it.

Against node 11 a probe is exact (equal answers), closed (both refuse), client-local (Ogmios
answers without the node), same-failure, release (the handshake offers of the releases) or
differ. "releases" says if 10.1.4 and 11.2.4 give the same answer; "marrow" names the release
whose answer Marrow gives. A probe is verified when it works, no comparison contradicts another,
Marrow passes the control where it ran, and a difference from node 11 is one of the releases.
Exit status: 0 all verified and no comparison failed; 1 not; 2 the check did not run.
"""
import argparse
from collections import Counter
import contextlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "reference")]
import check  # noqa: E402  (before matrix: its "n2c" is the tracing proxy)
import matrix  # noqa: E402
import modern  # noqa: E402

reference, ogmios = check.reference, check.ogmios

CONTROL, ORACLE = "10.1.4", modern.CLI
NODE_PORT, SYNCED_PORT, RELAY_PORT = 3011, 3012, 3021
POOL_LIMIT = 1_048_576  # the mempool byte capacity of serve mode


def log(message):
    print(f"prime11: {message}", file=sys.stderr, flush=True)


def oracle_tools(root, manifest):
    pin = reference.release(manifest, ORACLE)
    # The members that reference.py unpacks for Cardano: the folder is shared with those runs.
    folder = reference.unpacked(root, f"cardano-node-{ORACLE}", pin["url"], pin["sha256"],
                                ["./bin/cardano-node", "./bin/cardano-cli", "./bin/db-analyser"])
    return {"node": folder / "cardano-node", "cli": folder / "cardano-cli",
            "release": pin["sha256"], "node_version": ORACLE}


def upstream(port):
    """A topology whose only peer is the reference."""
    root = {"accessPoints": [{"address": "127.0.0.1", "port": port}], "advertise": False,
            "trustable": True, "hotValency": 1, "warmValency": 1}
    return dict(reference.EMPTY_TOPOLOGY, localRoots=[root])


class Copied(reference.CardanoNode):
    """Node 11 on its own copy of the prefix. It replays from genesis: no shared snapshot."""

    def __init__(self, root, run, *args):
        run.mkdir()
        super().__init__(root, run, *args)
        self.snapshot = run / "snapshot"


class Synced(Copied):
    """Node 11 that syncs the prefix from the reference into an empty database."""

    source = None  # the node-to-node port of the reference

    def prepare(self, immutable):
        database = self.run / "db"
        database.mkdir()
        self.copy_config()
        self.config.write_text(reference.lab_config(self.config.read_text()))
        return database

    def spawn(self, argv, name, **options):
        (self.run / "topology.json").write_text(json.dumps(upstream(self.source)) + "\n")
        super().spawn(argv, name, **options)

    def query_tip(self):
        tip = super().query_tip()  # no slot or hash at the origin
        return tip if tip and tip.get("hash") == self.tip[1].hex() else None


@contextlib.contextmanager
def stock(node, env, timeout, immutable=None):
    """Run node; the environment of a tool that takes it as the stock node."""
    try:
        local, _, _ = node.start(Path(env["REFERENCE_IMMUTABLE"]), timeout)
        ready = node.run / "ready.json"
        tip = {key: local[key] for key in ("slot", "hash", "block", "era")}
        ready.write_text(json.dumps({"node": node.name, "chunks": node.chunks, "tip": tip}))
        log(f"{node.name} at slot {tip['slot']} ({node.run.name})")
        yield dict(env, REFERENCE_NODE_RELEASE=ORACLE, REFERENCE_SOCKET=str(node.socket),
                   REFERENCE_CLI=str(node.cli), REFERENCE_CONFIG=str(node.config),
                   REFERENCE_IMMUTABLE=str(immutable or node.immutable),
                   REFERENCE_READY=str(ready), CARDANO_NODE_SOCKET_PATH=str(node.socket))
    except BaseException:
        reference.log_tails(node.run, node.logs)
        raise
    finally:
        node.stop()


@contextlib.contextmanager
def relay(binary, folder, config, port):
    """Marrow in serve mode, synced from the reference; its process and node socket."""
    folder.mkdir()
    (folder / "topology.json").write_text(json.dumps(upstream(port)) + "\n")
    path = folder / "node.socket"
    command = [binary, "serve", "--cardano-config", config, "--topology", folder / "topology.json",
               "--data-dir", folder / "db", "--socket-path", path, "--bind-addr", "127.0.0.1",
               "--port", str(RELAY_PORT), "--peer-sharing=false", "--storage-mode", "core"]
    with open(folder / "relay.log", "wb") as out:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=out)
    try:
        yield process, str(path)
    except BaseException:
        reference.log_tails(folder, ["relay.log"])
        raise
    finally:
        process.terminate()
        try:
            process.wait(timeout=40)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    if process.returncode:
        raise reference.Failure(f"marrow stopped with status {process.returncode}")


def wait_for_relay(process, cli, flags, path, tip, timeout):
    deadline = time.monotonic() + timeout
    while process.poll() is None:
        try:
            return check.wait_for_tip(cli, flags, path, tip, 5)
        except ogmios.ClientError:
            if time.monotonic() > deadline:
                raise
    raise reference.Failure(f"marrow stopped with status {process.returncode}")


def compare(out, name, env, script, *argv):
    """Run a comparison tool of this folder; the report that it writes to its last argument."""
    path = out / f"{name}.json"
    path.unlink(missing_ok=True)
    with open(out / f"{name}.log", "wb") as file:
        status = subprocess.run([sys.executable, HERE / script, *argv, path], env=env,
                                stdout=file, stderr=subprocess.STDOUT, timeout=1800).returncode
    log(f"{name}: {script} exit status {status}")
    if status not in (0, 1) or not path.is_file():
        reference.log_tails(out, [f"{name}.log"])
        raise reference.Failure(f"{name} did not run")
    return json.loads(path.read_bytes())


def classify(oracle, marrow10, stock10):
    """oracle: the verdict against node 11. marrow10 and stock10: modern.py's verdicts of the
    converted 10.1.4 answer against Marrow and against node 11, or None."""
    releases = {"PASS": "same", "DIFF": "differ"}.get(stock10, "unknown")
    record = {"oracle": oracle, "releases": releases}
    equal11 = {"exact": True, "closed": True, "differ": False}.get(oracle)
    equal10 = {"PASS": True, "DIFF": False}.get(marrow10)
    # Where the releases agree, Marrow equals both or none. Where they differ, not both.
    inconsistent = releases != "unknown" and None not in (equal11, equal10) and (
        equal11 != equal10 if releases == "same" else equal11 and equal10)
    if inconsistent:
        record["marrow"] = "inconsistent"
    elif oracle == "differ":
        record["marrow"] = {True: CONTROL, False: "neither", None: "unknown"}[equal10]
    elif releases == "differ" and equal11:
        record["marrow"] = ORACLE
    explained = oracle == "differ" and releases == "differ" and equal10 is True
    record["verified"] = (not inconsistent and equal10 is not False
                          and "FAIL" not in (marrow10, stock10)
                          and (explained or oracle in ("exact", "closed", "client-local")))
    return record


def client_oracle(entry, local):
    """check.py's verdict against node 11. A difference counts also when both probes fail."""
    if entry["difference"]:
        return "differ"
    if entry["verdict"] != "PASS":
        return "same-failure"
    if local:
        return "client-local"
    return "exact" if entry["stock"] == "ok" else "closed"


def raw_oracle(entry):
    """matrix.py's verdict against node 11. Only a refusal of both is a closure."""
    if entry["verdict"] == "match":
        return "exact"
    if entry["verdict"] != "unsupported":
        return "differ"
    refused = all(entry[side]["status"] == "refused" for side in ("reference", "target"))
    return "closed" if refused else "same-failure"


def places(stock, target, path="$"):
    """(place, values) of each difference of two decoded answers. Map keys and the indices of
    long lists are "*", so differences of one kind have one place."""
    if isinstance(stock, dict) and isinstance(target, dict):
        for key in sorted(stock.keys() | target.keys(), key=repr):
            if key in stock and key in target:
                yield from places(stock[key], target[key], path + "{*}")
            else:
                yield path + "{*}", "present | -" if key in stock else "- | present"
    elif isinstance(stock, list) and isinstance(target, list) and len(stock) == len(target):
        for index, pair in enumerate(zip(stock, target)):
            yield from places(*pair, f"{path}[{'*' if len(stock) > 32 else index}]")
    elif type(stock) is not type(target) or stock != target:
        yield path, " | ".join(f"{type(v).__name__} of {len(v)}"
                               if isinstance(v, (bytes, str, list, dict)) else repr(v)
                               for v in (stock, target))


def kinds(stock, target):
    """Each differing place once, with its count and first values. matrix.py names only the
    first byte."""
    found = {}
    for place, values in places(stock, target):
        found.setdefault(place, [values, 0])[1] += 1
    return [f"{place} x{count} ({values})" for place, (values, count) in found.items()]


def handshake(entry, magic):
    """Node 11 offers only version 23, serve mode the versions of 10.1.4 and 23."""
    if entry["verdict"] == "match":
        return "exact"
    version = None if entry["name"] == "query" else int(entry["name"][1:])
    offers = {"reference": {23}, "target": {*matrix.RELEASES[CONTROL].versions, 23}}
    expected = all(entry.get(side) == {"status": "ok", "reply": matrix.handshake_bytes(
        versions, version, magic).hex()} for side, versions in offers.items())
    return "release" if expected else "differ"


def records_of(raw, clients, marrow10, stock10, acquire, magic, queries):
    """One record of each probe against node 11. queries: the raw probes that the values of
    10.1.4 give; modern.py asks those."""
    converted = [{(r["client"], r["probe"]): r for r in report["probes"]}
                 for report in (marrow10, stock10)]
    local = {key for key, r in converted[0].items() if r["compared"] == "client-local"}

    def record(client, probe, oracle, detail, key=None, comparable=True):
        found = [side.get((client, key or probe), {}) if comparable else {} for side in converted]
        entry = {"client": client, "probe": probe,
                 **classify(oracle, *(side.get("verdict") for side in found))}
        # A failed control of this probe counts too, for example of a +cbor wrapper.
        own = [side.get((client, probe), {}).get("verdict") for side in converted]
        if own[0] in ("DIFF", "FAIL") or own[1] == "FAIL":
            entry["verified"] = False
        if oracle != "exact":
            entry["detail"] = detail
        if entry["releases"] == "differ":
            entry["releases_detail"] = found[1]["message"]
        return entry

    records = []
    for entry in raw["results"]:
        if entry["group"] == "handshake":
            kind = handshake(entry, magic)
            records.append({"client": "handshake", "probe": entry["name"], "oracle": kind,
                            "verified": kind != "differ"})
        elif entry["group"] != "acquire":
            probe = f"{entry['group']}/{entry['name']}"
            detail = matrix.describe(entry)
            if "places" in entry:
                detail += "\n      places, node 11 | marrow: " + "; ".join(entry["places"])
            # A +cbor probe wraps the plain answer: the plain probe names the release.
            records.append(record("raw", probe, raw_oracle(entry), detail,
                                  probe.removesuffix("+cbor"),
                                  queries.get(probe) == entry.get("query")))
    for entry in clients["probes"]:
        key = entry["client"], entry["probe"]
        records.append(record(*key, client_oracle(entry, key in local),
                              entry["difference"] or entry["message"]))
    for entry in acquire["results"]:
        records.append(record("acquire", f"v{entry['version']} {entry['name']}",
                              raw_oracle(entry), matrix.describe(entry), comparable=False))
    return records


def control_failures(marrow10, stock10, clients):
    """What failed in a comparison itself. The 10.1.4 control must pass whole on Marrow. On node
    11 its differences are those of the releases, so only a failed probe counts there."""
    found = [f"check.py: {error}" for error in clients["errors"]]
    for name, report, bad in (("10.1.4 control of Marrow", marrow10, ("DIFF", "FAIL")),
                              ("10.1.4 control of node 11", stock10, ("FAIL",))):
        found += [f"{name}: {r['client']} {r['probe']} {r['verdict']}: {r['message']}"
                  for r in report["probes"] if r["verdict"] in bad]
        found += [f"{name}: {error}" for error in report["errors"]]
    return found


def lines_of(records, missing):
    lines = []
    for client in dict.fromkeys(r["client"] for r in records):
        found = [r for r in records if r["client"] == client]
        counts = Counter(r["oracle"] for r in found)
        releases = Counter(r["releases"] for r in found if "releases" in r)
        line = f"{client}: " + ", ".join(f"{n} {v}" for v, n in sorted(counts.items()))
        if releases:
            line += "; 10.1.4 against 11.2.4: " + ", ".join(
                f"{n} {v}" for v, n in sorted(releases.items()))
        lines.append(f"{line}; {sum(not r['verified'] for r in found)} not verified")
    shown = {}  # a +cbor probe goes on the line of its plain probe
    for entry in records:
        if (not entry["verified"] or entry["oracle"] == "differ"
                or entry.get("releases") == "differ"):
            key = (entry["client"], entry["probe"].removesuffix("+cbor"), entry["oracle"],
                   entry.get("marrow"), entry["verified"])
            shown.setdefault(key, []).append(entry)
    for (client, probe, oracle, marrow, verified), entries in shown.items():
        entry = entries[0]
        also = " (and +cbor)" if len(entries) > 1 else ""
        lines.append(f"{oracle} {client} {probe}{also}"
                     + (f", marrow gives {marrow}" if marrow else "")
                     + ("" if verified else ", NOT VERIFIED"))
        if "detail" in entry:
            lines.append(f"  node 11 against marrow: {entry['detail']}")
        if "releases_detail" in entry:
            lines.append(f"  converted 10.1.4 against node 11: {entry['releases_detail']}")
    return lines + [f"not compared: {line}" for line in missing]


def run(args, root, manifest):
    env = dict(os.environ)
    if {name for _, name in socket.if_nameindex()} != {"lo"} \
            or env.get("REFERENCE_NODE_RELEASE") != CONTROL:
        raise reference.Failure("run it through tools/reference/reference.py on a Prime network")
    network, magic = env["REFERENCE_PROFILE"], int(env["REFERENCE_MAGIC"])
    profile = next(p for p in manifest["profiles"] if p["name"] == network)
    ready = json.loads(Path(env["REFERENCE_READY"]).read_text())
    tip, port = ready["tip"], int(env["REFERENCE_PORT"])
    point = [tip["slot"], bytes.fromhex(tip["hash"])]
    flags = (["--mainnet"] if profile["network_id"] == "Mainnet"
             else ["--testnet-magic", str(magic)])
    tools = oracle_tools(root, manifest)
    files = reference.profile_files(root, profile)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="prime11.") as folder:
        work = Path(folder)

        def node(kind, name, listen):
            return kind(root, work / name, tools, listen, profile, files, ready["chunks"],
                        tuple(point))

        with relay(args.marrow.resolve(), work / "marrow", env["REFERENCE_CONFIG"], port) as (
                process, target):
            with stock(node(Copied, "copied", NODE_PORT), env, args.timeout) as copied:
                wait_for_relay(process, copied["REFERENCE_CLI"], flags, target, tip, args.timeout)
                raw = compare(out, "raw", copied, "matrix.py", "--socket", target, "--json")
                asks = [modern.session_ask(matrix.Link(path, magic, modern.VERSION, 300, point))
                        for path in (copied["REFERENCE_SOCKET"], target)]
                for entry in raw["results"]:
                    if entry["verdict"] == "differ" and entry["group"] not in (
                            "handshake", "acquire") and not entry["name"].endswith("+cbor"):
                        answers = [matrix.n2c.decode(ask(bytes.fromhex(entry["query"])))
                                   for ask in asks]
                        entry["places"] = kinds(*answers)
                clients = compare(out, "clients", copied, "check.py", "--socket", target,
                                  "--ogmios", modern.OGMIOS, "--pool-limit", str(POOL_LIMIT),
                                  "--report")
                marrow10 = compare(out, "control-marrow", env, "modern.py", "--socket", target,
                                   "--pool-limit", str(POOL_LIMIT), "--json")
                stock10 = compare(out, "control-node11", env, "modern.py", "--socket",
                                  copied["REFERENCE_SOCKET"], "--json")
            synced = node(Synced, "synced", SYNCED_PORT)
            synced.source = port
            with stock(synced, env, args.timeout, env["REFERENCE_IMMUTABLE"]) as follower:
                acquire = compare(out, "acquire", follower, "matrix.py", "--socket", target,
                                  "--group", "acquire", "--json")
        values = matrix.chain_values(lambda: matrix.connect(
            env["REFERENCE_SOCKET"], magic, modern.STOCK[CONTROL][0], 300, point),
            matrix.ERAS.index(tip["era"]))
    queries = {f"{p.group}/{p.name}": matrix.n2c.encode(p.query).hex() for p in matrix.probes(
        matrix.RELEASES[ORACLE], modern.VERSION, matrix.ERAS.index(tip["era"]), values, False)}
    records = records_of(raw, clients, marrow10, stock10, acquire, magic, queries)
    failures = control_failures(marrow10, stock10, clients)
    unverified = sum(not r["verified"] for r in records)
    window = [e["name"] for e in raw["results"]
              if e["group"] == "acquire" and e["verdict"] != "match"]
    local = [r["probe"] for r in records if r["oracle"] == "client-local"]
    other = [e["name"] for e in raw["results"] if e["group"] not in ("handshake", "acquire")
             and queries.get(f"{e['group']}/{e['name']}") != e.get("query")]
    missing = [f"the copy node holds only its immutable tip: its acquisitions "
               f"{', '.join(window) or 'none'} differ, the synced node gives their verdict",
               "the Prime launch clients (cardano-cli 10.1.1.0, Ogmios 6.10.0) offer no "
               "version 23, which is all that node 11 offers",
               *([f"the client answers without the node: {', '.join(local)}"] if local else []),
               *([f"no 10.1.4 control, other arguments: {', '.join(other)}"] if other else []),
               *clients["absent"],
               *(f"{name} ({why})" for name, why in clients["not_probed"].items())]
    header = (f"{network}: {tip['era']} tip slot {tip['slot']} block {tip['block']} "
              f"{tip['hash']}; control cardano-node {CONTROL}, second oracle cardano-node "
              f"{ORACLE} ({tools['release'][:12]}), marrow serve "
              f"({reference.sha256(args.marrow)[:12]})")
    lines = [header, *lines_of(records, missing),
             *(f"comparison failed: {failure}" for failure in failures),
             f"verified {len(records) - unverified} of {len(records)} probes, "
             f"{len(failures)} failed comparisons"]
    print("\n".join(lines), flush=True)
    (out / "summary.json").write_text(json.dumps({
        "schema": "marrow-prime11/1", "profile": network, "tip": tip, "control": CONTROL,
        "oracle": {"node": ORACLE, "sha256": tools["release"]},
        "marrow_sha256": reference.sha256(args.marrow), "missing": missing,
        "failures": failures, "records": records, "summary": lines,
    }, indent=1) + "\n")
    return 1 if unverified or failures else 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fetch", action="store_true",
                        help="fetch node 11.2.4, its cardano-cli and Ogmios 6.15.0, then exit")
    parser.add_argument("--marrow", type=Path,
                        help="the relay: .build/bin/marrow or a bundle's bin/marrow")
    parser.add_argument("--out", type=Path, help="folder of the reports and logs")
    parser.add_argument("--timeout", type=float, default=900,
                        help="seconds for a node or the relay to reach the tip")
    args = parser.parse_args(argv)
    if not args.fetch and not (args.marrow and args.out):
        parser.error("--marrow and --out are required")
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    try:
        if args.fetch:
            oracle_tools(root, manifest)
            ogmios.binary(root, modern.OGMIOS, True)
            modern.cli_binary(root, manifest, True)
            return 0
        return run(args, root, manifest)
    except (reference.Failure, matrix.Failure, ogmios.ClientError, matrix.utxo.Bad, OSError,
            subprocess.SubprocessError, ValueError, KeyError) as error:
        log(f"cannot run: {type(error).__name__}: {error}")
        return 2


if __name__ == "__main__":
    for signum in reference.SIGNALS:
        signal.signal(signum, reference.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except reference.Stop as stop:
        sys.exit(128 + stop.signum)
