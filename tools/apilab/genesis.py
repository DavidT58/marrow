#!/usr/bin/env python3
"""queryNetwork/genesisConfiguration {"era":"conway"} at the tip of the reference lab: the answer
that the profile's pinned Conway genesis file and Ogmios v7.0.0 give, compared with stock Ogmios
and with Marrow.

    python3 tools/reference/reference.py --profile-release --network NAME [--source DIR] \\
        --chunks N -- python3 tools/apilab/genesis.py --marrow BINARY --out DIR

The expected result never comes from Marrow. It is the file (size, SHA-256 and Blake2b-256 of the
profile) as `encodeGenesis` of server/src/Ogmios/Data/Json/Conway.hs at b3a830a1 writes it: the
constitution, the committee (scripts first, then keys, as `Ord Credential` of the ledger) and the
ten updatableParameters. The file's other members, delegs and initialDReps among them, are not
written.

Ogmios 7.0.0 links cardano-ledger-conway 1.22.1.0, which reads a Conway genesis only with exactly
251 PlutusV3 values: it answers 2004 for the Vector files, which have 297 (mainnet) and 0
(testnet). The stock release of the network (ogmios.OF_NETWORK) checks the values too; 6.8.0 and
6.10.0 write neither plutusCostModels nor minFeeReferenceScripts.

DIR (new) gets expected.json and report.json. Exit status: 0 every answer that exists matches;
1 an answer differs; 2 the check could not run. A tip in Byron has no genesis answer (every
server refuses with 2002): Vector mainnet needs --chunks 5.
"""
import argparse
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True  # leave the shared worktree unchanged
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import values  # noqa: E402  first: it puts tools/state and tools/reference on the path
sys.path += [str(HERE.parents[1] / "tests"), str(HERE.parent / "clients")]
import contracts  # noqa: E402
import epoch  # noqa: E402
import ogmios  # noqa: E402
import ogmios7  # noqa: E402
import reference  # noqa: E402
from utxo import Bad  # noqa: E402

SCHEMA = "marrow-api-genesis/1"
METHOD = "queryNetwork/genesisConfiguration"
# Marrow gets both: the server reads `era` in any case.
CASES = {"conway": {"era": "conway"}, "Conway": {"era": "Conway"}}
UNAVAILABLE = {"code": 2002, "message": "Query unavailable in the current era."}
# Members of updatableParameters that these releases do not write.
UNWRITTEN = dict.fromkeys(("6.8.0", "6.10.0"), ("plutusCostModels", "minFeeReferenceScripts"))
# The members of the file that the answer shows.
SHOWN = frozenset((
    "poolVotingThresholds", "dRepVotingThresholds", "committeeMinSize", "committeeMaxTermLength",
    "govActionLifetime", "govActionDeposit", "dRepDeposit", "dRepActivity",
    "minFeeRefScriptCostPerByte", "plutusV3CostModel", "constitution", "committee"))


def pinned(profile, folder):
    """The bytes of the profile's Conway genesis file below `folder`, and its pins."""
    pin = profile["genesis"]["conway"]
    data = (folder / pin["path"]).read_bytes()
    found = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
             "hash": hashlib.blake2b(data, digest_size=32).hexdigest()}
    if found != {name: pin[name] for name in found}:
        raise Bad(f"{pin['path']} is not the pinned file: {found}")
    return data, {"path": pin["path"]} | found


def expected(genesis):
    """The result for a Conway genesis file parsed with parse_float=Decimal."""
    constitution, committee = genesis["constitution"], genesis["committee"]
    script = constitution.get("script")
    members = []
    for name, mandate in committee["members"].items():
        kind, _, hashed = name.partition("-")
        # `Ord Credential`: a script sorts before a key.
        members.append((("scriptHash", "keyHash").index(kind), bytes.fromhex(hashed), mandate))
    # The genesis file and cardano-cli's parameters use the same names.
    updatable = values.ogmios_conway(genesis)
    del updatable["maxReferenceScriptsSizePerTransaction"]  # not in the genesis answer
    updatable["plutusCostModels"] = {"plutus:v3": genesis["plutusV3CostModel"]}
    return {
        "era": "conway",
        "constitution": {
            "metadata": {"url": constitution["anchor"]["url"],
                         "hash": bytes.fromhex(constitution["anchor"]["dataHash"]).hex()},
            "guardrails": None if script is None else {"hash": bytes.fromhex(script).hex()}},
        "constitutionalCommittee": {
            "members": [{"from": ("script", "verificationKey")[rank], "id": hashed.hex(),
                         "mandate": {"epoch": mandate}}
                        for rank, hashed, mandate in sorted(members)],
            "quorum": epoch.ratio(committee["threshold"])},
        "updatableParameters": updatable,
    }


def verdict(want, response, unwritten=()):
    """"match", or where a JSON-RPC response differs from the expected {result} or {error}."""
    got = {key: response[key] for key in ("result", "error") if key in response}
    if unwritten and "result" in want:
        parameters = {name: value for name, value in want["result"]["updatableParameters"].items()
                      if name not in unwritten}
        want = {"result": want["result"] | {"updatableParameters": parameters}}
    if want == got:
        return "match"
    path, a, b = next(d for d in epoch.differences(want, got, "", False, []) if d[1] != d[2])
    return f"differs at {path}: expected {epoch.shown(a)}, got {epoch.shown(b)}"


def schema_problems(contract, response):
    """What the pinned Ogmios v7.0.0 schemas say against a response; none for an empty list."""
    return [f"{p.path}: {p.detail}" for p in contract.response_problems(response, METHOD)[2]]


def stock_answer(version, info, config, work):
    cache = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
    executable = (ogmios7.binary(cache) if version == ogmios7.VERSION
                  else ogmios.binary(cache, version, False))
    server = ogmios.Server(executable, info["socket"], config, ogmios7.PORT,
                           work / f"ogmios-{version}.log")
    try:
        server.wait(info["tip"]["slot"], 60)
        with ogmios.Session(ogmios7.PORT) as session:
            return session.call(METHOD, CASES["conway"])
    finally:
        server.stop()


def marrow_answers(args, info, config, work):
    """Marrow's responses, served on the lab as tools/apilab/ogmios7.py serves it."""
    import builtin_api as api  # tests/

    name, tip = info["profile"], info["tip"]
    topology, sock = work / "topology.json", work / "node.socket"
    topology.write_text(json.dumps(api.relay.topology(name, info["port"])))
    env = None
    if name.startswith("cardano-"):
        env = api.relay.historical_clock(info, work)
        shutil.copytree(config.parent, work / "marrow-config")
        settings = json.loads(config.read_bytes())
        settings["Configuration"].setdefault("Network", {})["PeerSharing"] = False
        config = work / "marrow-config" / config.name
        config.write_text(json.dumps(settings))
    command = [args.marrow, "run", "--config", config, "--database-path", work / "ledger",
               "--host-addr", "127.0.0.1", "--port", str(api.relay.RELAY_PORT),
               "--topology", topology, "--socket-path", sock, "--ogmios-port", str(api.OGMIOS_PORT)]
    point = {"slot": tip["slot"], "id": tip["hash"]}
    with api.relay.running(command, work, "marrow", signal.SIGTERM, env=env) as proc:
        version = 23 if name.startswith("cardano-") else 18 if name.startswith("prime-") else 20
        api.relay.wait_tip(proc, sock, info["magic"], version,
                           [tip["slot"], bytes.fromhex(tip["hash"])], args.timeout)
        deadline = time.monotonic() + 60
        while True:  # its listener may follow the node-to-client socket
            try:
                with ogmios.Session(api.OGMIOS_PORT) as session:
                    answer = session.call("queryLedgerState/tip")
                if answer.get("result") == point or (
                        tip["era"] == "Byron" and answer.get("error", {}).get("code") == 2002):
                    break
            except (OSError, ogmios.ClientError):
                pass
            api.relay.check_running(proc)
            if time.monotonic() > deadline:
                raise Bad("Marrow's Ogmios does not reach the point")
            time.sleep(0.2)
        with ogmios.Session(api.OGMIOS_PORT) as session:
            answers = {case: session.call(METHOD, params) for case, params in CASES.items()}
        api.relay.check_running(proc)
    return answers


def run(args):
    ready = os.environ.get("REFERENCE_READY")
    if not ready or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise Bad("run inside tools/reference/reference.py")
    info = json.loads(Path(ready).read_bytes())
    profiles = json.loads(reference.MANIFEST.read_bytes())["profiles"]
    profile = next(p for p in profiles if p["name"] == info["profile"])
    config = Path(os.environ["REFERENCE_CONFIG"])
    data, file = pinned(profile, config.parent)
    genesis = json.loads(data, parse_float=Decimal)
    byron = info["tip"]["era"] == "Byron"
    want = {"error": UNAVAILABLE} if byron else {"result": expected(genesis)}
    contract, _ = contracts.load(contracts.cache_root(None), contracts.load_pins())
    schemas = {}
    if not byron:
        schemas["expected"] = schema_problems(contract,
                                              {"jsonrpc": "2.0", "method": METHOD} | want)
    args.out.mkdir(parents=True)
    values.write(args.out / "expected.json", want)
    stock = {}
    with tempfile.TemporaryDirectory(prefix="genesis.") as work:
        work = Path(work)
        node_config = ogmios7.configuration(config, work)
        for version in (ogmios7.VERSION, ogmios.OF_NETWORK[info["profile"]]):
            response = stock_answer(version, info, node_config, work)
            if "error" in response and not byron:  # nothing to compare
                stock[version] = {"verdict": "no answer", "error": response["error"]}
                continue
            unwritten = () if byron else UNWRITTEN.get(version, ())
            stock[version] = {"verdict": verdict(want, response, unwritten),
                              "not written": list(unwritten)}
            if version == ogmios7.VERSION and not byron:
                schemas["stock"] = schema_problems(contract, response)
        answers = marrow_answers(args, info, config, work)
    results = {case: verdict(want, answer) for case, answer in answers.items()}
    if not byron:
        schemas |= {f"marrow {case}": schema_problems(contract, answer)
                    for case, answer in answers.items()}
    values.write(args.out / "report.json", {
        "schema": SCHEMA, "network": info["profile"], "node": info["node"], "point": info["tip"],
        "chunks": info["chunks"], "genesis": file, "not shown": sorted(genesis.keys() - SHOWN),
        "schema problems": schemas, "stock": stock,
        "marrow_sha256": reference.sha256(args.marrow), "marrow": results, "answers": answers})
    print(f"{info['profile']} {info['tip']['era']} block {info['tip']['block']}: {file['path']} "
          f"sha256 {file['sha256'][:12]}, not shown {sorted(genesis.keys() - SHOWN)}")
    for version, found in stock.items():
        print(f"Ogmios {version}: {found['verdict']}"
              + (f" {found['error']}" if "error" in found else "")
              + (f" (not written: {', '.join(found['not written'])})"
                 if found.get("not written") else ""))
    for case, result in results.items():
        print(f"Marrow {case}: {result}")
    for name, problems in schemas.items():
        if problems:
            print(f"schema, {name}: {problems}")
    found = [*results.values(), *(entry["verdict"] for entry in stock.values())]
    return 1 if any(result.startswith("differs") for result in found) else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, required=True, help="the marrow executable")
    parser.add_argument("--out", type=Path, required=True, help="the new folder of the results")
    parser.add_argument("--timeout", type=float, default=600,
                        help="seconds for Marrow to reach the point")
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (Bad, OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError,
            contracts.Failure, ogmios.ClientError) as error:
        print(f"genesis: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
