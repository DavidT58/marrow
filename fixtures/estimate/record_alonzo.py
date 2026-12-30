#!/usr/bin/env python3
"""Record what the stock Alonzo ledger measures for Plutus V1 scripts of Cardano mainnet.

    python3 fixtures/estimate/record_alonzo.py [--immutable DIR] [CASE...]
    python3 fixtures/estimate/record_alonzo.py [--immutable DIR] --all --out DIR

Run from the repository root on a build host. DIR is a closed Cardano mainnet ImmutableDB with
chunks 0 to 1848 (only read), by default the pinned prefix of tools/reference. --all records
every transaction with a redeemer in chunk 1848, the first Alonzo chunk, to the --out folder.

The ledger state at slot 39916975, the first Alonzo block, comes from the cache of
tools/reference (`reference.py --network cardano-mainnet --chunks 1849` makes it). It is used
only if db-analyser of the profile's node computed it from the same configuration, genesis files
and chunks, and its files are unchanged. Nothing is written to that cache.

For each block with a case, the profile's node 11.2.4 opens that state in a private network
namespace, replays the original blocks up to the parent of the block and serves them. There
cardano-cli 11.7 of the same release answers `transaction calculate-plutus-script-cost online`:
it reads the protocol parameters, the outputs of the inputs and the era history from the node
and runs the Alonzo `evalTxExUnitsWithLogs` of cardano-ledger. The node must be in the era of
the transaction, so nothing is translated. The `offline` mode of that release refuses Alonzo
(DeprecatedEra), and Ogmios 6 does not evaluate Alonzo transactions.

The script writes CASE.json in the form of record.py, without its Ogmios answer and offline
variants. `stock.cli.answer` is what the CLI printed. The CLI names no redeemer: it lists them
by descending pointer and names their scripts. `stock.cli.pointers` holds the pointer of each
entry, checked against the script hashes that the transaction and its outputs give. Each output
is the original bytes of the transaction that made it, found by its address, checked by the
transaction id and against the node's `query utxo`. A record that exists is never changed.
"""
import argparse
import bisect
import ctypes
import datetime
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent

_spec = importlib.util.spec_from_file_location("record", HERE / "record.py")
record = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(record)
chain, reference, blake2b = record.chain, record.reference, record.blake2b

NETWORK = "cardano-mainnet"
CHUNKS = 1849  # the control prefix of tools/reference
ALONZO_CHUNK = 1848
ALONZO = 5  # the block kind
STATE_SLOT = 39916975  # the first Alonzo block
# The names of the redeemer tags 0 and 1 of the ledger; the prefix has no other.
PURPOSES = ("spend", "mint")

# name: (chunk, slot, index)
CASES = {
    "cardano-mainnet-alonzo-v1-spend": (1848, 39917226, 3),
    "cardano-mainnet-alonzo-v1-mint": (1848, 39917226, 24),
    "cardano-mainnet-alonzo-v1-spend-mint": (1848, 39917515, 19),  # spend of input 1
    "cardano-mainnet-alonzo-v1-mint-spend-first": (1848, 39921784, 63),  # spend of input 0
    "cardano-mainnet-alonzo-v1-spend-fourth-input": (1848, 39920450, 10),
    "cardano-mainnet-alonzo-v1-mint-large": (1848, 39920668, 17),  # an 8 KiB script
}


def verified_state(root, tools, profile, immutable):
    """The cached db-analyser state at STATE_SLOT that this node computed from these files."""
    pins = {pin["path"]: pin["sha256"] for pin in reference.config_pins(profile)}
    for made in sorted((root / "reference/states" / NETWORK).glob(f"{STATE_SLOT:012}-*/validated.json")):
        entry = json.loads(made.read_bytes())
        inputs, state = entry["inputs"], made.parent / f"{STATE_SLOT}_db-analyser"
        if (inputs["node"] != tools["release"] or inputs["config"] != pins
                or reference.file_digests(state) != entry["state"]):
            continue
        files = list(inputs["chunks"])
        with ThreadPoolExecutor(2) as pool:
            digests = pool.map(lambda file: reference.sha256(immutable / file), files)
            changed = [file for file, digest in zip(files, digests) if digest != inputs["chunks"][file]]
        if changed:
            raise SystemExit(f"{immutable} differs from the chunks of {made.parent}: {changed[:3]}")
        return state
    raise SystemExit(f"no validated state of slot {STATE_SLOT}: run reference.py --network "
                     f"{NETWORK} --chunks {CHUNKS}")


def parent(immutable, position):
    """(slot, header hash) of the block before block `position` of chunk ALONZO_CHUNK."""
    _, header_hash, slot = record.entries(immutable, ALONZO_CHUNK)[position - 1]
    return slot, header_hash


class Node(reference.CardanoNode):
    """The profile's node on the original blocks before block `position` of chunk ALONZO_CHUNK,
    from the state that db-analyser validated."""

    def __init__(self, *args, state, position):
        super().__init__(*args)
        self.state, self.position = state, position
        self.validate = False  # the state is validated: the node replays the blocks after it
        self.snapshot = self.run / "no-cached-snapshot"

    def prepare(self, immutable):
        database = self.run / "db"
        _, tip = record.prefix(immutable, ALONZO_CHUNK, self.position, self.immutable)
        if tip != self.tip:
            raise SystemExit("the prefix does not end at the parent block")
        (database / "protocolMagicId").write_text(str(self.magic))
        self.copy_config()
        self.config.write_text(reference.lab_config(self.config.read_text()))
        shutil.copytree(self.state, database / "ledger" / self.state.name)
        (database / "clean").touch()
        return database

    def save_snapshot(self):
        pass  # the shared snapshot cache takes only states of whole prefixes


def answer(node, args, out):
    done = record.run_cli(node.cli, [*args, "--out-file", str(out)], out)
    if done["exit"]:
        raise SystemExit(f"{' '.join(args[:3])}: {done['error']}")
    return done["answer"]


def number(raw):
    """An unsigned integer or bignum."""
    major, value, _ = chain.head(raw, 0)
    return int.from_bytes(chain.string(raw), "big") if major == 6 and value == 2 else chain.uint(raw)


def era_summaries(envelope):
    """The era history of the CLI, a CBOR list of [start, end, parameters], as Ogmios writes it."""
    def bound(raw):
        if raw == b"\xf6":
            return None
        time, slot, epoch = chain.items(raw)[:3]
        seconds, picoseconds = divmod(number(time), 10**12)
        assert not picoseconds, "a bound between two seconds"
        return {"time": {"seconds": seconds}, "slot": chain.uint(slot), "epoch": chain.uint(epoch)}

    found = []
    for summary in chain.items(bytes.fromhex(envelope["cborHex"])):
        start, end, parameters = chain.items(summary)
        epoch_length, slot_length, safe_zone = chain.items(parameters)[:3]
        kind, *zone = chain.items(safe_zone)
        found.append({"start": bound(start), "end": bound(end), "parameters": {
            "epochLength": chain.uint(epoch_length),
            "slotLength": {"milliseconds": chain.uint(slot_length)},
            "safeZone": chain.uint(zone[0]) if chain.uint(kind) == 0 else None}})
    return found


def occurrences(data, part):
    at = data.find(part)
    while at >= 0:
        yield at
        at = data.find(part, at + 1)


def made_outputs(immutable, wanted, last_chunk):
    """{(txid, index): (kind, output)} of `wanted`, {(txid, index): address bytes}, from the
    transactions that made them: of the blocks that hold the address, the one with the id."""
    found = {}
    for chunk in range(last_chunk, -1, -1):
        missing = {key: address for key, address in wanted.items() if key not in found}
        if not missing:
            return found
        data = (immutable / f"{chunk:05}.chunk").read_bytes()
        hits = [at for address in set(missing.values()) for at in occurrences(data, address)]
        if not hits:
            continue
        offsets = [offset for offset, _, _ in record.entries(immutable, chunk)]
        for position in sorted({bisect.bisect_right(offsets, at) - 1 for at in hits}):
            end = offsets[position + 1] if position + 1 < len(offsets) else len(data)
            block = data[offsets[position]:end]
            if block[1] < 2:  # Byron
                continue
            _, kind, at = chain.head(block, 1)
            for body, _, valid in chain.transactions(kind, block[at:]):
                txid = blake2b(body)
                for index, output in chain.made(body, valid).items():
                    if (txid, index) in missing:
                        found[(txid, index)] = (kind, output)
    raise SystemExit(f"no transaction made {[f'{t.hex()}#{i}' for t, i in wanted.keys() - found]}")


def agrees(output, utxo):
    """Whether the chain output is what the node's `query utxo` shows."""
    address, value, *datum = chain.items(output)
    coin, assets = (value, {}) if value[0] >> 5 == 0 else chain.items(value)
    if assets:
        pairs = chain.items(assets)
        assets = {chain.string(policy).hex(): {
            chain.string(name).hex(): chain.uint(amount)
            for name, amount in zip(*[iter(chain.items(names))] * 2)}
            for policy, names in zip(pairs[::2], pairs[1::2])}
    shown = dict(utxo["value"])
    return (shown.pop("lovelace") == chain.uint(coin) and shown == assets
            and utxo["datumhash"] == (chain.string(datum[0]).hex() if datum else None))


def pointers(body, witnesses, outputs):
    """(tag, index, script hash) of each redeemer in pointer order, from the transaction and
    the outputs {(txid, index): (kind, output)} that it spends."""
    fields = chain.fields(body)
    spent = sorted(set(chain.inputs(fields[0])))
    minted = sorted(chain.string(k) for k in chain.items(fields[9])[::2]) if 9 in fields else []
    witness_fields = chain.fields(witnesses)
    scripts = {blake2b(b"\x01" + chain.string(s), 28) for s in chain.items(witness_fields[3])}
    found = []
    for tag, index, _, _ in sorted(record.redeemers_of(witness_fields[5])[0], key=lambda e: e[:2]):
        if tag == 0:
            address = chain.address(outputs[spent[index]][1])
            assert address[0] & 0x10, "the payment credential is a script"
            script = address[1:29]
        elif tag == 1:
            script = minted[index]
        else:
            raise SystemExit(f"redeemer tag {tag}")
        if script not in scripts:
            raise SystemExit(f"no witness script for redeemer {tag}:{index}")
        found.append((tag, index, script))
    return found


def measure(node, immutable, case, work):
    """The record of one case at the tip of `node`, and what the CLI answers there."""
    socket = ["--mainnet", "--socket-path", str(node.socket)]
    body, witnesses = case["body"], case["witnesses"]
    spent = sorted(set(chain.inputs(chain.fields(body)[0])))
    refs = [f"{txid.hex()}#{index}" for txid, index in spent]
    utxo = answer(node, ["query", "utxo", *socket, "--output-json",
                         *[part for ref in refs for part in ("--tx-in", ref)]], work / "utxo.json")
    if sorted(utxo) != sorted(refs):
        raise SystemExit(f"the node has no output for {sorted(set(refs) - set(utxo))}")
    wanted = {}
    for key, ref in zip(spent, refs):
        info = answer(node, ["address", "info", "--address", utxo[ref]["address"]], work / "address.json")
        wanted[key] = bytes.fromhex(info["base16"])
    outputs = made_outputs(immutable, wanted, case["place"][0])
    for key, ref in zip(spent, refs):
        if not agrees(outputs[key][1], utxo[ref]):
            raise SystemExit(f"the node shows another output {ref}")

    path = work / "tx.json"
    path.write_text(json.dumps({"type": "Witnessed Tx AlonzoEra", "description": "",
                                "cborHex": case["tx"]}))
    costs = answer(node, ["conway", "transaction", "calculate-plutus-script-cost", "online",
                          *socket, "--tx-file", str(path)], work / "cost.json")
    ordered = pointers(body, witnesses, outputs)[::-1]
    if [entry["scriptHash"] for entry in costs] != [script.hex() for _, _, script in ordered]:
        raise SystemExit(f"the CLI lists other scripts than the pointers {costs}")
    utxo_record = [{"id": txid.hex(), "index": index, "era": outputs[(txid, index)][0],
                    "output": outputs[(txid, index)][1].hex()} for txid, index in spent]
    return utxo_record, {"exit": 0, "pointers": [{"purpose": PURPOSES[tag], "index": index}
                                                 for tag, index, _ in ordered], "answer": costs}


def serve(spec_path):
    """Inside the private network namespace: one node per block, one record per case."""
    spec = json.loads(Path(spec_path).read_text())
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    ctypes.CDLL(None).prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
    root, profile, tools, files, immutable = inputs(spec["immutable"])
    state = verified_state(root, tools, profile, immutable)
    byron = json.loads(dict(files)[profile["genesis"]["byron"]["path"]].read_bytes())
    system_start = datetime.datetime.fromtimestamp(
        byron["startTime"], datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    versions = {}
    for name, binary in (("node_version", tools["node"]), ("cli_version", tools["cli"])):
        versions[name] = subprocess.run([binary, "--version"], capture_output=True, text=True,
                                        check=True).stdout.splitlines()[0]

    blocks = {}
    for name, place in spec["cases"].items():
        position, kind, body, witnesses, auxiliary, valid = record.transaction(immutable, place)
        # The state holds the first block of the chunk: the node can only serve a later one.
        if place[0] != ALONZO_CHUNK or not position or kind != ALONZO:
            raise SystemExit(f"{name} is not after the first Alonzo block of chunk {ALONZO_CHUNK}")
        tx = b"\x84" + body + witnesses + (b"\xf5" if valid else b"\xf4") + (auxiliary or b"\xf6")
        blocks.setdefault(position, []).append((name, {
            "place": place, "body": body, "witnesses": witnesses, "tx": tx.hex()}))

    run = Path(tempfile.mkdtemp(prefix="run.", dir=root / "reference"))
    try:
        for position, cases in sorted(blocks.items()):
            work = run / str(position)
            work.mkdir()
            tip = parent(immutable, position)
            node = Node(root, work, tools, 3001, profile, files, CHUNKS, tip,
                        state=state, position=position)
            found = {}
            try:
                local, _, _ = node.start(immutable, 900)
                socket = ["--mainnet", "--socket-path", str(node.socket)]
                parameters = answer(node, ["query", "protocol-parameters", *socket], work / "pp.json")
                history = answer(node, ["query", "era-history", *socket], work / "era.json")
                for name, case in cases:
                    found[name] = measure(node, immutable, case, work)
            except (reference.Failure, SystemExit):
                reference.log_tails(work, ["node.log"])
                raise
            finally:
                node.stop()
            conditions = {
                "protocol_version": [parameters["protocolVersion"]["major"],
                                     parameters["protocolVersion"]["minor"]],
                "cost_models": parameters["costModels"],
                "max_tx_units": [parameters["maxTxExecutionUnits"]["memory"],
                                 parameters["maxTxExecutionUnits"]["steps"]],
                "system_start": system_start, "eras": era_summaries(history),
            }
            for name, case in cases:
                utxo, cli = found[name]
                write(Path(spec["out"]) / f"{name}.json", {
                    "network": NETWORK, "chunk": case["place"][0], "slot": case["place"][1],
                    "index": case["place"][2], "derived": False, "changes": [], "era": ALONZO,
                    "txid": blake2b(case["body"]).hex(),
                    "tip": {"slot": tip[0], "hash": tip[1].hex(), "era": local["era"]},
                    "tx": case["tx"], "utxo": utxo, "conditions": conditions,
                    "stock": {**versions, "cli": cli},
                })
    finally:
        shutil.rmtree(run)


def write(path, out):
    text = json.dumps(out, separators=(",", ":")) + "\n"
    if path.exists() and path.read_text() != text:
        raise SystemExit(f"{path.name}: the new record differs from the existing one")
    path.write_text(text)
    print(f"recorded {path.stem}: {[e['executionUnits'] for e in out['stock']['cli']['answer']]}", flush=True)


def inputs(immutable):
    """The verified tools and profile files, and the ImmutableDB after its network check."""
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(p for p in manifest["profiles"] if p["name"] == NETWORK)
    source = Path(immutable) if immutable else root / "reference/immutable" / NETWORK
    tools, files, _ = reference.inputs(root, manifest, "cardano-node", profile, source, CHUNKS)
    return root, profile, tools, files, reference.check_source(source, CHUNKS, profile, files)


def every_case(immutable):
    """Every transaction of the first Alonzo chunk with a redeemer."""
    found = {}
    for slot, kind, block in chain.blocks(immutable, ALONZO_CHUNK):
        for index, (_, witnesses, _) in enumerate(chain.transactions(kind, block)):
            if 5 in chain.fields(witnesses):
                found[f"{NETWORK}-alonzo-{slot}-{index}"] = (ALONZO_CHUNK, slot, index)
    return found


def main():
    if sys.argv[1:2] == ["serve"]:
        serve(sys.argv[2])
        return
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--immutable", type=Path)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--out", type=Path, default=HERE)
    parser.add_argument("cases", nargs="*")
    args = parser.parse_args()
    if args.all and (args.cases or args.out == HERE):
        parser.error("--all takes --out and no CASE")
    immutable = inputs(args.immutable)[4]  # verify the pinned inputs before the network is gone
    cases = every_case(immutable) if args.all else {name: CASES[name] for name in args.cases or CASES}
    args.out.mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    with tempfile.TemporaryDirectory(prefix="alonzo.") as temporary:
        spec = Path(temporary) / "spec.json"
        spec.write_text(json.dumps({"immutable": str(immutable), "out": str(args.out.resolve()),
                                    "cases": cases}))
        done = subprocess.run([*reference.UNSHARE, "--", sys.executable, str(Path(__file__).resolve()),
                               "serve", str(spec)])
    if done.returncode:
        raise SystemExit(f"the reference run failed with {done.returncode}")


if __name__ == "__main__":
    main()
