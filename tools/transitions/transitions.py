#!/usr/bin/env python3
"""Compare Marrow with the stock node at each era switch of a frozen chain.

    transitions.py MARROW --network NAME [--source DIR] [--era ERA]... [--scan]

Reads the closed ImmutableDB at --source (for cardano-* the reference prefix of
tools/reference/reference.py) and finds the first block of each era, Byron included. A
switch is checked with the first chunks up to and including the chunk of that block: one
check covers every switch in the chunk, and an era without a block of its own (simultaneous
upgrades) is listed with the switch that skipped it. reference.py starts the stock node on
these chunks and runs tests/replay.py --epoch. A Byron tip has no stock UTxO query.
The check reads the stock snapshot and also constructs the expected outputs from
the genesis balances and every transaction of the prefix.

One record per check, with the compared point and fields, the result and the error, is kept
under $MARROW_CACHE/transitions. A check with unchanged inputs (chunk files, Marrow and its
libraries, node release, configuration pins and tools) that did not fail is not run again.
Run with MARROW's libraries in LD_LIBRARY_PATH. Exit status 1 if a selected check failed.
"""
import argparse
import base64
import binascii
import datetime
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools/reference"), str(ROOT / "tools/state")]
import epoch  # noqa: E402
import n2c  # noqa: E402
import reference  # noqa: E402
import utxo  # noqa: E402

NAMES = {1: "Byron", **reference.ERA_NAMES}
TOOLS = ("tools/transitions/transitions.py", "tests/replay.py", "tools/reference/reference.py",
         "tools/state/utxo.py", "tools/state/epoch.py", "tools/state/ledgerstate.py",
         "tools/state/n2c.py", "tools/state/byron.py", "fixtures/profiles/pins.py")
# How cardano-cli refuses a query in an era: the comparison then stays partial.
REFUSED = ("This query is not supported in the era", "Specified query era",
           "was applied to a ledger from a different era")
# Lines of a check's log that name why it failed, comparison reports included.
CAUSES = ("reference: failed", "marrow: ", "utxo: ", "epoch: ", "AssertionError",
          "different columns", "differences ", "first difference")
sha256 = functools.cache(reference.sha256)


def scan(immutable):
    """The number of chunks and (era, slot, header hash) of the first block of each era."""
    chunks = 0
    while all((immutable / f"{chunks:05}.{suffix}").is_file() for suffix in reference.SUFFIXES):
        chunks += 1
    if not chunks:
        raise utxo.Bad(f"no chunks in {immutable}")
    starts = reference.era_starts(immutable, chunks)
    offset, header_hash, value = reference.index_entries(immutable, 0)[0]
    with open(immutable / "00000.chunk", "rb") as file:
        file.seek(offset + 1)
        if file.read(1)[0] <= 1:  # [0 or 1, block]: an epoch boundary or a Byron block
            starts.insert(0, (1, reference.block_slot(0, 0, value), header_hash))
    return chunks, starts


def boundaries(starts):
    """{chunks of the check: switch}; a check ends with the chunk of an era's first block."""
    found, previous = {}, 0
    for era, slot, header_hash in starts:
        switch = found.setdefault(slot // reference.CHUNK_SLOTS + 1,
                                  {"eras": [], "skipped": [], "first_blocks": []})
        switch["eras"].append(NAMES[era])
        switch["skipped"] += [NAMES[skipped] for skipped in range(previous + 1, era)]
        switch["first_blocks"].append({"era": NAMES[era], "slot": slot, "hash": header_hash.hex()})
        previous = era
    return found


def redeem_address(key):
    """The Byron redeem address of an AVVM key on a network whose addresses name no magic."""
    # The root hashes [type 2 (redeem), spending data [2, key], attributes {}].
    root = hashlib.blake2b(hashlib.sha3_256(n2c.encode([2, [2, key], {}])).digest(),
                           digest_size=28).digest()
    payload = n2c.encode([root, {}, 2])  # [#6.24(payload), checksum]
    return b"\x82\xd8\x18" + n2c.encode(payload) + n2c.encode(binascii.crc32(payload))


def byron_ledger(immutable, chunks, genesis, addresses_name_magic):
    """The UTxO rows after the Byron blocks of the chunks, from the genesis balances and the
    inputs and outputs of the transactions; and the number of transactions."""
    balances = json.loads(genesis.read_bytes())
    if balances["avvmDistr"] and addresses_name_magic:
        raise utxo.Bad("AVVM addresses with a network magic are not computed here")
    funds = [(utxo.address_bytes(text), int(coin))
             for text, coin in balances["nonAvvmBalances"].items()]
    funds += [(redeem_address(base64.urlsafe_b64decode(key)), int(coin))
              for key, coin in balances["avvmDistr"].items()]
    unspent = {(utxo.blake2b(address), 0): (address.hex(), coin) for address, coin in funds}
    transactions = 0
    for chunk in range(chunks):
        for _, data in reference.chunk_blocks(immutable, chunk):
            era, block = utxo.array(data, 2)
            if utxo.uint(era) == 0:  # an epoch boundary block has no transactions
                continue
            if utxo.uint(era) != 1:
                raise utxo.Bad(f"chunk {chunk} holds a block after Byron")
            body = utxo.array(block, 3)[1]
            for witnessed in utxo.items(utxo.array(body, 4)[0], 4):
                transaction = utxo.array(witnessed, 2)[0]
                inputs, outputs, _ = utxo.array(transaction, 3)
                for item in utxo.items(inputs, 4):
                    wrapped = utxo.array(item, 2)[1]
                    txid, index = utxo.array(utxo.bytestring(utxo.untag(wrapped, 24)), 2)
                    spent = utxo.bytestring(txid, 32).hex(), utxo.uint(index, 0xFFFF)
                    if unspent.pop(spent, None) is None:
                        raise utxo.Bad(f"chunk {chunk} spends {spent[0]}#{spent[1]}, not unspent")
                txid = utxo.blake2b(transaction)
                for index, output in enumerate(utxo.items(outputs, 4)):
                    address, coin = utxo.array(output, 2)
                    unspent[txid, index] = (address.hex(), utxo.uint(coin))
                transactions += 1
    rows = [(*key, address, coin, "-", "-", "-") for key, (address, coin) in sorted(unspent.items())]
    return rows, transactions


def byron(profile, results):
    """Cross-check the Byron output comparison with an independent reading of the blocks."""
    immutable = Path(os.environ["REFERENCE_IMMUTABLE"])
    config = Path(os.environ["REFERENCE_CONFIG"])
    folder = config.parents[len(Path(profile["config"]["path"]).parts) - 1]
    expected, transactions = byron_ledger(immutable, len(list(immutable.glob("*.chunk"))),
                                          folder / profile["genesis"]["byron"]["path"],
                                          profile["requires_network_magic"])
    with (results / "marrow.tsv").open("rb") as stream:
        headers, rows = utxo.read_canonical(stream)
        marrow = json.loads(headers["replay"])
        counts, _, first = utxo.compare(expected, rows)
    equal = first is None and marrow["transactions"] == transactions
    record = {"marrow": marrow, "transactions": transactions, "outputs": len(expected),
              "lovelace": sum(row[3] for row in expected), "counts": counts,
              "first_difference": first, "equal": equal}
    (results / "byron.json").write_text(json.dumps(record, indent=1) + "\n")
    print(f"byron: {len(expected)} genesis and transaction outputs, {transactions} "
          f"transactions; Marrow {marrow['utxo']} outputs, {marrow['transactions']} "
          f"transactions: {'equal' if equal else 'DIFFERENT'} {counts}")
    return 0 if equal else 1


def inside(binary, profile, results, timeout):
    """The COMMAND of reference.py: tests/replay.py, and the Byron outputs at a Byron tip."""
    ready = Path(os.environ["REFERENCE_READY"])
    shutil.copyfile(ready, results.parent / "point.json")
    status = subprocess.run([sys.executable, "tests/replay.py", binary, "--epoch", "--results",
                             results, "--timeout", str(timeout)], cwd=ROOT).returncode
    if status or json.loads(ready.read_bytes())["tip"]["era"] != "Byron":
        return status
    return byron(profile, results)


def compared(results):
    """What a check compared, from the files that it kept."""
    found = {}
    marrow = results / "marrow.tsv"
    if marrow.is_file():
        with marrow.open("rb") as stream:
            headers, rows = utxo.read_canonical(stream)
            found["marrow"] = json.loads(headers["replay"])
            del headers
            stock = results / "stock.tsv"
            if stock.is_file():
                totals = utxo.Summary()
                with stock.open("rb") as control:
                    _, expected = utxo.read_canonical(control)
                    equal = utxo.compare(totals.observe(expected), rows)[2] is None
                found["utxo"] = {"outputs": totals.count, "lovelace": totals.coin,
                                 "digest": totals.digest.hexdigest(), "equal": equal}
    report, stock = results / "marrow-epoch.json", results / "stock-epoch.json"
    if report.is_file() and stock.is_file():
        ours, omitted = epoch.load(report), []  # strict: only detail rows may be left out
        differences = list(epoch.differences(epoch.load(stock), ours, "", False, omitted))
        found["epoch"] = {"epoch": ours.get("epoch"),
                          "compared": [name for name in epoch.SECTIONS
                                       if name in ours and name != "format"],
                          "not_compared": omitted[:40], "differences": len(differences),
                          "first_difference": differences[0][0] if differences else None}
    if (results / "byron.json").is_file():
        found["byron"] = json.loads((results / "byron.json").read_bytes())
    return found


def verdict(status, era, found, log):
    """pass, partial (all compared parts equal, a part cannot be compared) or fail, and what
    is missing."""
    if era == "Byron":
        if status == 0 and found.get("byron", {}).get("equal") and found.get("utxo", {}).get("equal"):
            return "pass", []
        return "fail", []
    equal = found.get("utxo", {}).get("equal")
    state = found.get("epoch", {})
    if status == 0 and equal and state.get("differences") == 0:
        if omitted := state["not_compared"]:
            return "partial", [f"stock epoch fields that Marrow does not report: {omitted}"]
        return "pass", []
    # epoch.py ends its failure with "epoch: ..."; the message of cardano-cli may span lines.
    last = log[log.rfind("\nepoch: ") + 1:].split("\nTraceback")[0] if "\nepoch: " in log else ""
    if equal and any(text in last for text in REFUSED):
        return "partial", [f"epoch state: {' '.join(last.split())[:400]}"]
    return "fail", []


def check(command, work, era_of_first):
    """Run one check in work and keep its record."""
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, mode=0o700)
    results, log = work / "results", work / "log.txt"
    started = time.monotonic()
    with open(log, "wb") as out:
        status = subprocess.run([*command, "--inside", results], cwd=ROOT, stdout=out,
                                stderr=subprocess.STDOUT).returncode
    seconds = round(time.monotonic() - started, 1)
    text = log.read_text(errors="replace")
    point = json.loads((work / "point.json").read_bytes()) if (work / "point.json").is_file() else {}
    era = point.get("tip", {}).get("era", era_of_first)
    found, error = {}, None
    try:
        found = compared(results)
    except (utxo.Bad, OSError, ValueError, KeyError) as problem:
        error = f"unreadable results: {type(problem).__name__}: {problem}"
    result, missing = verdict(status, era, found, text) if error is None else ("fail", [])
    unavailable = re.findall(r"^check (.+): unavailable in this era$", text, re.M)
    record = {"status": result, "missing": missing, "unavailable_checks": unavailable,
              "exit": status, "point": point.get("tip"), "node": point.get("node"),
              "node_ledger": point.get("ledger"), "compared": found, "seconds": seconds,
              "date": datetime.datetime.now(datetime.UTC).isoformat(),
              "host": socket.gethostname(), "log": str(log)}
    if result == "fail":
        lines = text.splitlines()  # a cause may precede the node log that ends the file
        causes = [line for line in lines[:-15] if line.startswith(CAUSES)]
        record["error"] = error or "\n".join(causes + lines[-15:])
    elif result == "pass":
        for name in ("marrow.tsv", "stock.tsv"):  # the digest is in the record
            (results / name).unlink()
    return record


def report(title, record, command):
    if record is None:
        print(f"{title}: not run\n  next: {command}", flush=True)
        return
    point, found = record["point"], record["compared"]
    at = (f"at slot {point['slot']} block {point['block']} {point['hash']} ({point['era']}), "
          f"{record['node']}" if point else "before the reference was ready")
    print(f"{title}: {record['status']} {at}, {record['seconds']} s, {record['date']}")
    if utxo_fields := found.get("utxo"):
        print(f"  utxo {utxo_fields['outputs']} outputs, {utxo_fields['lovelace']} lovelace, "
              f"digest {utxo_fields['digest'][:16]}, equal {utxo_fields['equal']}")
    if state := found.get("epoch"):
        omitted = state["not_compared"]
        print(f"  epoch {state['epoch']}: {state['differences']} differences in "
              f"{', '.join(state['compared'])}; not compared ({len(omitted)}): "
              f"{', '.join(omitted[:8]) or '-'}")
    if outputs := found.get("byron"):
        print(f"  byron {outputs['outputs']} outputs, {outputs['transactions']} transactions, "
              f"equal {outputs['equal']}")
    for line in record["missing"]:
        print(f"  missing: {line}")
    for name in record.get("unavailable_checks", ()):
        print(f"  unavailable in this era: the oracle's {name} cross-check")
    if record["status"] == "fail":
        print(f"  error (exit {record['exit']}, log {record['log']}):")
        print("\n".join(f"    {line}" for line in record["error"].splitlines()))
        print(f"  next: {command}")
    sys.stdout.flush()


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", type=Path, help="the marrow executable")
    parser.add_argument("--network", required=True, choices=sorted(reference.NODE_RELEASES))
    parser.add_argument("--source", type=Path,
                        help="closed ImmutableDB or database directory (needed but for cardano-*)")
    parser.add_argument("--era", action="append", default=[], type=str.lower,
                        choices=[name.lower() for name in NAMES.values()],
                        help="only the checks that switch into this era (repeatable)")
    parser.add_argument("--scan", action="store_true", help="list the checks and records, run none")
    parser.add_argument("--timeout", type=int, default=3600,  # a Conway replay takes 20 min
                        help="seconds for the node start and for the state dump")
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    cache = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(entry for entry in manifest["profiles"] if entry["name"] == args.network)
    binary = args.binary.resolve()
    if args.inside:
        return inside(binary, profile, args.inside, args.timeout)
    cardano = args.network in reference.CARDANO_NETWORKS
    if args.source:
        source = args.source.resolve()
        immutable = source / "immutable" if (source / "immutable").is_dir() else source
    elif cardano:
        source, immutable = None, cache / "reference/immutable" / args.network / "immutable"
    else:
        parser.error(f"--source is required for {args.network}")

    chunks, starts = scan(immutable)
    libraries = [path for folder in os.environ.get("LD_LIBRARY_PATH", "").split(":") if folder
                 for path in sorted(Path(folder).glob("libmarrow*.so"))]
    fixed = {"marrow": {path.name: sha256(path) for path in (binary, *libraries)},
             "node": reference.release(manifest, reference.NODE_RELEASES[args.network])["sha256"],
             "config": {pin["path"]: pin["sha256"] for pin in reference.config_pins(profile)},
             "tools": {name: sha256(ROOT / name) for name in TOOLS}}
    os.environ.setdefault("BLOOD_THREADS", "8")
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    selected = [(prefix, switch) for prefix, switch in boundaries(starts).items()
                if not args.era
                or set(args.era) & {name.lower() for name in switch["eras"] + switch["skipped"]}]
    if not selected:
        print(f"{args.network}: no switch into {', '.join(args.era)} in {chunks} chunks")
        return 1
    failed = False
    for prefix, switch in selected:
        skipped = f" (no blocks of {', '.join(switch['skipped'])})" if switch["skipped"] else ""
        title = (f"{args.network} {' + '.join(switch['eras'])}{skipped}, chunk {prefix - 1}, "
                 f"--chunks {prefix}")
        if prefix == chunks and not cardano:
            print(f"{title}: not run, the chunk is the last one of the source and may be open")
            failed = True
            continue
        files = hashlib.sha256("".join(sha256(immutable / f"{chunk:05}.{suffix}")
                                       for chunk in range(prefix)
                                       for suffix in reference.SUFFIXES).encode()).hexdigest()
        inputs = {"network": args.network, "chunks": prefix, "files": files, **fixed}
        key = hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()[:16]
        work = cache / "transitions" / args.network / f"{prefix:05}-{key}"
        record = None
        if (work / "record.json").is_file():
            record = json.loads((work / "record.json").read_bytes())
        command = ["python3", "tools/transitions/transitions.py", str(binary), "--network",
                   args.network, *(["--source", str(source)] if source else []),
                   "--era", switch["eras"][-1].lower(),
                   *(["--timeout", str(args.timeout)]
                     if args.timeout != parser.get_default("timeout") else [])]
        if not args.scan and (record is None or record["status"] == "fail"):
            stock = [sys.executable, ROOT / "tools/reference/reference.py", "--network",
                     args.network, "--chunks", str(prefix), "--timeout", str(args.timeout),
                     *(["--source", source] if source else []), "--", sys.executable,
                     Path(__file__).resolve(), binary, "--network", args.network, "--timeout",
                     str(args.timeout)]
            record = {**switch, "inputs": inputs, **check(stock, work, switch["eras"][-1])}
            (work / "record.json").write_text(json.dumps(record, indent=1) + "\n")
        elif record is not None:
            title += " [recorded]"
        report(title, record, " ".join(command))
        failed |= record is not None and record["status"] == "fail"
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (utxo.Bad, reference.Failure, OSError, ValueError, KeyError,
            subprocess.SubprocessError) as problem:
        print(f"transitions: {type(problem).__name__}: {problem}", file=sys.stderr)
        sys.exit(2)
