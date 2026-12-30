#!/usr/bin/env python3
"""Rebuild chain.json, the chain samples of pkg/staking. Each sample holds the certificates and
withdrawals of real transactions, unchanged, the deposits minus refunds that their values imply,
and the state that this script's own reading of the certificates expects at the end. The script
reads the bytes independently of pkg/staking. Review the diff after a run.

    python3 fixtures/staking/make.py [--vector-testnet DIR] [--prime-testnet DIR]

A DIR is the closed ImmutableDB of that public network: the script then reads the transactions
and their spent outputs again. Without it, the recorded transactions stay and only the expected
state is calculated again.

Vector testnet: all transactions with certificates or withdrawals of the chain. Prime testnet:
two small groups of transactions that register, delegate, retire and deregister, chosen so that
each needs no other transaction, with the Shelley genesis staking of the network.
"""
import argparse
import glob
import hashlib
import json
import multiprocessing
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "chain.json"

# Prime testnet: transaction id prefixes of the two groups.
PRIME_TXS = [
    "c68a895387f135cc", "c7062e3ca1b6018a", "43a6135dbc8e5b05", "eac355d866768341",
    "22d4f690f7cf3a4f", "f12506fa660aecb7", "7d6866161e548049", "0243250095d1ea68",
    "15344264c390c35d", "d79f8f1649ab03b9", "dca8d8aa93bc3989", "b69746bcb4bdee37",
    "2f75eba6862e2953",
]


def head(b, i):
    major, ai = b[i] >> 5, b[i] & 31
    i += 1
    if ai < 24:
        return major, ai, i
    if ai == 31:
        return major, None, i
    n = 1 << (ai - 24)
    return major, int.from_bytes(b[i:i + n], "big"), i + n


def skip(b, i):
    major, value, i = head(b, i)
    if major in (0, 1, 7):
        return i
    if major in (2, 3):
        if value is None:
            while b[i] != 0xFF:
                i = skip(b, i)
            return i + 1
        return i + value
    if major == 6:
        return skip(b, i)
    if value is None:
        while b[i] != 0xFF:
            i = skip(b, i)
        return i + 1
    for _ in range(value * (2 if major == 5 else 1)):
        i = skip(b, i)
    return i


def items(b, i=0):
    """Offsets of the items of the array or map at i (a map yields key, value, ...)."""
    major, value, i = head(b, i)
    if major == 6:
        major, value, i = head(b, i)
    out = []
    if value is None:
        while b[i] != 0xFF:
            out.append(i)
            i = skip(b, i)
        return out
    for _ in range(value * (2 if major == 5 else 1)):
        out.append(i)
        i = skip(b, i)
    return out


def uint(b, i=0):
    major, value, _ = head(b, i)
    assert major == 0
    return value


def data(b, i=0):
    major, value, j = head(b, i)
    assert major == 2
    return b[j:j + value]


def coin_of_output(o):
    major, _, _ = head(o, 0)
    parts = items(o)
    value = {uint(o, parts[x]): parts[x + 1] for x in range(0, len(parts), 2)}[1] if major == 5 else parts[1]
    kind, amount, _ = head(o, value)
    return amount if kind == 0 else uint(o, items(o, value)[0])


def scan_chunk(job):
    path, wanted = job
    b = Path(path).read_bytes()
    found, outputs, i = [], {}, 0
    while i < len(b):
        _, _, j = head(b, i)
        era = uint(b, j)
        block = skip(b, j)
        end = skip(b, block)
        if era >= 2:
            parts = items(b, block)
            body_of_header = items(b, items(b, parts[0])[0])
            slot = uint(b, body_of_header[1])
            invalid = {uint(b, x) for x in items(b, parts[4])} if len(parts) > 4 else set()
            for n, start in enumerate(items(b, parts[1])):
                raw = b[start:skip(b, start)]
                fields = items(raw)
                keys = {uint(raw, fields[x]): raw[fields[x + 1]:skip(raw, fields[x + 1])] for x in range(0, len(fields), 2)}
                txid = hashlib.blake2b(raw, digest_size=32).hexdigest()
                if wanted is None:
                    if n not in invalid and (4 in keys or 5 in keys):
                        found.append(dict(slot=slot, index=n, era=era, txid=txid, keys=keys))
                elif txid in wanted:
                    outputs[txid] = [keys[1][o:skip(keys[1], o)] for o in items(keys[1])]
        i = end
    return found, outputs


def scan(directory, wanted):
    paths = sorted(glob.glob(os.path.join(directory, "*.chunk")))
    with multiprocessing.Pool(2) as pool:
        results = pool.map(scan_chunk, [(p, wanted) for p in paths], chunksize=4)
    found, outputs = [], {}
    for f, o in results:
        found += f
        outputs.update(o)
    return found, outputs


def net_deposits(tx, outputs, funds):
    """Deposits minus refunds, from the conservation of value."""
    k = tx["keys"]
    total = 0
    refs = items(k[0])
    for r in refs:
        f = items(k[0], r)
        txid, index = data(k[0], f[0]).hex(), uint(k[0], f[1])
        total += coin_of_output(outputs[txid][index]) if txid in outputs else funds[txid]
    total -= sum(coin_of_output(k[1][o:skip(k[1], o)]) for o in items(k[1]))
    total -= uint(k[2])
    if 22 in k:
        total -= uint(k[22])
    if 20 in k:
        total -= sum(uint(k[20], items(k[20], p)[0]) for p in items(k[20]))
    if 5 in k:
        entries = items(k[5])
        total += sum(uint(k[5], entries[x + 1]) for x in range(0, len(entries), 2))
    return total


def record(directory, prefixes, funds):
    found, _ = scan(directory, None)
    if prefixes:
        found = [t for t in found if t["txid"][:16] in prefixes]
        assert len(found) == len(prefixes), [p for p in prefixes if p not in {t["txid"][:16] for t in found}]
    found.sort(key=lambda t: (t["slot"], t["index"]))
    wanted = {data(t["keys"][0], items(t["keys"][0], r)[0]).hex() for t in found for r in items(t["keys"][0])}
    _, outputs = scan(directory, wanted)
    return [
        dict(slot=t["slot"], index=t["index"], era=t["era"], txid=t["txid"],
             certificates=t["keys"].get(4, b"").hex(), withdrawals=t["keys"].get(5, b"").hex(),
             deposits=net_deposits(t, outputs, funds))
        for t in found
    ]


def credential(b, i):
    f = items(b, i)
    return ("s" if uint(b, f[0]) else "k") + data(b, f[1]).hex()


def drep(b, i):
    f = items(b, i)
    kind = uint(b, f[0])
    if kind < 2:
        return ("script:" if kind else "key:") + data(b, f[1]).hex()
    return "abstain" if kind == 2 else "no-confidence"


def expected(chain):
    """The state at the end, from this reading of the certificates."""
    accounts, pools, future, retiring, dreps, removed = {}, {}, {}, {}, set(), set()
    for p in chain["genesis_pools"]:
        pools[p["id"]] = dict(vrf=p["vrf"], pledge=p["pledge"], cost=p["cost"], deposit=0, reward=p["reward"])
    for s in chain["genesis_stakes"]:
        accounts["k" + s["key"]] = dict(pool=s["pool"], drep=None, deposit=0)
    byron = chain["byron_epochs"] * chain["byron_epoch_length"]
    epoch = 0

    def params(e):
        return [p for p in chain["params"] if p["from_epoch"] <= e][-1]

    def boundary(e):
        for pool, new in future.items():
            pools[pool].update(new)
        future.clear()
        for pool in [p for p, at in retiring.items() if at == e]:
            del pools[pool], retiring[pool]
            for a in accounts.values():
                if a["pool"] == pool:
                    a["pool"] = None

    for tx in chain["txs"]:
        slot = tx["slot"]
        now = slot // chain["byron_epoch_length"] if slot < byron else chain["byron_epochs"] + (slot - byron) // chain["epoch_length"]
        while epoch < now:
            epoch += 1
            boundary(epoch)
        p = params(epoch)
        c = bytes.fromhex(tx["certificates"])
        for x in items(c) if c else []:
            f = items(c, x)
            tag = uint(c, f[0])
            if tag in (0, 7, 11, 12, 13):
                cred = credential(c, f[1])
                deposit = p["key_deposit"] if tag == 0 else uint(c, f[-1])
                accounts[cred] = dict(pool=None, drep=None, deposit=deposit)
                removed.discard(cred)
            if tag in (1, 8):
                cred = credential(c, f[1])
                del accounts[cred]
                removed.add(cred)
            if tag in (2, 10, 11, 13):
                accounts[credential(c, f[1])]["pool"] = data(c, f[2]).hex()
            if tag in (9, 10, 12, 13):
                accounts[credential(c, f[1])]["drep"] = drep(c, f[2 if tag in (9, 12) else 3])
            if tag == 3:
                pool = data(c, f[1]).hex()
                new = dict(vrf=data(c, f[2]).hex(), pledge=uint(c, f[3]), cost=uint(c, f[4]), reward=data(c, f[6]).hex())
                if pool in pools:
                    future[pool] = new
                    retiring.pop(pool, None)
                else:
                    pools[pool] = dict(new, deposit=p["pool_deposit"])
            if tag == 4:
                retiring[data(c, f[1]).hex()] = uint(c, f[2])
            if tag == 16:
                dreps.add(credential(c, f[1]))
            if tag == 17:
                cred = credential(c, f[1])
                dreps.discard(cred)
                name = ("script:" if cred[0] == "s" else "key:") + cred[1:]
                for a in accounts.values():
                    if a["drep"] == name:
                        a["drep"] = None
    return dict(
        epoch=epoch,
        accounts=[dict(credential=k, **accounts[k]) for k in sorted(accounts)],
        removed=sorted(removed),
        pools=[dict(id=k, retiring=retiring.get(k), **pools[k]) for k in sorted(pools)],
        dreps=sorted(dreps),
        total_deposits=sum(a["deposit"] for a in accounts.values()) + sum(p["deposit"] for p in pools.values()),
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vector-testnet")
    parser.add_argument("--prime-testnet")
    args = parser.parse_args()
    chains = json.loads(OUT.read_text())["chains"]
    for chain in chains:
        directory = getattr(args, chain["name"].replace("-", "_"))
        if directory:
            funds = {f["txid"]: f["coin"] for f in chain["genesis_funds"]}
            prefixes = PRIME_TXS if chain["name"] == "prime-testnet" else None
            chain["txs"] = record(directory, prefixes, funds)
        chain["expected"] = expected(chain)
    OUT.write_text(json.dumps({"chains": chains}, indent=1) + "\n")


if __name__ == "__main__":
    main()
