#!/usr/bin/env python3
"""Expected Blockfrost answers of the pool history routes at one Vector chain point, from the
archived blocks, the stock node's ledger states and the pinned genesis files, never from Marrow or
Dingo.

    pool_history.py --state STATE [--earlier STATE]... --immutable DIR [--chunks N]
                    [--pools N] --out DIR

STATE is a `values.py record` folder at the point, DIR the ImmutableDB whose first N chunks end
there. Each --earlier is a recording of the same chain at an older tip: it adds the stake and the
rewards of its epochs. To record one at the end of a shorter prefix of DB:

    python3 tools/reference/reference.py --network vector-mainnet --source DB --chunks N \\
        --timeout 900 -- python3 tools/apilab/values.py record --out STATE_N

The new folder --out gets blockfrost-pool-history.draft.json and .manifest.json (for
`paired.py --probe --manifest` and `reopen.py --manifest`) and sources.json.

The requests are for up to --pools pools (retired, retiring, newest, oldest, most and fewest
blocks): /pools/{id}/blocks, /epochs/{number}/blocks/{id} at the first and last block of an epoch,
and /pools/{id}/history, in both orders with full, last and past-end pages, and the 404s of an
unknown pool, a genesis delegate and a later epoch.

Values follow backend-ryo 97ed267 over db-sync. The blocks of a pool are those whose header has
the cold key of its ID. Its history has an epoch before the current one if the set snapshot of
that epoch holds its stake: a block proves it, and no epoch before its registration + 2 or after
its retirement + 1 (certificates of the blocks) can. A page that this does not decide is left out.
Stake and delegators come from the snapshots of the states, rewards and fees from the reward
update of the next epoch; an entry field without them is not compared (`ignore`). The build fails
when the blocks, the genesis files and the states contradict each other.
"""
import argparse
import binascii
import bisect
import collections
from fractions import Fraction
import itertools
import json
import math
from pathlib import Path
import sys

sys.dont_write_bytecode = True  # leave the shared worktree unchanged
import values  # noqa: E402  first: it puts tools/state and tools/reference on the path
import epoch  # noqa: E402
import reference  # noqa: E402
import utxo  # noqa: E402
import workload  # noqa: E402
from utxo import Bad  # noqa: E402

PAGE = values.PAGE
HISTORY_FIELDS = ("active_stake", "active_size", "delegators_count", "rewards", "fees")


def require(condition, message):
    if not condition:
        raise Bad(message)


def header(data):
    """(block number, slot, previous hash, cold key, VRF key) of a Shelley or later header."""
    cursor = utxo.Cbor(data)
    cursor.head()  # [body, signature]
    require(cursor.head()[1] in (10, 15), "a header body of an unknown shape")  # Praos, TPraos
    number, slot = cursor.head()[1], cursor.head()[1]
    major, size = cursor.head()  # the previous hash, or null
    previous = bytes(cursor.take(size)).hex() if major == 2 else None
    cold = bytes(cursor.take(cursor.head()[1]))
    return number, slot, previous, cold, bytes(cursor.take(cursor.head()[1]))


def blocks(immutable, chunk):
    """(era, header hash, block, header start, header end) of each block of a chunk, checked
    against the checksums of its secondary index."""
    table = (immutable / f"{chunk:05}.secondary").read_bytes()
    data = memoryview((immutable / f"{chunk:05}.chunk").read_bytes())
    require(len(table) % utxo.SECONDARY.size == 0, f"chunk {chunk}: a partial secondary index")
    entries = list(utxo.SECONDARY.iter_unpack(table))
    ends = [entry[0] for entry in entries[1:]] + [len(data)]
    for (start, at, size, crc, digest, _), end in zip(entries, ends):
        raw = data[start:end]
        require(binascii.crc32(raw) == crc, f"chunk {chunk}: block {digest.hex()} is damaged")
        yield raw[1], digest.hex(), raw, at, at + size


def certificates(rest):
    """(pool, retiring epoch or None, VRF key hash or None) of each pool certificate of the valid
    transactions, from what follows a header: bodies, witnesses, auxiliary data, failed ones."""
    cursor = utxo.Cbor(rest)
    bodies = [utxo.fields(body) for body in utxo.items(cursor.raw(), 4)]
    if not any(4 in body for body in bodies):
        return
    cursor.raw()  # witnesses
    cursor.raw()  # auxiliary data
    failed = set()
    if cursor.at < len(rest):
        failed = {utxo.uint(index) for index in utxo.items(cursor.raw(), 4)}
    for index, body in enumerate(bodies):
        if index in failed or 4 not in body:
            continue
        for item in values.members(body[4]):
            parts = utxo.items(item, 4)
            kind = utxo.uint(parts[0])
            if kind == 3:
                yield utxo.bytestring(parts[1], 28).hex(), None, utxo.bytestring(parts[2], 32).hex()
            elif kind == 4:
                yield utxo.bytestring(parts[1], 28).hex(), utxo.uint(parts[2]), None


class Walk:
    """One pass over the headers: the blocks of each issuer by epoch and by chunk, and the pool
    certificates. It keeps no block."""

    def __init__(self, immutable, chunks, chain, genesis_pools, points):
        """`points`: {slot: (hash, block number)} that the chain must hold."""
        self.immutable, self.ids = immutable, {}
        self.made = collections.defaultdict(collections.Counter)  # issuer: {epoch: blocks}
        self.chunks = []  # {issuer: blocks} of each chunk
        self.keys = collections.defaultdict(set)  # issuer: VRF keys
        self.events = collections.defaultdict(list)  # pool: (epoch, retiring, VRF key hash)
        for pool, params in genesis_pools.items():  # it can lead from the first epoch
            self.events[pool].append((-2, None, params["vrf"]))
        previous, missing = None, dict(points)
        for chunk in range(chunks):
            counts = collections.Counter()
            for era, header_hash, raw, start, end in blocks(immutable, chunk):
                if era >= 2:
                    number, slot, before, cold, vrf = header(raw[start:end])
                    require(utxo.blake2b(raw[start:end]) == header_hash
                            and previous in (None, before),
                            f"chunk {chunk}: block {header_hash} does not continue the chain")
                    issuer, now = self.issuer(cold), chain.epoch(slot)
                    self.made[issuer][now] += 1
                    counts[issuer] += 1
                    self.keys[issuer].add(vrf)
                    if raw[end] != 0x80:  # the block has transactions
                        for pool, retiring, key in certificates(raw[end:]):
                            self.events[pool].append((now, retiring, key))
                    if missing.get(slot) == (header_hash, number):
                        del missing[slot]
                    self.tip = slot, header_hash, number
                previous = header_hash
            self.chunks.append(counts)
        require(not missing, f"the chain does not hold the states at slots {sorted(missing)}")

    def issuer(self, cold):
        found = self.ids.get(cold)
        if found is None:
            found = self.ids[cold] = values.key_hash(cold)
        return found

    def hashes(self, wanted):
        """{pool: {position: block hash}} of the wanted positions in the chain order of each
        pool's blocks. Only the chunks that hold one are read again."""
        ordered = {pool: sorted(positions) for pool, positions in wanted.items()}
        seen, found = collections.Counter(), collections.defaultdict(dict)
        for chunk, counts in enumerate(self.chunks):
            if not any(bisect.bisect_left(at, seen[pool] + counts[pool])
                       > bisect.bisect_left(at, seen[pool]) for pool, at in ordered.items()):
                seen.update(counts)
                continue
            for era, header_hash, raw, start, end in blocks(self.immutable, chunk):
                if era >= 2:
                    pool = self.issuer(header(raw[start:end])[3])
                    if pool in wanted:
                        if seen[pool] in wanted[pool]:
                            found[pool][seen[pool]] = header_hash
                        seen[pool] += 1
        return found


def registrations(events, now):
    """(spans, registered, retiring) of a pool from its certificates in chain order: the (first,
    end) ranges of the epochs that can list it, and at epoch `now` whether it is registered and
    when it retires."""
    spans, since, retiring = [], None, None
    for at, retire, _ in events:
        if retiring is not None and at >= retiring:  # the retirement took effect before this
            spans.append((since + 2, retiring + 2))
            since = retiring = None
        if retire is None:
            since, retiring = at if since is None else since, None
        else:
            retiring = retire
    if since is not None:
        spans.append((since + 2, math.inf if retiring is None else retiring + 2))
    registered = since is not None and (retiring is None or retiring > now)
    return spans, registered, retiring if registered else None


def snapshots(state):
    """{epoch: (total active stake, {pool: (stake, delegators or None) or None})} of the go, set
    and mark snapshots of a state. None: db-sync may or may not list a pool or count delegators
    without stake."""
    document, found = state.document, {}
    for name, offset in (("go", -1), ("set", 0), ("mark", 1)):
        summary, rows = document["snapshots"][name], document["rows"][name]
        require(epoch.digest(rows) == summary["digest"], f"the {name} rows do not match")
        staked = collections.defaultdict(lambda: [0, 0])
        for row in rows:
            _, coin, pool = row.split()
            staked[pool][0] += int(coin)
            staked[pool][1] += 1
        pools = {}
        for pool, held in summary["pools"].items():
            if pool in staked:
                stake, count = staked[pool]
                pools[pool] = stake, count if count == held["delegators"] else None
            elif held["delegators"]:
                pools[pool] = None
        found[document["epoch"] + offset] = summary["stake"], pools
    return found


def go_terms(state, pool):
    """(fixed cost, margin) of a pool in the go snapshot, or None where the state does not tell."""
    document = state.document
    if state.go_pools is not None:
        params = state.go_pools.get(pool)
    else:  # an older recording: the current terms, if they are those of the snapshot
        params = document["pools"].get(pool)
        if params is not None:
            staked = {row.split()[0] for row in document["rows"]["go"] if row.endswith(pool)}
            owners = [key for key in params["owners"] if f"key:{key}" in staked]
            line = epoch.params_line(params | {"owners": owners})
            if epoch.digest([line]) != document["snapshots"]["go"]["pools"][pool]["params"]:
                params = None
    return None if params is None else (params["cost"], float(Fraction(params["margin"])))


def operator_fees(rewards, terms):
    """The fees of db-sync's query, in its double arithmetic."""
    if not rewards:
        return 0
    if terms is None:
        return None
    cost, margin = terms
    return rewards if rewards < cost else math.floor(cost + (rewards - cost) * margin)


def rewards_of(state, at_point):
    """{epoch: {pool: (rewards, fees or None) or None}} of the reward update of a state, which
    pays the epoch before it. None: a reward of an account that is not registered. At the point,
    a calculation that has not started pays nothing yet."""
    document = state.document
    update = document["rewardUpdate"]
    if update == "pulsing" or update is None and not at_point:
        return {}
    registered = {row.split()[0] for row in document["rows"]["accounts"]}
    paid, unsure = collections.Counter(), set()
    for row in document["rows"]["rewards"]:
        credential, _, pool, amount = row.split()
        paid[pool] += int(amount)
        if credential not in registered:
            unsure.add(pool)
    return {document["epoch"] - 1: {
        pool: None if pool in unsure
        else (paid[pool], operator_fees(paid[pool], go_terms(state, pool)))
        for pool in document["snapshots"]["go"]["pools"]}}


class History:
    """The pool histories that the blocks and the states decide."""

    def __init__(self, made, states):
        """`states`: those at and before the point, which is the first one's."""
        self.made, self.now = made, states[0].document["epoch"]
        self.stake, self.paid = {}, {}
        for n, state in enumerate(states):
            for found, facts in ((self.stake, snapshots(state)),
                                 (self.paid, rewards_of(state, n == 0))):
                for at, fact in facts.items():
                    if at < self.now:  # the current epoch is not listed
                        require(found.setdefault(at, fact) == fact,
                                f"two states differ in epoch {at}")

    def listed(self, pool, spans, at):
        """Whether the history of the pool has epoch `at`; None where nothing decides it."""
        possible = any(first <= at < end for first, end in spans)
        made = self.made[pool][at]
        require(possible or not made, f"{pool}: blocks of epoch {at} outside its registration")
        if at not in self.stake:
            return True if made else None if possible else False
        fact = self.stake[at][1].get(pool, False)
        require(fact is not False or not made, f"{pool}: blocks of epoch {at} without stake")
        require(fact is False or possible, f"{pool}: stake in epoch {at} outside its registration")
        return None if fact is None else fact is not False

    def epochs(self, pool, spans, descending):
        """(listed epochs in order up to the first undecided one, whether none is undecided)."""
        found = []
        for at in range(self.now - 1, -1, -1) if descending else range(self.now):
            listed = self.listed(pool, spans, at)
            if listed is None:
                return found, False
            if listed:
                found.append(at)
        return found, True

    def entry(self, pool, at):
        """The history entry of epoch `at` and its fields that no state gives."""
        entry = {"epoch": at, "blocks": self.made[pool][at]} | dict.fromkeys(HISTORY_FIELDS)
        if at in self.stake:
            total, pools = self.stake[at]
            stake, delegators = pools[pool]
            entry |= {"active_stake": str(stake), "active_size": stake / total,
                      "delegators_count": delegators}
        if paid := self.paid.get(at, {}).get(pool):
            rewards, fees = paid
            entry |= {"rewards": str(rewards), "fees": None if fees is None else str(fees)}
        return entry, [field for field in HISTORY_FIELDS if entry[field] is None]


def check(walk, pools, states, genesis):
    """Fail where the blocks and certificates contradict the states or the genesis files."""
    delegates = {row["delegate"] for row in genesis["genDelegs"].values()}
    require(walk.made.keys() <= pools.keys() | delegates, "blocks of keys that are no pool")
    for issuer, keys in walk.keys.items():
        if issuer in pools:
            registered = {key for _, _, key in walk.events[issuer] if key}
            require({utxo.blake2b(key) for key in keys} <= registered,
                    f"{issuer}: blocks with a VRF key that it did not register")
    current = states[0].document["pools"]
    require({pool for pool, (_, registered, _) in pools.items() if registered} == current.keys()
            and all(pools[pool][2] == current[pool]["retiring"] for pool in current),
            "the certificates and the ledger differ in the pools at the point")
    for n, state in enumerate(states):
        now = state.document["epoch"]
        for name, at in (("previous", now - 1), ("current", now))[:2 if n == 0 else 1]:
            counted = {pool: walk.made[pool][at] for pool in pools if walk.made[pool][at]}
            require(state.document["blocks"][name] == counted,
                    f"the blocks of epoch {at} differ from the ledger's counts")


def choose(made, pools, limit):
    """Up to `limit` pools: retired, retiring, newest, oldest, most and fewest blocks in turn."""
    names = sorted(pools)
    totals = {pool: made[pool].total() for pool in names}
    first = {pool: pools[pool][0][0][0] for pool in names}
    ranks = (
        sorted((p for p in names if not pools[p][1]), key=lambda p: -pools[p][0][-1][1]),
        [p for p in names if pools[p][2] is not None],
        sorted(names, key=lambda p: -first[p]),
        sorted(names, key=first.get),
        sorted(names, key=lambda p: -totals[p]),
        sorted(names, key=totals.get))
    turns = itertools.zip_longest(*ranks)
    return list(dict.fromkeys(pool for turn in turns for pool in turn if pool))[:limit]


def page_of(low, high, descending, count, page):
    """The positions of one page of [low, high)."""
    positions = range(high - 1, low - 1, -1) if descending else range(low, high)
    return positions[(page - 1) * count:page * count]


def query(descending, count, page):
    return f"?order={'desc' if descending else 'asc'}&count={count}&page={page}"


def block_pages(low, high, whole):
    """(name, descending, count, page) of the reads of a list of blocks: that of a whole pool
    also has a page in its middle, that of an epoch its first and last block."""
    size = high - low
    last = max(1, math.ceil(size / PAGE))
    pages = [("asc", False, PAGE, 1), ("desc", True, PAGE, 1), ("asc-last", False, PAGE, last),
             ("past-end", False, PAGE, last + 1 if size else 1)]
    if whole:
        return pages + [("desc-last", True, PAGE, last), ("middle", False, 7, size // 14 + 1)]
    return pages + [("first", False, 1, 1), ("last", True, 1, 1)]


def pool_epochs(made, spans, now):
    """The epochs to ask a pool's blocks of: the first with blocks, the last complete and the
    current one, the first without blocks and one before its registration, and the one with the
    fewest blocks."""
    with_blocks = sorted(at for at in made if made[at])
    gap = next((at for first, end in spans for at in range(max(first, 0), int(min(end, now)))
                if not made[at]), None)
    found = [*with_blocks[:1], now - 1, now, gap, spans[0][0] - 3,
             min(with_blocks, key=made.get, default=None)]
    return list(dict.fromkeys(at for at in found if at is not None and at >= 0))


def plan(walk, pools, chosen, history, genesis):
    """(requests, wanted block positions, pages that nothing decides). A request is (name,
    source, path, expected, ignore); expected is a list of entries, None for a 404, or
    (pool, positions) for blocks."""
    requests, paths, wanted, left_out = [], set(), collections.defaultdict(set), []
    now = history.now

    def add(name, source, path, expected, ignore=()):
        if path not in paths:
            paths.add(path)
            requests.append((name, source, path, expected, ignore))

    def add_blocks(name, source, path, pool, positions):
        wanted[pool].update(positions)
        add(name, source, path, (pool, positions))

    for n, pool in enumerate(chosen):
        identity = epoch.bech32_encode("pool", bytes.fromhex(pool))
        spans, made = pools[pool][0], walk.made[pool]
        total = made.total()
        base = f"/pools/{identity}/blocks"
        if n == 0:
            add_blocks("p0-blocks", "the headers of its blocks, default order and page", base, pool,
                       page_of(0, total, False, PAGE, 1))
        for name, descending, count, page in block_pages(0, total, True):
            add_blocks(f"p{n}-blocks-{name}", "the headers of its blocks",
                       base + query(descending, count, page), pool,
                       page_of(0, total, descending, count, page))
        add_blocks(f"p{n}-blocks-hex", "the headers of its blocks, asked by the key hash",
                   f"/pools/{pool}/blocks{query(True, 1, 1)}", pool, page_of(0, total, True, 1, 1))
        for at in pool_epochs(made, spans, now):
            low = sum(count for other, count in made.items() if other < at)
            for name, descending, count, page in block_pages(low, low + made[at], False):
                add_blocks(f"p{n}-e{at}-{name}", "the headers of its blocks of the epoch",
                           f"/epochs/{at}/blocks/{identity}{query(descending, count, page)}", pool,
                           page_of(low, low + made[at], descending, count, page))

        base = f"/pools/{identity}/history"
        for descending in (False, True):
            epochs, complete = history.epochs(pool, spans, descending)
            last = max(1, math.ceil(len(epochs) / 2))
            for count, page in ((PAGE, 1), (2, 1), (2, 2), (2, last), (2, last + 1)):
                name = f"p{n}-history-{'desc' if descending else 'asc'}-{count}-{page}"
                path = base + query(descending, count, page)
                if not complete and count * page > len(epochs):
                    if path not in paths:
                        paths.add(path)
                        left_out.append(f"{name}: an epoch of the page is not decided")
                    continue
                entries = [history.entry(pool, at)
                           for at in epochs[count * (page - 1):count * page]]
                add(name, "certificates, headers and stock stake and reward snapshots", path,
                    [entry for entry, _ in entries],
                    [f"/{i}/{field}" for i, (_, unknown) in enumerate(entries)
                     for field in unknown])

    unused = values.key_hash(values.UNUSED)
    absent = {"unknown": unused}
    delegates = sorted({row["delegate"] for row in genesis["genDelegs"].values()} - pools.keys())
    if delegates:
        absent["delegate"] = delegates[0]
    for kind, pool in absent.items():
        identity = epoch.bech32_encode("pool", bytes.fromhex(pool))
        for name, path in (("blocks", f"/pools/{identity}/blocks"),
                           ("history", f"/pools/{identity}/history"),
                           ("epoch", f"/epochs/{now - 1}/blocks/{identity}")):
            add(f"{kind}-{name}", "no pool registered this key", path, None)
    if chosen:
        identity = epoch.bech32_encode("pool", bytes.fromhex(chosen[0]))
        add("later-epoch", "no block of this epoch exists", f"/epochs/{now + 1}/blocks/{identity}",
            None)
    return requests, wanted, left_out


def load(folder, profile):
    state = values.load_state(folder)
    require(state.point["network"] == profile["name"], f"{folder}: another network")
    for era in ("byron", "shelley"):
        require(state.sha256[f"{era}-genesis.json"] == profile["genesis"][era]["sha256"],
                f"{folder}: not the pinned {era} genesis")
    return state


def build(args):
    network = json.loads((args.state / "point.json").read_bytes())["network"]
    profile = next((p for p in json.loads(reference.MANIFEST.read_bytes())["profiles"]
                    if p["name"] == network), None)
    require(profile, f"no profile for {network}")
    states = [load(folder, profile) for folder in (args.state, *args.earlier)]
    point = states[0].point
    require(all(state.point["slot"] <= point["slot"] for state in states),
            "a state after the point")
    immutable = args.immutable
    if (immutable / "immutable").is_dir():
        immutable /= "immutable"
    chunks = args.chunks or sum(1 for _ in immutable.glob("*.chunk"))
    genesis = states[0].shelley
    chain = values.Chain(genesis, states[0].byron, values.byron_epochs(immutable, chunks))
    require(all(chain.epoch(state.point["slot"]) == state.document["epoch"] for state in states),
            "the timeline and a state differ in an epoch")
    walk = Walk(immutable, chunks, chain, genesis.get("staking", {}).get("pools", {}),
                {state.point["slot"]: (state.point["hash"], state.point["block"])
                 for state in states})
    require(walk.tip == (point["slot"], point["hash"], point["block"]),
            "the chunks do not end at the point")
    history = History(walk.made, states)
    pools = {pool: registrations(events, history.now) for pool, events in walk.events.items()}
    check(walk, pools, states, genesis)
    chosen = choose(walk.made, pools, args.pools)
    requests, wanted, left_out = plan(walk, pools, chosen, history, genesis)
    found = walk.hashes(wanted)

    draft = values.Draft("blockfrost", "blockfrost-pool-history")
    unchecked = collections.Counter()
    for name, source, path, expected, ignore in requests:
        if isinstance(expected, tuple):
            pool, positions = expected
            expected = [found[pool][at] for at in positions]
        unchecked.update(path.split("/")[-1] for path in ignore)
        draft.add("common", name, source, {"path": path}, expected, ignore=ignore)
    args.out.mkdir(parents=True)
    slots = ", ".join(str(state.point["slot"]) for state in states)
    draft.write(args.out, network,
                {"slot": point["slot"], "id": point["hash"], "height": point["block"]},
                f"tools/apilab/pool_history.py: headers and certificates of {chunks} chunks, stock "
                f"ledger states at slots {slots}, pinned genesis; never Marrow or Dingo")
    values.write(args.out / "sources.json", {
        "network": network, "point": point, "chunks": chunks,
        "states": [{"slot": state.point["slot"], "epoch": state.document["epoch"],
                    "sha256": state.sha256} for state in states],
        "stake_epochs": sorted(history.stake), "reward_epochs": sorted(history.paid),
        "pools": {epoch.bech32_encode("pool", bytes.fromhex(pool)): {
            "hex": pool, "blocks": walk.made[pool].total(),
            "first_registration": pools[pool][0][0][0] - 2, "registered": pools[pool][1],
            "retiring": pools[pool][2], "chosen": pool in chosen}
            for pool in sorted(pools)},
        "unchecked_history_fields": dict(unchecked), "left_out": left_out,
        "requests": draft.sources})
    print(f"{network} slot {point['slot']}: {len(pools)} pools, {len(chosen)} chosen, "
          f"{len(draft.requests)} requests; stake of epochs {sorted(history.stake)}, rewards of "
          f"{sorted(history.paid)}; {len(left_out)} pages left out, unchecked {dict(unchecked)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state", type=Path, required=True, help="values.py record at the point")
    parser.add_argument("--earlier", type=Path, action="append", default=[],
                        help="values.py record of the same chain at an older tip")
    parser.add_argument("--immutable", type=Path, required=True)
    parser.add_argument("--chunks", type=int, help="the first N chunks (default: all)")
    parser.add_argument("--pools", type=int, default=8, help="the most pools to ask about")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.pools < 1:
        parser.error("--pools must be positive")
    try:
        build(args)
    except (Bad, OSError, ValueError, KeyError, workload.Refused) as error:
        print(f"pool_history: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
