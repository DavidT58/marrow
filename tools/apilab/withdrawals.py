#!/usr/bin/env python3
"""Expected Blockfrost answers of the withdrawal and stake registration reads at one Vector chain
point, from the archived blocks, the stock node's ledger states and the pinned genesis files,
never from Marrow or Dingo.

    withdrawals.py --state STATE [--earlier EPOCH]... --immutable DIR [--chunks N]
                   [--accounts N] [--txs N] --out DIR

STATE is a `values.py record` folder at the point, DIR the ImmutableDB whose first N chunks end
there. Each --earlier is a stock epoch output (epoch.json of `values.py record`, or a
stock-epoch.json of `epoch.py dump --detail`) of the same chain at an older point. One pass reads
every block, checks it against its index and the block before it, and decodes only the blocks with
transactions; on Vector mainnet that takes some minutes of one CPU.

The new folder --out gets blockfrost-withdrawals.draft.json and .manifest.json (for
`paired.py --probe --manifest` and `reopen.py --manifest`) and sources.json. The requests read
/accounts/{stake}/withdrawals and /registrations of up to --accounts accounts (script and key,
most and largest withdrawals, several registrations, other funds than rewards, oldest and newest
registration, largest balance, never paid) in both orders with full, last, exactly full and
past-end pages, the sums of /accounts/{stake}, /txs/{hash}/withdrawals of up to --txs
transactions with withdrawals and of some without, and the 404s of unused accounts and an unknown
transaction.

Values follow backend-ryo 97ed267 over db-sync:
- only the certificates and withdrawals of valid transactions (of a failed one db-sync keeps the
  collateral);
- account lists in transaction order, desc the reverse; omit pages with a tie on transaction
  ID because the SQL gives no secondary order. Within a transaction the withdrawals follow
  the ledger's map (scripts, then keys, by hash);
- registered: certificates 0, 7, 11, 12 and 13; deregistered: 1 and 8;
- the deposit of a registration: the coin of its certificate, else the keyDeposit then in force
  (genesis and the update proposals that a quorum of the genesis keys made); null on
  deregistration;
- /accounts/{stake}: the sums and the registration state only (balances.py compares the rest);
  rewards_sum is the withdrawals plus the ledger's balance, and is left out for an account that
  also received an instantaneous reward, a treasury withdrawal, a proposal deposit or a pool
  deposit;
- an account that no certificate or withdrawal names is not asked about, except the unused one.

The build fails when the certificates, the withdrawals and the states contradict each other: at
each state the certificates up to it must give the ledger's registered accounts and their
deposits, the state's keyDeposit must be the computed one, and the first later withdrawal of an
account must take at least its balance there.
"""
import argparse
import binascii
import collections
import hashlib
import itertools
import json
import math
from pathlib import Path
import sys
from typing import NamedTuple

sys.dont_write_bytecode = True  # leave the shared worktree unchanged
import values  # noqa: E402  first: it puts tools/state and tools/reference on the path
import epoch  # noqa: E402
import reference  # noqa: E402
import utxo  # noqa: E402
import workload  # noqa: E402
from pool_history import load, page_of, query, require  # noqa: E402
from utxo import Bad  # noqa: E402

PAGE = values.PAGE
SMALL = 7  # a count that gives several pages of the longer lists
# Certificates that db-sync stores in stake_registration or stake_deregistration, and where those
# that state a deposit or refund have it.
REGISTRATIONS = {0: "registered", 1: "deregistered", 7: "registered", 8: "deregistered",
                 11: "registered", 12: "registered", 13: "registered"}
COINS = {7: 2, 8: 2, 11: 3, 12: 3, 13: 4}
RECORDED = frozenset((4, 5, 6, 20))  # body fields: certificates, withdrawals, updates, proposals
# Bytes that an unsigned integer takes, by its CBOR head byte; 0 for another item.
UINT_SIZE = bytes(1 if head < 24 else 1 + (1 << head - 24) if head < 28 else 0
                  for head in range(256))
BALANCES_FIELDS = ["/active", "/controlled_amount", "/pool_id", "/drep_id"]  # balances.py's


class Certificate(NamedTuple):
    slot: int
    block: int
    tx: str
    index: int
    action: str
    coin: int | None  # the deposit or refund that the certificate states


class Withdrawal(NamedTuple):
    slot: int
    block: int
    tx: str
    amount: int


def uint_at(data, at):
    """(value, end) of the unsigned integer at `at`."""
    head = data[at]
    if head < 24:
        return head, at + 1
    require(head < 28, "not an unsigned integer")
    end = at + 1 + (1 << head - 24)
    return int.from_bytes(data[at + 1:end]), end


def header_start(data, at):
    """(block number, slot, previous hash) of the Shelley or later header [body, signature] at
    `at`."""
    if data[at] != 0x82 or data[at + 1] not in (0x8A, 0x8F):
        raise Bad("a header of an unknown shape")
    number, at = uint_at(data, at + 2)
    slot, at = uint_at(data, at)
    if data[at] == 0xF6:
        return number, slot, None
    if data[at] != 0x58 or data[at + 1] != 32:
        raise Bad("a header without a previous hash")
    return number, slot, data[at + 2:at + 34]


def stake_credential(item):
    kind, digest = utxo.array(item, 2)
    return ("script:" if utxo.uint(kind, 1) else "key:") + utxo.bytestring(digest, 28).hex()


def reward_account(item, network):
    """The account name of a reward account of this network."""
    raw = bytes(utxo.bytestring(item, 29))
    require(raw[0] & 0xEF == 0xE0 | network, "a reward account of another network or kind")
    return ("script:" if raw[0] & 0x10 else "key:") + raw[1:].hex()


def array_items(cursor):
    """The items of the array at the cursor, each walked once."""
    major, size = cursor.head()
    require(major == 4, "not an array")
    if size is None:
        while not cursor.brk():
            yield cursor.raw()
    else:
        for _ in range(size):
            yield cursor.raw()


class Walk:
    """One pass over the chain: the stake certificates and withdrawals of each account, and what
    the pass needs to judge them."""

    def __init__(self, immutable, chunks, network, genesis_keys, points):
        """`points`: the stock ledger points that the chain must hold."""
        self.network, self.genesis_keys = network, genesis_keys
        self.registrations = collections.defaultdict(list)  # account: [Certificate]
        self.withdrawals = collections.defaultdict(list)  # account: [Withdrawal]
        self.paid = {}  # tx: [(account, amount)] in the order of the ledger's map
        self.funds = collections.defaultdict(set)  # account: what it received besides rewards
        self.pool_accounts, self.retired = collections.defaultdict(set), set()
        self.votes = collections.defaultdict(dict)  # epoch: {genesis key: (update, keyDeposit)}
        self.deposit_proposal = None  # the slot of the first Conway proposal for another deposit
        self.samples, self.last_plain = {}, None  # transactions without withdrawals
        self.count = collections.Counter()
        wanted = {(bytes.fromhex(point["hash"]), point["slot"]) for point in points}
        hashes = {digest for digest, _ in wanted}
        prefix, blake = None, hashlib.blake2b  # prefix: the previous hash the next header states
        for chunk in range(chunks):
            table = (immutable / f"{chunk:05}.secondary").read_bytes()
            require(len(table) % utxo.SECONDARY.size == 0, f"chunk {chunk}: a partial index")
            data = (immutable / f"{chunk:05}.chunk").read_bytes()
            view = memoryview(data)
            entries = list(utxo.SECONDARY.iter_unpack(table))
            ends = [entry[0] for entry in entries[1:]] + [len(data)]
            self.count["blocks"] += len(entries)
            for (start, at, size, crc, digest, _), end in zip(entries, ends):
                if binascii.crc32(view[start:end]) != crc:
                    raise Bad(f"chunk {chunk}: block {digest.hex()} is damaged")
                if data[start + 1] < 2:  # Byron has no certificates or withdrawals
                    byron = values.parse_block(view[start:end], digest.hex())
                    broken = prefix and bytes.fromhex(byron.previous) != prefix[2:]
                    self.count["byron_blocks"] += 1
                else:
                    byron, head = None, start + at
                    if blake(view[head:head + size], digest_size=32).digest() != digest:
                        raise Bad(f"chunk {chunk}: the header hash of {digest.hex()} is wrong")
                    field = head + 2 + UINT_SIZE[data[head + 2]]  # [[number, slot, previous, ...
                    field += UINT_SIZE[data[field]]
                    broken = prefix and not data.startswith(prefix, field)
                    body = head + size
                    if body < end and data[body] != 0x80:  # the block has transactions
                        number, slot, _ = header_start(data, head)
                        self.block(view[body:end], slot, number)
                if broken:
                    raise Bad(f"chunk {chunk}: block {digest.hex()} does not continue the chain")
                prefix = b"\x58\x20" + digest
                if digest in hashes:
                    slot = byron.slot if byron else header_start(data, head)[1]
                    wanted.discard((digest, slot))
            if entries:
                number, slot = (byron.number, byron.slot) if byron else header_start(data, head)[:2]
                self.tip = slot, digest.hex(), number
        require(not wanted, f"missing stock points at slots {sorted(slot for _, slot in wanted)}")
        if self.last_plain is not None:
            self.samples["last-plain"] = utxo.blake2b(self.last_plain)

    def block(self, rest, slot, number):
        """What follows a header: bodies, witnesses, auxiliary data, failed transactions."""
        cursor = utxo.Cbor(rest)
        bodies = list(array_items(cursor))
        decoded = [utxo.fields(body) for body in bodies]
        self.count["transactions"] += len(bodies)
        failed = set()
        if any(fields.keys() & RECORDED for fields in decoded):  # only then do failures matter
            cursor.raw()  # witnesses
            cursor.raw()  # auxiliary data
            if cursor.at < len(rest):
                failed = {utxo.uint(index) for index in utxo.items(cursor.raw(), 4)}
        for index, (body, fields) in enumerate(zip(bodies, decoded)):
            if index in failed:
                if 4 in fields or 5 in fields:
                    self.samples.setdefault("failed", utxo.blake2b(body))
                continue
            if 5 not in fields:
                if 4 not in fields:
                    if "first-plain" not in self.samples:
                        self.samples["first-plain"] = utxo.blake2b(body)
                    self.last_plain = body
                elif "certificate" not in self.samples:
                    self.samples["certificate"] = utxo.blake2b(body)
            if fields.keys() & RECORDED:
                self.transaction(utxo.blake2b(body), fields, slot, number)

    def transaction(self, txid, fields, slot, number):
        for index, item in enumerate(values.members(fields[4]) if 4 in fields else ()):
            parts = utxo.items(item, 4)
            kind = utxo.uint(parts[0])
            self.count[f"certificate_{kind}"] += 1
            if kind in REGISTRATIONS:
                coin = utxo.uint(parts[COINS[kind]]) if kind in COINS else None
                self.registrations[stake_credential(parts[1])].append(
                    Certificate(slot, number, txid, index, REGISTRATIONS[kind], coin))
            elif kind == 3:  # pool registration
                self.pool_accounts[utxo.bytestring(parts[1], 28).hex()].add(
                    reward_account(parts[6], self.network))
            elif kind == 4:  # pool retirement
                self.retired.add(utxo.bytestring(parts[1], 28).hex())
            elif kind == 6:  # instantaneous rewards: [pot, {credential: coin} or coin]
                target = utxo.array(parts[1], 2)[1]
                if target[0] >> 5 == 5:
                    for account, _ in utxo.entries(target):
                        self.funds[stake_credential(account)].add("instantaneous reward")
        if 5 in fields:
            paid = [(reward_account(account, self.network), utxo.uint(coin))
                    for account, coin in utxo.entries(fields[5])]
            paid.sort(key=lambda row: (not row[0].startswith("script:"), row[0]))
            self.paid[txid] = paid
            for account, amount in paid:
                self.withdrawals[account].append(Withdrawal(slot, number, txid, amount))
        if 6 in fields:  # an update proposal of the genesis keys, Shelley to Babbage
            proposed, target = utxo.array(fields[6], 2)
            for key, update in utxo.entries(proposed):
                key = utxo.bytestring(key, 28).hex()
                if key in self.genesis_keys:
                    deposit = utxo.fields(update).get(5)
                    self.votes[utxo.uint(target)][key] = (
                        utxo.blake2b(update), None if deposit is None else utxo.uint(deposit))
        for item in values.members(fields[20]) if 20 in fields else ():
            _, account, action, _ = utxo.array(item, 4)
            self.funds[reward_account(account, self.network)].add("proposal deposit refund")
            parts = utxo.items(action, 4)
            kind = utxo.uint(parts[0])
            if kind == 0 and 5 in utxo.fields(parts[2]) and self.deposit_proposal is None:
                self.deposit_proposal = slot
            elif kind == 2:  # treasury withdrawals
                for target, _ in utxo.entries(parts[1]):
                    self.funds[reward_account(target, self.network)].add("treasury withdrawal")


def key_deposits(genesis, votes):
    """[(first epoch, keyDeposit)]: the genesis value, then that of each update that the update
    quorum of genesis keys last proposed for an epoch, from the next epoch on."""
    found = [(0, genesis["protocolParams"]["keyDeposit"])]
    for target in sorted(votes):
        tally = collections.Counter(votes[target].values())
        adopted = [vote for vote, count in tally.items() if count >= genesis["updateQuorum"]]
        if len(adopted) == 1 and adopted[0][1] is not None:  # two quorums adopt nothing
            found.append((target + 1, adopted[0][1]))
    return found


def key_deposit(walk, timeline, chain, slot):
    """The keyDeposit in force at `slot`, or None after a Conway proposal to change it."""
    if walk.deposit_proposal is not None and slot >= walk.deposit_proposal:
        return None
    number = chain.epoch(slot)
    return next(value for first, value in reversed(timeline) if first <= number)


def accounts_of(document):
    """{account: (reward balance, deposit)} of a stock epoch output."""
    lines = document["rows"]["accounts"]
    require(len(lines) == document["accounts"]["registered"]
            and epoch.digest(lines) == document["accounts"]["digest"],
            "the account rows do not match their summary")
    return {name: (int(reward), int(deposit))
            for name, reward, deposit, *_ in map(str.split, lines)}


def check(walk, documents, timeline, chain):
    """Fail where the certificates or withdrawals contradict a stock ledger state."""
    for account, rows in walk.registrations.items():
        for row in rows:
            require(row.action == "deregistered" or row.coin is None
                    or key_deposit(walk, timeline, chain, row.slot) in (None, row.coin),
                    f"{account}: a registration deposit that the ledger would refuse")
    for document in documents:
        slot, at = document["point"]["slot"], f"the state at slot {document['point']['slot']}"
        require(chain.epoch(slot) == document["epoch"], f"{at}: another epoch")
        ledger = accounts_of(document)
        registered = {}
        for account, rows in walk.registrations.items():
            before = [row for row in rows if row.slot <= slot]
            if before and before[-1].action == "registered":
                registered[account] = before[-1]
        require(registered.keys() == ledger.keys(),
                f"{at}: the certificates give other registered accounts than the ledger")
        current = document["parameters"]["current"]["keyDeposit"]
        require(key_deposit(walk, timeline, chain, slot) in (None, current),
                f"{at}: another keyDeposit than the updates give")
        for account, row in registered.items():
            deposit = row.coin if row.coin is not None \
                else key_deposit(walk, timeline, chain, row.slot)
            require(deposit in (None, ledger[account][1]),
                    f"{at}: {account} holds another deposit than its registration")
        for account, rows in walk.withdrawals.items():
            later = next((row for row in rows if row.slot > slot), None)
            require(later is None or later.amount >= ledger.get(account, (0,))[0],
                    f"{at}: a later withdrawal of {account} leaves a part of its balance")


def choose(walk, ledger, limit):
    """Up to `limit` accounts that a certificate or withdrawal names, from each kind in turn."""
    names = sorted(walk.registrations.keys() | walk.withdrawals.keys())
    certificates, paid = walk.registrations, walk.withdrawals
    total = {name: sum(row.amount for row in paid[name]) for name in paid}
    certified = [name for name in names if certificates.get(name)]
    ranks = (
        [name for name in names if name.startswith("script:")],
        sorted(paid, key=lambda name: (-len(paid[name]), name)),
        sorted((name for name in certified if len(certificates[name]) > 1),
               key=lambda name: -len(certificates[name])),
        sorted(paid, key=lambda name: (-total[name], name)),
        [name for name in names if walk.funds.get(name)],
        sorted(certified, key=lambda name: certificates[name][0].slot),
        sorted(certified, key=lambda name: -certificates[name][-1].slot),
        sorted((name for name in names if name in ledger), key=lambda name: -ledger[name][0]),
        [name for name in names if name not in paid and not ledger.get(name, (0,))[0]])
    turns = itertools.zip_longest(*ranks)
    return list(dict.fromkeys(name for turn in turns for name in turn if name))[:limit]


def choose_txs(walk, limit):
    """Up to `limit` transactions with withdrawals: first, last, largest, several withdrawals,
    of scripts and of keys."""
    paid = list(walk.paid)  # chain order
    of = {kind: [tx for tx in paid if any(a.startswith(kind) for a, _ in walk.paid[tx])]
          for kind in ("script:", "key:")}
    ranks = (paid, paid[::-1], sorted(paid, key=lambda tx: -sum(n for _, n in walk.paid[tx])),
             [tx for tx in paid if len(walk.paid[tx]) > 1], of["script:"], of["script:"][::-1],
             of["key:"], of["key:"][::-1])
    turns = itertools.zip_longest(*ranks)
    return list(dict.fromkeys(tx for turn in turns for tx in turn if tx))[:limit]


def pages(size):
    """(name, descending, count, page) of the reads of a list of `size` entries."""
    if not size:
        return [("asc", False, PAGE, 1), ("past-end", False, 1, 2)]
    small = SMALL if size > SMALL else 1
    last = math.ceil(size / small)
    found = [("asc", False, PAGE, 1), ("desc", True, PAGE, 1), ("first", False, small, 1),
             ("middle", False, small, (last + 1) // 2), ("last", False, small, last),
             ("desc-last", True, small, last), ("past-end", False, small, last + 1)]
    half = next((n for n in range(min(PAGE, size // 2), 1, -1) if size % n == 0), None)
    if half:  # a last page that is exactly full, and the empty one after it
        found += [("full-last", False, half, size // half),
                  ("past-full", True, half, size // half + 1)]
    return found


def sums(walk, ledger, chain, name, stake):
    """The sums and the registration state of /accounts/{stake}, and the fields left out."""
    certificates = walk.registrations.get(name)
    withdrawn = sum(row.amount for row in walk.withdrawals.get(name, ()))
    balance = ledger.get(name, (0,))[0]
    entry = {"stake_address": stake, "registered": name in ledger,
             "active_epoch": chain.epoch(certificates[-1].slot) if certificates else None,
             "withdrawals_sum": str(withdrawn), "withdrawable_amount": str(balance),
             "rewards_sum": str(withdrawn + balance), "reserves_sum": "0", "treasury_sum": "0"}
    funds, unknown = walk.funds.get(name, set()), []
    if funds:
        unknown.append("rewards_sum")
        if "instantaneous reward" in funds:
            unknown += ["reserves_sum", "treasury_sum"]
        elif "treasury withdrawal" in funds:
            unknown.append("treasury_sum")
    for field in unknown:
        del entry[field]
    return entry, BALANCES_FIELDS + [f"/{field}" for field in unknown]


def plan(walk, ledger, timeline, chain, mainnet, accounts, txs):
    """[(request name, source, path, expected, ignore)]; None expects 404. Also the pages that
    nothing decides."""
    requests, paths, left_out = [], set(), []

    def add(name, source, path, expected, ignore=()):
        if path not in paths:
            paths.add(path)
            requests.append((name, source, path, expected, ignore))

    def entry(row, extra):
        return {"tx_hash": row.tx, **extra, "tx_slot": row.slot, "block_time": chain.time(row.slot),
                "block_height": row.block}

    def registration(name, row):
        deposit = None
        if row.action == "registered":
            deposit = row.coin if row.coin is not None \
                else key_deposit(walk, timeline, chain, row.slot)
            if deposit is None and row is walk.registrations[name][-1] and name in ledger:
                deposit = ledger[name][1]  # the ledger keeps it until the deregistration
        if row.action == "registered" and deposit is None:
            return entry(row, {"action": row.action})  # a deposit that nothing decides
        return entry(row, {"action": row.action,
                           "deposit": None if deposit is None else str(deposit)})

    def add_list(label, source, base, built, default):
        counts = collections.Counter(row["tx_hash"] for row in built)

        def answer(name, path, rows):
            if any(counts[row["tx_hash"]] > 1 for row in rows):
                if path not in paths:
                    paths.add(path)
                    left_out.append(f"{name}: SQL does not order two certificates of one transaction")
                return
            add(name, source, path, rows, [f"/{i}/deposit" for i, row in enumerate(rows)
                                           if "action" in row and "deposit" not in row])

        if default:
            answer(label, base, built[:PAGE])
        for name, descending, count, page in pages(len(built)):
            rows = [built[i] for i in page_of(0, len(built), descending, count, page)]
            path = base + query(descending, count, page)
            answer(f"{label}-{name}", path, rows)

    for n, name in enumerate(accounts):
        stake = epoch.stake_address(name, mainnet)
        fields, ignore = sums(walk, ledger, chain, name, stake)
        add(f"a{n}-sums", "certificates, withdrawals and the stock ledger's balance",
            f"/accounts/{stake}", fields, ignore)
        withdrawals = [entry(row, {"amount": str(row.amount)})
                       for row in walk.withdrawals.get(name, ())]
        add_list(f"a{n}-withdrawals", "withdrawals of the archived blocks",
                 f"/accounts/{stake}/withdrawals", withdrawals, n == 0)
        certificates = walk.registrations.get(name, ())
        add_list(f"a{n}-registrations", "certificates of the archived blocks, the keyDeposit "
                 "in force", f"/accounts/{stake}/registrations",
                 [registration(name, row) for row in certificates], n == 0)

    unused = values.key_hash(values.UNUSED)
    used = set().union(walk.registrations, walk.withdrawals, walk.funds, ledger,
                       *walk.pool_accounts.values())
    require(not used & {f"key:{unused}", f"script:{unused}"}, "the unused account is in use")
    for kind in ("key", "script"):
        base = f"/accounts/{epoch.stake_address(f'{kind}:{unused}', mainnet)}"
        for name, path in (("sums", base), ("withdrawals", f"{base}/withdrawals"),
                           ("registrations", f"{base}/registrations")):
            add(f"unused-{kind}-{name}", "no certificate, withdrawal or pool names it", path, None)

    for n, txid in enumerate(txs):
        add(f"t{n}-withdrawals", "withdrawals of the archived transaction",
            f"/txs/{txid}/withdrawals",
            [{"address": epoch.stake_address(account, mainnet), "amount": str(amount)}
             for account, amount in walk.paid[txid]])
    for name, txid in sorted(walk.samples.items()):
        add(f"{name}-tx-withdrawals", "a transaction without valid withdrawals",
            f"/txs/{txid}/withdrawals", [])
    missing = utxo.blake2b(b"marrow api lab: unknown transaction")
    add("unknown-tx-withdrawals", "no transaction has this hash",
        f"/txs/{missing}/withdrawals", None)
    return requests, left_out


def absent(walk):
    """The cases that this chain does not have, so no request checks them."""
    certificates = [row for rows in walk.registrations.values() for row in rows]
    cases = {
        "deregistration": any(row.action == "deregistered" for row in certificates),
        "registration after a deregistration": any(
            sum(row.action == "registered" for row in rows) > 1
            for rows in walk.registrations.values()),
        "script withdrawals": any(a.startswith("script:") for a in walk.withdrawals),
        "key withdrawals": any(a.startswith("key:") for a in walk.withdrawals),
        "several withdrawals in one transaction": any(len(p) > 1 for p in walk.paid.values()),
        "a failed transaction with certificates or withdrawals": "failed" in walk.samples,
        "instantaneous rewards": any("instantaneous reward" in f for f in walk.funds.values()),
        "treasury withdrawals": any("treasury withdrawal" in f for f in walk.funds.values()),
        "pool retirements": bool(walk.retired),
    }
    return [name for name, found in cases.items() if not found]


def build(args):
    network = json.loads((args.state / "point.json").read_bytes())["network"]
    profile = next((p for p in json.loads(reference.MANIFEST.read_bytes())["profiles"]
                    if p["name"] == network), None)
    require(profile, f"no profile for {network}")
    state = load(args.state, profile)
    point, genesis = state.point, state.shelley
    documents, inputs = [state.document], [{"state": str(args.state), "sha256": state.sha256}]
    for path in args.earlier:
        raw = path.read_bytes()
        document = json.loads(raw)
        require(document.get("format") == epoch.FORMAT and document["network"] == network
                and document["point"]["slot"] <= point["slot"],
                f"{path}: not an epoch output of this chain before the point")
        documents.append(document)
        inputs.append({"epoch": str(path), "sha256": hashlib.sha256(raw).hexdigest()})
    immutable = args.immutable
    if (immutable / "immutable").is_dir():
        immutable /= "immutable"
    chunks = args.chunks or sum(1 for _ in immutable.glob("*.chunk"))
    chain = values.Chain(genesis, state.byron, values.byron_epochs(immutable, chunks))
    mainnet = genesis["networkId"] == "Mainnet"
    points = [document["point"] for document in documents]
    walk = Walk(immutable, chunks, int(mainnet), genesis["genDelegs"].keys(), points)
    require(walk.tip == (point["slot"], point["hash"], point["block"]),
            "the chunks do not end at the point")
    timeline = key_deposits(genesis, walk.votes)
    check(walk, documents, timeline, chain)
    ledger = accounts_of(state.document)
    for pool in walk.retired:
        for account in walk.pool_accounts[pool]:
            walk.funds[account].add("pool deposit refund")

    accounts = choose(walk, ledger, args.accounts)
    txs = choose_txs(walk, args.txs)
    requests, left_out = plan(walk, ledger, timeline, chain, mainnet, accounts, txs)
    draft = values.Draft("blockfrost", "blockfrost-withdrawals")
    for name, source, path, expected, ignore in requests:
        draft.add("common", name, source, {"path": path}, expected, ignore=ignore)
    args.out.mkdir(parents=True)
    slots = ", ".join(str(document["point"]["slot"]) for document in documents)
    draft.write(args.out, network,
                {"slot": point["slot"], "id": point["hash"], "height": point["block"]},
                f"tools/apilab/withdrawals.py: certificates and withdrawals of {chunks} chunks, "
                f"stock ledger states at slots {slots}, pinned genesis; never Marrow or Dingo")
    names = sorted(walk.registrations.keys() | walk.withdrawals.keys())
    found = {
        "accounts": len(names), "script_accounts": sum(n.startswith("script:") for n in names),
        "registrations": sum(map(len, walk.registrations.values())),
        "withdrawals": sum(map(len, walk.withdrawals.values())),
        "withdrawal_transactions": len(walk.paid)}
    values.write(args.out / "sources.json", {
        "network": network, "point": point, "chunks": chunks, "inputs": inputs,
        "scanned": dict(sorted(walk.count.items())), "found": found,
        "key_deposits": [{"first_epoch": first, "lovelace": value} for first, value in timeline],
        "not_on_this_chain": absent(walk), "left_out": left_out,
        "accounts": {epoch.stake_address(name, mainnet): {
            "credential": name, "registrations": len(walk.registrations.get(name, ())),
            "withdrawals": len(walk.withdrawals.get(name, ())),
            "withdrawn": sum(row.amount for row in walk.withdrawals.get(name, ())),
            "balance": ledger.get(name, (0,))[0], "registered": name in ledger,
            "other_funds": sorted(walk.funds.get(name, ())), "chosen": name in accounts}
            for name in names},
        "requests": draft.sources})
    print(f"{network} slot {point['slot']} block {point['block']}: {walk.count['blocks']} blocks, "
          f"{walk.count['transactions']} transactions; {found}; {len(documents)} states agree; "
          f"{len(accounts)} accounts and {len(txs)} withdrawal transactions chosen, "
          f"{len(draft.requests)} requests, {len(left_out)} pages left out; not on this chain: "
          f"{', '.join(absent(walk)) or 'nothing'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state", type=Path, required=True, help="values.py record at the point")
    parser.add_argument("--earlier", type=Path, action="append", default=[],
                        help="stock epoch output of the same chain at an older point")
    parser.add_argument("--immutable", type=Path, required=True)
    parser.add_argument("--chunks", type=int, help="the first N chunks (default: all)")
    parser.add_argument("--accounts", type=int, default=8, help="the most accounts to ask about")
    parser.add_argument("--txs", type=int, default=8,
                        help="the most transactions with withdrawals to ask about")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.accounts < 1 or args.txs < 1:
        parser.error("--accounts and --txs must be positive")
    if args.chunks is not None and args.chunks < 1:
        parser.error("--chunks must be positive")
    try:
        build(args)
    except (Bad, OSError, ValueError, KeyError, workload.Refused) as error:
        print(f"withdrawals: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
