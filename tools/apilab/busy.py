#!/usr/bin/env python3
"""Paged history and totals of the largest and of the most active address at one chain point, from
the chain's own blocks and the stock node's ledger state, never from Marrow or Dingo. It adds to
values.py, which reads only the newest blocks and so leaves out an address whose outputs are older.

    busy.py --state STATE --out DIR [--immutable DIR] [--chunks N] [--count N]

STATE is a folder that `values.py record` wrote. The ImmutableDB (default $REFERENCE_IMMUTABLE)
must hold the chain from its first block. One pass reads every block of its first --chunks chunks
(default: all), checks each against the secondary index, links it to the block before it and follows
each output from the block that makes it to the block that spends it. Genesis funds are in no block:
they come from the genesis files, and their addresses are never chosen. The run stops unless every
spent output was made before and, at the point, the unspent outputs are exactly the node's UTxO set
(address, coin, assets, datum and script of each), and unless the outputs that a chosen address
received, less those that it spent, hold exactly the value of its unspent ones.

The chosen addresses:
    largest  the one with the most unspent outputs
    active   the one in the most transactions, which spend from or pay to it (a failed transaction
             with its collateral, as tests/api_pages.py and db-sync count it)

DIR (new) gets blockfrost-busy.draft.json and blockfrost-busy.manifest.json (workload.py, large
reads only), expected/blockfrost-busy-*.json and sources.json. For each address the manifest has its
summary, /extended where the blocks give each of its fields, /total (the sums of each unit of all
outputs that it received and spent, and its transactions), pages of /utxos, /utxos/lovelace,
/utxos/{asset} and /transactions (the first page of both orders, the middle and the last page), a
page of /txs and from/to ranges of /transactions (/utxos has no from/to). openapi v0.1.93 and
blockfrost-backend-ryo 97ed267 order by block and transaction index, outputs also by output index,
and the sums by policy and name; from and to are block[:index] and inclusive. As backend-ryo does,
/utxos/lovelace gives the outputs without native assets. /utxos/{asset} asks for the native asset
that most unspent outputs hold, or else for one that the address only spent, which gives [].
/extended has no request where an unspent output holds a native asset (its decimals and metadata
are not from the blocks) or is the collateral return of a failed transaction (backend-ryo leaves it
out of the amount, and out of the summary, whose expected value here is the ledger's).

Memory holds the unspent outputs, one counter for each address and, at the end, 51 bytes for each
transaction of the chosen addresses and the sums of their units. The transactions and the values of
the made and spent outputs of all addresses go to temporary files in DIR.
"""
import argparse
import array
import binascii
import bisect
import collections
import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
from types import SimpleNamespace

sys.dont_write_bytecode = True  # leave the shared worktree unchanged
import values  # noqa: E402  first: it puts tools/state and tools/reference on the path
import epoch  # noqa: E402
import reference  # noqa: E402
import utxo  # noqa: E402
import workload  # noqa: E402
from utxo import Bad  # noqa: E402

SCHEMA = "marrow-api-busy/1"
# One transaction of one address: address number, block number, index in the block, slot, whether
# it is valid, transaction id.
RECORD = struct.Struct(">IIHQ?32s")
# One output made or spent at an address: address number, whether it is spent, the size of the
# value item of its TxOut (a coin, or [coin, assets]), which follows.
AMOUNT = struct.Struct(">I?H")


def genesis_funds(byron, shelley):
    """{(txid, index): (address hex, lovelace)} of the outputs that no block makes."""
    if byron.get("avvmDistr"):
        raise Bad("the Byron genesis has AVVM balances: their outputs are not derived here")
    funds = [(utxo.base58(text), coin) for text, coin in byron.get("nonAvvmBalances", {}).items()]
    funds += [(bytes.fromhex(text), coin) for text, coin in shelley.get("initialFunds", {}).items()]
    return {(utxo.blake2b(address), 0): (address.hex(), int(coin)) for address, coin in funds}


def header_link(header):
    """(block number, slot, previous hash or None) of a Shelley or later header [body, KES]."""
    reader = utxo.Cbor(header)
    if reader.head() != (4, 2) or reader.head() not in ((4, 10), (4, 15)):
        raise Bad("an unknown block header")
    number, slot, previous = reader.head(), reader.head(), reader.head()
    if number[0] or slot[0] or previous not in ((2, 32), (7, 22)):
        raise Bad("an unknown block header")
    return number[1], slot[1], None if previous[0] == 7 else bytes(reader.take(32))


def blocks(immutable, chunks):
    """(number, slot, header hash, block or None) of each block of the first `chunks` chunks in
    chain order, checked against the secondary index and linked to the block before it. A Shelley
    or later block without transactions is not parsed (None)."""
    last = None
    for chunk in range(chunks):
        table = (immutable / f"{chunk:05}.secondary").read_bytes()
        if len(table) % utxo.SECONDARY.size:
            raise Bad(f"chunk {chunk}: a partial secondary index")
        data = memoryview((immutable / f"{chunk:05}.chunk").read_bytes())
        entries = list(utxo.SECONDARY.iter_unpack(table))
        ends = [entry[0] for entry in entries[1:]] + [len(data)]
        for (start, header_at, header_size, crc, digest, _), end in zip(entries, ends):
            raw = data[start:end]
            if not start < end <= len(data) or binascii.crc32(raw) != crc or raw[0] != 0x82:
                raise Bad(f"chunk {chunk}: block {digest.hex()} does not match its index")
            block = None
            if raw[1] >= 2:
                header = raw[header_at:header_at + header_size]
                if hashlib.blake2b(header, digest_size=32).digest() != digest:
                    raise Bad(f"chunk {chunk}: the header of block {digest.hex()} has another hash")
            if raw[1] >= 2 and raw[header_at + header_size] == 0x80:  # no transaction bodies
                number, slot, previous = header_link(header)
            else:
                block = values.parse_block(raw, digest.hex())
                number, slot = block.number, block.slot
                previous = None if block.previous is None else bytes.fromhex(block.previous)
            if last is not None and previous != last:
                raise Bad(f"chunk {chunk}: block {digest.hex()} does not follow the block before it")
            last = digest
            yield number, slot, digest, block


def output_parts(output):
    """The address and value items of a TxOut."""
    if output[0] >> 5 == 4:  # [address, value, ? datum hash]; in Byron [address, coin]
        return utxo.array(output, 2, 3)[:2]
    found = utxo.fields(output)
    return found[0], found[1]


def address_of(item, era):
    """The address column (tools/state/utxo.py) of the address item of a TxOut of era `era`."""
    return bytes(item if era < 2 else utxo.bytestring(item)).hex()


class Walk:
    """The transactions of each address, written to `spill`, the values of the outputs that they
    make and spend there, written to `amounts`, and the outputs not yet spent."""

    def __init__(self, funds, spill, amounts):
        self.spill, self.amounts, self.transactions = spill, amounts, 0
        self.ids, self.counts = {}, []  # address hex: number; transactions of each number
        # (txid, index): (address number, block number, tx index, block hash, era, TxOut), or
        # (address number,) for a genesis output.
        self.live = {key: (self.ident(address),) for key, (address, _) in funds.items()}

    def ident(self, address):
        number = self.ids.get(address)
        if number is None:
            number = self.ids[address] = len(self.counts)
            self.counts.append(0)
        return number

    def amount(self, ident, spent, item):
        self.amounts.write(AMOUNT.pack(ident, spent, len(item)))
        self.amounts.write(item)

    def add(self, number, slot, digest, block):
        for tx in block.txs:
            touched = set()
            for key in tx.spends:
                if (spent := self.live.pop(key, None)) is None:
                    raise Bad(f"{tx.id} spends {key[0]}#{key[1]}, which no earlier block or genesis "
                              "made: the chunks do not start at the first block")
                touched.add(spent[0])
                if len(spent) > 1:  # not a genesis output, whose address is never chosen
                    self.amount(spent[0], True, output_parts(spent[5])[1])
            for index, output in tx.creates.items():
                address, item = output_parts(output)
                ident = self.ident(address_of(address, block.era))
                # A copy: a view would keep its whole chunk in memory.
                self.live[tx.id, index] = ident, number, tx.index, digest, block.era, bytes(output)
                self.amount(ident, False, item)
                touched.add(ident)
            txid = bytes.fromhex(tx.id)
            for ident in touched:
                self.counts[ident] += 1
                self.spill.write(RECORD.pack(ident, number, tx.index, slot, tx.valid, txid))
            self.transactions += 1


def check_ledger(walk, funds, rows):
    """Fail unless the outputs that the walk leaves unspent are those of the node, `rows`."""
    if walk.live.keys() != rows.keys():
        missing, extra = rows.keys() - walk.live.keys(), walk.live.keys() - rows.keys()
        raise Bad(f"the blocks and utxo.cbor differ: {len(missing)} outputs of the node are not in "
                  f"the blocks, {len(extra)} of the blocks are not in utxo.cbor, e.g. "
                  f"{sorted(missing | extra)[:3]}")
    for key, output in walk.live.items():
        made = ((*funds[key], "-", "-", "-") if len(output) == 1
                else values.columns(output[5], output[4]))
        if made != rows[key]:
            raise Bad(f"{key[0]}#{key[1]}: the blocks and utxo.cbor differ")


def records(spill, numbers):
    """{address number: its records, in chain order} of the chosen addresses."""
    found = {number: bytearray() for number in numbers}
    spill.seek(0)
    while part := spill.read(RECORD.size << 15):
        for at in range(0, len(part), RECORD.size):
            if (data := found.get(int.from_bytes(part[at:at + 4]))) is not None:
                data += part[at:at + RECORD.size]
    return found


def add_value(total, coin, column):
    """Add the coin and the assets column of an output to `total`, {unit: quantity}."""
    total["lovelace"] += coin
    for policy, name, quantity in values.assets(column):
        total[policy + name] += quantity


def totals(amounts, numbers):
    """{address number: (received, spent)} of the chosen addresses, each {unit: quantity}."""
    found = {number: (collections.Counter(), collections.Counter()) for number in numbers}
    amounts.seek(0)
    while head := amounts.read(AMOUNT.size):
        number, spent, size = AMOUNT.unpack(head)
        item = amounts.read(size)
        if (sums := found.get(number)) is not None:
            add_value(sums[spent], *utxo.value(item))
    return found


def amount_list(total):
    """The amounts of `total` as /total lists them: lovelace, then each asset by policy and name."""
    units = sorted(total.keys() - {"lovelace"})  # one length of policy: the order of the bytes
    return [{"unit": unit, "quantity": str(total[unit])} for unit in ("lovelace", *units)]


class Rows:
    """The transactions of one address in chain order."""

    def __init__(self, data, chain):
        self.data, self.chain = data, chain
        self.numbers = array.array("I", (record[1] for record in RECORD.iter_unpack(data)))

    def __len__(self):
        return len(self.numbers)

    def row(self, at):
        _, number, index, slot, _, txid = RECORD.unpack_from(self.data, at * RECORD.size)
        return {"tx_hash": txid.hex(), "tx_index": index, "block_height": number,
                "block_time": self.chain.time(slot)}

    def bound(self, at):
        _, number, index, *_ = RECORD.unpack_from(self.data, at * RECORD.size)
        return f"{number}:{index}"


def page_of(low, high, page, descending, count):
    """The positions of one page of the rows [low, high), in the order of the page."""
    skip = (page - 1) * count
    if descending:
        top = high - 1 - skip
        return range(top, max(top - count, low - 1), -1)
    return range(low + skip, min(low + skip + count, high))


def path_of(base, count, order="asc", page=1, start=None, end=None):
    query = [f"{name}={value}" for name, value, default in
             (("from", start, None), ("to", end, None), ("order", order, "asc"),
              ("count", count, values.PAGE), ("page", page, 1)) if value != default]
    return base + ("?" + "&".join(query) if query else "")


def paged(add, leave, name, base, total, count, items):
    """The first page of both orders and the middle and last page of `total` entries; `items` turns
    positions into the answer."""
    pages = -(-total // count)
    add(name, path_of(base, count), items(page_of(0, total, 1, False, count)))
    add(f"{name}-desc", path_of(base, count, order="desc"),
        items(page_of(0, total, 1, True, count)))
    middle = (pages + 1) // 2
    if middle > 1:
        add(f"{name}-middle", path_of(base, count, page=middle),
            items(page_of(0, total, middle, False, count)))
    if pages > 1:
        add(f"{name}-last", path_of(base, count, page=pages),
            items(page_of(0, total, pages, False, count)))
    else:
        leave(f"{name} middle and last page", f"the {total} entries fit one page")


def history_requests(add, leave, label, base, rows, count):
    """Pages of /transactions and /txs, and from/to ranges, of an address with these rows."""
    total, numbers = len(rows), rows.numbers

    def listed(positions):
        return [rows.row(at) for at in positions]

    transactions = f"{base}/transactions"
    paged(add, leave, f"{label}-transactions", transactions, total, count, listed)
    middle = max(1, (-(-total // count) + 1) // 2)
    add(f"{label}-txs", path_of(f"{base}/txs", count, page=middle),
        [rows.row(at)["tx_hash"] for at in page_of(0, total, middle, False, count)])

    def ranged(name, low, high, *, start=None, end=None, order="asc", page=1):
        """A page of the rows [low, high) that from=start and to=end select."""
        add(f"{label}-{name}", path_of(transactions, count, order, page, start, end),
            listed(page_of(low, high, page, order == "desc", count)))

    # Both bounds name one transaction: the rows from a quarter to three quarters.
    low, high = total // 4, 3 * total // 4
    start, end = rows.bound(low), rows.bound(high)
    ranged("range", low, high + 1, start=start, end=end)
    ranged("range-desc", low, high + 1, start=start, end=end, order="desc")
    if high + 1 - low > count:
        ranged("range-page-2", low, high + 1, start=start, end=end, page=2)
    # Whole-block bounds: the newest rows up to an old block, and the rows from a middle one on.
    old = numbers[min(total, count) - 1]
    upto = bisect.bisect_right(numbers, old)
    if upto < total:
        ranged("range-to-old", 0, upto, end=old, order="desc")
    else:
        leave(f"{label}-range-to-old", "no history after the block of the oldest page")
    block = numbers[total // 2]
    if since := bisect.bisect_left(numbers, block):
        ranged("range-from", since, total, start=block)
    else:
        leave(f"{label}-range-from", "the middle block is the first one")
    tie = next((at for at in range(1, total) if numbers[at] == numbers[at - 1]), None)
    if tie is None:
        leave(f"{label}-range-tie", "no block holds two transactions of the address")
        return
    bound, block = rows.bound(tie), numbers[tie]
    ranged("range-tie", tie, tie + 1, start=bound, end=bound)
    ranged("range-block", bisect.bisect_left(numbers, block), bisect.bisect_right(numbers, block),
           start=block, end=block)


def build(args):
    state = values.load_state(args.state)
    immutable = args.immutable or os.environ.get("REFERENCE_IMMUTABLE")
    if not immutable:
        raise Bad("give --immutable, or run inside tools/reference/reference.py")
    immutable = Path(immutable)
    if (immutable / "immutable").is_dir():
        immutable /= "immutable"
    chunks = args.chunks or sum(1 for _ in immutable.glob("*.secondary"))
    if chunks < 1:
        raise Bad(f"{immutable} holds no chunk")
    slot, header_hash = reference.expected_tip(immutable, chunks)
    point = {"slot": slot, "id": header_hash.hex(), "height": state.point["block"]}
    if (slot, point["id"]) != (state.point["slot"], state.point["hash"]):
        raise Bad(f"the {chunks} chunks end at slot {slot} {point['id']}, the state is at slot "
                  f"{state.point['slot']} {state.point['hash']}")
    chain = values.Chain(state.shelley, state.byron, values.byron_epochs(immutable, chunks))
    if chain.epoch(slot) != state.document["epoch"]:
        raise Bad(f"the genesis files put slot {slot} in epoch {chain.epoch(slot)}, epoch.json in "
                  f"{state.document['epoch']}")
    funds = genesis_funds(state.byron, state.shelley)
    rows = {key: utxo.tx_out(output) for key, output in state.utxos.items()}
    held = collections.defaultdict(list)  # address: its unspent outputs at the point
    for key in rows:
        held[rows[key][0]].append(key)

    args.out.mkdir(parents=True)
    started, read = time.monotonic(), 0
    with tempfile.TemporaryFile(dir=args.out) as spill, \
            tempfile.TemporaryFile(dir=args.out) as amounts:
        walk = Walk(funds, spill, amounts)
        number = digest = None
        for number, at_slot, digest, block in blocks(immutable, chunks):
            read += 1
            if block:
                walk.add(number, at_slot, digest, block)
            if not read % 1_000_000:
                print(f"busy: {read} blocks, {walk.transactions} transactions, "
                      f"{time.monotonic() - started:.0f} s", file=sys.stderr, flush=True)
        if (number, digest) != (point["height"], header_hash):
            raise Bad(f"the tip block has number {number}, point.json {point['height']}")
        check_ledger(walk, funds, rows)

        funded = {address for address, _ in funds.values()}
        largest = max((a for a in held if a not in funded),
                      key=lambda a: (len(held[a]), a), default=None)
        active = max((a for a in walk.ids if a not in funded),
                     key=lambda a: (walk.counts[walk.ids[a]], a), default=None)
        if largest is None or active is None:
            raise Bad("no address outside the genesis funds has an output")
        chosen = {largest: "largest"}
        chosen.setdefault(active, "active")
        numbers = [walk.ids[address] for address in chosen]
        found, sums = records(spill, numbers), totals(amounts, numbers)

    (args.out / "expected").mkdir()
    draft, left_out, subjects = values.Draft("blockfrost", "blockfrost-busy"), [], {}

    def leave(item, reason):
        left_out.append({"item": item, "reason": reason})

    if skipped := [a for a in funded
                   if (a in held and len(held[a]) >= len(held[largest]))
                   or walk.counts[walk.ids[a]] >= walk.counts[walk.ids[active]]]:
        leave("genesis addresses", "as large or as active as a chosen address, but their history "
              "has genesis rows that no block holds: "
              + ", ".join(sorted(values.address_text(a) for a in skipped)))
    mainnet = state.shelley["networkId"] == "Mainnet"
    for address, label in chosen.items():
        number = walk.ids[address]
        history = Rows(found.pop(number), chain)
        received, spent = sums.pop(number)
        base = f"/addresses/{values.address_text(address)}"
        # Creation order: block, transaction index, output index.
        outputs = sorted(held.get(address, ()), key=lambda key: (*walk.live[key][1:3], key[1]))
        balance, holding = collections.Counter(), collections.defaultdict(list)  # unit: outputs
        for key in outputs:
            _, coin, column, _, _ = rows[key]
            add_value(balance, coin, column)
            for policy, name, _ in values.assets(column):
                holding[policy + name].append(key)
        if received != spent + balance:
            raise Bad(f"{label}: the outputs received less those spent are not the unspent ones")
        failed = {record[1:3] for record in RECORD.iter_unpack(history.data) if not record[4]}
        returns = sum(walk.live[key][1:3] in failed for key in outputs)  # collateral returns
        roles = [role for role, subject in (("largest", largest), ("active", active))
                 if subject == address]
        subjects[label] = {
            "roles": roles, "address": values.address_text(address),
            "transactions": len(history),
            "failed_transactions": sum(not r[4] for r in RECORD.iter_unpack(history.data)),
            "unspent_outputs": len(outputs),
            "unspent_collateral_returns": returns,
            "native_assets_received": len(received.keys() - {"lovelace"}),
            "native_assets_unspent": len(holding),
            "first_block": history.numbers[0], "last_block": history.numbers[-1],
            "oldest_unspent_block": walk.live[outputs[0]][1] if outputs else None,
            "newest_unspent_block": walk.live[outputs[-1]][1] if outputs else None}

        def add(name, path, expected, unordered=()):
            route = path.partition("?")[0]
            source = ("utxo.cbor, in the order of the blocks that made the outputs"
                      if "/utxos" in route else "utxo.cbor" if route in (base, f"{base}/extended")
                      else "each output of the blocks from the first one, checked against utxo.cbor"
                      if route == f"{base}/total"
                      else "the transactions of every block from the first one")
            draft.add("large", name, source, {"path": path}, expected, unordered=unordered)

        view = SimpleNamespace(rows=rows, utxos=state.utxos, mainnet=mainnet,
                               by_address={address: held.get(address, [])})
        if isinstance(epoch.stake_reference(address), tuple):
            for item in ("address", "extended"):
                leave(f"{label}-{item}", "a pointer address: its stake address needs the "
                      "certificates")
        else:
            summary = values.Facts.bf_address(view, address)
            add(f"{label}-address", base, summary, ["/amount"])
            if holding:
                leave(f"{label}-extended", "an unspent output holds a native asset, whose decimals "
                      "and metadata are not from the blocks")
            elif returns:
                leave(f"{label}-extended", "backend-ryo 97ed267 leaves the unspent collateral "
                      "returns of failed transactions out of the amount")
            else:
                lovelace = summary["amount"][0] | {"decimals": 6, "has_nft_onchain_metadata": False}
                add(f"{label}-extended", f"{base}/extended", summary | {"amount": [lovelace]})
        add(f"{label}-total", f"{base}/total", {
            "address": values.address_text(address), "received_sum": amount_list(received),
            "sent_sum": amount_list(spent), "tx_count": len(history)})

        def utxo_pages(item, route, keys):
            """Pages of the unspent outputs `keys`, which are in creation order."""

            def entries(positions):
                view.newest = [(SimpleNamespace(hash=walk.live[keys[at]][3].hex()), keys[at])
                               for at in positions]
                found_utxos = values.Facts.bf_address_utxos(view, address, ascending=False)
                return found_utxos[1] if found_utxos else []

            paged(lambda name, path, expected: add(name, path, expected, ["/*/amount"]), leave,
                  f"{label}-{item}", f"{base}/{route}", len(keys), args.count, entries)

        utxo_pages("utxos", "utxos", outputs)
        history_requests(add, leave, label, base, history, args.count)
        utxo_pages("utxos-lovelace", "utxos/lovelace",
                   [key for key in outputs if rows[key][2] == "-"])
        if holding:
            unit = min(holding, key=lambda unit: (-len(holding[unit]), unit))
            utxo_pages("utxos-asset", f"utxos/{unit}", holding[unit])
        elif gone := sorted(received.keys() - {"lovelace"}):
            add(f"{label}-utxos-asset", f"{base}/utxos/{gone[0]}", [])
            leave(f"{label}-utxos-asset pages", "no unspent output holds a native asset; the "
                  "request asks for one that the address spent")
        else:
            leave(f"{label}-utxos-asset", "the address never received a native asset")

    source = (f"tools/apilab/busy.py: {state.point['network']} blocks of {chunks} chunks from the "
              f"first to slot {slot} {point['id']}, and the ledger state of cardano-node "
              f"{state.point['node']} there (sources.json); never Marrow or Dingo")
    draft.write(args.out, state.point["network"], point, source)
    values.write(args.out / "sources.json", {
        "schema": SCHEMA, "network": state.point["network"], "point": point, "chunks": chunks,
        "byron_epochs": chain.byron_epochs, "blocks_read": read,
        "transactions_read": walk.transactions, "addresses": len(walk.ids),
        "unspent_outputs": len(rows), "genesis_outputs": len(funds), "page_count": args.count,
        "checked": "each block against its secondary index and the block before it; the blocks "
                   "and the genesis funds leave exactly the outputs of utxo.cbor; the outputs "
                   "that a chosen address received, less those that it spent, are its unspent ones",
        "state_sha256": state.sha256, "subjects": subjects, draft.stem: draft.sources,
        "left_out": left_out})
    print(f"point slot {slot} {point['id']} block {point['height']}; {read} blocks and "
          f"{walk.transactions} transactions read in {time.monotonic() - started:.0f} s")
    for label, subject in subjects.items():
        print(f"{label}: {subject['address']} ({' and '.join(subject['roles'])}): "
              f"{subject['transactions']} transactions, {subject['unspent_outputs']} unspent "
              f"outputs ({subject['unspent_collateral_returns']} collateral returns), "
              f"{subject['native_assets_received']} native assets received, "
              f"{subject['native_assets_unspent']} unspent")
    print(f"{len(draft.requests)} requests; files in {args.out}")
    for entry in left_out:
        print(f"left out {entry['item']}: {entry['reason']}")
    return 0


def main(argv=None):
    def page_count(text):
        number = int(text)
        if not 1 <= number <= values.PAGE:
            raise argparse.ArgumentTypeError(f"1 to {values.PAGE}")
        return number

    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state", type=Path, required=True,
                        help="a folder that values.py record wrote")
    parser.add_argument("--out", type=Path, required=True, help="the new folder of the files")
    parser.add_argument("--immutable", help="default: $REFERENCE_IMMUTABLE")
    parser.add_argument("--chunks", type=int, help="chunks of --immutable (default: all)")
    parser.add_argument("--count", type=page_count, default=values.PAGE,
                        help=f"entries of a page (default: {values.PAGE})")
    args = parser.parse_args(argv)
    try:
        return build(args)
    except (Bad, reference.Failure, workload.Refused, OSError, ValueError, KeyError) as error:
        print(f"busy: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
