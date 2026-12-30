#!/usr/bin/env python3
"""Pages and ranges of the Blockfrost address history of one `serve` relay in the private reference
network. Every expected page is a slice of what the blocks of the stock ImmutableDB hold, never of
what Marrow answers. Nothing is submitted. Run it in tools/reference/reference.py:

    reference.py --network prime-testnet --source DIR --chunks 65 -- \\
        python3 tests/api_pages.py .build/bin/marrow

The subjects are the address with the most transactions, and the address with the most blocks that
hold two of its transactions. Both orders of /addresses/{address}/transactions, /txs and /utxos are
read page by page: each page holds its slice, and the page after the last one is empty. In a block
with two transactions of an address, `from` and `to` with an index select one of them, without an
index both, and a page boundary between them loses and repeats nothing. As in
blockfrost-backend-ryo 97ed267, `from` and `to` are `block[:index]` and inclusive.

The prefix needs an address with more than 100 transactions and one with two transactions in one
block; prime-testnet has both in 65 chunks. Exit status: 0 passed, 1 a check failed, 2 the prefix
lacks these.
"""
import argparse
from fractions import Fraction
import json
import math
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import time

import builtin_api as api  # tests/builtin_api.py: the stock chain model and the Blockfrost transport
from api_recovery import address_history

relay = api.relay


def walk(path, wanted, count, query='', view=lambda body: body):
    """In both orders each page of `count` entries is its slice of `wanted`, and the page after the
    last one is empty."""
    for order, entries in (('asc', wanted), ('desc', wanted[::-1])):
        for page in range(1, (len(entries) + count - 1) // count + 2):
            url = f'{path}?{query}order={order}&count={count}&page={page}'
            api.expect(url, view(api.blockfrost(url)), entries[(page - 1) * count:page * count])


def split(path, wanted, after):
    """In both orders the two pages around a boundary between entries `after - 1` and `after`."""
    for order, entries, at in (('asc', wanted, after), ('desc', wanted[::-1], len(wanted) - after)):
        count = max(size for size in range(1, 101) if at % size == 0)
        for page in (at // count, at // count + 1):
            url = f'{path}?order={order}&count={count}&page={page}'
            api.expect(url, api.blockfrost(url), entries[(page - 1) * count:page * count])


def within(path, rows, start, end):
    """The pages of /transactions from `start` through `end`. A bound is (block,) or (block, index);
    without an index it takes its whole block."""
    low = (*start, 0)[:2] if start else (0, 0)
    high = (*end, math.inf)[:2] if end else (math.inf, 0)
    query = ''.join(f'{name}={":".join(map(str, bound))}&'
                    for name, bound in (('from', start), ('to', end)) if bound)
    wanted = [row for row in rows if low <= (row['block_height'], row['tx_index']) <= high]
    walk(f'{path}/transactions', wanted, min(100, len(wanted) // 3 + 1), query)


def exercise(args, info, work):
    name = info['profile']
    manifest = json.loads(api.reference.MANIFEST.read_bytes())
    files = next(p for p in manifest['profiles'] if p['name'] == name)['genesis']
    config = Path(os.environ['REFERENCE_CONFIG'])
    byron = json.loads((config.parent / files['byron']['path']).read_bytes())
    genesis = json.loads((config.parent / files['shelley']['path']).read_bytes(), parse_float=Fraction)
    chain = api.Chain(Path(os.environ['REFERENCE_IMMUTABLE']), info['chunks'], byron, genesis)
    tip = chain.blocks[-1]
    api.expect('oracle: the chunks end at the stock tip', [tip.slot, tip.hash, tip.number],
               [info['tip'][key] for key in ('slot', 'hash', 'block')])

    # Genesis funds add rows that no block holds: their addresses are no subjects.
    funded = {output.address for output, place in chain.outputs.values() if place is None}
    history = {address: rows for address, (rows, _, _) in address_history(chain).items() if address not in funded}
    # Positions of the second of two transactions of an address in one block.
    ties = {address: [i for i in range(1, len(rows)) if rows[i - 1][1] is rows[i][1]]
            for address, rows in history.items()}
    busy = max(history, key=lambda a: (len(history[a]), a), default=None)
    tied = max(history, key=lambda a: (len(ties[a]), len(history[a]), a), default=None)
    if busy is None or len(history[busy]) <= 100 or not ties[tied]:
        print(f'{name}: {info["chunks"]} chunks lack an address with more than 100 transactions or two '
              'transactions of an address in one block: use more chunks', file=sys.stderr)
        raise SystemExit(2)
    subjects = list(dict.fromkeys((busy, tied)))

    stock = api.Stock(info, 18 if name.startswith('prime-') else 20, subjects, [])
    api.expect('oracle: stock tip', [stock.point[0], stock.point[1].hex(), stock.height],
               [tip.slot, tip.hash, tip.number])
    unspent = chain.unspent(len(chain.blocks) - 1)
    api.need({ref: o for ref, (o, _) in unspent.items() if o.address in subjects} == stock.utxo,
             'oracle: the chain model disagrees with the stock UTxO at the tip')
    paths = {a: f'/addresses/{api.address_text(a)}' for a in subjects}
    rows = {a: [{'tx_hash': tx.id, 'tx_index': tx.index, 'block_height': block.number,
                 'block_time': stock.time(block.slot)} for tx, block in history[a]] for a in subjects}
    hashes = {a: [row['tx_hash'] for row in rows[a]] for a in subjects}
    held = {a: [] for a in subjects}
    for _, ref, address in sorted((place, ref, o.address) for ref, (o, place) in unspent.items()
                                  if o.address in subjects):
        held[address].append(ref)
    for a in subjects:
        print(f'{name}: subject {paths[a]}: {len(rows[a])} transactions, {len(ties[a])} in the block of the one '
              f'before, {len(held[a])} unspent outputs', flush=True)

    def pages():
        for a in subjects:
            count = min(100, len(rows[a]) // 5 + 1)
            walk(f'{paths[a]}/transactions', rows[a], count)
            walk(f'{paths[a]}/txs', hashes[a], count)
            for part in ('transactions', 'txs'):
                url = f'{paths[a]}/{part}?page=21474836'  # the largest page number
                api.expect(url, api.blockfrost(url), [])

    def unspent_pages():
        for a in subjects:
            walk(f'{paths[a]}/utxos', held[a], min(100, len(held[a]) // 5 + 1),
                 view=lambda body: [(e['tx_hash'], e['output_index']) for e in body])

    def one_block():
        path = paths[tied]
        for at in ties[tied][:1] + ties[tied][1:][-1:]:
            split(f'{path}/transactions', rows[tied], at)
            split(f'{path}/txs', hashes[tied], at)
            block = rows[tied][at]['block_height']
            first, second = rows[tied][at - 1]['tx_index'], rows[tied][at]['tx_index']
            for start, end in (((block,), (block,)), ((block, first), (block, first)),
                               ((block, second), (block, second)), (None, (block, first)),
                               ((block, second), None), (None, (block,)), ((block,), None),
                               ((block, second + 1), None)):
                within(path, rows[tied], start, end)
            api.blockfrost(f'{path}/transactions?from={block}:{second}&to={block}:{first}', 400)

    def ranges():
        for a in subjects:
            low, high = rows[a][len(rows[a]) // 4], rows[a][3 * len(rows[a]) // 4]
            for start, end in (
                    ((low['block_height'], low['tx_index']), (high['block_height'], high['tx_index'])),
                    ((low['block_height'] + 1,), (high['block_height'] - 1,)),  # bounds between rows
                    ((0,), (tip.number + 1000,)),  # clipped to the history
                    ((tip.number + 1,), None), (None, (0,))):  # outside it
                within(paths[a], rows[a], start, end)
            api.blockfrost(f'{paths[a]}/transactions?from={high["block_height"]}&to={low["block_height"]}', 400)

    upstream = work / 'topology.json'
    upstream.write_text(json.dumps(relay.topology(name, info['port'])))
    sock = work / 'node.socket'
    command = api.serve_command(args.binary, config, upstream, work / 'ledger', sock)
    failures = []
    with relay.running(command, work, 'marrow', signal.SIGTERM) as process:
        relay.wait_tip(process, sock, info['magic'], 18 if name.startswith('prime-') else 20,
                       [tip.slot, bytes.fromhex(tip.hash)], args.timeout)
        print(f'{name}: {api.wait_for_index(process, tip, args.index_timeout)}', flush=True)
        for label, body in (('transaction pages', pages), ('UTxO pages', unspent_pages),
                            ('transactions of one block', one_block), ('from/to ranges', ranges)):
            relay.check_running(process)
            begin = time.monotonic()
            try:
                body()
            except api.FAILURES as error:
                failures.append(label)
                print(f'{name}: FAIL {label}: {type(error).__name__}: {error}', flush=True)
            else:
                print(f'{name}: ok {label} ({time.monotonic() - begin:.1f} s)', flush=True)
    if failures:
        log = (work / 'marrow.log').read_text(errors='replace')
        print(f'{name}: end of the relay log:\n{log[-4000:]}', file=sys.stderr)
        raise SystemExit(f'{name}: {len(failures)} checks failed: {", ".join(failures)}')
    print(f'{name}: Blockfrost address pages passed at block {tip.number}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', type=Path, help='the marrow binary under test')
    parser.add_argument('--timeout', type=int, default=600, help='seconds for the relay to reach the stock tip')
    parser.add_argument('--index-timeout', type=int, default=900,
                        help='seconds for the Blockfrost history index to reach the tip')
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    if not args.binary.is_file():
        parser.error(f'no binary at {args.binary}')
    if 'REFERENCE_READY' not in os.environ:
        parser.error('run this test inside tools/reference/reference.py')
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        parser.error('run this test inside the isolated network of tools/reference/reference.py')
    if not info['profile'].startswith(('prime-', 'vector-')):
        parser.error('use a Prime or Vector profile')
    with tempfile.TemporaryDirectory(prefix='marrow-api-pages-') as directory:
        exercise(args, info, Path(directory).resolve())


if __name__ == '__main__':
    main()
