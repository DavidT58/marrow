#!/usr/bin/env python3
"""An upgrade of the Blockfrost history and the way back, with two `marrow` builds on one data
directory, in the private reference network. The build under test reads the ledger database of the
prior build and has a newer history format. Opt-in: the repository holds no
prior build. Run it in tools/reference/reference.py:

    reference.py --network prime-testnet --source DIR --chunks 65 -- \\
        python3 tests/api_upgrade.py --prior PRIOR/bin/marrow --current .build/bin/marrow

65 chunks hold transactions, stake certificates and a mint; the first transaction is in chunk 27.

1. The prior build syncs from the stock node with Blockfrost on. After a restart without a peer
   its history is current. Its replies equal the stock blocks and the stock node; they are
   recorded, with the files of its history.
2. The build under test, without a peer, builds its own history from the ledger database. While it
   is behind, its history routes answer 503. SIGKILL during that catch-up.
3. A restart without a peer resumes the catch-up. Compare each reply with the earlier one
   and the initial certificates of the network.
4. Remove the new history and build it again from origin. Compare the replies again.
5. The prior build, without a peer, finds its history current and gives the recorded replies.

Storage is checked by file: in steps 2 to 4 nothing of the prior history changes (inode, mode,
size, times, content), and in step 5 nothing of the new history. Both builds write the one ledger
database, so it is checked by answers only: under each build Ogmios equals the stock node.
Use a prefix where the only expected differences are the initial certificates. Format 3
added CIP-68 metadata. Format 4 adds initial transaction records and changes stake pages.
Format 5 includes Byron boundary blocks in epoch totals and pages. It omits cost_models_raw
before Alonzo. Format 6 adds Calidus registrations and counts DRep activity from certificates
and votes. The Prime testnet prefix starts in Babbage and has no CIP-68 datum, Calidus key
or DRep. Print each unexpected difference.

Exit status: 0 passed; 1 a check failed; 2 wrong arguments, not run in reference.py, or a prefix
without a transaction or too short for a forced stop. reference.py exits with 125 when the
reference fails.
"""
import argparse
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import sys
import tempfile

import api_recovery as recovery  # tests/api_recovery.py: relay lifecycle and history checks
import builtin_api as api  # tests/builtin_api.py: the stock chain model and the API checks

relay = api.relay


def indexes(database):
    """{format: directory} of the history indexes in the data directory."""
    found = {}
    for entry in (database / 'blockfrost').iterdir():
        match = re.fullmatch(r'history-v([0-9]+)', entry.name)
        api.need(match and entry.is_dir() and not entry.is_symlink(), f'not a history index: {entry.name}')
        found[int(match[1])] = entry
    return found


def inventory(index):
    """Of the index directory and of each entry in it, all that a write, a replacement or a
    change of metadata alters: inode, mode, size, times and content."""
    found = {}
    for path in [index, *index.rglob('*')]:
        info = path.lstat()
        content = hashlib.sha256(path.read_bytes()).hexdigest() if stat.S_ISREG(info.st_mode) else None
        found[str(path.relative_to(index))] = (info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns,
                                               info.st_ctime_ns, content)
    return found


def untouched(label, index, before):
    now = inventory(index)
    changed = sorted(name for name in before.keys() | now.keys() if before.get(name) != now.get(name))
    api.need(not changed, f'{label}: {index.name} changed: {", ".join(changed)}')


def described(index, found):
    files = [entry for entry in found.values() if entry[-1]]
    return f'{index.name} ({len(files)} files, {sum(entry[2] for entry in files)} bytes)'


def replies(paths):
    return {path: api.get(path) for path in paths}


def same(label, wanted, found):
    """Each reply equals the recorded one. Every difference is printed before the check fails."""
    differ = sorted(path for path in wanted.keys() | found.keys()
                    if api.text(wanted.get(path)) != api.text(found.get(path)))

    def shown(path, reply):
        text = api.text(reply)
        # The CBOR of a signed transaction is not printed.
        return f'sha256 {hashlib.sha256(text.encode()).hexdigest()}' if path.endswith('/cbor') else text[:600]

    for path in differ[:20]:
        print(f'{label}: GET {path}\n    recorded {shown(path, wanted.get(path))}\n'
              f'    now      {shown(path, found.get(path))}', file=sys.stderr)
    api.need(not differ, f'{label}: {len(differ)} of {len(wanted)} replies differ')


def upgraded_answers(original, genesis, start):
    """Format 4 includes the initial registrations that earlier formats omitted."""
    wanted = original.copy()
    for path, event in api.initial_history(genesis, start):
        if path in original:
            status, rows = original[path]
            api.expect(path, status, 200)
            wanted[path] = 200, [event, *rows][:100]
        if path.endswith('/updates'):
            pool = path.removesuffix('/updates')
            if pool in original:
                status, info = original[pool]
                api.expect(pool, status, 200)
                wanted[pool] = 200, dict(info, registration=[api.INITIAL_STAKING, *info['registration']])
    return wanted


def at_tip(tip):
    return lambda m: m['blockfrost_current'] == 1 and m.get('blockfrost_slot') == tip.slot


def exercise(args, info, work):
    name = info['profile']
    manifest = json.loads(api.reference.MANIFEST.read_bytes())
    files = next(p for p in manifest['profiles'] if p['name'] == name)['genesis']
    config = Path(os.environ['REFERENCE_CONFIG'])
    byron = json.loads((config.parent / files['byron']['path']).read_bytes())
    genesis = json.loads((config.parent / files['shelley']['path']).read_bytes(), parse_float=Fraction)
    chain = api.Chain(Path(os.environ['REFERENCE_IMMUTABLE']), info['chunks'], byron, genesis)
    tip, top = chain.blocks[-1], len(chain.blocks) - 1
    api.expect('oracle: the chunks end at the stock tip', [tip.slot, tip.hash, tip.number],
               [info['tip'][key] for key in ('slot', 'hash', 'block')])
    tx_blocks = [index for index, block in enumerate(chain.blocks) if block.txs]
    trigger = min(tx_blocks[0], top - recovery.MARGIN) if tx_blocks else 0
    if trigger < 1:
        print(f'{name}: {info["chunks"]} chunks hold no transaction or leave no room for a forced stop',
              file=sys.stderr)
        raise SystemExit(2)
    chosen = api.choose(chain, genesis['securityParam'])
    stock = api.Stock(info, 18 if name.startswith('prime-') else 20, chosen['watched'], chosen['refs'])
    api.expect('oracle: stock tip', [stock.point[0], stock.point[1].hex(), stock.height],
               [tip.slot, tip.hash, tip.number])
    api.need({ref: o for ref, (o, _) in chain.unspent(top).items() if o.address in set(chosen['watched'])}
             == stock.utxo, 'oracle: the chain model disagrees with the stock UTxO at the tip')
    run = api.Run(chain, stock, genesis, chosen, genesis['securityParam'])
    history = recovery.address_history(chain)
    addresses = sorted(history)[:20]
    first_tx = chain.blocks[tx_blocks[0]].txs[0]
    behind = ['/blocks/latest', f'/blocks/{chain.blocks[1].hash}', f'/blocks/{chain.blocks[trigger].hash}',
              f'/txs/{first_tx.id}', f'/txs/{first_tx.id}/utxos',
              f'/addresses/{api.address_text(addresses[0])}/transactions',
              f'/addresses/{api.address_text(chosen["watched"][0])}/utxos']
    # Blocks around the forced stop, those with transactions, both ends and every 2000th.
    samples = sorted({index for index in (1, top, *tx_blocks[:20], *range(trigger - 2, trigger + 3),
                                          *range(1, top, 2000)) if 0 < index <= top})

    upstream, no_peer = work / 'peer.json', work / 'no-peer.json'
    upstream.write_text(json.dumps(relay.topology(name, info['port'])))
    no_peer.write_text(json.dumps(relay.topology(name, None)))
    database = work / 'ledger'

    def serve(binary, topology):
        return api.serve_command(binary, config, topology, database, work / 'node.socket')

    with recovery.served(serve(args.prior, upstream), work, 'load') as process:
        api.wait_for_ogmios(process, tip, args.timeout)
        recovery.watch(process, at_tip(tip), args.index_timeout)
    found = indexes(database)
    api.need(len(found) == 1, f'the prior build made the histories {sorted(found)}')
    (old_format, old), = found.items()
    print(f'{name}: the prior build synced to block {tip.number} and built {old.name}', flush=True)

    with recovery.served(serve(args.prior, no_peer), work, 'prior') as process:
        metrics = recovery.watch(process, lambda m: True, args.timeout)
        recovery.alone(metrics)
        api.need(at_tip(tip)(metrics), 'the history of the prior build was not current without a peer')
        api.wait_for_ogmios(process, tip, args.timeout)
        recovery.equals_stock(run, history, addresses, samples)
        original = recovery.read_history(chain, addresses, samples)
    kept = inventory(old)
    print(f'{name}: the prior build without a peer equals the stock chain and node; recorded '
          f'{len(original)} replies and {described(old, kept)}', flush=True)

    with recovery.served(serve(args.current, no_peer), work, 'upgrade') as process:
        metrics = recovery.watch(process, lambda m: True, args.timeout)
        recovery.alone(metrics)
        found = indexes(database)
        api.need(len(found) == 2 and max(found) > old_format,
                 f'histories {sorted(found)} after the start of the build under test: it needs a newer format')
        new_format, new = max(found.items())
        recovery.watch(process, recovery.reached(chain.blocks[1].slot), args.index_timeout)
        recovery.catching_up(behind, tip)
        last = recovery.watch(process, recovery.reached(chain.blocks[trigger].slot), args.index_timeout)
        api.need(last['blockfrost_current'] == 0, 'the new history reached the tip before the forced stop')
        untouched('during the catch-up of the build under test', old, kept)
        recovery.forced_stop(process)
    untouched('after SIGKILL during the catch-up', old, kept)
    cursor = int(last['blockfrost_slot'])
    at = {block.slot: block.number for block in chain.blocks}
    print(f'{name}: the build under test, without a peer, builds {new.name}: {len(behind)} history routes 503; '
          f'SIGKILL at block {at[cursor]} of {tip.number}; {old.name} unchanged', flush=True)

    expected = upgraded_answers(original, genesis, stock.time(0)) if old_format < 4 <= new_format else original
    with recovery.served(serve(args.current, no_peer), work, 'resume') as process:
        metrics = recovery.watch(process, lambda m: True, args.timeout)
        recovery.alone(metrics)
        resumed = int(metrics.get('blockfrost_slot', -1))
        api.need(resumed >= cursor, f'committed history lost: resumed at slot {resumed}, stopped at {cursor}')
        api.need(metrics['blockfrost_current'] == 0, 'the history was not behind after the forced stop')
        recovery.catching_up(behind, tip)
        untouched('during the resumed catch-up', old, kept)
        ready = api.wait_for_index(process, tip, args.index_timeout)
        recovery.equals_stock(run, history, addresses, samples)
        upgraded = recovery.read_history(chain, addresses, samples)
        same('the resumed history of the build under test', expected, upgraded)
    untouched('after the resumed catch-up', old, kept)
    print(f'{name}: restarted without a peer, resumed at block {at[resumed]}; {ready}; {len(upgraded)} replies '
          f'match the prior history and genesis; Ogmios equals the stock node; {old.name} unchanged', flush=True)

    shutil.rmtree(new)  # the history of the build under test only
    with recovery.served(serve(args.current, no_peer), work, 'rebuild') as process:
        metrics = recovery.watch(process, lambda m: True, args.timeout)
        recovery.alone(metrics)
        api.need(metrics['blockfrost_current'] == 0, 'the removed history was current at the start')
        ready = api.wait_for_index(process, tip, args.index_timeout)
        same('a clean rebuild by the build under test', expected, replies(expected))
        recovery.ogmios(run)
    untouched('after the clean rebuild', old, kept)
    built = inventory(new)
    print(f'{name}: clean rebuild of {described(new, built)}; {ready}; {len(original)} replies equal; '
          f'{old.name} unchanged', flush=True)

    with recovery.served(serve(args.prior, no_peer), work, 'return') as process:
        metrics = recovery.watch(process, lambda m: True, args.timeout)
        recovery.alone(metrics)
        api.need(at_tip(tip)(metrics), 'the history of the prior build was not current after the upgrade')
        api.wait_for_ogmios(process, tip, args.timeout)
        same('the return to the prior build', original, replies(original))
        recovery.ogmios(run)
    untouched('after the return to the prior build', new, built)
    api.expect('history formats at the end', sorted(indexes(database)), [old_format, new_format])
    print(f'{name}: back on the prior build without a peer: {old.name} current at once, {len(original)} replies '
          f'equal, Ogmios equals the stock node; {new.name} unchanged', flush=True)
    print(f'{name}: history format {old_format} to {new_format} and back passed at block {tip.number}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--prior', type=Path, required=True, help='a marrow build with the older history format')
    parser.add_argument('--current', type=Path, required=True, help='the marrow build under test')
    parser.add_argument('--timeout', type=int, default=600, help='seconds for the sync and for each start')
    parser.add_argument('--index-timeout', type=int, default=900, help='seconds for each history catch-up')
    args = parser.parse_args()
    args.prior, args.current = args.prior.resolve(), args.current.resolve()
    for binary in (args.prior, args.current):
        if not binary.is_file():
            parser.error(f'no binary at {binary}')
    if 'REFERENCE_READY' not in os.environ:
        parser.error('run this test inside tools/reference/reference.py')
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        parser.error('run this test inside the isolated network of tools/reference/reference.py')
    if not info['profile'].startswith(('prime-', 'vector-')):
        parser.error('use a Prime or Vector profile')
    with tempfile.TemporaryDirectory(prefix='marrow-api-upgrade-') as directory:
        exercise(args, info, Path(directory).resolve())


if __name__ == '__main__':
    main()
