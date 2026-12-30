#!/usr/bin/env python3
"""Forced stops of a `serve` relay with the built-in APIs while its Blockfrost history catches up,
in the private reference network. Run it in tools/reference/reference.py:

    reference.py --network prime-testnet --source DIR --chunks 28 -- \\
        python3 tests/api_recovery.py .build/bin/marrow

28 chunks are the shortest Prime testnet prefix with a transaction: its first ones are in chunk 27.
The relay syncs from the stock node with the Blockfrost listener off, so that it has no history
yet. Each later start is on the same database without a peer:

1. The history catches up from origin. Behind the tip, its routes answer 503 while Marrow is live
   and Ogmios is at the tip. SIGKILL once it has committed the block of the first transaction.
2. A killed process loses nothing that it wrote: the history resumes at or above that block, still
   answers 503 and reaches the tip. Its blocks, transactions, UTxOs and address history equal the
   stock blocks, and Ogmios answers equal the stock node's. Then SIGKILL at the ready tip.
3. The history is current at once and gives the same answers. Then SIGTERM.
4. The history index of this test's database is removed. A rebuild from origin gives the same
   answers.
5. A modelled power cut of the history alone: during another rebuild, SIGKILL after a log write
   that no sync covers, then every unsynced byte of the history database is dropped, with the shim
   of tests/relay_restart.py. At most one sync group is lost; the history answers 503 until it has
   caught up and then gives the same answers.

Index progress is read from the `marrow_blockfrost_*` metrics; no delay stands for evidence.
Exit status: 0 passed; 1 a check failed; 2 wrong arguments, not run in reference.py, or a prefix
without a transaction or too short for a forced stop. reference.py exits with 125 when the
reference fails.
"""
import argparse
from collections import Counter, defaultdict
import contextlib
from fractions import Fraction
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

import builtin_api as api  # tests/builtin_api.py: the stock chain model and the API checks
import relay_restart

relay = api.relay

HEALTH_PORT = 12799  # Dingo's default; relay.sync_metrics reads its default metrics port
MARGIN = 256  # blocks left to index, at least, when the forced stop is triggered
GROUP = 128  # pkg/bfhistory SYNC_BLOCKS: the history syncs its log at least every so many blocks


@contextlib.contextmanager
def served(command, work, label, env=None):
    """A relay on the test database for one block. Unless the block saw it end, SIGTERM ends it,
    which must exit 0."""
    log = work / f'{label}.log'
    with log.open('wb') as out:
        process = subprocess.Popen(command, stdout=out, stderr=out, env=env)
    try:
        yield process
        if process.returncode is None:
            relay.check_running(process)
            process.send_signal(signal.SIGTERM)
            api.expect(f'{label}: status after SIGTERM', process.wait(timeout=40), 0)
    except BaseException:
        print(f'{label}: {command}\n{log.read_text(errors="replace")[-4500:]}', file=sys.stderr)
        raise
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def forced_stop(process):
    """SIGKILL: no handler of the relay runs, and it flushes nothing."""
    relay.check_running(process)
    process.kill()
    api.expect('status after SIGKILL', process.wait(timeout=30), -signal.SIGKILL)


def watch(process, accept, timeout):
    """The first metrics with the history state that `accept` takes. The sleep only paces reads."""
    deadline = time.monotonic() + timeout
    while True:
        relay.check_running(process)
        try:
            metrics = relay.sync_metrics()
        except (OSError, http.client.HTTPException, AssertionError):
            metrics = {}
        if 'blockfrost_current' in metrics and accept(metrics):
            return metrics
        found = {key: value for key, value in metrics.items() if key.startswith(('blockfrost', 'recovery'))}
        api.need(time.monotonic() < deadline, f'no awaited history state after {timeout} s: {found}')
        time.sleep(0.005)


def reached(slot):
    """Metrics of a history that has committed the block of `slot`, or has reached the tip."""
    return lambda m: m.get('blockfrost_slot', -1) >= slot or m['blockfrost_current'] == 1


def alone(metrics):
    api.need(metrics.get('sync_sessions_total') == 0 and metrics.get('committed_blocks_total') == 0,
             'a relay without a peer started a sync session or committed a block')


def catching_up(paths, tip):
    """While the history is behind: no history route answers, Marrow is live, Ogmios is at the tip."""
    before = relay.sync_metrics()
    for path in paths:
        status, body = api.get(path)
        api.need(status == 503 and body.get('status_code') == 503,
                 f'GET {path} while the history is behind: {status} {api.text(body)[:600]}')
    health = json.loads(relay.check_http(HEALTH_PORT, '/health', 200))
    api.need(health.get('live') is True, f'/health while the history is behind: {health}')
    api.expect('Ogmios tip while the history is behind', api.http_result('queryNetwork/tip'),
               api.point_json(tip))
    after = relay.sync_metrics()
    for key, expected in (('blockfrost_requests_total', len(paths)), ('ogmios_requests_total', 1)):
        api.expect(key, after[key] - before[key], float(expected))
    api.expect('history errors', after['blockfrost_history_stops_total'], 0.0)
    api.need(0 < after['blockfrost_catchup_seconds_total'] <= after['api_seconds_total'],
             'history catch-up time missing or exceeds the total API time')
    api.need(0 < after['api_max_turn_seconds'] <= after['api_seconds_total'], 'missing API turn time')


def address_history(chain):
    """address -> (rows, received, sent) from the transactions of the stock blocks: rows are
    (transaction, block) in chain order, the sums count lovelace under None."""
    found = defaultdict(lambda: ([], Counter(), Counter()))
    for block in chain.blocks:
        for tx in block.txs:
            spent = [chain.outputs[ref][0] for ref in (tx.inputs if tx.valid else tx.collateral)]
            made = tx.outputs if tx.valid else [tx.collateral_return] if tx.collateral_return else []
            for outputs, side in ((made, 1), (spent, 2)):
                for output in outputs:
                    total = found[output.address][side]
                    total[None] += output.coin
                    total.update(dict(output.assets))
            for address in {output.address for output in (*spent, *made)}:
                found[address][0].append((tx, block))
    return found


def amounts(total):
    assets = tuple(sorted((unit, quantity) for unit, quantity in total.items() if unit is not None))
    return api.units(api.amount(total[None], assets))


def stake_address(address):
    """The reward address of a base address, else None."""
    if address[0] >> 4 > 3:
        return None
    header = (0xf0 if address[0] & 0x20 else 0xe0) | address[0] & 0x0f
    return api.address_text(bytes([header]) + address[29:57])


def ogmios(run):
    run.ogmios_http()  # ledger queries, parameters, genesis and health against the stock node
    run.ogmios_acquired_state()
    run.ogmios_chain_sync()


def equals_stock(run, history, addresses, samples):
    """The answers of both APIs equal the stock ImmutableDB blocks and the stock node."""
    for index in samples:
        block = run.chain.blocks[index]
        run.check_block(index, f'/blocks/{block.hash}')
        run.check_block(index, f'/blocks/{block.number}')
    run.blockfrost_blocks()
    for block in [block for block in run.chain.blocks if block.txs][:20]:
        api.expect(f'/blocks/{block.hash}/txs', api.blockfrost(f'/blocks/{block.hash}/txs'),
                   [tx.id for tx in block.txs][:100])
        for tx in block.txs:
            if tx.valid and block.era >= 2:
                run.check_tx(tx)
    run.blockfrost_addresses()
    run.blockfrost_errors()
    # The history also lists the rows of genesis funds, which no block holds: compare the others.
    genesis_ids = {ref[0] for ref, (_, place) in run.chain.outputs.items() if place is None}
    funded = {output.address for output, place in run.chain.outputs.values() if place is None}
    unspent = [output for output, _ in run.chain.unspent(len(run.chain.blocks) - 1).values()]
    for address in addresses:
        rows, received, sent = history[address]
        path = f'/addresses/{api.address_text(address)}'
        listed = [row for row in api.blockfrost(f'{path}/transactions') if row['tx_hash'] not in genesis_ids]
        api.expect(f'{path}/transactions', listed,
                   [{'tx_hash': tx.id, 'tx_index': tx.index, 'block_height': block.number,
                     'block_time': run.stock.time(block.slot)} for tx, block in rows[:100]])
        api.expect(f'{path}/txs', [tx for tx in api.blockfrost(f'{path}/txs') if tx not in genesis_ids],
                   [tx.id for tx, _ in rows[:100]])
        held = Counter()
        for output in unspent:
            if output.address == address:
                held[None] += output.coin
                held.update(dict(output.assets))
        api.expect(f'{path}: amount', api.units(api.blockfrost(path)['amount']), amounts(held))
        if address not in funded:  # the sums of a funded address count the genesis funds too
            total = api.blockfrost(f'{path}/total')
            api.expect(f'{path}/total',
                       [api.units(total['received_sum']), api.units(total['sent_sum']), total['tx_count']],
                       [amounts(received), amounts(sent), len(rows)])
    ogmios(run)


def answer(path):
    status, body = api.get(path)
    api.need(status in (200, 404), f'GET {path} at the ready tip: {status} {api.text(body)[:600]}')
    return status, body


def read_history(chain, addresses, samples):
    """The answers that a recovered and a rebuilt history must share."""
    paths = ['/blocks/latest', '/blocks/latest/txs', '/genesis', '/network', '/network/eras', '/epochs/latest',
             '/epochs/latest/parameters', '/epochs/0', '/epochs/0/blocks', '/pools', '/pools/extended',
             '/pools/retired', '/pools/retiring', '/assets', '/scripts', '/metadata/txs/labels',
             '/governance/dreps', '/governance/proposals']
    for index in samples:
        block = chain.blocks[index]
        paths += [f'/blocks/{block.hash}', f'/blocks/{block.number}']
        if block.txs:
            paths += [f'/blocks/{block.hash}/{part}' for part in ('txs', 'addresses', 'next', 'previous')]
    for tx in [tx for block in chain.blocks for tx in block.txs][:20]:
        paths += [f'/txs/{tx.id}{part}' for part in
                  ('', '/utxos', '/stakes', '/delegations', '/withdrawals', '/pool_updates', '/pool_retires',
                   '/metadata', '/redeemers', '/cbor')]
    for address in addresses:
        text = api.address_text(address)
        paths += [f'/addresses/{text}{part}' for part in
                  ('', '/extended', '/total', '/utxos', '/txs', '/transactions')]
        if stake := stake_address(address):
            paths += [f'/accounts/{stake}{part}' for part in
                      ('', '/history', '/delegations', '/registrations', '/withdrawals', '/rewards',
                       '/addresses', '/addresses/total', '/utxos', '/transactions')]
    answers = {path: answer(path) for path in paths}
    epoch = answers['/epochs/latest'][1]['epoch']
    derived = [f'/epochs/{epoch}/{part}' for part in ('blocks', 'stakes', 'parameters')]
    derived += [f'/pools/{pool}{part}' for pool in answers['/pools'][1] for part in
                ('', '/history', '/updates', '/delegators', '/relays', '/metadata', '/blocks', '/votes')]
    derived += [f'/assets/{asset["asset"]}{part}' for asset in answers['/assets'][1] for part in
                ('', '/history', '/addresses', '/transactions')]
    answers.update((path, answer(path)) for path in derived)
    return answers


def unchanged(label, recovered):
    for path, wanted in recovered.items():
        api.expect(f'{label}: {path}', api.get(path), wanted)


def remove_history(database):
    """Removes the history index of the test's own database, and nothing else."""
    index = database / 'blockfrost'
    api.need(index.is_dir() and not index.is_symlink()
             and all(re.fullmatch(r'history-v[0-9]+', entry.name) for entry in index.iterdir()),
             f'{index} is not a history index')
    shutil.rmtree(index)


def build_shim(work):
    """The write and sync shim of tests/relay_restart.py."""
    source, library = work / 'fault.c', work / 'fault.so'
    source.write_text(relay_restart.SHIM)
    subprocess.run([os.getenv('CC', 'cc'), '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror', source,
                    '-o', library, '-ldl'], check=True)
    return library


def power_cut(args, work, command, database, slot, shim):
    """Rebuilds the history past `slot`, stops the relay after a history log write that no sync
    covers, and drops each unsynced byte of the history database; the ledger database is left as it
    is. Returns the history slot read before the stop and what was lost."""
    index_dir = next((database / 'blockfrost').iterdir())
    remove_history(database)
    faults = relay_restart.Database(work, 'power-cut', {})
    faults.dir = index_dir  # the only files that the shim records and power_off changes
    env = dict(os.environ, LD_PRELOAD=str(shim), FAULT_DIR=str(index_dir), FAULT_CONTROL=str(faults.control),
               FAULT_JOURNAL=str(faults.journal))
    with served(command, work, 'power-cut', env) as process:
        seen = watch(process, reached(slot), args.index_timeout)
        alone(seen)
        api.need(seen['blockfrost_current'] == 0, 'the history reached the tip before the power cut')
        faults.arm(('write', '.log', 'after'))  # SIGKILL after the next log write, before any sync
        api.expect('status after that write', process.wait(timeout=60), -signal.SIGKILL)
    api.need(not faults.control.exists(), 'the fault did not fire')
    lost = faults.power_off()
    api.need(any(item.split()[0].endswith('.log') for item in lost), f'no unsynced history log to lose: {lost}')
    return int(seen['blockfrost_slot']), lost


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
    try:
        chosen = api.choose(chain, genesis['securityParam'])
    except AssertionError as error:
        print(f'{name}: {info["chunks"]} chunks: {error}', file=sys.stderr)
        raise SystemExit(2)
    tx_blocks = [index for index, block in enumerate(chain.blocks) if block.txs]
    trigger = min(tx_blocks[0], top - MARGIN)
    if trigger < 1:
        print(f'{name}: {top + 1} blocks leave no room for a forced stop during catch-up', file=sys.stderr)
        raise SystemExit(2)
    stock = api.Stock(info, 18 if name.startswith('prime-') else 20, chosen['watched'], chosen['refs'])
    api.expect('oracle: stock tip', [stock.point[0], stock.point[1].hex(), stock.height],
               [tip.slot, tip.hash, tip.number])
    api.need({ref: o for ref, (o, _) in chain.unspent(top).items() if o.address in set(chosen['watched'])}
             == stock.utxo, 'oracle: the chain model disagrees with the stock UTxO at the tip')
    run = api.Run(chain, stock, genesis, chosen, genesis['securityParam'])
    history = address_history(chain)
    addresses = sorted(history)[:20]
    shim = build_shim(work)

    upstream, no_peer = work / 'peer.json', work / 'no-peer.json'
    upstream.write_text(json.dumps(relay.topology(name, info['port'])))
    no_peer.write_text(json.dumps(relay.topology(name, None)))
    database = work / 'ledger'
    command = api.serve_command(args.binary, config, no_peer, database, work / 'node.socket')
    sync = api.serve_command(args.binary, config, upstream, database, work / 'node.socket')
    sync[sync.index('--blockfrost-port') + 1] = '0'  # no history yet: it must catch up from storage

    with served(sync, work, 'sync') as process:
        api.wait_for_ogmios(process, tip, args.timeout)
    api.need(not (database / 'blockfrost').exists(), 'a sync with Blockfrost off made a history')
    print(f'{name}: synced to block {tip.number} with no history', flush=True)

    target = chain.blocks[trigger].slot
    first_tx = chain.blocks[tx_blocks[0]].txs[0]
    behind = ['/blocks/latest', f'/blocks/{chain.blocks[1].hash}', f'/blocks/{chain.blocks[trigger].hash}',
              f'/txs/{first_tx.id}', f'/txs/{first_tx.id}/utxos',
              f'/addresses/{api.address_text(addresses[0])}/transactions',
              f'/addresses/{api.address_text(chosen["watched"][0])}/utxos']
    with served(command, work, 'catch-up') as process:
        metrics = watch(process, reached(chain.blocks[1].slot), args.index_timeout)
        alone(metrics)
        api.need(metrics['blockfrost_current'] == 0, 'the history reached the tip before the checks')
        catching_up(behind, tip)
        last = watch(process, reached(target), args.index_timeout)
        api.need(last['blockfrost_current'] == 0, 'the history reached the tip before the forced stop')
        forced_stop(process)
    cursor = int(last['blockfrost_slot'])
    at = {block.slot: index for index, block in enumerate(chain.blocks)}
    print(f'{name}: behind the tip: Marrow live, Ogmios at the tip, {len(behind)} history routes 503; '
          f'SIGKILL with the history at block {chain.blocks[at[cursor]].number} of {tip.number}, slot {cursor}',
          flush=True)

    # Blocks around the forced stop, those with transactions, both ends and every 2000th.
    near = range(at[cursor] - 2, at[cursor] + 3)
    samples = sorted({index for index in (1, top, *tx_blocks[:20], *near, *range(1, top, 2000))
                      if 0 < index <= top})
    with served(command, work, 'resume') as process:
        metrics = watch(process, lambda m: True, args.timeout)
        alone(metrics)
        resumed = int(metrics.get('blockfrost_slot', -1))
        api.need(resumed >= cursor, f'committed history lost: resumed at slot {resumed}, stopped at {cursor}')
        api.need(metrics['blockfrost_current'] == 0, 'the history was not behind after the forced stop')
        catching_up(behind, tip)
        ready = api.wait_for_index(process, tip, args.index_timeout)
        print(f'{name}: restarted without a peer, history resumed at block {chain.blocks[at[resumed]].number} '
              f'with nothing lost; {ready}', flush=True)
        equals_stock(run, history, addresses, samples)
        recovered = read_history(chain, addresses, samples)
        print(f'{name}: the recovered history equals the stock chain: {len(samples)} sampled blocks, '
              f'{len(tx_blocks[:20])} blocks with transactions, {len(addresses)} address histories', flush=True)
        forced_stop(process)

    with served(command, work, 'ready') as process:
        metrics = watch(process, lambda m: True, args.timeout)
        alone(metrics)
        api.need(metrics['blockfrost_current'] == 1 and metrics.get('blockfrost_slot') == tip.slot,
                 'the history was behind after SIGKILL at the ready tip')
        api.wait_for_ogmios(process, tip, args.timeout)
        unchanged('after SIGKILL at the ready tip', recovered)
        ogmios(run)
    print(f'{name}: SIGKILL at the ready tip: history current at once, {len(recovered)} answers unchanged',
          flush=True)

    remove_history(database)
    with served(command, work, 'rebuild') as process:
        metrics = watch(process, lambda m: True, args.timeout)
        alone(metrics)
        api.need(metrics['blockfrost_current'] == 0, 'the removed history was current at the start')
        ready = api.wait_for_index(process, tip, args.index_timeout)
        unchanged('rebuilt from origin', recovered)
    print(f'{name}: rebuilt from origin without a peer, {len(recovered)} answers equal; {ready}', flush=True)

    seen, lost = power_cut(args, work, command, database, target, shim)
    with served(command, work, 'after-power-cut') as process:
        metrics = watch(process, lambda m: True, args.timeout)
        alone(metrics)
        resumed = int(metrics.get('blockfrost_slot', -1))
        api.need(metrics['blockfrost_current'] == 0, 'the history was current after losing writes')
        dropped = at[seen] - at.get(resumed, -1)
        api.need(dropped < GROUP, f'the power cut lost {dropped} history blocks, resumed at slot {resumed}')
        catching_up(behind, tip)
        ready = api.wait_for_index(process, tip, args.index_timeout)
        unchanged('after a power cut of the history', recovered)
    print(f'{name}: modelled power cut after block {chain.blocks[at[seen]].number} dropped {", ".join(lost)}; '
          f'resumed at block {chain.blocks[at[resumed]].number}, {dropped} blocks lost, {len(recovered)} answers '
          f'equal; {ready}', flush=True)
    print(f'{name}: forced-stop recovery of the built-in APIs passed at block {tip.number}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', type=Path, help='the marrow binary under test')
    parser.add_argument('--timeout', type=int, default=600, help='seconds for the sync and for each start')
    parser.add_argument('--index-timeout', type=int, default=900, help='seconds for each history catch-up')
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
    with tempfile.TemporaryDirectory(prefix='marrow-api-recovery-') as directory:
        exercise(args, info, Path(directory).resolve())


if __name__ == '__main__':
    main()
