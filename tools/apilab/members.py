#!/usr/bin/env python3
"""Compare complete Blockfrost stake lists with a stock `epoch.py dump --detail` at one point.

Use `reopen.py --members FILE` on a closed database, or give `paired.py` this client:

    -- python3 tools/apilab/members.py --members FILE --out {out} --blockfrost-port {blockfrost_port}

The set snapshot supplies the active stake of the epoch. The current snapshot gives live
amounts, including rewards. Its rows omit zero amounts, so take current membership from the
registered accounts, not the snapshot. The ledger cannot tell the insertion order of db-sync's
live rows. Compare the live lists without assuming that order, but require that the opposite
order reverses the entire list, not each page separately.

The epoch stake routes give db-sync's row order, so compare it row by row, for all pools and
for each pool. The networks on node 10 use db-sync 13.5 or 13.6: every delegator of the set
snapshot in ledger order (script credentials before key credentials, then the hash), those
without stake included. Node 11 uses db-sync 13.9: only stakers, in ledger-order slices of
max(2000, 1 + 5n / 10k), each slice reversed, with k the securityParam of the pinned genesis.
db-sync writes the rows of an epoch during the epoch before, so epoch 0 has none.

`epoch.py dump` does not list delegators without stake. For a node 10 point that has some,
record them from the stock node, then give the new file to --members:

    reference.py --network NAME --source DIR --chunks N -- \\
        python3 tools/apilab/members.py --record EPOCH.json --out NEW.json
"""
import argparse
import collections
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import sys

import workload  # puts the reference tools on the path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'state'))
import epoch
import reference
import utxo

PAGE = 100
# The member of `rows` that --record adds: the delegators of the set snapshot without stake.
ZERO = 'setZero'


def profile_of(network):
    return {p['name']: p for p in json.loads(reference.MANIFEST.read_bytes())['profiles']}[network]


def node_major(network):
    return int(reference.NODE_RELEASES[network].split('.')[0])


def security_param(profile):
    """k from the pinned Shelley genesis of the profile, never from the server under test."""
    root = Path(os.environ.get('MARROW_CACHE') or Path.home() / '.cache/marrow/m0').resolve()
    files = dict(reference.profile_files(root, profile))
    return json.loads(files[profile['genesis']['shelley']['path']].read_bytes())['securityParam']


def ledger_order(credential):
    """The `Ord` of the ledger's Credential: script hashes before key hashes, then the bytes."""
    kind, value = credential.split(':')
    return kind != 'script', value


def same_point(doc, network, point):
    if (doc['format'] != epoch.FORMAT or doc['network'] != network
            or doc['point'] != {'slot': point['slot'], 'hash': point['id']}):
        raise ValueError('stock epoch belongs to another chain or point')


def snapshot(doc, name):
    summary = doc['snapshots'][name]
    rows = doc['rows'][name]
    if len(rows) != summary['stakers'] or epoch.digest(rows) != summary['digest']:
        raise ValueError(f'{name} rows do not match the stock snapshot')
    result = {}
    for row in rows:
        credential, coin, pool = row.split()
        result[credential] = pool, coin
    if len(result) != len(rows) or sum(int(coin) for _, coin in result.values()) != summary['stake']:
        raise ValueError(f'{name}: duplicate credential or wrong stake total')
    return result


def zero_stake(doc, stakers):
    """The delegators of the set snapshot without stake, from the rows that --record adds.
    With `stakers`, they must give the delegator counts of the snapshot."""
    summary = doc['snapshots']['set']
    idle = {}
    for row in doc['rows'].get(ZERO, []):
        credential, coin, pool = row.split()
        if coin != '0' or credential in stakers or credential in idle:
            raise ValueError('a zero-stake row holds stake or repeats a delegator')
        idle[credential] = pool, coin
    count = collections.Counter(pool for held in (stakers, idle) for pool, _ in held.values())
    if (len(stakers) + len(idle) != summary['delegators']
            or any(count[pool] != entry['delegators'] for pool, entry in summary['pools'].items())):
        raise ValueError(f"the set snapshot counts {summary['delegators']} delegators, the rows "
                         f'give {len(stakers) + len(idle)}: a dump does not list delegators without '
                         'stake, record them with `members.py --record` (see --help)')
    return idle


def record(source, out, network, point):
    """Copy the stock epoch `source` to `out` with the zero-stake rows of its set snapshot, from
    the stock node of the lab at the same point."""
    if node_major(network) >= 11:
        raise ValueError('db-sync 13.9 writes no rows without stake: nothing to record')
    doc = epoch.read_json(source.read_bytes())
    same_point(doc, network, point)
    query = utxo.node_query(argparse.Namespace(cli=None, socket=None, magic=None, timeout=600))
    held = epoch.read_json(query('ledger-state'))['stateBefore']['esSnapshots']['pstakeSet']
    utxo.lab_tip(query)  # the node is still at the point of the lab
    summary, rows, _ = epoch.node_snapshot(held, epoch.NETWORK_IDS[profile_of(network)['network_id']])
    if summary != doc['snapshots']['set'] or rows != doc['rows']['set']:
        raise ValueError('the set snapshot of the stock node differs from the stock epoch')
    stake = epoch.mapping(held['stake'], epoch.credential, epoch.amount)
    delegations = epoch.mapping(held['delegations'], epoch.credential, epoch.hex28)
    if missing := delegations.keys() - stake.keys():
        raise ValueError(f'{len(missing)} delegators have no stake entry, db-sync would omit them')
    doc['rows'][ZERO] = sorted(f'{name} 0 {pool}' for name, pool in delegations.items() if not stake[name])
    zero_stake(doc, snapshot(doc, 'set'))
    with out.open('x') as stream:
        json.dump(doc, stream, indent=1, sort_keys=True)
        stream.write('\n')
    print(f"members: recorded {len(doc['rows'][ZERO])} zero-stake rows at slot {point['slot']}")


class Members:
    def __init__(self, path, network, point):
        raw = path.read_bytes()
        self.digest = hashlib.sha256(raw).hexdigest()
        try:
            self.load(epoch.read_json(raw), network, point)
        except (KeyError, IndexError, TypeError, epoch.Bad) as exc:
            raise ValueError(f'invalid detailed stock epoch: {exc}') from exc

    def load(self, doc, network, point):
        same_point(doc, network, point)
        profile = profile_of(network)
        mainnet = profile['network_id'] == 'Mainnet'
        pools = {pool: epoch.bech32_encode('pool', bytes.fromhex(epoch.hex28(pool)))
                 for pool in doc['pools'].keys() | doc['snapshots']['set']['pools'].keys()}
        self.epoch = doc['epoch']
        self.live = {pools[pool]: {} for pool in doc['pools']}
        sliced = node_major(network) >= 11  # db-sync 13.9; node 10 has 13.5 or 13.6
        held = snapshot(doc, 'set')
        if self.epoch == 0:
            held = {}  # db-sync writes the rows of an epoch in the epoch before: none here
        elif not sliced:
            held |= zero_stake(doc, held)
        order = sorted(held, key=ledger_order)
        if sliced:
            width = max(2000, 1 + len(order) * 5 // (10 * security_param(profile)))
            order = [credential for first in range(0, len(order), width)
                     for credential in reversed(order[first:first + width])]
        # Both in db-sync's row order; a pool list is the global list filtered by the pool.
        self.stakes = {}
        self.active = collections.defaultdict(dict)
        for credential in order:
            pool, coin = held[credential]
            address = epoch.stake_address(credential, mainnet)
            self.stakes[address] = pools[pool], coin
            self.active[pools[pool]][address] = coin
        rows = doc['rows']['accounts']
        if len(rows) != doc['accounts']['registered'] or epoch.digest(rows) != doc['accounts']['digest']:
            raise ValueError('account rows do not match the stock ledger')
        now = snapshot(doc, 'now')
        for line in rows:
            credential, _, _, pool, _, _ = line.split()
            if pool == '-':
                continue
            assigned, coin = now.pop(credential, (pool, '0'))
            if assigned != pool:
                raise ValueError('live stake and account refer to different pools')
            self.live[pools[pool]][epoch.stake_address(credential, mainnet)] = coin
        if now:
            raise ValueError('live stake without a delegating account')
        for pool in doc['pools']:
            members = self.live[pools[pool]]
            summary = doc['snapshots']['now']['pools'][pool]
            if (len(members) != summary['delegators']
                    or sum(map(int, members.values())) != summary['stake']):
                raise ValueError('live delegators do not match the stock pool totals')

    def lists(self):
        path = f'/epochs/{self.epoch}/stakes'
        yield path, self.stakes, 'stake_address', ('pool_id', 'amount')
        for pool in sorted(self.live.keys() | self.active.keys()):
            yield f'{path}/{pool}', self.active.get(pool, {}), 'stake_address', ('amount',)
            if pool in self.live:
                yield f'/pools/{pool}/delegators', self.live[pool], 'address', ('live_stake',)

    def check(self, port):
        results, failed = {}, []
        with contextlib.closing(workload.Http(port, '/api/v0', 30, True)) as client:
            for path, wanted, identity, fields in self.lists():
                try:
                    # db-sync fixes the order of the epoch stake routes, not of the live rows.
                    order = read_list(client, path, wanted, identity, fields,
                                      ordered=identity == 'stake_address')
                    if identity == 'address':
                        back = read_list(client, path, wanted, identity, fields, descending=True)
                        if any(a != b for a, b in zip(order, reversed(back), strict=True)):
                            raise ValueError('the descending list does not reverse the ascending list')
                    results[path] = len(order)
                except (OSError, ValueError, workload.Refused) as exc:
                    failed.append({'path': path, 'reason': str(exc)[:200]})
                    client.close()
        report = {'stock_sha256': self.digest, 'epoch': self.epoch, 'pools': len(self.live),
                  'delegators': sum(map(len, self.live.values())),
                  'active': len(self.stakes),
                  'active_zero': sum(coin == '0' for _, coin in self.stakes.values()),
                  'matched': results, 'failed': failed}
        print(f'members: {len(results)} lists match, {len(failed)} differ: {failed[:2]}', flush=True)
        return report


def read_list(client, path, wanted, identity, fields, descending=False, ordered=False):
    """Read every expected page, plus an empty page to detect any extra rows. With `ordered`,
    the rows must come in the order of `wanted`."""
    order = '&order=desc' if descending else ''
    columns = {identity, *fields}
    expected = list(wanted) if ordered else None
    seen = {}
    for start in range(0, len(wanted) + PAGE, PAGE):
        page = start // PAGE + 1
        status, data = client.exchange(('GET', f'{path}?count={PAGE}&page={page}{order}', None))
        if status != 200:
            raise ValueError(f'page {page}: HTTP {status}')
        rows = workload.parse(data)
        size = min(PAGE, max(0, len(wanted) - start))
        if not isinstance(rows, list) or len(rows) != size:
            raise ValueError(f'page {page}: expected a list of {size} rows')
        for i, row in enumerate(rows):
            if not isinstance(row, dict) or row.keys() != columns:
                raise ValueError(f'page {page}, row {i}: unexpected fields')
            name = row[identity]
            if not isinstance(name, str) or name not in wanted or name in seen:
                raise ValueError(f'page {page}, row {i}: unknown or duplicate stake address')
            if ordered and name != expected[len(seen)]:
                raise ValueError(f'page {page}, row {i}: expected {expected[len(seen)]}, got {name}')
            value = row[fields[0]] if len(fields) == 1 else tuple(row[key] for key in fields)
            if value != wanted[name]:
                raise ValueError(f'page {page}, row {i}: {name} expected {wanted[name]}, got {str(value)[:100]}')
            seen[name] = None
    return seen


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--members', type=Path, help='compare the lists with this stock epoch')
    mode.add_argument('--record', type=Path, metavar='EPOCH',
                      help='add the zero-stake rows of the stock node to this stock epoch')
    parser.add_argument('--out', required=True, type=Path,
                        help='the report folder; with --record, the new file')
    parser.add_argument('--blockfrost-port', type=int)
    args = parser.parse_args()
    if args.members and args.blockfrost_port is None:
        parser.error('--members requires --blockfrost-port')
    if {name for _, name in socket.if_nameindex()} != {'lo'} or 'REFERENCE_READY' not in os.environ:
        parser.error('run as a client in the isolated reference lab')
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    point = {'slot': info['tip']['slot'], 'id': info['tip']['hash']}
    if args.record:
        record(args.record, args.out, info['profile'], point)
        return 0
    members = Members(args.members, info['profile'], point)
    report = members.check(args.blockfrost_port)
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / 'members.json').open('x') as stream:
        json.dump(report, stream, indent=1)
    return int(bool(report['failed']))


if __name__ == '__main__':
    sys.exit(main())
