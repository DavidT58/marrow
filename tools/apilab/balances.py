#!/usr/bin/env python3
"""Freeze Blockfrost network, account and pool reads from an independent stock ledger.

    balances.py --state DIR --out NEW
    balances.py --dump DIR --out NEW

Use either `values.py record` or the stock files from a pinned replay (stock.tsv from
utxo.py dump and stock-epoch.json from epoch.py dump --detail). The second path streams
the output file and checks its digest against tools/state/points.json. Neither path reads
Marrow or Dingo. Use blockfrost-balances.manifest.json with paired.py --manifest --probe
as a separate correctness check. It does not change the fixed timing workloads.

The ledger does not give account or certificate history. Compare the live balances,
delegations, stake, pledge and parameters, not lifetime totals or rounded ratios. When
there are pointer outputs, the current ledger cannot establish who owned each pointer
at creation. In that case omit controlled_amount, not the rewards or the live stake.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import values  # noqa: E402  puts tools/state on the import path
import epoch  # noqa: E402
import reference  # noqa: E402
import utxo  # noqa: E402
import workload  # noqa: E402
from utxo import Bad  # noqa: E402


class Balances:
    def __init__(self):
        self.total = self.locked = self.count = self.pointers = 0
        self.funds = collections.Counter()

    def add(self, address, coin):
        self.count += 1
        self.total += coin
        if address[0] in '1357':  # CIP-19: script payment part, independent of the stake part
            self.locked += coin
        holder = epoch.stake_reference(address)
        if isinstance(holder, str):
            self.funds[holder] += coin
        elif isinstance(holder, tuple):
            self.pointers += 1


def recorded(folder, balances):
    state = values.load_state(folder)
    for output in state.utxos.values():
        address, coin, *_ = utxo.tx_out(output)
        balances.add(address, coin)
    if sum(state.document['pots'][k] for k in epoch.HOLDERS) != state.shelley['maxLovelaceSupply']:
        raise Bad('the pots do not account for the genesis supply')
    return state.document, state.point['block'], state.sha256


def pinned(folder, balances):
    data = (folder / 'stock-epoch.json').read_bytes()
    doc = json.loads(data)
    slot, block = doc['point']['slot'], doc['point']['hash']
    pins = json.loads((values.TOOLS / 'state/points.json').read_bytes())['points']
    pin = next((p for p in pins if p['network'] == doc['network'] and p['era'] == doc['era']
                and (p['tip']['slot'], p['tip']['hash']) == (slot, block)), None)
    if not pin or doc['format'] != epoch.FORMAT:
        raise Bad('expected an epoch report at a pinned point')
    digest = hashlib.blake2b(digest_size=32)
    with (folder / 'stock.tsv').open('rb') as stream:
        header, rows = utxo.read_canonical(stream)
        if (header.get('network'), header.get('point'), header.get('era')) != (
                doc['network'], f'{slot} {block}', doc['era']):
            raise Bad('stock.tsv and stock-epoch.json are not at the same point')
        for row in rows:
            digest.update(f'{utxo.row_line(row)}\n'.encode())
            balances.add(row[2], row[3])
    if (balances.total, balances.count, digest.hexdigest()) != (
            pin['lovelace'], pin['outputs'], pin['utxo_blake2b256']):
        raise Bad('stock.tsv does not match the pinned UTxO set')
    return doc, pin['tip']['block'], {'stock-epoch.json': hashlib.sha256(data).hexdigest(),
                                     'utxo_blake2b256': digest.hexdigest()}


def distribution(doc, balances):
    pots, snapshots = doc['pots'], doc['snapshots']
    if balances.total != pots['utxo'] or pots['rewards'] != doc['accounts']['rewards']:
        raise Bad('the outputs or rewards do not sum to the ledger pots')
    supply = sum(pots[k] for k in epoch.HOLDERS)
    # Before the first rotation the genesis mark can already elect leaders.
    seeded = doc['distribution']['pools'] and not snapshots['set']['pools']
    active = snapshots['mark' if seeded else 'set']['stake']
    return {'supply': {'max': str(supply), 'total': str(supply - pots['reserves']),
                       'circulating': str(balances.total + pots['rewards']),
                       'locked': str(balances.locked), 'treasury': str(pots['treasury']),
                       'reserves': str(pots['reserves'])},
            'stake': {'live': str(snapshots['now']['stake']), 'active': str(active)}}


def pool_id(pool):
    return epoch.bech32_encode('pool', bytes.fromhex(pool))


def representative(drep):
    if drep == '-':
        return None
    if drep in ('abstain', 'noConfidence'):
        return 'drep_always_abstain' if drep == 'abstain' else 'drep_always_no_confidence'
    kind, value = drep.split(':')
    return epoch.bech32_encode('drep', bytes([{'key': 0x22, 'script': 0x23}[kind]]) + bytes.fromhex(value))


def add_accounts(draft, doc, balances, mainnet, limit):
    lines = doc['rows']['accounts']
    if len(lines) != doc['accounts']['registered'] or epoch.digest(lines) != doc['accounts']['digest']:
        raise Bad('the account rows do not match the ledger summary')
    accounts = {}
    for line in lines:
        name, reward, _, pool, drep, _ = line.split()
        accounts[name] = {'reward': int(reward), 'pool': pool, 'drep': drep}
    if len(accounts) != len(lines) or sum(a['reward'] for a in accounts.values()) != doc['pots']['rewards']:
        raise Bad('duplicate account or wrong reward total')
    omit = ['/active_epoch', '/withdrawals_sum', '/rewards_sum', '/reserves_sum', '/treasury_sum']
    if balances.pointers:
        omit.append('/controlled_amount')
    for i, name in enumerate(epoch.sample(accounts, limit)):
        address, account = epoch.stake_address(name, mainnet), accounts[name]
        pool, reward = account['pool'], account['reward']
        expected = {'stake_address': address, 'active': pool != '-', 'registered': True,
                    'pool_id': None if pool == '-' else pool_id(pool),
                    'drep_id': representative(account['drep']), 'withdrawable_amount': str(reward)}
        if not balances.pointers:
            expected['controlled_amount'] = str(balances.funds[name] + reward)
        draft.add('common', f'account-{i}', 'registered accounts and all unspent outputs',
                  {'path': f'/accounts/{address}'}, expected, ignore=omit)


def add_pools(draft, doc, mainnet, limit):
    live, active = (doc['snapshots'][name]['pools'] for name in ('now', 'set'))
    lines = doc['rows']['now']
    if epoch.digest(lines) != doc['snapshots']['now']['digest']:
        raise Bad('live stake rows do not match the ledger summary')
    pledged = collections.Counter()
    # The endpoint states the latest registration, even before the next boundary.
    params = {pool: record['future'] or record for pool, record in doc['pools'].items()}
    for line in lines:
        name, coin, pool = line.split()
        if pool in params and name.startswith('key:') and name[4:] in params[pool]['owners']:
            pledged[pool] += int(coin)
    for i, pool in enumerate(sorted(params, key=lambda p: (-live[p]['stake'], p))[:limit]):
        spec = params[pool]
        network, _, target = spec['rewardAccount'].partition(':')
        expected = {'pool_id': pool_id(pool), 'hex': pool, 'vrf_key': spec['vrf'],
                    'live_stake': str(live[pool]['stake']), 'live_delegators': live[pool]['delegators'],
                    'active_stake': str(active.get(pool, {}).get('stake', 0)),
                    'live_pledge': str(pledged[pool]), 'declared_pledge': str(spec['pledge']),
                    'fixed_cost': str(spec['cost']), 'reward_account': epoch.stake_address(target, network == 'mainnet'),
                    'owners': [epoch.stake_address('key:' + owner, mainnet) for owner in spec['owners']]}
        draft.add('common', f'pool-{i}', 'pool parameters, delegations and live and set snapshots',
                  {'path': '/pools/' + pool_id(pool)}, expected, unordered=['/owners'],
                  ignore=['/blocks_minted', '/blocks_epoch', '/live_size', '/live_saturation', '/active_size',
                          '/margin_cost', '/registration', '/retirement', '/calidus_key'])


def build(args):
    balances = Balances()
    doc, height, inputs = (recorded(args.state, balances) if args.state else pinned(args.dump, balances))
    point = {'slot': doc['point']['slot'], 'id': doc['point']['hash'], 'height': height}
    profiles = json.loads(reference.MANIFEST.read_bytes())['profiles']
    mainnet = next(p['network_id'] for p in profiles if p['name'] == doc['network']) == 'Mainnet'
    draft = values.Draft('blockfrost', 'blockfrost-balances')
    network = distribution(doc, balances)
    draft.add('common', 'network', 'ledger pots, unspent script outputs, live and leader stake',
              {'path': '/network'}, network)
    add_accounts(draft, doc, balances, mainnet, args.limit)
    add_pools(draft, doc, mainnet, args.limit)
    args.out.mkdir(parents=True)
    source = (f"tools/apilab/balances.py: {doc['network']} stock ledger at {point['id']}; "
              'UTxOs and epoch totals (sources.json), never Marrow or Dingo')
    draft.write(args.out, doc['network'], point, source)
    values.write(args.out / 'sources.json', {
        'network': doc['network'], 'point': point, 'inputs': inputs, 'outputs': balances.count,
        'pointer_outputs': balances.pointers, 'registered': doc['accounts']['registered'],
        'pools': len(doc['pools']), 'limit_per_kind': args.limit, draft.stem: draft.sources})
    print(doc['network'], point['slot'], len(draft.requests), 'requests;', balances.count,
          'outputs;', balances.pointers, 'pointer outputs;', network)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--state', type=Path, help='values.py record directory')
    source.add_argument('--dump', type=Path, help='directory of stock.tsv and stock-epoch.json')
    parser.add_argument('--limit', type=int, default=64, help='maximum number each of accounts and pools')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if args.limit < 1:
        parser.error('--limit must be positive')
    try:
        build(args)
    except (Bad, OSError, ValueError, KeyError, workload.Refused) as error:
        print(f'balances: {type(error).__name__}: {error}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
