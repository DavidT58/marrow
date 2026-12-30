"""Large stake queries of tests/api_votes.py --stake-only, on a closed Conway point.

Use a node 11 epoch.py dump with --detail. The stock node's Ogmios 7 supplies the entire pool
and reward projections. The ledger supplies the reward account summaries, including balances
that Ogmios 7 omits for accounts that delegate only to a DRep. Keep neither private keys nor
transaction data. A point with more than 256 pools can exceed the reward matrix limit without
exceeding the target limit. Both refusals must arrive as JSON errors, not truncated successes.
"""
import json
import os
from pathlib import Path
import sys
import time

import builtin_api as api
import governance_stream as gov

sys.path.insert(0, str(api.ROOT / 'tools/apilab'))
import ogmios7  # noqa: E402
import values  # noqa: E402

ACCOUNTS = 'queryLedgerState/rewardAccountSummaries'
PROJECTION = 'queryLedgerState/projectedRewards'


def stake_targets(count):
    return {'stake': [api.coin(i * 1_000_000) for i in range(count)]}


def summaries(document):
    lines = document['rows']['accounts']
    assert len(lines) == document['accounts']['registered']
    assert values.epoch.digest(lines) == document['accounts']['digest']
    names, expected, different = [], {}, 0
    for line in lines:
        name, reward, deposit, pool, drep, _ = line.split()
        names.append(name)
        entry = values.ogmios_account(name, (int(reward), int(deposit),
                                             None if pool == '-' else pool,
                                             None if drep == '-' else drep))
        if entry is None:
            continue
        if pool == '-' and int(reward):
            different += 1
            entry['rewards'] = api.coin(int(reward))
        expected[entry['from'], entry['credential']] = entry
    assert expected and len(names) == len(set(names))
    # Include a duplicate and a missing credential. The response is a set.
    return values.account_params([*names, names[0], 'key:' + 56 * '0']), expected, different


def check_accounts(rows, expected):
    assert len(rows) == len(expected), (len(rows), len(expected))
    seen = set()
    for row in rows:
        key = row['from'], row['credential']
        assert key not in seen and row == expected.get(key), (key, row, expected.get(key))
        seen.add(key)


def pool_queries(document):
    ids = [values.epoch.bech32_encode('pool', bytes.fromhex(pool)) for pool in document['pools']]
    assert len(ids) > 256, 'use a point with over 256 registered pools'
    pool_method = 'queryLedgerState/stakePools'
    yield 'pools', pool_method, {}
    yield 'voting', pool_method, {'includeStake': True}
    yield 'named', pool_method, {'stakePools': [{'id': i} for i in [*ids[::-1], ids[0]]]}
    yield 'performances', 'queryLedgerState/stakePoolsPerformances', {}
    yield 'projections', PROJECTION, stake_targets(32)


def exercise(info, point, folder, path, request):
    document = json.loads(path.read_bytes())
    assert document['point'] == {'slot': point['slot'], 'hash': point['id']}
    assert document['network'] == info['profile']
    params, expected, different = summaries(document)
    with request(params, ACCOUNTS) as reply:
        assert reply.chunked and len(reply.read(65536)) == 65536
        started = time.monotonic()
        assert api.http_result('queryNetwork/tip') == point
        held_ms = (time.monotonic() - started) * 1000
        assert held_ms < 1000 * gov.FAST_S, held_ms
    with request(params, ACCOUNTS) as reply:
        assert reply.chunked
        body = reply.read()
    check_accounts(api.result_of('summaries', json.loads(body), ACCOUNTS, 'live'), expected)
    print('ledger: verified', len(expected), 'summaries,', different, 'DRep-only credits,',
          len(body), 'bytes', flush=True)
    root = Path(os.environ.get('MARROW_CACHE', Path.home() / '.cache/marrow/m0'))
    config = ogmios7.configuration(Path(os.environ['REFERENCE_CONFIG']), folder)
    server = api.ogmios.Server(ogmios7.binary(root), info['socket'], config, ogmios7.PORT, folder / 'stock.log')
    measured = {}
    try:
        server.wait(point['slot'], 120)
        with api.ogmios.Session(ogmios7.PORT, timeout=120) as stock, api.Session() as ws:
            assert ws.result('acquireLedgerState', {'point': point})['point'] == point
            check_accounts(ws.result(ACCOUNTS, params), expected)
            for label, method, asked in pool_queries(document):
                result = stock.call(method, asked)
                assert 'result' in result, (label, result.get('error'))
                wanted = result['result']
                with request(asked, method) as reply:
                    raw = reply.read()
                    if len(raw) > 131072:
                        assert reply.chunked, label
                got = api.result_of(label, json.loads(raw), method, 'live')
                assert got == wanted, (label, 'HTTP', len(got), len(wanted))
                assert ws.result(method, asked) == wanted, (label, 'WebSocket')
                measured[label] = len(raw)
                print('Ogmios', ogmios7.VERSION, label, len(raw), 'bytes match', flush=True)
            # The first request fits the filter but not the pool-by-target matrix.
            # The second exceeds the filter size. Neither may close the session.
            for n in (4096, 4097):
                ask = stake_targets(n)
                data = json.dumps(api.request(PROJECTION, n, ask)).encode()
                api.http_error(f'{n} targets', data, -32600, n)
                error = ws.error(PROJECTION, -32600, ask)
                assert 'exceeds the server limits' in error['message'], error
                assert ws.result('queryLedgerState/tip') == point
            assert ws.result('releaseLedgerState') == {'released': 'ledgerState'}
    finally:
        server.stop()
    print(json.dumps({'network': info['profile'], 'tip': info['tip'], 'pools': len(document['pools']),
                      'accounts': len(expected), 'drep_only_credits': different, 'bytes': measured,
                      'tip_during_hold_ms': round(held_ms, 3)}), flush=True)
