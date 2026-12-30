#!/usr/bin/env python3
"""Compare large built-in Ogmios replies with the stock Conway ledger.

    tools/reference/reference.py --network cardano-preprod --chunks 3685 -- \
        python3 tests/api_votes.py BINARY --database PATH \\
            [--rewards STOCK_EPOCH_JSON | --rewards-only STOCK_EPOCH_JSON | \\
             --representatives-only | --stake-only STOCK_EPOCH_JSON]

Use a stopped Marrow database with the same tip. No peers, Blockfrost or submission.
Read a small query while a client holds the stream. Disconnect that client, then
read each proposal in full. Only one proposal and its ballots are decoded at once.
With --rewards, also check every reward and delegator against a detailed stock
epoch dump at this point. The reward result must cross an HTTP chunk boundary.
Use --rewards-only at a point without a large vote.
Use --representatives-only to check the full delegate representative list against
the three local queries of Ogmios 7 on node 11. Also ask for a subset at the held point.
Use --stake-only for large pool, account and projected reward queries. This case
also needs the stock Ogmios 7.0.0 binary from tools/apilab/ogmios7.py --fetch.
"""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import tempfile
import sys
import time

import builtin_api as api
import governance_stream as gov

METHOD = 'queryLedgerState/governanceProposals'


def actions(reply):
    """The first field of GetGovState holds the live actions, not the ratification snapshot."""
    reader = api.utxo.Cbor(memoryview(reply)[len(gov.RESULT):])
    assert reader.head() == (4, 7) and reader.head() == (4, 2)
    reader.raw()  # enacted roots
    major, count = reader.head()
    assert major == 4
    seen = 0
    while seen < count if count is not None else not reader.brk():
        yield gov.n2c.read(reader)
        seen += 1


def ballots(committee, dreps, pools):
    for role, votes in (('constitutionalCommittee', committee), ('delegateRepresentative', dreps)):
        for (kind, credential), vote in votes.items():
            yield {'role': role, 'from': ('verificationKey', 'script')[kind], 'id': credential.hex()}, vote
    for pool, vote in pools.items():
        yield {'role': 'stakePoolOperator', 'id': api.bech32('pool', pool)}, vote


@contextlib.contextmanager
def request(params, method=METHOD):
    with contextlib.closing(http.client.HTTPConnection('127.0.0.1', api.OGMIOS_PORT, timeout=90)) as client:
        body = json.dumps(api.request(method, 'live', params))
        client.request('POST', '/', body, {'Content-Type': 'application/json'})
        with client.getresponse() as response:
            assert response.status == 200, response.status
            yield response


def interrupted(point, method=METHOD):
    with request({}, method) as response:
        assert response.chunked and len(response.read(65536)) == 65536
        started = time.monotonic()
        assert api.http_result('queryNetwork/tip') == point
        elapsed = time.monotonic() - started
        assert elapsed < gov.FAST_S, f'tip query took {elapsed:.3f}s during a slow read'
        return elapsed


def check_action(item):
    (tx, index), committee, dreps, pools, procedure, since, until = item
    ref = {'transaction': {'id': tx.hex()}, 'index': index}
    count = len(committee) + len(dreps) + len(pools)
    with request({'proposals': [ref]}) as response:
        if count >= 100_000:
            assert response.chunked, 'large proposal not streamed'
        data = response.read()
    row, = api.result_of('governanceProposals', json.loads(data), METHOD, 'live')
    assert row['proposal'] == ref and row['since'] == {'epoch': since} and row['until'] == {'epoch': until}
    assert row['deposit'] == api.coin(procedure[0])
    url, digest = procedure[3]
    assert row['metadata'] == {'url': url, 'hash': digest.hex()}
    assert len(row['votes']) == count, (ref, count, len(row['votes']))
    for i, (got, (issuer, vote)) in enumerate(zip(row['votes'], ballots(committee, dreps, pools), strict=True)):
        assert got == {'issuer': issuer, 'vote': ('no', 'yes', 'abstain')[vote]}, (ref, i, got, issuer, vote)
    return count, len(data)


def check_rewards(path, point, profile):
    sys.path.insert(0, str(api.ROOT / 'tools/apilab'))
    import values
    record = json.loads(path.read_bytes())
    assert record['network'] == profile and record['point'] == {'slot': point['slot'], 'hash': point['id']}
    profiles = json.loads(api.reference.MANIFEST.read_bytes())['profiles']
    genesis = next(p for p in profiles if p['name'] == profile)['genesis']['shelley']
    data = (Path(os.environ['REFERENCE_CONFIG']).parent / genesis['path']).read_bytes()
    assert values.contracts.sha256(data) == genesis['sha256']
    genesis = json.loads(data)
    expected = values.reward_provenance(record, genesis)
    if expected is None:
        # A changed or retired pool no longer has the same entry in pool-state.
        # Read the actual snapshot and verify its commitments against the dump.
        query = api.utxo.node_query(argparse.Namespace(cli=None, socket=None, magic=None, timeout=600))
        ledger = values.epoch.read_json(query('ledger-state'))
        snapshot = ledger['stateBefore']['esSnapshots']['pstakeGo']
        network = values.epoch.NETWORK_IDS[genesis['networkId']]
        summary, _, pools = values.epoch.node_snapshot(snapshot, network)
        assert summary == record['snapshots']['go']
        expected = values.reward_provenance(record, genesis, pools)
    method = 'queryLedgerState/rewardsProvenance'
    with request({}, method) as response:
        assert response.chunked
        body = response.read()
    assert api.result_of('HTTP', json.loads(body), method, 'live') == expected
    with api.Session() as ws:
        assert ws.result('acquireLedgerState', {'point': point})['point'] == point
        assert ws.result(method) == expected
        assert ws.result('queryLedgerState/tip') == point
        assert ws.result('releaseLedgerState') == {'released': 'ledgerState'}
    pools = expected['stakePools']
    print('reward provenance: HTTP and WebSocket match', len(pools), 'pools,',
          sum(len(p['delegators']) for p in pools.values()), 'delegators,', len(body), 'bytes', flush=True)


def check_representatives(info, point):
    sys.path.insert(0, str(api.ROOT / 'tools/apilab'))
    import special

    # Use the three queries from Ogmios 7, not a ledger dump. GetDRepDelegations
    # with an empty filter gives the current delegation of each account.
    with gov.n2c.Client(info['socket'], info['magic'], gov.QUERY_S, gov.VERSION) as stock:
        assert gov.n2c.decode(stock.query([3])) == [point['slot'], bytes.fromhex(point['id'])]

        def ask(name):
            data = stock.current('Conway', special.gov_compare.QUERIES[name])
            return special.gov_compare.DECODERS[name](data)

        groups = ask('delegations')
        accounts = {member: drep for drep, members in groups.items() for member in members}
        assert len(accounts) == sum(map(len, groups.values()))
        del groups
        # The Ogmios map is keyed by DRep (key first), not Credential (script first).
        states = dict(sorted(ask('drepState').items()))
        distribution = ask('drepDistr')

    method = special.REPRESENTATIVES
    elapsed = interrupted(point, method)
    expected = special.representatives(states, distribution, accounts)
    with request({}, method) as response:
        assert response.chunked
        body = response.read()
    size = len(body)
    actual = api.result_of('HTTP', json.loads(body), method, 'live')
    del body
    assert len(actual) == len(expected), (len(actual), len(expected))
    for i, (got, wanted) in enumerate(zip(actual, expected, strict=True)):
        assert got == wanted, (i, wanted.get('id'), [key for key in got.keys() | wanted.keys()
                                                    if got.get(key) != wanted.get(key)])
    delegators = sum(len(row['delegators']) for row in actual)
    del actual, expected
    named = special.named_filter(states, accounts)
    assert named, 'need a registered DRep'
    params, chosen = named
    with api.Session() as ws:
        assert ws.result('acquireLedgerState', {'point': point})['point'] == point
        assert ws.result(method, params) == special.representatives(states, distribution, accounts, chosen)
        assert ws.result('queryLedgerState/tip') == point
        assert ws.result('releaseLedgerState') == {'released': 'ledgerState'}
    print(json.dumps({'network': info['profile'], 'tip': info['tip'], 'representatives': len(states),
                      'named': len(chosen), 'delegators': delegators, 'bytes': size,
                      'tip_during_hold_ms': round(elapsed * 1000, 3)}), flush=True)


def exercise(args, folder):
    binary, database = args.binary.resolve(), args.database.resolve()
    rewards = args.rewards or args.rewards_only
    votes = not (args.rewards_only or args.representatives_only or args.stake_only)
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    assert info['host'] == '127.0.0.1' and {n for _, n in socket.if_nameindex()} == {'lo'}
    tip = info['tip']
    assert tip['era'] == 'Conway' and (database / 'CURRENT').is_file()
    point = {'slot': tip['slot'], 'id': tip['hash']}
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    if votes:
        with gov.session(info['socket'], info['magic'], wanted) as stock:
            state, _ = gov.read_reply(stock, gov.block([24]))
    topology, sock = folder / 'topology.json', folder / 'node.socket'
    topology.write_text(json.dumps(api.relay.topology(info['profile'], None)))
    command = [binary, 'run', '--config', os.environ['REFERENCE_CONFIG'], '--host-addr', '127.0.0.1',
               '--database-path', database, '--socket-path', sock, '--topology', topology, '--port',
               str(api.relay.RELAY_PORT), '--ogmios-host', '127.0.0.1', '--ogmios-port', str(api.OGMIOS_PORT)]
    with api.relay.running(command, folder, 'marrow', signal.SIGTERM) as proc:
        gov.wait_ready(proc, sock, info['magic'], wanted, 7200, gov.VERSION)
        if args.stake_only:
            import api_stake
            return api_stake.exercise(info, point, folder, args.stake_only, request)
        if args.representatives_only:
            check_representatives(info, point)
        if rewards:
            check_rewards(rewards, point, info['profile'])
        if not votes:
            return
        elapsed = interrupted(point)
        counts = []
        for item in actions(state):
            counts.append(check_action(item))
            del item
            print(f'proposal {len(counts)}: {counts[-1][0]} votes, {counts[-1][1]} bytes', flush=True)
        assert counts and max(n for n, _ in counts) >= 100_000, 'need at least one large proposal'
        with api.Session() as ws:
            assert ws.result(METHOD, {'proposals': []}) == []
            assert ws.result('queryLedgerState/tip') == point
        print(json.dumps({'network': info['profile'], 'tip': tip, 'proposals': len(counts),
                          'votes': sum(n for n, _ in counts), 'bytes': sum(b for _, b in counts),
                          'tip_during_hold_ms': round(elapsed * 1000, 3)}), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--database', type=Path, required=True)
    reward = parser.add_mutually_exclusive_group()
    reward.add_argument('--rewards', type=Path, help='also check an epoch.py dump --detail from the stock node')
    reward.add_argument('--rewards-only', type=Path, help='check just the stock reward report and its delegators')
    reward.add_argument('--representatives-only', action='store_true',
                        help='check just the list of DReps, their stake and their delegators')
    reward.add_argument('--stake-only', type=Path,
                        help='check large stake projections with a detailed stock epoch dump')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='marrow-api-votes-') as work:
        exercise(args, Path(work))
