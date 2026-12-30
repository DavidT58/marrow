#!/usr/bin/env python3
"""Check the stable-point comparison with a stock archive and an offline Marrow relay.

    python3 tools/reference/reference.py --profile-release --network prime-testnet \
        --source DIR --chunks 5 -- python3 tests/relay_agreement.py MARROW

Also run with vector-mainnet (five chunks) to check another profile with the same magic,
and cardano-preprod (ten chunks) for node-to-client 23. The stock archive must already
have its tip in the immutable database. Marrow retains a volatile suffix.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

import relay


def exercise(binary, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('use the isolated reference lab')
    profile, tip = info['profile'], info['tip']
    version = {'prime-testnet': 18, 'vector-mainnet': 20, 'cardano-preprod': 23}[profile]
    sock, stock = work / 'node.socket', Path(info['socket'])
    text = work / 'check.prom'
    database, topology = work / 'db', work / 'topology.json'
    topology.write_text(json.dumps(relay.topology(profile, None)))
    command = [binary, 'serve', '--cardano-config', os.environ['REFERENCE_CONFIG'],
               '--port', str(relay.RELAY_PORT),
               '--bind-addr', '127.0.0.1', '--peer-sharing=false', '--storage-mode', 'core',
               '--topology', topology, '--socket-path', sock, '--data-dir', database]

    def check(code, status, reference=stock, target=sock, network=profile):
        run = subprocess.run([sys.executable, relay.ROOT / 'tools/clients/agreement.py',
                              '--network', network, '--reference', reference, '--socket', target,
                              '--textfile', text], stdout=subprocess.PIPE, text=True, timeout=60)
        assert run.returncode == code, (code, run.returncode, run.stdout)
        result = json.loads(run.stdout)
        assert (result['network'], result['status']) == (network, status), result
        samples = text.read_text().splitlines()
        assert samples == [f'marrow_agreement_result{{network="{network}",status="{status}"}} 1',
                           f'marrow_agreement_checked_seconds{{network="{network}"}} {result["checked_at"]}'], samples
        print(network, status, result['reason'], flush=True)
        return result

    check(125, 'unavailable')  # no relay yet
    check(125, 'unavailable', target=stock)  # a node cannot be its own independent reference
    with relay.running(command, work, 'origin') as node:
        relay.wait_tip(node, sock, info['magic'], version, [], 30)
        assert check(2, 'pending')['immutable']['relay'] is None

    data = Path(os.environ['REFERENCE_IMMUTABLE'])
    count = sum((data / f'{i:05}.secondary').stat().st_size // 56 for i in range(info['chunks']))
    previous = relay.reference.index_entries(data, info['chunks'] - 1)
    _, digest, marker = previous[-2]
    behind = [relay.reference.block_slot(info['chunks'] - 1, len(previous) - 2, marker), digest]
    replay = [binary, 'replay', data, '--network', profile, '--database-path', database]
    subprocess.run([*replay, '--max-blocks', str(count - 1)], check=True, timeout=300)
    with relay.running(command, work, 'behind') as node:
        relay.wait_tip(node, sock, info['magic'], version, behind, 120)
        waiting = check(2, 'pending')
        assert waiting['common_immutable'] == waiting['immutable']['relay']
        assert waiting['immutable']['reference']['hash'] == tip['hash']

    subprocess.run([*replay, '--resume'], check=True, timeout=300)
    with relay.running(command, work, 'together') as node:
        relay.wait_tip(node, sock, info['magic'], version, [tip['slot'], bytes.fromhex(tip['hash'])], 120)
        if profile == 'vector-mainnet':
            wrong = check(1, 'different', network='prime-mainnet')
            assert 'profile anchor' in wrong['reason']
        for result in (check(0, 'match'), check(0, 'match', sock, stock)):
            assert result['common_immutable']['slot'] < tip['slot']
            assert result['compared_at']['hash'] == tip['hash'] and result['era'] == tip['era']
            assert {'epoch', 'protocol parameters', 'chain dependent state'} <= set(result['checks'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    with tempfile.TemporaryDirectory(prefix='marrow-agreement.') as scratch:
        exercise(parser.parse_args().binary, Path(scratch))
