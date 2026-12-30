#!/usr/bin/env python3
"""Exercise the real command with the public profile files. No peer connections."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(binary, *args, status=0):
    command = [binary, *args]
    result = subprocess.run(command, capture_output=True, text=True, timeout=15)
    assert result.returncode == status, (command, result.stderr, result.stdout)
    return result.stderr if status else json.loads(result.stdout)


def main(binary):
    manifest = json.loads(Path('fixtures/profiles/manifest.json').read_bytes())
    base = Path(os.environ['MARROW_CACHE'], 'profiles')
    binary = str(Path(binary).resolve())
    with tempfile.TemporaryDirectory() as root:
        # A stale or untrusted file in the working directory must not select a chain.
        trap = Path(root, 'fixtures/profiles/manifest.json')
        trap.parent.mkdir(parents=True)
        trap.write_text('{}')
        help_text = subprocess.check_output([binary, '--help'], cwd=root, text=True)
        assert 'replay' in help_text and 'check-config' in help_text
        assert subprocess.check_output([binary, '--version'], cwd=root, text=True).startswith('marrow ')
        result = subprocess.check_output([binary, 'check-config', '--network', 'vector-testnet'], cwd=root)
        assert json.loads(result)['profile'] == 'vector-testnet'
        assert 'manifest' in run(binary, 'check-config', '--manifest', trap, '--network', 'vector-testnet', status=2)
    for entry in manifest['profiles']:
        name = entry['name']
        root = base / name
        explicit = run(binary, 'check-config', '--config', root / entry['config']['path'])
        named = run(binary, 'check-config', '--network', name)
        assert named == explicit, name
        assert named['profile'] == name and named['magic'] == entry['network_magic'], named
        shelley = json.loads((root / entry['genesis']['shelley']['path']).read_bytes())
        assert named['shelley_epoch_slots'] == shelley['epochLength'], name
        assert named['network_id'] == shelley['networkId'], name
        byron = json.loads((root / entry['genesis']['byron']['path']).read_bytes())
        balances = [int(v) for key in ('nonAvvmBalances', 'avvmDistr') for v in byron[key].values()]
        first = len([e for e in entry['hard_fork_epochs'].values() if e == 0])
        if first:
            balances = [v for v in balances if v] + list(shelley['initialFunds'].values())
        assert named['origin_era'] == first, named
        assert named['origin_outputs'] == len(balances) and named['origin_coin'] == sum(balances), named
        assert named['origin_pools'] == len(shelley.get('staking', {}).get('pools', {})), named
        peers = json.loads((root / entry['topology']['path']).read_bytes())
        assert named['local_roots'] == len(peers.get('Producers', peers.get('localRoots', []))), name
        assert named['public_roots'] == len(peers.get('publicRoots', [])), name
        if 'peer_snapshot' in entry:
            snapshot = json.loads((root / entry['peer_snapshot']['path']).read_bytes())
            assert named['snapshot_pools'] == len(snapshot['bigLedgerPools']), name
    assert 'wrong-profile' in run(binary, 'check-config', '--network', 'vector-mainnet',
                                   '--config', base / 'vector-testnet/configuration.yaml', status=2)
    assert 'WrongDialect' in run(binary, 'check-config', '--network', 'prime-mainnet',
                                 '--topology', base / 'vector-testnet/topology.json', status=2)
    assert 'unknown network' in run(binary, 'check-config', '--network', 'unspecified', status=2)
    print('launch: six named profiles match explicit configs, rejected wrong chain and topology')


if __name__ == '__main__':
    main(sys.argv[1])
