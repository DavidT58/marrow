#!/usr/bin/env python3
"""Compare stake injection at origin on private test networks with no keys or peers.

    python3 tests/initialstake.py [MARROW]

The release fixes the deposits and initial stake snapshots. Give no binary to
inspect only the reference answers. Profiles come from the refusal fixtures.
"""
import argparse
from hashlib import blake2b, sha256
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile

import relay

ROOT = relay.ROOT
CREDENTIAL = '05' * 28
POOL = '07' * 28
STAKE = 23_000_000


def pin(path):
    raw = path.read_bytes()
    return {'path': path.name, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def configuration(folder, version, major):
    base = ROOT / 'fixtures/rejecttx' / f'devnet-{version}-pv{major}'
    for path in base.glob('*.json'):
        if path.name != 'cases.json':
            shutil.copy(path, folder)
    file = folder / 'shelley-genesis.json'
    genesis = json.loads(file.read_bytes())
    assert genesis['networkId'] == 'Testnet'
    genesis['protocolParams'].update(keyDeposit=2_000_000, poolDeposit=500_000_000)
    genesis['initialFunds'] = {'00' + '06' * 28 + CREDENTIAL: STAKE}
    pool = {'publicKey': POOL, 'vrf': '45' * 32, 'cost': 0, 'pledge': 0, 'margin': 0,
            'metadata': None, 'owners': [], 'relays': [],
            'rewardAccount': {'network': 'Testnet', 'credential': {'keyHash': CREDENTIAL}}}
    genesis['staking'] = {'pools': {POOL: pool}, 'stake': {CREDENTIAL: POOL}}
    file.write_text(json.dumps(genesis))
    digest = blake2b(file.read_bytes(), digest_size=32).hexdigest()
    source = folder / 'config.json'
    config = json.loads(source.read_bytes())
    params = config['Configuration']['Protocol'] if 'Configuration' in config else config
    params['ShelleyGenesisHash'] = digest
    source.write_text(json.dumps(config))
    manifest = json.loads((folder / 'manifest.json').read_bytes())
    profile = manifest['profiles'][0]
    profile['genesis']['shelley'] = dict(pin(file), hash=digest)
    profile['config'] = pin(source)
    path = folder / 'share/marrow/manifest.json'
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(manifest))
    return manifest


def ask(folder, command, stock, version, era, magic):
    label = 'stock' if stock else 'marrow'
    path = folder / f'{label}.socket'
    argv = [command, 'run', '--config', folder / 'config.json', '--topology', folder / 'topology.json',
            '--host-addr', '127.0.0.1', '--port', '3131', '--database-path', folder / label, '--socket-path', path]
    r, w = os.pipe()
    with os.fdopen(r, 'rb') as read, os.fdopen(w, 'wb') as write:
        if stock:
            argv.extend(['--shutdown-ipc', str(r)])
        with relay.running(argv, folder, label, ipc=(read, write) if stock else None) as process:
            relay.wait_tip(process, path, magic, version, [], 10)
            with relay.n2c.Client(path, magic, version=version) as client:
                queries = [[19, []], [20, []], [22, frozenset([(0, bytes.fromhex(CREDENTIAL))])], [29]]
                return {q[0]: client.current_cbor(era, q) for q in queries}


def check(folder, binary, release, major, version):
    manifest = configuration(folder, release, major)
    magic = manifest['profiles'][0]['network_magic']
    era = 'Conway' if major >= 9 else 'Babbage'
    cache = Path(os.environ['MARROW_CACHE']) / 'reference'
    expected = manifest['releases'][0]['linux_x86_64']['sha256']
    stock = cache / f'cardano-node-{release}-{expected[:8]}' / 'cardano-node'
    answers = ask(folder, stock, True, version, era, magic)
    decoded = {k: relay.n2c.decode(v) for k, v in answers.items()}
    totals = decoded[20][1:]
    assert totals[0] == STAKE, decoded[20]
    print(f'{release} {era}: pool deposits {list(decoded[19][-1].values())}, '
          f'key deposits {list(decoded[22].values())}, stake mark/set/go {totals}, '
          f'account state {decoded[29]}', flush=True)
    if binary:
        (folder / 'bin').mkdir()
        exe = folder / 'bin/marrow'
        shutil.copy2(binary, exe)
        result = ask(folder, exe, False, version, era, magic)
        for tag, expected in answers.items():
            assert result[tag] == expected, (release, tag, decoded[tag], relay.n2c.decode(result[tag]))
        print(f'{release}: {len(answers)} byte-identical answers at origin')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path, nargs='?')
    args = parser.parse_args()
    if os.environ.get('MARROW_GENESIS_LAB') != 'yes':
        os.environ['MARROW_GENESIS_LAB'] = 'yes'
        os.execvp('unshare', ['unshare', '--user', '--map-root-user', '--net', '--', 'sh', '-ec',
                              'ip link set lo up; exec "$0" "$@"', sys.executable, *sys.argv])
    assert {name for _, name in socket.if_nameindex()} == {'lo'}
    for release, major, version in [('10.1.4', 8, 18), ('10.5.3', 10, 20), ('11.2.4', 10, 23)]:
        with tempfile.TemporaryDirectory(prefix='initial-') as directory:
            check(Path(directory), args.binary, release, major, version)
