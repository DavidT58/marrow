#!/usr/bin/env python3
"""Compare the ledger at origin with stock nodes. No keys or peers.

    python3 tests/initialstake.py [MARROW]

The release fixes the deposits and initial stake snapshots. Give no binary to
inspect only the reference answers. With a binary, also compare every local version
at the actual Prime testnet origin, which starts directly in Babbage.
"""
import argparse
from hashlib import blake2b, sha256
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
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


def configuration(folder, version, major, named=False):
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
    if named:
        # Exercise the era-specific map reader, not the array in the fixture.
        # Only two of the ten optional fields are present and not in key order.
        alonzo = folder / 'alonzo-genesis.json'
        document = json.loads(alonzo.read_bytes())
        costs = document['costModels']
        names = {k.replace('blake2b-', 'blake2b_256-').replace('verifySignature-', 'verifyEd25519Signature-')
                 for k in costs['PlutusV1']}
        names.update(f'serialiseData-{kind}-arguments-{part}' for kind in ('cpu', 'memory')
                     for part in ('intercept', 'slope'))
        names.update(('verifyEcdsaSecp256k1Signature-cpu-arguments', 'verifyEcdsaSecp256k1Signature-memory-arguments',
                      'verifySchnorrSecp256k1Signature-cpu-arguments-intercept',
                      'verifySchnorrSecp256k1Signature-cpu-arguments-slope',
                      'verifySchnorrSecp256k1Signature-memory-arguments'))
        costs['PlutusV2'] = dict(reversed(list(zip(sorted(names), costs['PlutusV2'], strict=True))))
        costs['PlutusV2'].update({'integerToByteString-memory-arguments-slope': 71,
                                  'byteStringToInteger-cpu-arguments-c0': 37})
        alonzo.write_text(json.dumps(document))
        params['AlonzoGenesisHash'] = blake2b(alonzo.read_bytes(), digest_size=32).hexdigest()
    source.write_text(json.dumps(config))
    manifest = json.loads((folder / 'manifest.json').read_bytes())
    profile = manifest['profiles'][0]
    profile['genesis']['shelley'] = dict(pin(file), hash=digest)
    if named:
        profile['genesis']['alonzo'] = dict(pin(alonzo), hash=params['AlonzoGenesisHash'])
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
                queries = [[3], [7], [8], [12], [13], [19, []], [20, []],
                           [22, frozenset([(0, bytes.fromhex(CREDENTIAL))])], [24], [29]]
                if era == 'Conway' and version >= 20:
                    queries.append([35, bytes.fromhex(POOL)])
                return {q[0]: client.current_cbor(era, q) for q in queries}


def check(folder, binary, release, major, version, named=False):
    manifest = configuration(folder, release, major, named)
    magic = manifest['profiles'][0]['network_magic']
    era = 'Conway' if major >= 9 else 'Babbage'
    cache = Path(os.environ['MARROW_CACHE']) / 'reference'
    expected = manifest['releases'][0]['linux_x86_64']['sha256']
    stock = cache / f'cardano-node-{release}-{expected[:8]}' / 'cardano-node'
    answers = ask(folder, stock, True, version, era, magic)
    decoded = {k: relay.n2c.decode(answers[k]) for k in (19, 20, 22, 29)}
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
            actual = result[tag]
            if expected != actual:
                first = next((i for i, pair in enumerate(zip(expected, actual)) if pair[0] != pair[1]),
                             min(len(expected), len(actual)))
                raise AssertionError(f'{release} tag {tag} byte {first}: '
                                     f'stock {len(expected)} B {expected[first:first+32].hex()}, '
                                     f'Marrow {len(actual)} B {actual[first:first+32].hex()}')
        print(f'{release}: {len(answers)} byte-identical answers at origin')


def prime_origin(folder, binary):
    """Neither process has a chain. The comparison has no immutable-window exception."""
    cache = Path(os.environ['MARROW_CACHE'])
    manifest = json.loads(relay.reference.MANIFEST.read_bytes())
    network = 'prime-testnet'
    profile = next(p for p in manifest['profiles'] if p['name'] == network)
    release = profile['reference']['node']
    digest = relay.reference.release(manifest, release)['sha256']
    stock = cache / 'reference' / f'cardano-node-{release}-{digest[:8]}' / 'cardano-node'
    config = cache / 'profiles' / network / profile['config']['path']
    topology = folder / 'topology.json'
    topology.write_text(json.dumps(relay.topology(network, None)))
    magic = profile['network_magic']
    source, target = folder / 'stock.socket', folder / 'marrow.socket'
    # Both listeners read one quiet configuration. Their databases are separate.
    copies = folder / 'profile'
    shutil.copytree(config.parent, copies)
    quiet = copies / config.name
    quiet.write_text(relay.reference.lab_config(config.read_text()))

    def node(path, sock, port):
        return [path, 'run', '--config', quiet, '--topology', topology, '--host-addr', '127.0.0.1',
                '--port', str(port), '--database-path', folder / sock.stem, '--socket-path', sock]

    r, w = os.pipe()
    with os.fdopen(r, 'rb') as read, os.fdopen(w, 'wb') as write:
        command = [*node(stock, source, 3131), '--shutdown-ipc', str(r)]
        with relay.running(command, folder, 'stock', ipc=(read, write)) as control, \
                relay.running(node(binary, target, 3132), folder, 'marrow') as candidate:
            relay.wait_tip(control, source, magic, 18, [], 30)
            relay.wait_tip(candidate, target, magic, 18, [], 30)
            subprocess.run([sys.executable, ROOT / 'tools/clients/matrix.py', '--reference', source,
                            '--socket', target, '--magic', str(magic), '--release', release,
                            '--point', 'origin', '--wait', '15', '--timeout', '15'], check=True)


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
        if release.startswith('10.'):
            with tempfile.TemporaryDirectory(prefix='initial-') as directory:
                check(Path(directory), args.binary, release, major, version, named=True)
    if args.binary:
        with tempfile.TemporaryDirectory(prefix='initial-') as directory:
            prime_origin(Path(directory), args.binary)
