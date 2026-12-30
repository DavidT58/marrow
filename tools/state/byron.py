"""Read the Byron UTxO at the exact tip of an isolated stock node.

There is no Byron GetUTxOWhole. Read the stock release's ExtLedgerState instead.
The compact transaction hash holds four little-endian Word64s. Addresses already
contain the complete ledger CBOR (including the checksum), not just the payload.
"""
import fcntl
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'tools/reference'), str(ROOT / 'fixtures/profiles')]
import pins  # noqa: E402
import reference  # noqa: E402
import utxo  # noqa: E402


def outputs(snapshot, tip):
    """Decode only the single-era Byron telescope of the pinned releases."""
    version, extended = utxo.array(snapshot, 2)
    if utxo.uint(version) != 1 or tip['era'] != 'Byron':
        raise utxo.Bad('not a version 1 Byron ledger snapshot')
    history = utxo.array(extended, 2, 3)[0]
    bound, ledger = utxo.array(utxo.array(history, 1)[0], 2)
    if any(utxo.uint(item) for item in utxo.array(bound, 3, 4)):
        raise utxo.Bad('the first era does not start at genesis')
    height, state, _ = utxo.array(ledger, 3)
    slot, previous, utxos, _, _ = utxo.array(state, 5)
    present, block = utxo.array(height, 2)
    kind, digest = utxo.array(previous, 2)
    point = utxo.uint(slot), utxo.bytestring(digest, 32).hex(), utxo.uint(block)
    if (utxo.uint(present), utxo.uint(kind)) != (1, 1) or point != (tip['slot'], tip['hash'], tip['block']):
        raise utxo.Bad(f'Byron snapshot is not at the requested tip: {point}')
    rows = []
    for key, value in utxo.entries(utxos):
        words, index = utxo.array(key, 2)
        txid = b''.join(utxo.uint(word).to_bytes(8, 'little') for word in utxo.array(words, 4))
        address, coin = utxo.array(value, 2)
        rows.append((txid.hex(), utxo.uint(index, 0xffff), utxo.bytestring(address).hex(),
                     utxo.uint(coin), '-', '-', '-'))
    return utxo.ordered(rows)


def prime_snapshot(root, config, immutable, info, profile, manifest, work, timeout):
    """Node 10.1.4 writes no normal snapshot on this short history. Use its db-analyser."""
    release = os.environ['REFERENCE_NODE_RELEASE']
    pin = reference.release(manifest, release)
    with open(root / 'reference/lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        tools = reference.unpacked(root, f'analysis-tools-{release}', pin['url'], pin['sha256'],
                                   ['./bin/db-analyser'])
    # This db-analyser takes JSON. Use the same protocol settings and files,
    # not network defaults selected by magic (which these chains share).
    fields = pins.declared(config.read_bytes())
    values = {key: str(config.parent / value) if key.endswith('GenesisFile') else
              int(value) if value.isdecimal() else value
              for key, value in fields.items() if 'Genesis' in key or key.startswith(('Test', 'LastKnownBlockVersion'))
              or key in ('Protocol', 'RequiresNetworkMagic')}
    settings = work / 'config.json'
    settings.write_text(json.dumps(values))
    db = work / 'db'
    (db / 'ledger').mkdir(parents=True)
    reference.copy_chunks(immutable, db / 'immutable', info['chunks'])
    (db / 'protocolMagicId').write_text(str(info['magic']))
    slot = str(info['tip']['slot'])
    subprocess.run([tools / 'db-analyser', '--db', db, '--db-validation', 'validate-all-blocks',
                    '--store-ledger', slot, '--full-ledger-validation', 'cardano', '--config', settings,
                    '--threshold', profile['pbft_signature_threshold'], '+RTS', '-N2', '-RTS'],
                   cwd=work, check=True, timeout=timeout, stdout=subprocess.DEVNULL)
    return db / 'ledger' / f'{slot}_db-analyser'


def stock_snapshot(root, config, immutable, info, work, timeout):
    network = info['profile']
    slot = str(info['tip']['slot'])
    ledger = immutable.parent / 'ledger'
    if network in reference.CARDANO_NETWORKS:
        # Already validated from genesis by the lab's db-analyser.
        return ledger / f'{slot}_db-analyser' / 'state'
    manifest = pins.load_manifest()
    profile = pins.profile(manifest, network)
    if network == 'prime-mainnet':
        return prime_snapshot(root, config, immutable, info, profile, manifest, work, timeout)
    # A closed Vector node writes the selected state, while the 10.5.3
    # db-analyser can write an earlier slot than the one it reports.
    target = ledger / slot
    if not target.exists():
        cli = Path(os.environ['REFERENCE_CLI'])
        tools = {'node': cli.with_name('cardano-node'), 'cli': cli,
                 'node_version': os.environ['REFERENCE_NODE_RELEASE']}
        files = [(item['path'], config.parent / item['path']) for item in reference.config_pins(profile)]
        tip = reference.expected_tip(immutable, info['chunks'])
        with socket.create_server(('127.0.0.1', 0)) as listener:
            port = listener.getsockname()[1]
        control = reference.CardanoNode(root, work, tools, port, profile, files, info['chunks'], tip)
        try:
            control.start(immutable, timeout)
        finally:
            control.stop()
        target = work / 'db/ledger' / slot
    return target / 'state' if target.is_dir() else target


def dump(path, timeout):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    tip = info['tip']
    if (info['node'] != 'cardano-node ' + os.environ['REFERENCE_NODE_RELEASE'] or tip['era'] != 'Byron'
            or {name for _, name in socket.if_nameindex()} != {'lo'}):
        raise utxo.Bad('run this check with a Byron stock node in the private reference lab')
    root = Path(os.environ.get('MARROW_CACHE') or Path.home() / '.cache/marrow/m0').resolve()
    with tempfile.TemporaryDirectory(prefix='byron-') as folder:
        source = stock_snapshot(root, Path(os.environ['REFERENCE_CONFIG']), Path(os.environ['REFERENCE_IMMUTABLE']),
                                info, Path(folder), timeout)
        rows = outputs(source.read_bytes(), tip)
    path.write_text(utxo.canonical({'network': info['profile'], 'era': 'Byron',
                                    'point': f"{tip['slot']} {tip['hash']}"}, rows))
    print(f"Byron: stock snapshot at {tip['hash']}, {len(rows)} outputs", flush=True)
