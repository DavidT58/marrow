#!/usr/bin/env python3
"""Compare Marrow's own Ogmios replies with the v7 executable on the stock socket.

    python3 tools/apilab/ogmios7.py --fetch
    tools/reference/reference.py --network NAME [--source DIR] --chunks N -- \
        python3 tools/apilab/ogmios7.py --marrow BINARY --out REPORT [--whole]

The lab uses only loopback. Both sides read the same point. The stock node has an immutable
prefix, so acquire the tip, not an older point. With --database DIR, use a copy of a closed
Marrow ledger at that point instead of syncing. No submission and no server-side file dump.
On a large chain, --tail-chunks N selects request inputs from the last N complete chunks
and the two first points. Both nodes still serve the full prefix. Use a Shelley or later
suffix with a transaction and a surviving output. This is not a UTxO census.
"""
import argparse
from collections import Counter, deque
from itertools import islice
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
VERSION = '7.0.0'
ARCHIVE = ('https://github.com/CardanoSolutions/ogmios/releases/download/v7.0.0/'
           'ogmios-v7.0.0-x86_64-linux.zip',
           'a4d07112dbbacf9a302970b6f6f7d35aa06c9a9edf013dff5547f6a7afee295e')
PORT = 24678


def binary(root, fetch=False):
    # This is an additional oracle, not a different version of any deployment fixture.
    import ogmios
    ogmios.RELEASES[VERSION] = ARCHIVE
    return ogmios.binary(root, VERSION, fetch)


def configuration(config, work):
    """Ogmios looks for GenesisFile at the top level, also for node 11's envelope."""
    data = config.read_bytes()
    if not data.lstrip().startswith(b'{'):
        return config
    settings = json.loads(data)
    if 'Configuration' not in settings:
        return config
    folder = work / 'ogmios-config'
    shutil.copytree(config.parent, folder)
    flat = folder / 'ogmios.json'
    flat.write_text(json.dumps(settings['Configuration']['Protocol']))
    return flat


def compare(probe, reference, target):
    import check
    # v7's selectEra runs the evaluator on Conway and Dijkstra only. Its
    # 3003 message still says Alonzo. Compare the entire refusal too.
    if probe.steps[0][0] == 'evaluateTransaction':
        probe = probe._replace(since='conway')
    status, want, detail = check.run_ogmios(probe, PORT)
    actual, got, message = check.run_ogmios(probe, target)
    era = check.ERAS.index(reference['era'].lower())
    result = {'probe': probe.name, 'reference': status, 'marrow': actual, 'verdict': 'match'}
    if check.judge(probe, {'status': status}, era) != 'PASS':
        result.update(verdict='no reference', why=detail)
    elif status == 'ok' and probe.verify and (why := probe.verify(want)):
        result.update(verdict='no reference', why=why)
    elif status != actual:
        result.update(verdict='different', why=message or detail)
    else:
        # Service version identifies the program, not the ledger. The common probe already
        # removes runtime counters, wall time and synchronization percentage.
        if probe.name == 'health':
            for readings in (want, got):
                readings[0].pop('version', None)
        if want != got:
            result.update(verdict='different', why=check.difference(want, got))
        elif status == 'unavailable':
            result['verdict'] = 'era refusal'
    return result


def probe_inputs(immutable, chunks, profile, config, era, tail):
    import chain
    if tail is None or tail == chunks:
        return chain.read(immutable, chunks, profile, config, era)
    if not 0 < tail < chunks:
        raise SystemExit(f'--tail-chunks must be between 1 and {chunks}')
    inputs = chain.Inputs(profile, era)
    inputs.genesis(config, profile['genesis'])
    # Outputs that predate the suffix may no longer exist. Only select recent
    # outputs and apply every subsequent spend, including collateral.
    inputs.unspent.clear()
    inputs.points.extend(point for point, _, _ in islice(chain.indexed_blocks(immutable, 0), 2))
    recent = deque(maxlen=6)
    for chunk in range(chunks - tail, chunks):
        for point, data, _ in chain.indexed_blocks(immutable, chunk):
            recent.append(point)
            if data[1] < 2:
                raise SystemExit('--tail-chunks requires a suffix after Byron')
            inputs.shelley_block(data, data[1], (2, len(data)))
    if len(inputs.points) != 2 or len(recent) != 6 or not inputs.transaction or not inputs.unspent:
        raise SystemExit('not enough points, transactions or unspent outputs for --tail-chunks')
    inputs.points.extend(recent)
    return inputs


def exercise(args, executable, work):
    import builtin_api as api
    import check
    import ogmios
    import reference
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise SystemExit('run this check inside the private reference lab')
    name, tip = info['profile'], info['tip']
    profile = next(p for p in json.loads(reference.MANIFEST.read_bytes())['profiles'] if p['name'] == name)
    config = Path(os.environ['REFERENCE_CONFIG'])
    target = work / 'ledger'
    if args.database:
        if not (args.database / 'CURRENT').is_file():
            raise SystemExit('expected a closed Marrow database')
        shutil.copytree(args.database, target)
    topology, sock = work / 'topology.json', work / 'node.socket'
    topology.write_text(json.dumps(api.relay.topology(name, None if args.database else info['port'])))
    env = api.relay.historical_clock(info, work) if name.startswith('cardano-') else None
    node_config = config
    if env:
        node_config = work / 'node-config' / config.name
        shutil.copytree(config.parent, node_config.parent)
        settings = json.loads(config.read_bytes())
        settings['Configuration'].setdefault('Network', {})['PeerSharing'] = False
        node_config.write_text(json.dumps(settings))
    command = [args.marrow, 'run', '--config', node_config, '--database-path', target,
               '--host-addr', '127.0.0.1', '--port', str(api.relay.RELAY_PORT), '--topology', topology,
               '--socket-path', sock, '--ogmios-port', str(api.OGMIOS_PORT)]
    with api.relay.running(command, work, 'marrow', signal.SIGTERM, env=env) as proc:
        inputs = probe_inputs(Path(os.environ['REFERENCE_IMMUTABLE']), info['chunks'], profile,
                              config.parent, tip['era'], args.tail_chunks)
        # 6.15 and 7 have the same query names. Use the shared probe inputs, but always run v7.
        probes = check.ogmios_probes('6.15.0', inputs, tip)
        if args.whole:
            probes.append(check.Probe('ogmios', 'utxo whole', [('queryLedgerState/utxo', None)],
                                      since='shelley'))
        version = 23 if name.startswith('cardano-') else 18 if name.startswith('prime-') else 20
        api.relay.wait_tip(proc, sock, info['magic'], version, [tip['slot'], bytes.fromhex(tip['hash'])],
                           args.timeout)
        server = ogmios.Server(executable, info['socket'], configuration(config, work), PORT, work / 'ogmios.log')
        try:
            server.wait(tip['slot'], 60)
            results = []
            for probe in probes:
                case = compare(probe, tip, api.OGMIOS_PORT)
                results.append(case)
                if 'why' in case:
                    print(f"{case['verdict']} {case['probe']}: {case['why']}", flush=True)
            api.relay.check_running(proc)
        finally:
            server.stop()
    totals = Counter(case['verdict'] for case in results)
    report = {'network': name, 'stock': info['node'], 'point': tip, 'ogmios': VERSION,
              'archive_sha256': ARCHIVE[1], 'marrow_sha256': reference.sha256(args.marrow),
              'chunks': info['chunks'], 'input_chunks': args.tail_chunks or info['chunks'],
              'totals': totals, 'probes': results}
    with args.out.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(f'{name}: Ogmios {VERSION} at block {tip["block"]}: {dict(totals)}')
    return 1 if totals['different'] else 2 if totals['no reference'] else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--marrow', type=Path)
    parser.add_argument('--database', type=Path)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--timeout', type=int, default=1800)
    parser.add_argument('--whole', action='store_true', help='compare every output; for small UTxO sets only')
    parser.add_argument('--tail-chunks', type=int, help='select UTxO and transaction inputs from a suffix')
    args = parser.parse_args()
    root = Path(os.environ.get('MARROW_CACHE', Path.home() / '.cache/marrow/m0'))
    sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools/clients'), str(ROOT / 'tools/reference')]
    if args.fetch:
        print(binary(root, True))
        return 0
    if not args.marrow or not args.out or 'REFERENCE_READY' not in os.environ:
        parser.error('give --marrow and --out in the reference lab, or --fetch')
    executable = binary(root)
    with tempfile.TemporaryDirectory(prefix='og7-') as work:
        return exercise(args, executable, Path(work))


if __name__ == '__main__':
    sys.exit(main())
