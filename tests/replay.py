#!/usr/bin/env python3
"""Compare a from-origin replay and the stock node at the same immutable tip."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(binary, *args, timeout=300):
    return subprocess.run([binary, *args], stdout=subprocess.PIPE, text=True, check=True, timeout=timeout).stdout


def anchor(ref):
    """A comparison must use the measured chain, history and control, not merely the magic."""
    path = Path(__file__).resolve().parents[1] / 'tools/state/points.json'
    table = json.loads(path.read_bytes())
    assert table['schema'] == 'marrow-reference-points/1'
    matches = [row for row in table['points']
               if row['network'] == ref['profile'] and row['chunks'] == ref['chunks']]
    assert len(matches) == 1, f'need one anchor for {ref["profile"]}, {ref["chunks"]} chunks'
    point = matches[0]
    controls = (point['node'], *point.get('also_checked', ()))
    assert ref['node'] in {f'cardano-node {version}' for version in controls}, (ref['node'], controls)
    assert ref['tip'] == dict(point['tip'], era=point['era']), (ref['tip'], point)
    return point


def check_anchor(point, result, digest):
    for key in ('network', 'tip', 'height', 'era', 'protocol', 'epoch', 'nonce'):
        assert result[key] == point[key], (key, result[key], point[key])
    if 'transactions' in point:
        for key in ('transactions', 'script_runs', 'collateral_transactions'):
            assert result[key] == point[key], (key, result[key], point[key])
    assert result['utxo'] == point['outputs'] and result['coin'] == point['lovelace'], result
    assert digest == point['utxo_blake2b256'], (digest, point['utxo_blake2b256'])
    print(f'anchor: {result["network"]} at {point["tip"]["hash"]}, UTxO {digest}', flush=True)


def exercise(binary, work, epoch, timeout, persist, pinned, governance):
    ref = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    assert ref['host'] == '127.0.0.1'
    if governance and ref['tip']['era'].lower() != 'conway':
        raise ValueError('--governance needs a Conway tip')
    point = anchor(ref) if pinned else None
    data = Path(os.environ['REFERENCE_IMMUTABLE'])
    args = ['replay', data, '--network', ref['profile']]
    if persist or governance:
        args.extend(['--database-path', work / 'ledger'])
    first = json.loads(run(binary, *args, '--max-blocks', '1'))
    assert first['height'] == 1 and first['tip']['block'] == 0, first
    state = work / 'marrow.tsv'
    report = work / 'marrow-epoch.json'
    byron_tip = ref['tip']['era'].lower() == 'byron'
    extra = ['--epoch-detail'] if epoch and not byron_tip else []
    with state.open('wb') as stream:
        subprocess.run([binary, *args, '--utxo', *extra], stdout=stream, timeout=timeout, check=True)
    count = total = 0
    result = None
    digest = hashlib.blake2b(digest_size=32) if point else None
    with state.open('rb') as stream:
        for line in stream:
            if line.startswith(b'# replay '):
                result = json.loads(line.removeprefix(b'# replay '))
            elif line.startswith(b'# epoch '):
                report.write_bytes(line.removeprefix(b'# epoch '))
            elif not line.startswith(b'#'):
                if digest:
                    digest.update(line)
                count += 1
                total += int(line.split(b'\t', 4)[3])
    assert result and count == result['utxo'] and total == result['coin'], result
    if point:
        check_anchor(point, result, digest.hexdigest())
    assert result['state'] == 'replayed' and result['network'] == ref['profile'], result
    assert result['tip'] == {key: ref['tip'][key] for key in ('slot', 'hash', 'block')}, result
    assert result['era'].lower() == ref['tip']['era'].lower(), (result, ref['tip'])
    assert result['height'] == sum(f.stat().st_size // 56 for f in data.glob('*.secondary')), result
    print(json.dumps(result), flush=True)
    if persist:
        # Neither storage role may ever read the other as its own. A shorter
        # replay must not silently truncate a previously committed branch.
        load = [binary, 'load', data, '--network', ref['profile'], '--max-blocks', '1', '--database-path']
        staged = work / 'download'
        subprocess.run([*load, staged], check=True, stdout=subprocess.DEVNULL)
        for argv in ([*load, work / 'ledger'], [binary, *args[:-1], staged]):
            p = subprocess.run(argv, capture_output=True, text=True, timeout=30)
            assert p.returncode == 1 and 'refused' in p.stderr, (argv, p)
        p = subprocess.run([binary, *args, '--max-blocks', '1'], capture_output=True, text=True, timeout=30)
        assert p.returncode == 1 and 'continues past' in p.stderr and not p.stdout, p
        again = json.loads(run(binary, *args, timeout=timeout))
        assert again == result, (again, result)
    oracle = [sys.executable, 'tools/state/utxo.py']
    expected = work / 'stock.tsv'
    if byron_tip:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools/state'))
        import byron
        byron.dump(expected, timeout)
    else:
        controls = [] if ref['profile'].startswith('vector-') else ['--no-controls']
        subprocess.run([*oracle, 'dump', '--out', expected, '--timeout', str(timeout), *controls], check=True)
    subprocess.run([*oracle, 'compare', expected, state], check=True)
    if epoch and not byron_tip:
        oracle = [sys.executable, 'tools/state/epoch.py']
        stock = work / 'stock-epoch.json'
        subprocess.run([*oracle, 'dump', '--detail', '--utxo', expected, '--out', stock,
                        '--timeout', str(timeout)], check=True)
        subprocess.run([*oracle, 'compare', stock, report, '--show', '20'], check=True)
    if governance:
        subprocess.run([sys.executable, 'tools/state/gov_compare.py', 'serve', binary, work / 'ledger',
                        '--save', work / 'governance', '--timeout', str(timeout)], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--epoch', action='store_true', help='also compare stake, rewards and parameters')
    parser.add_argument('--pinned', action='store_true',
                        help='require a measured ledger point and its output digest; implies --epoch')
    parser.add_argument('--persist', action='store_true', help='exercise resume and storage isolation on a short prefix')
    parser.add_argument('--governance', action='store_true',
                        help='also compare Conway governance queries at the replayed tip')
    parser.add_argument('--timeout', type=int, default=300, help='seconds per replay and per reference query')
    parser.add_argument('--results', type=Path, help='retain both state dumps in a new private directory')
    options = parser.parse_args()
    settings = options.epoch or options.pinned, options.timeout, options.persist, options.pinned, options.governance
    if options.results:
        options.results.mkdir(parents=True, mode=0o700)
        exercise(options.binary, options.results, *settings)
    else:
        with tempfile.TemporaryDirectory(prefix='marrow-replay-') as root:
            exercise(options.binary, Path(root), *settings)
