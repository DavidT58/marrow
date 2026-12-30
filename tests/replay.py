#!/usr/bin/env python3
"""Compare a from-origin replay and the stock node at the same immutable tip."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(binary, *args, timeout=300):
    return subprocess.run([binary, *args], stdout=subprocess.PIPE, text=True, check=True, timeout=timeout).stdout


def exercise(binary, work, epoch, timeout, persist):
    ref = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    assert ref['host'] == '127.0.0.1'
    data = Path(os.environ['REFERENCE_IMMUTABLE'])
    args = ['replay', data, '--network', ref['profile']]
    if persist:
        args.extend(['--database-path', work / 'ledger'])
    first = json.loads(run(binary, *args, '--max-blocks', '1'))
    assert first['height'] == 1 and first['tip']['block'] == 0, first
    state = work / 'marrow.tsv'
    report = work / 'marrow-epoch.json'
    if ref['tip']['era'].lower() == 'byron':
        result = json.loads(run(binary, *args, timeout=timeout))
    else:
        extra = ['--epoch-detail'] if epoch else []
        with state.open('wb') as stream:
            subprocess.run([binary, *args, '--utxo', *extra], stdout=stream, timeout=timeout, check=True)
        count = total = 0
        result = None
        with state.open() as stream:
            for line in stream:
                if line.startswith('# replay '):
                    result = json.loads(line.removeprefix('# replay '))
                elif line.startswith('# epoch '):
                    report.write_text(line.removeprefix('# epoch '))
                elif not line.startswith('#'):
                    count += 1
                    total += int(line.split('\t', 4)[3])
        assert result and count == result['utxo'] and total == result['coin'], result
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
    if result['era'] == 'Byron':
        return  # cardano-cli cannot query a Byron UTxO set
    oracle = [sys.executable, 'tools/state/utxo.py']
    expected = work / 'stock.tsv'
    controls = [] if ref['profile'].startswith('vector-') else ['--no-controls']
    subprocess.run([*oracle, 'dump', '--out', expected, '--timeout', str(timeout), *controls], check=True)
    subprocess.run([*oracle, 'compare', expected, state], check=True)
    if epoch:
        oracle = [sys.executable, 'tools/state/epoch.py']
        stock = work / 'stock-epoch.json'
        subprocess.run([*oracle, 'dump', '--detail', '--utxo', expected, '--out', stock,
                        '--timeout', str(timeout)], check=True)
        subprocess.run([*oracle, 'compare', stock, report, '--show', '20'], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--epoch', action='store_true', help='also compare stake, rewards and parameters')
    parser.add_argument('--persist', action='store_true', help='exercise resume and storage isolation on a short prefix')
    parser.add_argument('--timeout', type=int, default=300, help='seconds per replay and per reference query')
    parser.add_argument('--results', type=Path, help='retain both state dumps in a new private directory')
    options = parser.parse_args()
    if options.results:
        options.results.mkdir(parents=True, mode=0o700)
        exercise(options.binary, options.results, options.epoch, options.timeout, options.persist)
    else:
        with tempfile.TemporaryDirectory(prefix='marrow-replay-') as root:
            exercise(options.binary, Path(root), options.epoch, options.timeout, options.persist)
