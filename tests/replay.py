#!/usr/bin/env python3
"""Compare a from-origin replay and the stock node at the same immutable tip."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(binary, *args):
    return subprocess.run([binary, *args], stdout=subprocess.PIPE, text=True, check=True, timeout=300).stdout


def exercise(binary, work):
    ref = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    assert ref['host'] == '127.0.0.1'
    data = Path(os.environ['REFERENCE_IMMUTABLE'])
    args = ['replay', data, '--network', ref['profile']]
    first = json.loads(run(binary, *args, '--max-blocks', '1'))
    assert first['height'] == 1 and first['tip']['block'] == 0, first
    result = json.loads(run(binary, *args))
    assert result['state'] == 'replayed' and result['network'] == ref['profile'], result
    assert result['tip'] == {key: ref['tip'][key] for key in ('slot', 'hash', 'block')}, result
    assert result['era'].lower() == ref['tip']['era'].lower(), (result, ref['tip'])
    assert result['height'] == sum(f.stat().st_size // 56 for f in data.glob('*.secondary')), result
    print(json.dumps(result), flush=True)
    if result['era'] == 'Byron':
        return  # cardano-cli cannot query a Byron UTxO set
    oracle = [sys.executable, 'tools/state/utxo.py']
    state = work / 'marrow.tsv'
    expected = work / 'stock.tsv'
    with state.open('wb') as stream:
        subprocess.run([binary, *args, '--utxo'], stdout=stream, timeout=300, check=True)
    rows = [line.split('\t') for line in state.read_text().splitlines() if not line.startswith('#')]
    assert len(rows) == result['utxo'] and sum(int(row[3]) for row in rows) == result['coin'], result
    controls = [] if ref['profile'].startswith('vector-') else ['--no-controls']
    subprocess.run([*oracle, 'dump', '--out', expected, *controls], check=True)
    subprocess.run([*oracle, 'compare', expected, state], check=True)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='marrow-replay-') as root:
        exercise(sys.argv[1], Path(root))
