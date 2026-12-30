#!/usr/bin/env python3
"""Compare an offline import, a checkpoint restart and a full startup verification.

    python3 tools/reference/reference.py --network vector-testnet --source DIR --chunks 3 -- \
        python3 tests/checkpoint.py BINARY

The prefix must be long enough to put a saved checkpoint below the rollback window.
The stock node is the control, never a peer of either restart. Each check uses the
same local database. The stock immutable and local volatile acquisition windows differ.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

import relay


def resume(args, cmd, work):
    """A previous import ends inside a chunk. Check its prefix before accepting any new blocks."""
    source = Path(cmd[2])
    count = sum(f.stat().st_size // 56 for f in source.glob('*.secondary'))
    cut = count - 17
    first_block = json.loads(subprocess.check_output([*cmd, '--max-blocks', '1'], timeout=args.timeout))
    # No checkpoint exists yet. The stored block must still replay from genesis.
    assert json.loads(subprocess.check_output([*cmd, '--resume', '--max-blocks', '1'],
                                              timeout=args.timeout)) == first_block
    partial = json.loads(subprocess.check_output([*cmd, '--resume', '--max-blocks', str(cut)], timeout=args.timeout))
    assert partial['height'] == cut

    def refused(argv, code, reason):
        p = subprocess.run(argv, capture_output=True, timeout=args.timeout)
        assert p.returncode == code and not p.stdout and reason in p.stderr, p

    refused([*cmd[:-2], '--resume'], 2, b'--database-path')
    refused([*cmd[:-1], work / 'missing', '--resume'], 1, b'replay stopped')
    assert not (work / 'missing').exists()
    refused([*cmd, '--resume', '--max-blocks', str(cut - 1)], 1, b'continues past')
    # Work on a private copy of the first secondary index only. Never
    # change a source file. The altered span still fits inside its block.
    other = work / 'other'
    other.mkdir()
    index = '00000.secondary'
    different = [*cmd[:2], other, *cmd[3:], '--resume']
    for path in source.glob('00000.*'):
        if path.name != index:
            (other / path.name).symlink_to(path.resolve())
    first = (source / index).read_bytes()
    (other / index).write_bytes(first)
    refused(different, 1, b'continues past the source archive')
    for path in source.iterdir():
        if not path.name.startswith('00000.'):
            (other / path.name).symlink_to(path.resolve())
    (other / index).write_bytes(first[:10] + b'\x00\x01' + first[12:])
    refused(different, 1, b'does not match its index')
    (other / index).write_bytes(first[:16] + bytes([first[16] ^ 1]) + first[17:])
    refused(different, 1, b'differ from the source prefix')
    # The failed checks must not have appended any of the 17 remaining blocks.
    assert json.loads(subprocess.check_output([*cmd, '--resume', '--max-blocks', str(cut)],
                                              timeout=args.timeout)) == partial
    done = subprocess.run([*cmd, '--resume', '--progress'], capture_output=True, timeout=args.timeout, check=True)
    match = re.search(rb'resumed import at height (\d+); local checkpoint (\d+); replayed (\d+) blocks', done.stderr)
    assert match and int(match[1]) == cut and 0 < int(match[2]) < cut and int(match[2]) + int(match[3]) == cut, done.stderr
    result = json.loads(done.stdout)
    assert result['height'] == count
    scan = f'read {cut}/{cut} blocks for resume'.encode()
    final = f'replay validated and stored {count} blocks, {result["transactions"]} transactions'.encode()
    assert 0 <= done.stderr.find(scan) < match.start() < done.stderr.find(final), done.stderr
    return result


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if (info['host'] != '127.0.0.1' or {n for _, n in socket.if_nameindex()} != {'lo'}
            or not info['node'].startswith('cardano-node ')):
        raise SystemExit('run this test with the isolated cardano-node reference lab')
    name, tip, magic = info['profile'], info['tip'], info['magic']
    config, immutable = (Path(os.environ[k]) for k in ('REFERENCE_CONFIG', 'REFERENCE_IMMUTABLE'))
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    version = 23 if name.startswith('cardano-') else 18 if name.startswith('prime-') else 20
    db, sock, topology = work / 'db', work / 'node.socket', work / 'topology.json'
    topology.write_text(json.dumps(relay.topology(name, None)))
    cmd = [args.binary, 'replay', immutable, '--network', name, '--database-path', db]
    started = time.monotonic()
    stored = resume(args, cmd, work) if args.resume else json.loads(subprocess.check_output(cmd, timeout=args.timeout))
    assert stored['tip'] == {k: tip[k] for k in ('slot', 'block', 'hash')}, stored
    total = stored['height']
    print(f'{name}: validated and stored {total} blocks in {time.monotonic() - started:.2f} s', flush=True)
    launch = [args.binary, 'run', '--config', config, '--topology', topology, '--database-path', db,
              '--socket-path', sock, '--host-addr', '127.0.0.1', '--port', str(relay.RELAY_PORT)]
    results = {}
    for label, flags in (('cached', []), ('full', ['--validate-db'])):
        started = time.monotonic()
        with relay.running([*launch, *flags], work, label, signal.SIGTERM) as node:
            relay.wait_tip(node, sock, magic, version, wanted, args.timeout)
            elapsed = time.monotonic() - started
            log = (work / f'{label}.log').read_text()
            match = re.search(r'recovered from local checkpoint at height (\d+); replayed (\d+) blocks', log)
            if label == 'cached':
                assert match, f'no immutable local checkpoint: {log[-1000:]}'
                height, replayed = map(int, match.groups())
                assert height > 0 and height + replayed == total, (height, replayed, total)
            else:
                assert not match and f'validating {total} stored blocks from genesis' in log, log[-1000:]
                height, replayed = 0, total
            results[label] = dict(ready_s=round(elapsed, 3), height=height, replayed=replayed)
            print(f'{name}: {label} restart {elapsed:.2f} s, replayed {replayed} blocks', flush=True)
            relay.check_blocks(info, relay.RELAY_PORT)
            relay.compare_local(sock, info, version)
            # Compare the decoded epoch directly with the stock peer, not only the index.
            if tip['era'] != 'Byron':
                with relay.n2c.Client(sock, magic, version=version) as local, \
                        relay.n2c.Client(info['socket'], magic, version=version) as stock:
                    for tag in (8, 12, 24):
                        left = stock.current_cbor(tip['era'], [tag])
                        right = local.current_cbor(tip['era'], [tag])
                        if left != right:
                            at = next((i for i, (a, b) in enumerate(zip(left, right)) if a != b),
                                      min(len(left), len(right)))
                            raise AssertionError(f'tag {tag}, first difference at {at}: '
                                                 f'{len(left)} and {len(right)} bytes; '
                                                 f'{left[at:at+24].hex()} vs {right[at:at+24].hex()}')
        assert not sock.exists()
    print(json.dumps({'network': name, 'tip': tip, 'blocks': total, **results}), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--resume', action='store_true', help='also check interrupted import and changed source indexes')
    parser.add_argument('--timeout', type=int, default=600)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='marrow-cached-') as temp:
        exercise(args, Path(temp))
