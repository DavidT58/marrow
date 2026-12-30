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
    stored = json.loads(subprocess.check_output(cmd, timeout=args.timeout))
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
    parser.add_argument('--timeout', type=int, default=600)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='marrow-cached-') as temp:
        exercise(args, Path(temp))
