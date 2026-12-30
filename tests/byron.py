#!/usr/bin/env python3
"""Relay four confirmed Byron payments on loopback at the initial boundary block.

    tools/isolate/isolate.py offline -- python3 tests/byron.py BINARY

Only the first Marrow process receives the payments from a client. The second
Marrow process and cardano-node learn them through TxSubmission2. No producer,
public connections, generated transactions or signing keys are involved.
"""
import argparse
import contextlib
from hashlib import blake2b
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import time

import relay
from relay import n2c, reference

sys.path.insert(0, str(relay.ROOT / 'fixtures/admission'))
from byron_replies import Submitter

NETWORK = 'cardano-mainnet'
PAYMENTS = ('6497b33b', 'dbd87b38', '2802037e', 'a152cd99')  # slots 3313, 3336, 3351 and 3369
MONITOR = 9


def snapshot(client):
    client.send(MONITOR, [1])
    assert n2c.decode(client.receive(MONITOR))[0] == 2
    client.send(MONITOR, [9])
    tag, (limit, size, count) = n2c.decode(client.receive(MONITOR))
    assert tag == 10 and size <= limit and count <= len(PAYMENTS)
    return size, count


def compare(path, magic, payments, initial):
    # Stock can wait a minute before the first TxSubmission2 request.
    deadline = time.monotonic() + 120
    with n2c.Client(path, magic, timeout=15) as client:
        client.received[MONITOR] = bytearray()
        while True:
            size, count = snapshot(client)
            if count == len(payments):
                break
            assert time.monotonic() < deadline, (path, size, count)
            client.send(MONITOR, [3])
            time.sleep(0.1)
        assert size == sum(map(len, payments)), (path, size)
        for name, aux in zip(PAYMENTS, payments, strict=True):
            client.send(MONITOR, [5])
            assert client.receive(MONITOR) == b'\x82\x06\x82\x00\x82\x00' + aux, (path, name)
            assert aux[0] == 0x82
            end = n2c.Scanner().end(aux[1:])
            txid = blake2b(aux[1:end + 1], digest_size=32).digest()
            assert txid.hex().startswith(name)
            client.send(MONITOR, [7, [0, [0, txid]]])
            assert n2c.decode(client.receive(MONITOR)) == [8, True], (path, name)
        client.send(MONITOR, [5])
        assert n2c.decode(client.receive(MONITOR)) == [6]
        client.send(MONITOR, [3])
        assert relay.point(client) == initial
        print(f'{path.name}: {count} historical payments, {size} bytes, matching ids and order at slot 0', flush=True)


def exercise(binary, folder):
    if {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run inside the offline lab')
    manifest = json.loads(reference.MANIFEST.read_bytes())
    p = next(p for p in manifest['profiles'] if p['name'] == NETWORK)
    version = p['reference']['node']
    digest = reference.release(manifest, version)['sha256']
    cache = Path(os.environ['MARROW_CACHE'])
    stock = cache / 'reference' / f'cardano-node-{version}-{digest[:8]}' / 'cardano-node'
    original = cache / 'profiles' / NETWORK / p['config']['path']
    shutil.copytree(original.parent, folder / 'profile')
    config = folder / 'profile' / original.name
    data = json.loads(reference.lab_config(config.read_text()))
    data['Configuration'].setdefault('Network', {})['PeerSharing'] = False
    config.write_text(json.dumps(data))
    magic = p['network_magic']
    # The stock binary adds its own initial EBB on an empty volume. It
    # differs from the one in mainnet history. See fixtures/offers/cardano-mainnet.json.
    initial = [0, bytes.fromhex('d2d90d10993b3eb309f5485a5413cb9c9fe4f088e79b7b4e815dbbe8fcb8e4b7')]
    payments = [(relay.ROOT / 'fixtures/admission' / f'{NETWORK}-{name}.txaux').read_bytes() for name in PAYMENTS]
    read, write = os.pipe()
    with os.fdopen(read, 'rb') as rx, os.fdopen(write, 'wb') as tx, contextlib.ExitStack() as stack:
        upstream = None
        env = None
        paths = []
        for label, exe, port in [('stock', stock, 25801), ('middle', binary, 25802), ('source', binary, 25803)]:
            topology = folder / f'{label}.json'
            topology.write_text(json.dumps(relay.topology(NETWORK, upstream)))
            path = folder / f'{label}.socket'
            argv = [exe, 'run', '--config', config, '--topology', topology, '--host-addr', '127.0.0.1',
                    '--port', str(port), '--database-path', folder / label, '--socket-path', path]
            ipc = None
            if label == 'stock':
                argv += ['--shutdown-ipc', str(read)]
                ipc = rx, tx
            proc = stack.enter_context(relay.running(argv, folder, label, ipc=ipc, env=env))
            relay.wait_tip(proc, path, magic, 23, initial, 30)
            if label == 'stock':
                info = {'socket': path, 'magic': magic, 'profile': NETWORK, 'tip': {'slot': 0}}
                env = relay.historical_clock(info, folder)
            paths.append(path)
            upstream = port
        submitter = Submitter(paths[-1], magic)
        stack.callback(submitter.sock.close)
        for name, aux in zip(PAYMENTS, payments, strict=True):
            assert submitter.submit(aux) == b'\x81\x01', name
        for path in reversed(paths):
            compare(path, magic, payments, initial)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    with tempfile.TemporaryDirectory(prefix='marrow-byron-') as work:
        exercise(parser.parse_args().binary.resolve(), Path(work))
