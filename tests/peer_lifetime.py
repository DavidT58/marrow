#!/usr/bin/env python3
"""Compare inbound connection lifetimes with an unmodified peer, on loopback only.

    tools/reference/reference.py --profile-release --network cardano-preprod --chunks 5 -- \
        python3 tests/peer_lifetime.py .build/bin/marrow

Use the profile release for each cardano-node control. With --node dingo this checks
`marrow serve`, in pairs to respect Dingo's per-address limit. Do not change the process
clock: the test needs one full KeepAlive interval.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time
from types import SimpleNamespace

import governance_stream
import reference
import relay


DONE = {2: b'\x81\x07', 3: b'\x81\x01', 4: b'\x81\x04', 8: b'\x81\x02'}
TRAFFIC = ('quiet', 'headers', 'fetch', 'once', 'ended', 'regular')


def ping(client):
    client.send(8, b'\x82\x00\x03')
    assert client.sdu(8) == b'\x82\x01\x03'


def use(client, point, protocol):
    if protocol == 8:
        ping(client)
    elif protocol == 2:
        client.find_intersect(point)
    elif protocol == 3:
        assert len(list(client.fetch(point, point))) == 1
    else:
        assert protocol == 4
        client.send(4, b'\x81\x06')  # MsgInit. The stock peer can wait 60 s before requesting ids.
        request = client.sdu(4)
        assert request.startswith(b'\x84\x00\xf5'), request.hex()


def closed(client, seconds):
    if not select.select([client.socket], [], [], seconds)[0]:
        return False
    try:
        raw = client.socket.recv(256)
    except ConnectionResetError:
        return True
    assert not raw, f'unexpected data after the last reply: {raw.hex()}'
    return True


def observe(port, magic, point, kind, protocol):
    with reference.Client(port, magic) as client:
        # Only manual pings. A background KeepAlive would mask a missing first request.
        client.ping_at = float('inf')
        client.socket.settimeout(115 if protocol == 4 else 10)
        if kind == 'other':
            use(client, point, 2 if protocol == 8 else 8)
        if protocol:
            use(client, point, protocol)
            client.send(protocol, DONE[protocol])
        elif kind in ('once', 'ended'):
            ping(client)
            if kind == 'ended':
                client.send(8, DONE[8])
        start = time.monotonic()
        if protocol:
            if kind == 'restart':
                if closed(client, 1.5):
                    return time.monotonic() - start
                ping(client)
            if closed(client, 10):
                return time.monotonic() - start
            ping(client)
        else:
            while time.monotonic() - start < 106:
                if closed(client, 1):
                    return time.monotonic() - start
                if kind == 'regular':
                    ping(client)
                if kind != 'quiet':
                    use(client, point, 3 if kind == 'fetch' else 2)
        return None


def expected(kind, protocol, policy):
    if protocol:
        if policy == 'legacy':
            return 0
        if kind == 'just' and (policy == 'managed' or protocol == 8):
            return 5
        return None
    if kind == 'regular':
        return None
    if kind == 'once':
        return 97
    if policy == 'legacy':
        return 0 if kind == 'ended' else 97
    if policy != 'dingo' and kind == 'quiet':
        return 5
    return 97 if policy == 'managed-any' else None


def compare(info, point, policy):
    cases = [(kind, 0) for kind in TRAFFIC]
    if policy != 'dingo':
        cases.extend((kind, p) for p in DONE for kind in ('just', 'other', 'restart'))
    ports = (info['port'], relay.RELAY_PORT)
    failures = []
    with ThreadPoolExecutor(4 if policy == 'dingo' else 2 * len(cases)) as pool:
        pairs = [(kind, p, [pool.submit(observe, port, info['magic'], point, kind, p) for port in ports])
                 for kind, p in cases]
        for kind, protocol, futures in pairs:
            target = expected(kind, protocol, policy)
            times = [job.result() for job in futures]
            label = f'{info["profile"]} {policy} {kind}/{protocol}'
            print(label, 'stock, Marrow:', [round(t, 2) if t is not None else 'open' for t in times], flush=True)
            for name, t in zip(('stock', 'Marrow'), times):
                if target is None:
                    matches = t is None
                else:
                    matches = t is not None and target - 0.5 <= t <= target + 3
                if not matches:
                    failures.append(f'{label}: {name} {t}, expected {target}')
    assert not failures, '\n'.join(failures)
    print(f'{info["profile"]}: {len(cases)} paired lifetime checks passed against {info["node"]}')


def exercise(binary, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run with the isolated reference lab')
    network = info['profile']
    if info['node'].startswith('dingo '):
        policy = 'dingo'
    elif network.startswith('vector-'):
        policy = 'legacy'
    elif network.startswith('prime-'):
        policy = 'managed'
    else:
        policy = 'managed-any'
    version = 23 if policy in ('dingo', 'managed-any') else 20 if policy == 'legacy' else 18
    tip = info['tip']
    point = (tip['slot'], bytes.fromhex(tip['hash']))
    db = work / 'ledger'
    subprocess.run([binary, 'replay', os.environ['REFERENCE_IMMUTABLE'], '--network', network,
                    '--database-path', db], check=True, timeout=600)
    args = SimpleNamespace(binary=binary, timeout=600, database=db, view_lifetime=300 if policy == 'dingo' else None)
    with governance_stream.marrow(args, info, work, list(point), version):
        compare(info, point, policy)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    with tempfile.TemporaryDirectory(prefix='marrow-lifetime-') as folder:
        exercise(parser.parse_args().binary.resolve(), Path(folder))
