#!/usr/bin/env python3
"""Check the published inbound windows with a real, pipelined downstream on loopback.

    tools/reference/reference.py --network cardano-preprod --chunks 12 -- \
        python3 tests/peer_pipeline.py .build/bin/marrow

The default client keeps at most 300 header and 100 range requests outstanding. The
reference server accepts more. See MiniProtocolParameters and *ProtocolLimits in
cardano-diffusion/lib/Cardano/Network/NodeToNode.hs at f4bf3dd066553e48695800a4df0c5b0870060400.
Use separate SDUs and check the order and bytes of every response. Do not send any
more requests before the replies, except for KeepAlive.
"""
import argparse
import itertools
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace

import governance_stream
import relay

sys.path.append(str(relay.ROOT / 'tools/sync'))
import probe  # noqa: E402

HEADERS, RANGES = 7214, 800


def headers(port, magic, chain):
    with probe.Downstream(port, magic) as peer:
        peer.socket.sendall(probe.REQUEST_NEXT * HEADERS)
        # The first request of a fresh follower must roll back to origin.
        assert peer.message().startswith(b'\x83\x03\x80')
        for index, (point, _) in enumerate(chain):
            message = peer.message()
            assert message.startswith(b'\x83\x02') and probe.header_hash(message) == point[1], index
        peer.find_intersect(chain[-1][0])


def ranges(port, magic, chain):
    selected = chain[-RANGES:]
    requests = bytearray()
    for point, _ in selected:
        request = b'\x83\x00' + relay.reference.cbor_point(point) * 2
        requests += struct.pack('>IHH', 0, 3, len(request)) + request
    with relay.reference.Client(port, magic) as peer:
        peer.socket.sendall(requests)
        for index, (_, body) in enumerate(selected):
            assert peer.take(2) == b'\x81\x02', index  # MsgStartBatch
            assert peer.take(4) == b'\x82\x04\xd8\x18', index  # MsgBlock, tag 24
            prefix = peer.take(1)[0]
            assert prefix >> 5 == 2 and prefix & 31 < 28, index
            size = prefix & 31
            if size >= 24:
                size = int.from_bytes(peer.take(1 << (size - 24)))
            assert size == len(body) and peer.take(size) == body, index
            assert peer.take(2) == b'\x81\x05', index  # MsgBatchDone
        assert not peer.blocks
        peer.find_intersect(selected[-1][0])


def exercise(binary, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run with the isolated reference lab')
    if info['profile'] != 'cardano-preprod' or info['chunks'] != 12 or info['node'] != 'cardano-node 11.2.4':
        raise RuntimeError('use cardano-preprod with 12 chunks and the stock node')
    source = Path(os.environ['REFERENCE_IMMUTABLE'])
    blocks = (row for n in range(info['chunks']) for row in relay.reference.chunk_blocks(source, n))
    chain = list(itertools.islice(blocks, HEADERS - 1))
    assert len(chain) == HEADERS - 1
    tip = info['tip']
    point = [tip['slot'], bytes.fromhex(tip['hash'])]
    errors = []

    def check(name, port):
        for test, count in ((headers, HEADERS), (ranges, RANGES)):
            try:
                test(port, info['magic'], chain)
            except (OSError, relay.reference.Failure, AssertionError) as exc:
                errors.append(f'{name} {test.__name__}: {type(exc).__name__}: {exc}')
                print(errors[-1], flush=True)
            else:
                print(f'{name}: {count} pipelined {test.__name__} match', flush=True)

    check(info['node'], info['port'])
    db = work / 'db'
    subprocess.run([binary, 'replay', source, '--network', info['profile'], '--database-path', db],
                   check=True, timeout=600)
    for mode, lifetime in (('run', None), ('serve', 300)):
        args = SimpleNamespace(binary=binary, timeout=600, database=db, view_lifetime=lifetime)
        with governance_stream.marrow(args, info, work, point):
            check(mode, relay.RELAY_PORT)
    assert not errors, errors


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    with tempfile.TemporaryDirectory(prefix='marrow-pipe-') as folder:
        exercise(parser.parse_args().binary.resolve(), Path(folder))
