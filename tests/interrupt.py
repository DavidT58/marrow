#!/usr/bin/env python3
"""Interrupt selected messages between a private reference peer and the real follower."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import select
import socket
import struct
import sys
import tempfile

from follow import run


def read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf.extend(chunk)
    return bytes(buf)


def send(sock, number, data):
    sock.sendall(struct.pack('>IHH', 0, number, len(data)) + data)


def origin_replies(found):
    """Insert a real boundary header, then withdraw it in the same request window."""
    assert found.startswith(b'\x83\x05\x80'), found.hex()
    root = Path(os.environ['REFERENCE_IMMUTABLE'])
    first = (root / '00000.secondary').read_bytes()
    off, size = struct.unpack_from('>HH', first, 8)
    length = struct.unpack_from('>Q', first, 56)[0]
    with (root / '00000.chunk').open('rb') as stream:
        stream.seek(off)
        header = stream.read(size)
    assert 0 < size < 65500 and len(header) == size
    hint = b'\x1a' + (length + 7).to_bytes(4)
    payload = b'\x82\x00\x82\x82\x00' + hint + b'\xd8\x18\x59' + size.to_bytes(2) + header
    return b'\x83\x02' + payload + found[3:], b'\x83\x03' + found[2:]


def interrupt(listener, ref, mode):
    client, _ = listener.accept()
    client.settimeout(8)
    changed = initialized = False
    prefix = []
    with client, socket.create_connection(('127.0.0.1', ref['port']), timeout=8) as node:
        try:
            while True:
                ready, _, _ = select.select([client, node], [], [], 8)
                assert ready, f'no progress ({mode})'
                for src in ready:
                    dst = node if src is client else client
                    _, number, length = struct.unpack('>IHH', read_exact(src, 8))
                    data = read_exact(src, length)
                    if number == 4 and data == b'\x81\x06':
                        initialized = True
                        if mode == 'bad-ack':
                            send(client, 0x8004, b'\x84\x00\xf5\x01\x01')
                            changed = True
                            continue
                        if mode == 'split':
                            # The proxy owns only TxSubmission2. Leave its request
                            # unfinished while the node answers FindIntersect.
                            send(client, 0x8004, b'\x84\x00\xf5')
                            continue
                    if mode == 'split':
                        if number == 2 and data == b'\x81\x00' and not changed:
                            send(client, 0x8004, b'\x00\x01')
                            changed = True
                        elif number == 4:
                            raise AssertionError('the empty inventory must block')
                    if mode == 'rollback':
                        if number == 0x8002 and data.startswith(b'\x83\x05'):
                            prefix = list(origin_replies(data))
                        if number == 2 and data == b'\x81\x00' and prefix:
                            send(client, 0x8002, prefix.pop(0))
                            changed = not prefix
                            continue
                    if mode == 'no-range' and number == 3:
                        send(client, 0x8003, b'\x81\x03')
                        changed = True
                        continue
                    if mode == 'cut-block' and number == 0x8003:
                        at = data.find(b'\x82\x04\xd8\x18')
                        if at >= 0 and len(data) > at + 12:
                            # Supply a complete SDU with only part of the CBOR block.
                            send(client, number, data[:at + 12])
                            client.shutdown(socket.SHUT_WR)
                            changed = True
                            return
                    send(dst, number, data)
        except (EOFError, ConnectionResetError, BrokenPipeError):
            pass
        finally:
            assert initialized and changed, (mode, initialized, changed)


def transfer(marrow, ref, db, mode, failure=None):
    with socket.socket() as listener, ThreadPoolExecutor(1) as pool:
        listener.settimeout(8)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        proxy = pool.submit(interrupt, listener, ref, mode)
        target = dict(ref, port=listener.getsockname()[1])
        result = run(marrow, target, db, ref['profile'], '--max-blocks', '19', expect=int(bool(failure)))
        proxy.result(timeout=10)
        if failure:
            assert failure in result, (mode, result)
        return result


def exercise(marrow, work):
    ref = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    assert ref['host'] == '127.0.0.1' and ref['profile'].startswith('vector-')
    db = work / 'interrupted'
    start = transfer(marrow, ref, db, 'rollback')
    assert start['rollbacks'] == 1 and start['height'] == start['received'] == 19, start
    for mode, problem in [('cut-block', 'Unexpected end of file'), ('no-range', 'IncompleteRange'), ('bad-ack', 'AckTooMany')]:
        transfer(marrow, ref, db, mode, problem)
        end = transfer(marrow, ref, db, 'split')
        assert end['intersection'] == {key: start['tip'][key] for key in ('slot', 'hash')}, end
        assert end['height'] == start['height'] + 19, end
        start = end
    print(f"{ref['profile']}: in-flight rollback, partial block, unavailable range, inventory split and bad ack passed")


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='marrow-interrupt-') as directory:
        exercise(sys.argv[1], Path(directory))
