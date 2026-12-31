#!/usr/bin/env python3
"""A log reader that stops reading must not stop the node.

Standard output is a pipe that nobody reads for one minute, while Marrow syncs and bad peers make
log lines. Marrow must reach the tip and answer its node socket. When the reader reads again,
Marrow must say how many lines it lost.

    tools/reference/reference.py ... -- python3 tests/log_stall.py BINARY [--mode serve]
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster')]
import n2c
import relay

STALL = 60  # seconds without a read
# A mux segment of a mini-protocol that does not exist: the node closes the peer and logs it.
BAD_SEGMENT = bytes.fromhex('000000000063000100')
F_SETPIPE_SZ = 1031


def bad_peers(port, stop):
    """One bad peer after the other, each from its own address, so each one gets a log line."""
    for i in range(1, 1 << 16):
        if stop.is_set():
            return
        try:
            with socket.socket() as peer:
                peer.settimeout(5)
                peer.bind((f'127.1.{i >> 8}.{i & 255}', 0))
                peer.connect(('127.0.0.1', port))
                peer.sendall(BAD_SEGMENT)
                while peer.recv(4096):
                    pass
        except OSError:
            pass  # not listening yet, or the node reset the connection
        time.sleep(0.02)


def watch(process, path, magic, wanted):
    """Query the node during the whole stall: it answers, and it reaches the tip."""
    started = time.monotonic()
    answered = at_tip = False
    while time.monotonic() - started < STALL:
        assert process.poll() is None, f'marrow exited with {process.returncode}'
        try:
            with n2c.Client(path, magic, timeout=10, version=20) as client:
                at_tip |= relay.point(client) == wanted
            answered = True
        except (OSError, n2c.Bad) as error:
            assert not answered, f'no answer while nobody reads the log: {error!r}'
        time.sleep(0.5)
    assert at_tip, 'not at the tip while nobody reads the log'


def read_for(pipe, seconds):
    os.set_blocking(pipe, False)
    data = bytearray()
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            data += os.read(pipe, 65536)
        except BlockingIOError:
            time.sleep(0.1)
    return data.decode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('--mode', choices=['run', 'serve'], default='run')
    args = parser.parse_args()
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    wanted = [info['tip']['slot'], bytes.fromhex(info['tip']['hash'])]
    config, data, address = (('--config', '--database-path', '--host-addr') if args.mode == 'run'
                             else ('--cardano-config', '--data-dir', '--bind-addr'))
    with tempfile.TemporaryDirectory(prefix='log-stall-') as directory:
        folder = Path(directory)
        (folder / 'topology.json').write_text(json.dumps(
            {'Producers': [{'addr': '127.0.0.1', 'port': info['port'], 'valency': 1}]}))
        command = [args.binary, args.mode, config, os.environ['REFERENCE_CONFIG'], data, folder / 'db',
                   address, '127.0.0.1', '--port', str(relay.RELAY_PORT),
                   '--topology', folder / 'topology.json', '--socket-path', folder / 'node.socket']
        pipe, write = os.pipe()
        # One page: the pipe takes no other line until the reader takes the first one.
        fcntl.fcntl(write, F_SETPIPE_SZ, 4096)
        process = subprocess.Popen(command, stdout=write)
        os.close(write)
        stop = threading.Event()
        peers = threading.Thread(target=bad_peers, args=(relay.RELAY_PORT, stop))
        try:
            peers.start()
            watch(process, folder / 'node.socket', info['magic'], wanted)
            stop.set()
            peers.join()
            log = read_for(pipe, 5)
        finally:
            stop.set()
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            os.close(pipe)
    lost = re.search(r'(\d+) log lines were lost', log)
    assert lost, f'no count of lost lines: {log[:2000]}'
    assert log.endswith('\n'), f'a part of a line: {log[-200:]}'
    for line in log.splitlines():
        assert re.match(r'\d{4}-\d\d-\d\dT', line), f'not a whole line: {line[:200]}'
    print(f'log stall, {args.mode}: passed, {lost[1]} lines lost')


if __name__ == '__main__':
    main()
