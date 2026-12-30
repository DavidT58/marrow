#!/usr/bin/env python3
"""Slow readers of a whole-ledger answer (DebugEpochState) against `marrow run`.

    tools/isolate/isolate.py offline -- python3 tests/inspection.py MARROW [--only NAME]...

The node starts at the origin of a private Conway devnet in a loopback-only network namespace,
with no peers and no keys. The genesis has 20,000 initial funds, so one answer is about 2 MB:
more than the socket and the node's output queue hold together. A client that stops reading
therefore holds the only inspection slot, with its whole answer in memory.
"""
import argparse
import contextlib
from hashlib import blake2b, sha256
import json
from pathlib import Path
import shutil
import signal
import socket
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools/state'), str(ROOT / 'tests')]
import n2c
import relay

VERSION = 18  # node-to-client of cardano-node 10.1.4, whose debug answers hold the UTxO set
CONWAY = n2c.ERAS.index('Conway')
FUNDS = 20_000


def pin(path):
    raw = path.read_bytes()
    return {'path': path.name, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def configure(folder):
    base = ROOT / 'fixtures/rejecttx/devnet-10.1.4-pv10'
    for path in base.glob('*.json'):
        if path.name != 'cases.json':
            shutil.copy(path, folder)
    file = folder / 'shelley-genesis.json'
    genesis = json.loads(file.read_bytes())
    for i in range(FUNDS):
        payment = blake2b(i.to_bytes(4, 'big'), digest_size=28).hexdigest()
        genesis['initialFunds']['00' + payment + '05' * 28] = 1_000_000
    file.write_text(json.dumps(genesis))
    digest = blake2b(file.read_bytes(), digest_size=32).hexdigest()
    source = folder / 'config.json'
    config = json.loads(source.read_bytes())
    config['ShelleyGenesisHash'] = digest
    source.write_text(json.dumps(config))
    manifest = json.loads((folder / 'manifest.json').read_bytes())
    profile = manifest['profiles'][0]
    profile['genesis']['shelley'] = dict(pin(file), hash=digest)
    profile['config'] = pin(source)
    (folder / 'share/marrow').mkdir(parents=True)
    (folder / 'share/marrow/manifest.json').write_text(json.dumps(manifest))
    return profile['network_magic']


@contextlib.contextmanager
def node(binary, folder, magic):
    (folder / 'bin').mkdir()
    exe = folder / 'bin/marrow'
    shutil.copy2(binary, exe)
    path = folder / 'node.socket'
    command = [exe, 'run', '--config', folder / 'config.json', '--topology', folder / 'topology.json',
               '--host-addr', '127.0.0.1', '--port', '3131', '--database-path', folder / 'db',
               '--socket-path', path]
    with relay.running(command, folder, 'marrow') as process:
        relay.wait_tip(process, path, magic, VERSION, [], 60)
        yield process, path


class Client(n2c.Client):
    """A node-to-client connection that can read at a fixed pace."""
    rate = None  # bytes per second; None reads at once

    def exactly(self, size):
        data = bytearray()
        while len(data) < size:
            part = size - len(data) if self.rate is None else min(size - len(data), 8192)
            chunk = self.socket.recv(part)
            if not chunk:
                raise n2c.Bad('the node closed the node-to-client connection')
            data += chunk
            if self.rate is not None:
                time.sleep(len(chunk) / self.rate)
        return data

    def ask(self, tag):
        self.send(n2c.STATE_QUERY, [3, [0, [0, [CONWAY, [tag]]]]])

    def answer(self):
        message = self.receive(n2c.STATE_QUERY)
        assert message[:2] == b'\x82\x04', message[:16].hex()
        return message

    def rest(self):
        """The bytes that the node still had for a client that stopped reading, up to the end."""
        total = 0
        with contextlib.suppress(ConnectionResetError):
            while chunk := self.socket.recv(65536):
                total += len(chunk)
        return total


def paused(connect, expected, process):
    with connect() as stopped, connect() as reader:
        stopped.ask(8)
        time.sleep(0.5)
        began = time.monotonic()
        reader.ask(8)
        assert reader.answer() == expected[8]
        waited = time.monotonic() - began
        rest = stopped.rest()
        assert rest < len(expected[8]), 'the node sent a stopped reader its whole answer'
        began = time.monotonic()
        reader.ask(12)
        assert reader.answer() == expected[12]
        print(f'paused: the next reader waited {waited:.1f} s; the stopped reader got {rest} of '
              f'{len(expected[8])} B before its connection closed; next query {time.monotonic() - began:.2f} s')
        assert 20 < waited < 60, waited


def disconnect(connect, expected, process):
    with connect() as reader:
        gone = connect()
        gone.ask(8)
        time.sleep(0.5)
        began = time.monotonic()
        reader.ask(8)
        time.sleep(0.5)
        gone.socket.close()
        assert reader.answer() == expected[8]
        waited = time.monotonic() - began
        print(f'disconnect: the next reader waited {waited:.1f} s')
        assert waited < 10, waited


def slow(connect, expected, process):
    """A reader that takes its answer in more than a minute, all the time making progress."""
    with connect() as trickle, connect() as reader:
        trickle.ask(8)
        time.sleep(0.5)
        began = time.monotonic()
        reader.ask(8)
        trickle.rate = len(expected[8]) / 75
        assert trickle.answer() == expected[8]
        took = time.monotonic() - began
        assert reader.answer() == expected[8]
        print(f'slow: {len(expected[8])} B in {took:.0f} s without a cut; the next reader got its '
              f'answer at {time.monotonic() - began:.0f} s')
        assert took > 60, took


def shutdown(connect, expected, process):
    with connect() as stopped, connect() as reader:
        stopped.ask(8)
        time.sleep(0.5)
        reader.ask(8)
        time.sleep(1)
        began = time.monotonic()
        process.send_signal(signal.SIGINT)
        code = process.wait(timeout=45)
        print(f'shutdown: exit {code} after {time.monotonic() - began:.1f} s with a stopped reader')
        assert code == 0, code


SCENARIOS = [paused, disconnect, slow, shutdown]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--only', action='append', choices=[one.__name__ for one in SCENARIOS])
    args = parser.parse_args()
    assert {name for _, name in socket.if_nameindex()} == {'lo'}, 'run through tools/isolate/isolate.py'
    with tempfile.TemporaryDirectory(prefix='inspection-') as directory:
        folder = Path(directory)
        magic = configure(folder)
        with node(args.binary.resolve(), folder, magic) as (process, path):
            def connect():
                return Client(path, magic, timeout=120, version=VERSION)

            with connect() as client:
                expected = {}
                for tag in (8, 12):
                    began = time.monotonic()
                    client.ask(tag)
                    expected[tag] = client.answer()
                    print(f'tag {tag}: {len(expected[tag])} B in {time.monotonic() - began:.2f} s')
            for scenario in SCENARIOS:
                if args.only is None or scenario.__name__ in args.only:
                    scenario(connect, expected, process)
        assert not (folder / 'node.socket').exists(), 'the stopped node left its socket file'


if __name__ == '__main__':
    main()
