#!/usr/bin/env python3
"""A P2P relay follows a DNS local root when the address behind its name changes.

    tools/reference/reference.py --network prime-testnet --source DIR --chunks 1 -- \\
        python3 tests/dns_follow.py BINARY [--mode serve]
    tools/reference/reference.py ... -- python3 tests/dns_follow.py --stock    # control

The one local root is relay.lab. It gives 127.0.0.2 and later 127.0.0.3, with a TTL of 5 s;
a relay keeps an answer for at least 60 s. Both addresses lead to the stock node of the
reference, but the first one announces only the first half of its chain. The relay starts
with an empty topology, gets the name (SIGHUP) and adopts that half. Then the name changes,
the first address closes each connection, and the same topology is loaded again. The relay
has to answer local clients at its tip, look the name up again, dial the new address within
10 s of that answer and reach the stock tip. A local ChainSync client has to get the whole
stock chain over one connection, without a rollback.

The test needs port 53 and its own /etc/resolv.conf. It starts itself in new user, mount
and network namespaces inside the reference network, and binds a private file over
resolv.conf only there. It writes no host file and has no route to another host. It reaches
the stock node over a Unix socket. A run takes about 70 s, most of it the 60 s.
"""
import argparse
import contextlib
import ctypes
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

import duplex  # its command lines for run, serve and the stock node
import relay

sys.path.append(str(relay.ROOT / 'tools/multisource'))
import links  # noqa: E402

n2c, peers, reference = relay.n2c, relay.peers, relay.reference

NAME = 'relay.lab'
OLD, NEW = '127.0.0.2', '127.0.0.3'  # what NAME gives, in this order
PEER_PORT = 24661
TTL, FLOOR = 5, 60  # seconds: of the answers, and the least that a relay keeps one
VERSION = 18  # node-to-client
STATE = [0, [0, [n2c.ERAS.index('Babbage'), [12]]]]  # DebugNewEpochState


class Zone(threading.Thread):
    """The only DNS server of the namespace: NAME has the A record `address` and no AAAA."""

    def __init__(self):
        super().__init__(daemon=True)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(('127.0.0.1', 53))
        self.address = OLD
        self.answers = []  # (time, name, type, the address given or None)
        self.start()

    def run(self):
        while True:
            query, client = self.socket.recvfrom(4096)
            end, labels = 12, []
            while size := query[end]:
                labels.append(query[end + 1:end + 1 + size])
                end += 1 + size
            name, kind = b'.'.join(labels).decode().lower(), int.from_bytes(query[end + 1:end + 3])
            address = self.address if name == NAME and kind == 1 else None
            record = struct.pack('>HHHIH', 0xC00C, 1, 1, TTL, 4) + socket.inet_aton(address) if address else b''
            flags = 0x8180 if name == NAME else 0x8183  # NXDOMAIN for each other name
            header = query[:2] + struct.pack('>5H', flags, 1, bool(address), 0, 0)
            self.answers.append((time.monotonic(), name, kind, address))
            self.socket.sendto(header + query[12:end + 5] + record, client)

    def answered(self, address):
        """When this address was first given, or None."""
        return next((when for when, *_, given in self.answers if given == address), None)


class Upstream(socket.socket):
    def setsockopt(self, level, *args):
        if level != socket.IPPROTO_TCP:  # peers.Link sets TCP_NODELAY, which a Unix socket lacks
            super().setsockopt(level, *args)


class Address(links.PrefixLink):
    """A PrefixLink at one loopback address, before the bridge to the stock node. It records
    each connection attempt, also the ones that it closes while it is down."""

    def __init__(self, host, upstream, allowed):
        self.host, self.upstream, self.dials = host, upstream, []
        self.listening = threading.Event()
        super().__init__(None, 0, allowed)
        assert self.listening.wait(5), f'no listener on {host}:{PEER_PORT}'

    def accept(self):
        # Link listens on a free port of 127.0.0.1; listen at this address instead.
        self.server = socket.create_server((self.host, PEER_PORT))
        self.listening.set()
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return  # closed
            self.dials.append(time.monotonic())
            if self.dead:
                client.close()
            else:
                threading.Thread(target=self.connect, args=(client,), daemon=True).start()

    def connect(self, client):
        node = Upstream(socket.AF_UNIX)
        node.connect(str(self.upstream))
        with self.lock:
            if self.dead:
                client.close()
                node.close()
                return
            self.live[client] = node
        self.pump(client, node, client, from_target=False)
        self.pump(node, client, client, from_target=True)


def forward(source, sink):
    with contextlib.suppress(OSError):
        while data := source.recv(1 << 16):
            sink.sendall(data)
    peers.hang_up(source, sink)


def bridge(path, port):
    """The TCP port of the stock node as a Unix socket, which another network namespace reaches."""
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.listen()

    def accept():
        while True:
            client, _ = server.accept()
            node = socket.create_connection(('127.0.0.1', port))
            for ends in ((client, node), (node, client)):
                threading.Thread(target=forward, args=ends, daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def namespaces():
    return [os.readlink(f'/proc/self/ns/{kind}') for kind in ('net', 'mnt')]


def isolated():
    return {name for _, name in socket.if_nameindex()} == {'lo'}


def launch():
    """In the reference network: start this file again in namespaces of its own."""
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if info['host'] != '127.0.0.1' or not isolated():
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    if info['profile'] != 'prime-testnet' or info['chunks'] != 1:
        raise RuntimeError('this test needs --network prime-testnet --chunks 1')
    with tempfile.TemporaryDirectory(prefix='marrow-dns-') as directory:
        bridge(Path(directory) / 'stock.sock', info['port'])
        return subprocess.run(
            ['unshare', '--user', '--map-current-user', '--keep-caps', '--mount', '--net', '--',
             sys.executable, __file__, *sys.argv[1:], '--inside', directory, *namespaces()],
            timeout=360).returncode


def enter(work, outside):
    """Give this namespace a resolv.conf and a port 53 that nothing outside it sees."""
    if any(mine == theirs for mine, theirs in zip(namespaces(), outside)) or not isolated():
        raise RuntimeError('refusing to mount outside namespaces of its own')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    resolv = work / 'resolv.conf'
    resolv.write_text('nameserver 127.0.0.1\n')
    target = os.path.realpath('/etc/resolv.conf')
    if libc.mount(os.fsencode(resolv), os.fsencode(target), None, ctypes.c_ulong(4096), None):  # MS_BIND
        raise OSError(ctypes.get_errno(), 'cannot bind the lab resolv.conf', target)
    assert Path('/etc/resolv.conf').read_text() == resolv.read_text()
    zone = Zone()  # port 53 needs a capability; the relay gets none
    if libc.prctl(47, 4, 0, 0, 0):  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
        raise OSError(ctypes.get_errno(), 'cannot clear the lab capabilities')
    return zone


def until(process, check, seconds, failure, every=0.2):
    deadline = time.monotonic() + seconds
    while not check():
        relay.check_running(process)
        if time.monotonic() > deadline:
            raise AssertionError(failure)
        time.sleep(every)


def scenario(args, work, zone):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    chain = [entry for chunk in range(info['chunks'])
             for entry in reference.chunk_blocks(Path(os.environ['REFERENCE_IMMUTABLE']), chunk)]
    hashes = [point[1] for point, _ in chain]
    half = len(chain) // 2
    prefix = list(chain[half - 1][0])
    tip = [info['tip']['slot'], bytes.fromhex(info['tip']['hash'])]
    assert list(chain[-1][0]) == tip, 'the chunks do not end at the reference tip'

    magic, sock, topology = info['magic'], work / 'node.socket', work / 'topology.json'
    topology.write_text(json.dumps(relay.topology(info['profile'], None)))
    named = relay.topology(info['profile'], PEER_PORT)
    named['localRoots'][0]['accessPoints'][0]['address'] = NAME
    old = Address(OLD, work / 'stock.sock', set(hashes[:half]))
    new = Address(NEW, work / 'stock.sock', set(hashes))
    observer = peers.Observer('local', str(sock), magic)

    def followed(point):
        blocks = observer.snapshot()
        return blocks and blocks[-1]['hash'] == point[1].hex()

    options = SimpleNamespace(mode=args.mode, binary=args.binary, stock=args.stock, sharing=False)
    label = 'stock cardano-node' if args.stock else f'marrow {args.mode}'
    began, changed = time.monotonic(), None
    try:
        with duplex.running(options, work, Path(os.environ['REFERENCE_CONFIG']), topology, sock, None) as process:
            relay.wait_tip(process, sock, magic, VERSION, [], 30)
            observer.start()
            assert not zone.answers, f'a lookup without a name in the topology: {zone.answers}'
            topology.write_text(json.dumps(named))
            process.send_signal(signal.SIGHUP)
            until(process, lambda: zone.answered(OLD), 10, f'missing lookup: the reload added {NAME}')
            relay.wait_tip(process, sock, magic, VERSION, prefix, 60)
            until(process, lambda: followed(prefix), 30, 'the local client did not get the first half')
            with n2c.Client(sock, magic, timeout=30, version=VERSION) as held:
                assert relay.point(held) == prefix
                state = held.query(STATE)

                def serving():
                    with n2c.Client(sock, magic, timeout=30, version=VERSION) as fresh:
                        seen = relay.point(fresh)
                    # Without a connection to the new address the tip cannot move.
                    assert new.dials or seen == prefix, f'tip {seen} without a peer, not {prefix}'
                    assert relay.point(held) == prefix
                    return zone.answered(NEW)

                zone.address = NEW
                changed = time.monotonic()
                old.down()
                process.send_signal(signal.SIGHUP)  # the same file: the name stays
                until(process, serving, FLOOR + 45,
                      f'missing lookup: {NAME} changed and the relay did not ask for it again', every=1)
                answered = zone.answered(NEW)
                late = f'stale address: {NEW} not dialed within 10 s of the answer that gave it'
                until(process, lambda: new.dials, answered + 10 - time.monotonic(), late)
                assert new.dials[0] - answered <= 10, late
                relay.wait_tip(process, sock, magic, VERSION, tip, 60)
                until(process, lambda: followed(tip), 30, 'the local client did not reach the tip')
                assert relay.point(held) == prefix and held.query(STATE) == state, 'the held view changed'
                held.send(n2c.STATE_QUERY, [9])  # MsgReAcquire of the volatile tip
                assert n2c.decode(held.receive(n2c.STATE_QUERY)) == [1] and relay.point(held) == tip
            assert not observer.failures and not observer.rollbacks, (observer.failures, observer.rollbacks)
            assert [block['hash'] for block in observer.snapshot()] == [h.hex() for h in hashes], 'wrong chain'
            assert all(observer.wire[h.hex()] == block for (_, h), block in chain), 'wrong block bytes'
            relay.check_blocks(info, relay.RELAY_PORT)
            observer.stop()
    except BaseException:
        def at(when):
            return None if when is None else round(when - began, 1)

        print(f'DNS answers (s, type, address): {[(at(t), kind, given) for t, _, kind, given in zone.answers]}; '
              f'name changed at {at(changed)}; dials of {OLD}: {[at(t) for t in old.dials]}, '
              f'of {NEW}: {[at(t) for t in new.dials]}', file=sys.stderr)
        raise
    finally:
        observer.stop()
        old.close()
        new.close()
    print(f'{info["profile"]}: {label} followed {NAME} from {OLD} to {NEW}: {half} of {len(chain)} blocks '
          f'first, the name asked again {answered - zone.answered(OLD):.1f} s after the first answer, '
          f'{NEW} dialed {new.dials[0] - answered:.2f} s after that, stock tip and chain reached; '
          f'{sum(t > answered for t in old.dials)} dials of {OLD} after the new answer')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', nargs='?', type=lambda path: Path(path).resolve())
    parser.add_argument('--mode', choices=['run', 'serve'], default='run')
    parser.add_argument('--stock', action='store_true', help='the stock node is the relay')
    parser.add_argument('--inside', nargs=3, help=argparse.SUPPRESS)  # set by launch()
    args = parser.parse_args()
    if (args.binary is None) != args.stock or args.stock and args.mode != 'run':
        parser.error('give BINARY, or --stock without --mode')
    if not args.inside:
        return launch()
    work, *outside = args.inside
    scenario(args, Path(work), enter(Path(work), outside))
    return 0


if __name__ == '__main__':
    sys.exit(main())
