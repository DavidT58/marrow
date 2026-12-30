#!/usr/bin/env python3
r"""A relay uses the connection that a local root behind a firewall opens to it, in the private
reference network.

    tools/reference/reference.py --network cardano-preprod --chunks 5 -- \
        python3 tests/inbound.py .build/bin/marrow [--mode serve]
    tools/reference/reference.py --network cardano-preprod --chunks 5 -- \
        python3 tests/inbound.py --stock    # control: the stock cardano-node as the relay

The target, Marrow or with --stock the stock node of the reference, has one local root with
behindFirewall: true (node 11 topology) at 127.0.0.1:24654 and no other source of peers. It
may not dial the root. It can use only a duplex connection that the root opens from exactly
this address. The lab peer is the root: it connects to the target from this address and port.
On this connection it passes the requests that the target starts to the stock node, over its
own initiator-only connection, and the replies back. A listener on the root's address records
each connection that the target opens to the root.

Checks, in this order:
- Control of the listener: without behindFirewall the target dials the root.
- A duplex peer on the same host and another port stays connected for the whole run. The
  target serves it and never starts a mini-protocol on it.
- A peer at the root's address that proposes InitiatorOnly: the target does not use it.
- The root connects duplex: the target starts KeepAlive, ChainSync, BlockFetch and
  TxSubmission2 on this connection and syncs over it, while the lab peer fetches blocks from
  it on the same connection. The lab peer resets the connection in mid-sync and waits.
- The root connects again: the target resumes from its chain on the new connection, reaches
  the stock tip and answers with the stock blocks and the stock local state.
The target never dials the root.
"""
import argparse
import collections
import contextlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import socket
import struct
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests')] + [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster')]
import duplex
from duplex import BLOCK_FETCH, CHAIN_SYNC, KEEP_ALIVE, NAMES, PEER_SHARING, TX_SUBMISSION
import n2c
import peers
import reference
import relay

ROOT_PORT = 24654  # the local root: the only address whose connections the target may use
OTHER_PORT = 24655  # the same host and another port, not in the topology
SAMPLE = 10  # blocks of each BlockFetch of the lab peer
ADOPT = 100  # blocks that the target adopts on the first connection before the reset
PING = 5.0  # seconds between the KeepAlive pings of the lab peer on each connection


def bound(port):
    """A TCP socket at 127.0.0.1:port. With SO_REUSEPORT, a connection from ROOT_PORT shares the
    port with the listener that records the dials of the target."""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind(('127.0.0.1', port))
    return sock


class Connection:
    """A connection of the lab peer to the target from 127.0.0.1:`port`, duplex or InitiatorOnly.
    The lab peer runs KeepAlive and ChainSync on it, so that the target serves it. With `proxy`,
    the target may start mini-protocols on it: they go to the stock node and back. Without, a
    request of the target fails the run."""

    def __init__(self, lab, name, port, initiator_only=False, proxy=False):
        self.lab, self.name, self.proxy, self.stock = lab, name, proxy, None
        self.asked = set()  # the mini-protocols that the lab peer started
        self.replies = collections.defaultdict(collections.deque)  # protocol: the target's replies
        self.cookie, self.pings, self.answered, self.due = 0, {}, 0, 0.0
        self.requests = collections.Counter()  # (mini-protocol, message tag) that the target sent
        self.pongs = 0  # stock KeepAlive replies for the target
        self.blocks = 0  # stock blocks for the target
        self.intersections = []  # stock MsgIntersectFound points for the target
        self.hold_blocks_after = None  # stock blocks, then the BlockFetch replies stay here
        self.chain_sync = bytearray()  # stock ChainSync replies that wait for their end
        self.target = duplex.Stream(name, lab.dial(port))
        data = [lab.magic, initiator_only, 0, False]
        self.send(0, 0, [0, {14: data, 15: data}])
        while not (sdus := self.target.read()):
            pass
        # A promoting target can send its first request with the handshake answer.
        (mode, protocol, sdu), *rest = sdus
        assert (mode, protocol) == (1, 0), f'{name}: mode {mode} of protocol {protocol} before the handshake'
        [answer] = self.target.messages(mode, 0, sdu)
        assert answer[0] == 1, f'{name}: the target refused the handshake: {answer}'
        self.version, agreed = answer[1], answer[2]
        assert agreed[:2] == [lab.magic, initiator_only], \
            f'{name}: the target agreed {agreed} at version {self.version}'
        lab.select.register(self.target.sock, selectors.EVENT_READ, lambda: self.from_target(self.target.read()))
        lab.connections.append(self)
        self.from_target(rest)
        self.ping()
        self.ask(CHAIN_SYNC, [4, [[]]])  # MsgFindIntersect at origin
        self.ask(CHAIN_SYNC, [0])

    def upstream(self):
        """The initiator-only connection to the stock node for the requests of the target. It opens
        at the first one: the stock node closes a connection that stays idle."""
        if not self.stock:
            lab = self.lab
            self.stock = duplex.Stream('the stock node', socket.create_connection(
                ('127.0.0.1', lab.upstream), lab.timeout))
            self.stock.sock.sendall(duplex.frame(0, 0, [0, {self.version: [lab.magic, True, 0, False]}]))
            answer, _ = self.stock.handshake(1)
            assert answer[0] == 1, f'the stock node refused the handshake: {answer}'
            lab.select.register(self.stock.sock, selectors.EVENT_READ, self.from_stock)
        return self.stock

    def send(self, mode, protocol, message):
        data = duplex.frame(mode, protocol, message)
        self.lab.note(self.name, 'lab', mode, protocol, data)
        self.target.sock.sendall(data)

    def ask(self, protocol, message):
        """A request of the lab peer to the target."""
        self.asked.add(protocol)
        self.send(0, protocol, message)

    def ping(self):
        now = time.monotonic()
        if now >= self.due:
            self.cookie += 1
            self.pings[self.cookie] = now
            self.ask(KEEP_ALIVE, [0, self.cookie])
            self.due = now + PING
        assert now - min(self.pings.values(), default=now) < 30, f'{self.name}: no KeepAlive reply for 30 s'

    def from_target(self, sdus):
        for mode, protocol, sdu in sdus:
            self.lab.note(self.name, 'target', mode, protocol, sdu)
            label = NAMES.get(protocol, protocol)
            if mode:
                assert protocol in self.asked, f'{self.name}: the target answered {label} without a request'
                for message in self.target.messages(mode, protocol, sdu):
                    if protocol == KEEP_ALIVE:
                        assert message[0] == 1 and self.pings.pop(message[1], None), f'{self.name}: {message}'
                        self.answered += 1
                    else:
                        self.replies[protocol].append(message)
                continue
            assert self.proxy, f'{self.name}: the target started {label} on a connection that it may not use'
            assert protocol != PEER_SHARING, f'{self.name}: the target started PeerSharing, which was not agreed'
            for message in self.target.messages(mode, protocol, sdu):
                assert message[0] in duplex.INITIATOR.get(protocol, ()), \
                    f'{self.name}: the target sent {label} message {message[0]} with the initiator bit'
                if protocol == TX_SUBMISSION and not self.requests[TX_SUBMISSION, 6]:
                    assert message == [6], f'{self.name}: TxSubmission2 began with {message}, not MsgInit'
                self.requests[protocol, message[0]] += 1
            self.upstream().sock.sendall(sdu)

    def from_stock(self):
        for mode, protocol, sdu in self.stock.read():
            assert mode == 1, f'the stock node sent mode {mode} of protocol {protocol}'
            if protocol == CHAIN_SYNC:
                self.chain_sync_reply(sdu)
                continue
            messages = self.stock.messages(mode, protocol, sdu)
            if protocol == KEEP_ALIVE:
                self.pongs += sum(message[0] == 1 for message in messages)
            elif protocol == BLOCK_FETCH:
                self.blocks += sum(message[0] == 4 for message in messages)
                if self.hold_blocks_after is not None and self.blocks >= self.hold_blocks_after:
                    continue  # the lab peer resets this connection
            self.pass_on(protocol, sdu)

    def chain_sync_reply(self, sdu):
        """Pass on the stock ChainSync replies. A stock target reads the real time and
        disconnects on the MsgAwaitReply of an old chain (tests/relay.py), so for it pass them on
        message by message and keep that one. The frozen chain sends nothing after it."""
        self.chain_sync += sdu[8:]
        while self.chain_sync:
            try:
                message, end = peers.decode(self.chain_sync)
            except peers.Truncated:
                break
            if message[0] == 5:  # MsgIntersectFound
                self.intersections.append(message[1])
            if self.lab.hold_await and message[0] != 1:
                header = struct.pack('>IHH', 0, 0x8000 | CHAIN_SYNC, end)
                self.pass_on(CHAIN_SYNC, header + self.chain_sync[:end])
            del self.chain_sync[:end]
        if not self.lab.hold_await:
            self.pass_on(CHAIN_SYNC, sdu)

    def pass_on(self, protocol, sdu):
        self.lab.note(self.name, 'stock', 1, protocol, sdu)
        self.target.sock.sendall(sdu)

    def active(self):
        """Whether the target runs its warm and hot mini-protocols on this connection, and the
        stock node answers them."""
        keys = ((KEEP_ALIVE, 0), (CHAIN_SYNC, 4), (CHAIN_SYNC, 0), (BLOCK_FETCH, 0), (TX_SUBMISSION, 6))
        return all(self.requests[key] for key in keys) and self.pongs and self.blocks

    def fetch(self, part, process):
        """BlockFetch of the lab peer on this connection: the target sends the stock bytes."""
        queue = self.replies[BLOCK_FETCH]
        self.ask(BLOCK_FETCH, [0, list(part[0][0]), list(part[-1][0])])
        self.lab.pump(lambda: queue and queue[-1] in ([3], [5]), f'BlockFetch reply on {self.name}', process)
        assert list(queue) == [[2], *([4, ('tag', 24, block)] for _, block in part), [5]], \
            f'{self.name}: BlockFetch from slot {part[0][0][0]} differs from the stock blocks: {list(queue)!r:.300}'
        queue.clear()

    def summary(self):
        counts = collections.Counter()
        for (protocol, _), count in self.requests.items():
            counts[NAMES[protocol]] += count
        return ', '.join(f'{name} {count}' for name, count in sorted(counts.items()))

    def drop(self):
        """Reset the connections, as a lost link does."""
        for stream in filter(None, (self.target, self.stock)):
            self.lab.select.unregister(stream.sock)
            stream.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            stream.sock.close()
        self.lab.connections.remove(self)


class Lab:
    """The connections of the lab peer and the listener that records the dials of the target."""

    def __init__(self, upstream, magic, timeout, hold_await):
        self.upstream, self.magic, self.timeout, self.hold_await = upstream, magic, timeout, hold_await
        self.select = selectors.DefaultSelector()
        self.trap = bound(ROOT_PORT)
        self.trap.listen()
        self.select.register(self.trap, selectors.EVENT_READ, self.dialled)
        self.dials, self.may_dial = [], False
        self.connections = []
        self.trace = collections.deque(maxlen=60)
        self.started = time.monotonic()

    def close(self):
        for connection in list(self.connections):
            connection.drop()
        self.trap.close()
        self.select.close()

    def note(self, connection, sender, mode, protocol, sdu):
        self.trace.append(f'{time.monotonic() - self.started:8.3f} {connection}: {sender} '
                          f'{NAMES.get(protocol, protocol)} mode {mode}, {len(sdu) - 8} bytes {sdu[8:40].hex()}')

    def dialled(self):
        sock, source = self.trap.accept()
        sock.close()
        assert self.may_dial, f'the target dialled its local root behind a firewall, from port {source[1]}'
        self.dials.append(source)

    def dial(self, port):
        """A connection to the target from 127.0.0.1:port."""
        deadline = time.monotonic() + self.timeout
        while True:
            sock = bound(port)
            sock.settimeout(self.timeout)
            try:
                sock.connect(('127.0.0.1', relay.RELAY_PORT))
                return sock
            except ConnectionRefusedError:  # the target does not listen yet
                sock.close()
                assert time.monotonic() < deadline, 'the target does not listen'
                time.sleep(0.1)

    def connect(self, name, port, **options):
        return Connection(self, name, port, **options)

    def pump(self, done, what, process, timeout=None):
        """Pass the traffic on until done() answers something while the target runs."""
        timeout = timeout or self.timeout
        deadline = time.monotonic() + timeout
        while not (value := done()):
            relay.check_running(process)
            assert time.monotonic() < deadline, f'no {what} within {timeout:.0f} s'
            for key, _ in self.select.select(0.05):
                key.data()
            # After the reads: a blocking check outside the pump can delay the replies.
            for connection in self.connections:
                connection.ping()
        return value

    def quiet(self, seconds, process):
        """Pass the traffic on for `seconds`: no dial and no request where none may come."""
        end = time.monotonic() + seconds
        self.pump(lambda: time.monotonic() >= end, 'end of the quiet time', process, seconds + 10)


def polled(check):
    """check(), at most five times a second, while the lab peer passes traffic on."""
    at = 0.0

    def done():
        nonlocal at
        if time.monotonic() < at:
            return None
        at = time.monotonic() + 0.2
        return check()
    return done


def local_point(sock, magic):
    try:
        with n2c.Client(sock, magic, timeout=10, version=23) as client:
            return relay.point(client)
    except (FileNotFoundError, ConnectionRefusedError):
        return None


def at_genesis(point):
    """Whether the target has no synced block. The stock node adds the Byron genesis EBB at slot 0."""
    return point is not None and (not point or point[0] == 0)


def configure(work, stock):
    """The reference configuration without peer sharing, which would make Genesis require ledger
    peers (tests/relay.py). A stock target also logs its connection manager."""
    source = Path(os.environ['REFERENCE_CONFIG'])
    shutil.copytree(source.parent, work / 'config')
    path = work / 'config' / source.name
    settings = json.loads(path.read_bytes())
    settings['Configuration'].setdefault('Network', {})['PeerSharing'] = False
    if stock:
        settings['Configuration']['HermodTracing']['TraceOptions']['Net.ConnectionManager.Remote'] = \
            {'severity': 'Debug'}
    path.write_text(json.dumps(settings))
    return path


@contextlib.contextmanager
def running(args, work, label, config, network, behind_firewall, env):
    """(process, node socket) of the target in a folder of its own, with the local root."""
    folder = work / label
    folder.mkdir()
    settings = relay.topology(network, ROOT_PORT)
    if behind_firewall:
        settings['localRoots'][0]['behindFirewall'] = True
    topology, sock = folder / 'topology.json', folder / 'node.socket'
    topology.write_text(json.dumps(settings))
    paths = ['--topology', topology, '--socket-path', sock, '--port', str(relay.RELAY_PORT)]
    if args.mode == 'serve':
        command = [args.binary, 'serve', '--cardano-config', config, '--bind-addr', '127.0.0.1', '--data-dir',
                   folder / 'db', '--peer-sharing=false', '--storage-mode', 'core', *paths]
    else:
        binary = args.binary or Path(os.environ['REFERENCE_CLI']).with_name('cardano-node')
        command = [binary, 'run', '--config', config, '--host-addr', '127.0.0.1', '--database-path',
                   folder / 'db', *paths]
    if not args.stock:
        with relay.running(command, folder, label, signal.SIGTERM, env=env) as process:
            yield process, sock
        return
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, 'rb') as read, os.fdopen(write_fd, 'wb') as write:
        command += ['--shutdown-ipc', str(read_fd)]
        with relay.running(command, folder, label, ipc=(read, write)) as process:
            yield process, sock


def refused_peers(lab, args, process, sock, info, target):
    """A duplex peer on another port, which stays connected, and an InitiatorOnly connection from
    the root: the target serves both and uses neither. Returns the first one."""
    other = lab.connect('the unadvertised port', OTHER_PORT)
    lab.quiet(args.quiet, process)
    only = lab.connect('InitiatorOnly from the root', ROOT_PORT, initiator_only=True)
    lab.quiet(args.quiet, process)
    assert other.answered > 1 and only.answered > 1 and at_genesis(local_point(sock, info['magic']))
    only.drop()
    lab.quiet(2, process)  # the target notices the reset before the root connects from there again
    print(f'{info["profile"]}: {target} did not dial its root behind a firewall, and used neither a duplex peer on '
          f'another port nor an InitiatorOnly connection from the root, {args.quiet} s each', flush=True)
    return other


def sync_over_root(lab, args, process, sock, info, chain, target):
    """The target uses the duplex connection of the root and syncs over it, loses it in mid-sync,
    and resumes over the next one to the stock tip."""
    name, magic, tip = info['profile'], info['magic'], info['tip']
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    adopted = chain[ADOPT][0][0]
    root = lab.connect('the root', ROOT_PORT, proxy=True)
    root.hold_blocks_after = args.cut
    started = time.monotonic()
    lab.pump(lambda: root.requests, 'request of the target on the connection of the root', process)
    latency = time.monotonic() - started
    lab.pump(root.active, 'KeepAlive, ChainSync, BlockFetch and TxSubmission2 on the connection of the root',
             process)

    def past():
        point = local_point(sock, magic)
        return root.blocks >= args.cut and point and point[0] >= adopted
    lab.pump(polled(past), f'{ADOPT} blocks adopted from the connection of the root', process)
    root.fetch(chain[:SAMPLE], process)
    print(f'{name}: {target} used the duplex connection of the root after {latency:.2f} s: {root.summary()}, '
          f'{root.blocks} stock blocks, and served BlockFetch on it', flush=True)
    root.drop()

    lab.quiet(args.quiet, process)
    at = local_point(sock, magic)
    assert not at_genesis(at) and at != wanted, at
    print(f'{name}: reset at slot {at[0]} of {tip["slot"]}; no dial and no other source for {args.quiet} s',
          flush=True)

    root = lab.connect('the root again', ROOT_PORT, proxy=True)
    started = time.monotonic()
    lab.pump(root.active, 'KeepAlive, ChainSync, BlockFetch and TxSubmission2 on the new connection of the root',
             process)
    latency = time.monotonic() - started
    lab.pump(polled(lambda: local_point(sock, magic) == wanted), f'stock tip, block {tip["block"]}', process)
    root.fetch(chain[-SAMPLE:], process)
    found = root.intersections[0] if root.intersections else None
    assert found and found[0] >= adopted, f'the target did not resume from its chain: {root.intersections[:3]}'
    print(f'{name}: {target} used the new connection after {latency:.2f} s, resumed at slot {found[0]} and reached '
          f'block {tip["block"]}: {root.summary()}, {root.blocks} stock blocks', flush=True)
    root.drop()


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    name, magic, tip = info['profile'], info['magic'], info['tip']
    if not name.startswith('cardano-'):
        raise RuntimeError('behindFirewall needs a node 11 topology: use cardano-preprod')
    immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
    chain = [block for chunk in range(info['chunks']) for block in reference.chunk_blocks(immutable, chunk)]
    assert chain[-1][0] == (tip['slot'], bytes.fromhex(tip['hash'])) and len(chain) > 2 * args.cut

    target = 'stock cardano-node' if args.stock else f'marrow {args.mode}'
    env = None if args.stock else relay.historical_clock(info, work)
    config = configure(work, args.stock)
    lab = Lab(info['port'], magic, args.timeout, hold_await=args.stock)
    try:
        lab.may_dial = True
        with running(args, work, 'dialable', config, name, False, env) as (process, _):
            lab.pump(lambda: lab.dials, 'dial of the local root without behindFirewall', process)
        while lab.select.select(0.2):  # dials that still wait at the listener, the only socket now
            lab.dialled()
        lab.may_dial = False
        print(f'{name}: control: without behindFirewall, {target} dials its local root', flush=True)

        with running(args, work, 'firewalled', config, name, True, env) as (process, sock):
            lab.pump(polled(lambda: at_genesis(local_point(sock, magic))), 'node socket at genesis', process)
            other = refused_peers(lab, args, process, sock, info, target)
            sync_over_root(lab, args, process, sock, info, chain, target)
            relay.check_blocks(info, relay.RELAY_PORT)
            relay.compare_local(sock, info, 23)
            lab.quiet(5, process)
            assert other.answered > 1
    except BaseException:
        print('last SDUs of the lab peer:', *lab.trace, sep='\n  ', file=sys.stderr)
        raise
    finally:
        lab.close()
    if args.stock:
        # One trace per attempt to use the root: without a connection, or with an InitiatorOnly one.
        log = (work / 'firewalled' / 'firewalled.log').read_text(errors='replace')
        for event in ('InboundConnectionNotFound', 'ForbiddenConnection'):
            times = re.findall(rf'^\[\S+ (\d\d:\d\d:\d\d)\S*\].*? Tr{event} ', log, re.MULTILINE)
            print(f'{name}: stock {event} {len(times)} times, at {" ".join(times)}')
    print(f'{name}: {target}: inbound connection of a local root behind a firewall passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', nargs='?', help='the Marrow executable')
    parser.add_argument('--stock', action='store_true', help='control: the stock cardano-node is the target')
    parser.add_argument('--mode', choices=['run', 'serve'], default='run')
    parser.add_argument('--timeout', type=int, default=240,
                        help='seconds for each step; a stock node retries its root with a backoff up to 160 s')
    parser.add_argument('--quiet', type=int, default=20, help='seconds of each negative check')
    parser.add_argument('--cut', type=int, default=300, help='stock blocks before the lab peer resets')
    args = parser.parse_args()
    if args.stock == bool(args.binary) or args.stock and args.mode != 'run':
        parser.error('give a Marrow executable, or --stock without --mode serve')
    if args.cut <= ADOPT:
        parser.error(f'--cut must be above {ADOPT}')
    with tempfile.TemporaryDirectory(prefix='marrow-inbound-') as directory:
        exercise(args, Path(directory))
