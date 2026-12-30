#!/usr/bin/env python3
r"""The reverse direction of an outbound peer link that negotiated duplex, in the private
reference network.

    tools/reference/reference.py --network prime-testnet --source DIR --chunks 1 -- \
        python3 tests/duplex.py .build/bin/marrow [--mode serve]
    tools/reference/reference.py ... -- python3 tests/duplex.py --stock    # control

The target, Marrow or with --stock the stock cardano-node of the reference, syncs from origin
with one local root: a lab peer on our side of the link. The lab peer agrees duplex
(initiatorOnly false) and passes the target's own requests and the replies of the stock node
on unchanged, over its own initiator-only connection: the stock node sees a normal client. On
the target's connection it also starts KeepAlive, ChainSync, BlockFetch, TxSubmission2 and,
when agreed, PeerSharing in the opposite direction, and checks the replies byte for byte
against the stock ImmutableDB copy. It holds the stock BlockFetch replies until the reverse
ChainSync waits for the target's next block, so both directions are open at once.

A target that offers InitiatorOnly fails at the handshake. With --initiator-only, or on a
legacy topology profile, it has to offer InitiatorOnly, and the lab peer starts nothing in
the reverse direction.
"""
import argparse
import collections
import contextlib
import json
import os
from pathlib import Path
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
import n2c
import peers
import reference
import relay

LAB_PORT = 24653
CHAIN_SYNC, BLOCK_FETCH, TX_SUBMISSION, KEEP_ALIVE, PEER_SHARING = 2, 3, 4, 8, 10
NAMES = {0: 'handshake', CHAIN_SYNC: 'chainsync', BLOCK_FETCH: 'blockfetch',
         TX_SUBMISSION: 'txsubmission', KEEP_ALIVE: 'keepalive', PEER_SHARING: 'peersharing'}
# The message tags that the initiator of each mini-protocol sends.
INITIATOR = {CHAIN_SYNC: (0, 4, 7), BLOCK_FETCH: (0, 1), TX_SUBMISSION: (1, 3, 4, 6),
             KEEP_ALIVE: (0, 2), PEER_SHARING: (0, 2)}
SAMPLE = 10  # blocks at each end of the prefix that the reverse BlockFetch asks for


def frame(mode, protocol, message):
    """One SDU with `message`; mode 1 is the responder of the mini-protocol."""
    payload = peers.encode(message)
    return struct.pack('>IHH', 0, mode << 15 | protocol, len(payload)) + payload


class Stream:
    """The SDUs of one socket and the whole messages of each (mode, mini-protocol)."""

    def __init__(self, name, sock):
        self.name, self.sock = name, sock
        self.data = bytearray()
        self.partial = collections.defaultdict(bytearray)

    def read(self):
        """(mode bit, mini-protocol, SDU) of each SDU that one read completes."""
        received = self.sock.recv(1 << 16)
        assert received, f'{self.name} closed the connection'
        self.data += received
        out = []
        while len(self.data) >= 8 and len(self.data) >= (size := 8 + int.from_bytes(self.data[6:8])):
            word = int.from_bytes(self.data[4:6])
            out.append((word >> 15, word & 0x7FFF, bytes(self.data[:size])))
            del self.data[:size]
        return out

    def messages(self, mode, protocol, sdu):
        """The messages that `sdu` completes."""
        data = self.partial[mode, protocol]
        data += sdu[8:]
        out = []
        while data:
            try:
                message, end = peers.decode(data)
            except peers.Truncated:
                break
            out.append(message)
            del data[:end]
        return out

    def handshake(self, mode):
        """(message, SDU) of the handshake, the only SDU before the answer."""
        while not (found := self.read()):
            pass
        [(got, protocol, sdu)] = found
        assert (got, protocol) == (mode, 0), f'{self.name}: mode {got} of protocol {protocol} before the handshake'
        [message] = self.messages(mode, 0, sdu)
        return message, sdu


class Lab:
    """The lab peer of one run: one connection from the target, one to the stock node."""

    def __init__(self, port, upstream, magic, duplex, sharing, timeout):
        self.upstream, self.magic = upstream, magic
        self.duplex, self.sharing, self.timeout = duplex, sharing, timeout
        self.listener = socket.create_server(('127.0.0.1', port))
        self.select = selectors.DefaultSelector()
        self.target = self.stock = None
        self.offers = self.version = None
        self.shared = False
        self.asked = set()  # the mini-protocols that the lab started on the target
        self.replies = collections.defaultdict(collections.deque)  # protocol: the target's replies
        self.held = [] if duplex else None  # stock BlockFetch SDUs that wait
        self.pings, self.answered = {}, []  # forward KeepAlive: cookie to time; answered times
        self.sent = collections.Counter()  # (sender, mode, protocol) of the SDUs
        self.trace = collections.deque(maxlen=40)
        self.started = time.monotonic()

    def close(self):
        for stream in (self.target, self.stock):
            if stream:
                stream.sock.close()
        self.listener.close()
        self.select.close()

    def note(self, sender, mode, protocol, sdu):
        self.sent[sender, mode, protocol] += 1
        self.trace.append(f'{time.monotonic() - self.started:8.3f} {sender:>6} {NAMES.get(protocol, protocol)} '
                          f'mode {mode}, {len(sdu) - 8} bytes {sdu[8:40].hex()}')

    def accept(self):
        assert self.target is None, 'the target opened a second connection'
        sock, _ = self.listener.accept()
        sock.settimeout(self.timeout)
        self.target = Stream('the target', sock)
        proposal, sdu = self.target.handshake(0)
        self.note('target', 0, 0, sdu)
        assert proposal[0] == 0, proposal
        self.offers = offers = proposal[1]
        only = sorted(version for version, data in offers.items() if data[1])  # InitiatorOnly
        if self.duplex:
            assert not only, f'the target offered InitiatorOnly in versions {only}: it does not run this link duplex'
        else:
            assert len(only) == len(offers), f'the target offered duplex in versions {sorted(set(offers) - set(only))}'
        common = sorted(version for version in offers if version in (14, 15))
        assert common, f'the target offered neither version 14 nor 15: {sorted(offers)}'
        # The stock node gets a normal client: initiator only, no peer sharing.
        self.stock = Stream('the stock node', socket.create_connection(('127.0.0.1', self.upstream), self.timeout))
        self.stock.sock.sendall(frame(0, 0, [0, {v: [self.magic, True, 0, False] for v in common}]))
        answer, _ = self.stock.handshake(1)
        assert answer[0] == 1, f'the stock node refused the handshake: {answer}'
        self.version = answer[1]
        sharing = offers[self.version][2]
        if self.duplex:
            assert sharing == int(self.sharing), f'PeerSharing flag {sharing}, configured {self.sharing}'
        self.shared = self.duplex and sharing == 1
        self.to_target(1, 0, [1, self.version, [self.magic, not self.duplex, sharing, False]])
        self.select.register(self.target.sock, selectors.EVENT_READ, self.from_target)
        self.select.register(self.stock.sock, selectors.EVENT_READ, self.from_stock)

    def from_target(self):
        for mode, protocol, sdu in self.target.read():
            self.note('target', mode, protocol, sdu)
            name = NAMES.get(protocol, protocol)
            if mode:
                assert protocol in self.asked, f'the target answered {name}, which the lab peer did not start'
                self.replies[protocol].extend(self.target.messages(mode, protocol, sdu))
                continue
            for message in self.target.messages(mode, protocol, sdu):
                assert message[0] in INITIATOR.get(protocol, ()), \
                    f'the target sent {name} message {message[0]} of a responder with the initiator bit'
                if protocol == KEEP_ALIVE and message[0] == 0:
                    self.pings[message[1]] = time.monotonic()
                elif protocol == PEER_SHARING and message[0] == 0:
                    # The stock node agreed no sharing with us: the lab peer answers.
                    self.to_target(1, PEER_SHARING, [1, []])
            if protocol != PEER_SHARING:
                self.stock.sock.sendall(sdu)

    def from_stock(self):
        for mode, protocol, sdu in self.stock.read():
            assert mode == 1 and protocol != PEER_SHARING, f'the stock node sent mode {mode} of protocol {protocol}'
            if protocol == KEEP_ALIVE:
                for message in self.stock.messages(mode, protocol, sdu):
                    if message[0] == 1 and message[1] in self.pings:
                        self.answered.append(self.pings[message[1]])
            if protocol == BLOCK_FETCH and self.held is not None:
                self.held.append(sdu)
            else:
                self.note('lab', mode, protocol, sdu)
                self.target.sock.sendall(sdu)

    def release(self):
        held, self.held = self.held, None
        for sdu in held:
            self.note('lab', 1, BLOCK_FETCH, sdu)
            self.target.sock.sendall(sdu)

    def to_target(self, mode, protocol, message):
        data = frame(mode, protocol, message)
        self.note('lab', mode, protocol, data)
        self.target.sock.sendall(data)

    def ask(self, protocol, message):
        """A request in the reverse direction: the lab peer is the initiator."""
        self.asked.add(protocol)
        self.to_target(0, protocol, message)

    def pump(self, done, what, process, timeout=None):
        """Pass the traffic on until done() answers something while the target runs."""
        timeout = timeout or self.timeout
        deadline = time.monotonic() + timeout
        while not (value := done()):
            relay.check_running(process)
            assert time.monotonic() < deadline, f'no {what} within {timeout} s'
            for key, _ in self.select.select(0.1):
                key.data()
        return value

    def connect(self, process):
        """Wait for the target, then shake hands on both connections."""
        self.select.register(self.listener, selectors.EVENT_READ, self.accept)
        self.pump(lambda: self.stock, 'connection from the target', process)

    def reply(self, protocol, process, timeout=None):
        queue = self.replies[protocol]
        return self.pump(lambda: queue.popleft() if queue else None,
                         f'reverse {NAMES[protocol]} reply', process, timeout)


def address(entry):
    """A PeerSharing address: [0, IPv4, port] or [1, four IPv6 words, port]."""
    return ((entry[0], len(entry)) in ((0, 3), (1, 6)) and all(0 <= word < 1 << 32 for word in entry[1:-1])
            and 0 < entry[-1] < 1 << 16)


def reverse_direction(lab, process, chain, info, tx_timeout):
    """Start the mini-protocols in the reverse direction and check every reply."""
    lab.ask(KEEP_ALIVE, [0, 0x1d01])
    assert (message := lab.reply(KEEP_ALIVE, process)) == [1, 0x1d01], message
    lab.ask(CHAIN_SYNC, [4, [[]]])  # MsgFindIntersect at origin
    assert (message := lab.reply(CHAIN_SYNC, process))[:2] == [5, []], message
    lab.ask(CHAIN_SYNC, [0])
    assert (message := lab.reply(CHAIN_SYNC, process))[:2] == [3, []], message  # back to origin
    lab.ask(CHAIN_SYNC, [0])
    assert (message := lab.reply(CHAIN_SYNC, process)) == [1], message  # AwaitReply
    lab.ask(TX_SUBMISSION, [6])  # MsgInit; the request for ids is checked at the end
    # The target still has no block: its forward BlockFetch waits for the stock replies.
    lab.pump(lambda: lab.held, 'forward BlockFetch of the target', process)
    lab.release()
    for i, ((slot, _), block) in enumerate(chain):
        if i:
            lab.ask(CHAIN_SYNC, [0])
        message = lab.reply(CHAIN_SYNC, process)
        if message == [1]:
            message = lab.reply(CHAIN_SYNC, process)
        era, parts = peers.block_parts(block)
        # MsgRollForward [2, [era index, #6.24(header)], tip], with the stock header bytes.
        assert message[:2] == [2, [peers.decode(era)[0] - 1, ('tag', 24, parts[0])]], \
            f'reverse ChainSync differs at block {i}, slot {slot}: {message[:2]!r:.200}'
    tip = info['tip']
    assert message[2] == [[tip['slot'], bytes.fromhex(tip['hash'])], tip['block']], message[2]

    for part in (chain[:SAMPLE], chain[-SAMPLE:]):
        lab.ask(BLOCK_FETCH, [0, list(part[0][0]), list(part[-1][0])])
        assert (message := lab.reply(BLOCK_FETCH, process)) == [2], message  # MsgStartBatch
        for (slot, _), block in part:
            assert lab.reply(BLOCK_FETCH, process) == [4, ('tag', 24, block)], \
                f'reverse BlockFetch differs at slot {slot}'
        assert (message := lab.reply(BLOCK_FETCH, process)) == [5], message  # MsgBatchDone

    shared = None
    if lab.shared:
        lab.ask(PEER_SHARING, [0, 8])
        message = lab.reply(PEER_SHARING, process)
        assert message[0] == 1 and len(message[1]) <= 8 and all(map(address, message[1])), message
        shared = len(message[1])
    # MsgRequestTxIds: blocking, with nothing to acknowledge.
    requested = lab.reply(TX_SUBMISSION, process, tx_timeout)
    assert requested[:3] == [0, True, 0] and requested[3] > 0, requested

    # The forward direction goes on: a ping that the target sends from now is answered.
    since = time.monotonic()
    lab.pump(lambda: any(at >= since for at in lab.answered),
             'forward KeepAlive round trip after the reverse replies', process, 40)
    lab.ask(KEEP_ALIVE, [0, 0x1d02])
    assert (message := lab.reply(KEEP_ALIVE, process)) == [1, 0x1d02], message
    print(f'{info["profile"]}: reverse direction on the same TCP connection: KeepAlive, ChainSync from origin '
          f'with {len(chain)} stock headers (first AwaitReply while the forward BlockFetch waited), BlockFetch '
          f'of {min(SAMPLE, len(chain)) * 2} stock blocks, PeerSharing '
          f'{"not agreed" if shared is None else f"{shared} peers"}, TxSubmission2 MsgRequestTxIds '
          f'for {requested[3]} ids')


def configure(work, initiator_only, sharing):
    """A copy of the reference configuration with this run's diffusion mode and peer sharing."""
    source = Path(os.environ['REFERENCE_CONFIG'])
    shutil.copytree(source.parent, work / 'config')
    path = work / 'config' / source.name
    changes = {'DiffusionMode': 'InitiatorOnly' if initiator_only else 'InitiatorAndResponder',
               'PeerSharing': sharing}
    text = path.read_text()
    if text.lstrip().startswith('{'):
        path.write_text(json.dumps(json.loads(text) | changes))
    else:
        kept = [line for line in text.splitlines() if line.split(':')[0] not in changes]
        path.write_text('\n'.join(kept + [f'{key}: {json.dumps(value)}' for key, value in changes.items()]) + '\n')
    return path


@contextlib.contextmanager
def running(args, work, config, topology, sock):
    """The target with the lab peer as its one local root."""
    paths = ['--topology', topology, '--socket-path', sock, '--port', str(relay.RELAY_PORT)]
    if args.mode == 'serve':
        command = [args.binary, 'serve', '--cardano-config', config, '--bind-addr', '127.0.0.1', '--data-dir',
                   work / 'db', f'--peer-sharing={json.dumps(args.sharing)}', '--storage-mode', 'core', *paths]
    else:
        binary = args.binary or Path(os.environ['REFERENCE_CLI']).with_name('cardano-node')
        command = [binary, 'run', '--config', config, '--host-addr', '127.0.0.1', '--database-path', work / 'db',
                   *paths]
    if not args.stock:
        with relay.running(command, work, 'marrow', signal.SIGTERM) as process:
            yield process
        return
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, 'rb') as read, os.fdopen(write_fd, 'wb') as write:
        command += ['--shutdown-ipc', str(read_fd)]
        with relay.running(command, work, 'stock-target', ipc=(read, write)) as process:
            yield process


def table(sent, sender, mode):
    return ', '.join(f'{NAMES[protocol]} {count}' for (who, bit, protocol), count in sorted(sent.items())
                     if (who, bit) == (sender, mode)) or 'none'


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    name, magic, tip = info['profile'], info['magic'], info['tip']
    if name.startswith('cardano-'):
        raise RuntimeError('cardano profiles need the lab clock of tests/relay.py, which this test does not set up')
    legacy = name.startswith('vector-')
    if legacy and args.root_initiator_only:
        raise RuntimeError('the legacy topology has no per-root diffusion mode')
    duplex = not (legacy or args.initiator_only or args.root_initiator_only)
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    version = 20 if legacy else 18
    chain = []
    if duplex:
        immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
        chain = [entry for chunk in range(info['chunks']) for entry in reference.chunk_blocks(immutable, chunk)]
        # Byron headers have another node-to-node form.
        assert peers.decode(peers.block_parts(chain[0][1])[0])[0] >= 2, 'the served prefix starts before Shelley'

    config = configure(work, args.initiator_only, args.sharing)
    topology, sock = work / 'topology.json', work / 'node.socket'
    roots = relay.topology(name, LAB_PORT)
    if args.root_initiator_only:
        roots['localRoots'][0]['diffusionMode'] = 'InitiatorOnly'
    topology.write_text(json.dumps(roots))
    label = 'stock cardano-node' if args.stock else f'marrow {args.mode}'
    lab = Lab(LAB_PORT, info['port'], magic, duplex, args.sharing, args.timeout)
    checked = 0.0

    def synced():
        nonlocal checked
        if time.monotonic() < checked:
            return False
        checked = time.monotonic() + 0.2
        try:
            with n2c.Client(sock, magic, timeout=10, version=version) as client:
                return relay.point(client) == wanted
        except (FileNotFoundError, ConnectionRefusedError):
            return False

    try:
        with running(args, work, config, topology, sock) as process:
            lab.connect(process)
            print(f'{name}: {label} offered node-to-node {sorted(lab.offers)} with initiatorOnly '
                  f'{json.dumps(not duplex)} on its outbound connection; agreed {lab.version}')
            if duplex:
                # The stock node may wait 60 s before it asks for transaction ids.
                reverse_direction(lab, process, chain, info, 90 if args.stock else args.timeout)
            lab.pump(synced, f'target tip at block {tip["block"]}', process)
    except BaseException:
        print('last SDUs of the target connection:', *lab.trace, sep='\n  ', file=sys.stderr)
        raise
    finally:
        lab.close()
    for mode, bit in ((0, 'initiator'), (1, 'responder')):
        print(f'{name}: SDUs with the {bit} bit: from the target [{table(lab.sent, "target", mode)}], '
              f'to the target [{table(lab.sent, "lab", mode)}]')
    print(f'{name}: {label} synced forward to block {tip["block"]} over the lab peer; '
          f'{"duplex" if duplex else "initiator-only"} link check passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', nargs='?', help='the Marrow executable')
    parser.add_argument('--stock', action='store_true', help='control: the target is the stock cardano-node')
    parser.add_argument('--mode', choices=['run', 'serve'], default='run')
    parser.add_argument('--initiator-only', action='store_true',
                        help='negative check: DiffusionMode InitiatorOnly must give an initiator-only offer')
    parser.add_argument('--root-initiator-only', action='store_true',
                        help='restrict the local root, but not the node, to InitiatorOnly')
    parser.add_argument('--no-peer-sharing', dest='sharing', action='store_false')
    parser.add_argument('--timeout', type=int, default=60, help='seconds for each reply or step')
    args = parser.parse_args()
    if args.stock == bool(args.binary) or args.stock and args.mode != 'run':
        parser.error('give a Marrow executable, or --stock without --mode serve')
    if args.initiator_only and args.mode == 'serve':
        parser.error('--initiator-only sets DiffusionMode of the run mode')
    with tempfile.TemporaryDirectory(prefix='marrow-duplex-') as directory:
        exercise(args, Path(directory))
