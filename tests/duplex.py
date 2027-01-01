#!/usr/bin/env python3
r"""The reverse direction of an outbound peer link that negotiated duplex, in the private
reference network.

    tools/reference/reference.py --network prime-testnet --source DIR --chunks 1 -- \
        python3 tests/duplex.py .build/bin/marrow [--mode serve]
    tools/reference/reference.py --network cardano-preprod --chunks 5 -- \
        python3 tests/duplex.py .build/bin/marrow
    tools/reference/reference.py ... -- python3 tests/duplex.py --stock    # control

The target, Marrow or with --stock the stock cardano-node of the reference, syncs from origin
with one local root: a lab peer on our side of the link. The lab peer agrees duplex
(initiatorOnly false) and passes the target's own requests and the replies of the stock node
on unchanged, over its own initiator-only connection: the stock node sees a normal client. On
the target's connection it also starts KeepAlive, ChainSync, BlockFetch, TxSubmission2 and,
when agreed, PeerSharing in the opposite direction, and checks the replies byte for byte
against the stock ImmutableDB copy. It holds the stock BlockFetch replies until the reverse
ChainSync waits for the target's next block, so both directions are open at once. A cardano
profile starts in Byron, so there the reverse direction has only KeepAlive and PeerSharing.

On a P2P topology the root's hot valency then goes to 0 (SIGHUP) while the BlockFetch replies and
the headers after the first 100 wait. The target ends ChainSync, BlockFetch and TxSubmission2 only
when their replies are in (MsgDone of TxSubmission2 only at a blocking request) and keeps the
connection with KeepAlive and the reverse direction. With hot valency 1 again, it starts them
anew on the same connection. A second connection from the target fails the test. For serve, as
for Dingo, a hot valency of 0 sets no limit, and a local root stays hot: there the target must
end no protocol. The stock control of a prime profile skips the demotion: its cardano-node
10.1.4 does not apply it.

A target that offers InitiatorOnly fails at the handshake. With --initiator-only, or on a
legacy topology profile, it has to offer InitiatorOnly, and the lab peer starts nothing in
the reverse direction. A duplex target dials from its listening port.

With --stock-peer a stock node of the profile is the direct other side, on P2P profiles. It
sees the target dial from its listening port, also directly after a restart of the target. A
stock node that has the target as its one local root, and that the target has as a local root,
syncs from origin over the one connection between them. A
node 11 peer matches the target as a behindFirewall local root and syncs from it over the
target's dial. When both sides dial at once (iptables holds the SYNs in a nested network
namespace until both are sent), the two dials make one connection that both use. An
InitiatorOnly local root of the target can still dial it: the producer whose only upstream is
the target. The stock nodes run in PraosMode, since the chain is old.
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
import subprocess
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
PEER_PORT = 24655  # --stock-peer
ESTABLISHED, SYN_SENT, LISTEN = '01', '02', '0A'
CHAIN_SYNC, BLOCK_FETCH, TX_SUBMISSION, KEEP_ALIVE, PEER_SHARING = 2, 3, 4, 8, 10
NAMES = {0: 'handshake', CHAIN_SYNC: 'chainsync', BLOCK_FETCH: 'blockfetch',
         TX_SUBMISSION: 'txsubmission', KEEP_ALIVE: 'keepalive', PEER_SHARING: 'peersharing'}
# The message tags that the initiator of each mini-protocol sends.
INITIATOR = {CHAIN_SYNC: (0, 4, 7), BLOCK_FETCH: (0, 1), TX_SUBMISSION: (1, 3, 4, 6),
             KEEP_ALIVE: (0, 2), PEER_SHARING: (0, 2)}
DONE = {CHAIN_SYNC: 7, BLOCK_FETCH: 1, TX_SUBMISSION: 4}  # the MsgDone of each hot protocol
FIRST = {CHAIN_SYNC: 4, TX_SUBMISSION: 6}  # the first message of each session that has one
SAMPLE = 10  # blocks at each end of the prefix that the reverse BlockFetch asks for
HEADERS = 100  # forward headers before the next ones wait for the demotion
HOLD = 3  # seconds that stock replies wait, below the 10 s ChainSync reply limit of both targets
QUIET = 20  # seconds without hot protocols after their MsgDone, two forward KeepAlive intervals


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


def chain_sync_replies(buffer, sdu):
    """(message, SDU of its own) of each ChainSync reply that `sdu` completes after `buffer`."""
    buffer += sdu[8:]
    while buffer:
        try:
            message, end = peers.decode(buffer)
        except peers.Truncated:
            return
        yield message, struct.pack('>IHH', 0, 0x8000 | CHAIN_SYNC, end) + buffer[:end]
        del buffer[:end]


class Sessions:
    """The target's hot mini-protocols as its upstream sees them: MsgDone only with no reply due,
    and a session after it starts anew."""

    def __init__(self, name):
        self.name = name
        self.due = collections.Counter()  # mini-protocol: requests of the target without their reply
        self.blocking = False  # a blocking MsgRequestTxIds without its reply
        self.ended = set()  # the hot mini-protocols that the target ended
        # One socket read can contain the last MsgDone and the next MsgInit.
        # Record the transition before a new request clears `ended`.
        self.drains = 0
        self.stream = Stream('the replies to the target', None)

    def request(self, protocol, tag):
        if protocol not in DONE:
            return
        label = NAMES[protocol]
        if protocol in self.ended:
            assert tag == FIRST.get(protocol, tag), f'{self.name}: {label} message {tag} after MsgDone'
            self.ended.discard(protocol)
        if tag == DONE[protocol]:
            assert self.blocking if protocol == TX_SUBMISSION else not self.due[protocol], \
                f'{self.name}: the target ended {label} with {self.due[protocol]} replies due'
            self.ended.add(protocol)
            if protocol == TX_SUBMISSION:
                self.blocking = False
            if self.ended.issuperset(DONE):
                self.drains += 1
        elif protocol != TX_SUBMISSION:
            self.due[protocol] += 1
        elif tag in (1, 3):
            self.blocking = False

    def reply(self, protocol, sdu):
        """The messages that `sdu`, on its way to the target, completes."""
        messages = self.stream.messages(1, protocol, sdu)
        for message in messages:
            if protocol == CHAIN_SYNC and message[0] != 1 or protocol == BLOCK_FETCH and message[0] in (3, 5):
                self.due[protocol] -= 1  # MsgAwaitReply does not answer a request
            elif protocol == TX_SUBMISSION and message[0] == 0:
                self.blocking = message[1]
        return messages


class Lab:
    """The lab peer of one run: one connection from the target, one to the stock node."""

    def __init__(self, port, upstream, magic, duplex, sharing, timeout, demotes, drop_await):
        self.upstream, self.magic = upstream, magic
        self.duplex, self.sharing, self.timeout = duplex, sharing, timeout
        self.listener = socket.create_server(('127.0.0.1', port))
        self.select = selectors.DefaultSelector()
        self.target = self.stock = None
        self.offers = self.version = None
        self.shared = False
        self.asked = set()  # the mini-protocols that the lab started on the target
        self.replies = collections.defaultdict(collections.deque)  # protocol: the target's replies
        self.held = [] if duplex or demotes else None  # stock (protocol, SDU) that wait
        self.hold_headers = HEADERS if demotes else None  # forward headers before ChainSync waits
        self.headers = 0  # forward headers that the target got
        self.sessions = Sessions('the target')
        self.requests = collections.Counter()  # (mini-protocol, message tag) that the target sent
        self.pings, self.answered = {}, []  # forward KeepAlive: cookie to time; answered times
        self.sent = collections.Counter()  # (sender, mode, protocol) of the SDUs
        self.trace = collections.deque(maxlen=40)
        self.started = time.monotonic()
        # A stock target reads the real time and disconnects on the MsgAwaitReply of an old chain
        # (tests/relay.py): for it, the replies go on one by one without that one.
        self.drop_await, self.chain_sync = drop_await, bytearray()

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
        port = sock.getpeername()[1]
        assert not self.duplex or port == relay.RELAY_PORT, \
            f'the target dialed from port {port}, not its listening port {relay.RELAY_PORT}'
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
        self.version = self.dial_stock(common)
        sharing = offers[self.version][2]
        if self.duplex:
            assert sharing == int(self.sharing), f'PeerSharing flag {sharing}, configured {self.sharing}'
        self.shared = self.duplex and sharing == 1
        self.to_target(1, 0, [1, self.version, [self.magic, not self.duplex, sharing, False]])
        self.select.register(self.target.sock, selectors.EVENT_READ, self.from_target)

    def dial_stock(self, versions):
        """The connection to the stock node, a normal client: initiator only, no peer sharing.
        Returns the version that they agree."""
        self.stock = Stream('the stock node', socket.create_connection(('127.0.0.1', self.upstream), self.timeout))
        self.stock.sock.sendall(frame(0, 0, [0, {v: [self.magic, True, 0, False] for v in versions}]))
        answer, _ = self.stock.handshake(1)
        assert answer[0] == 1, f'the stock node refused the handshake: {answer}'
        self.select.register(self.stock.sock, selectors.EVENT_READ, self.from_stock)
        return answer[1]

    def to_stock(self, sdu):
        self.stock.sock.sendall(sdu)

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
                self.sessions.request(protocol, message[0])
                self.requests[protocol, message[0]] += 1
                if protocol == KEEP_ALIVE and message[0] == 0:
                    self.pings[message[1]] = time.monotonic()
                elif protocol == PEER_SHARING and message[0] == 0:
                    # The stock node agreed no sharing with us: the lab peer answers.
                    self.to_target(1, PEER_SHARING, [1, []])
            if protocol != PEER_SHARING:
                self.to_stock(sdu)

    def from_stock(self):
        for mode, protocol, sdu in self.stock.read():
            assert mode == 1 and protocol != PEER_SHARING, f'the stock node sent mode {mode} of protocol {protocol}'
            if protocol == KEEP_ALIVE:
                for message in self.stock.messages(mode, protocol, sdu):
                    if message[0] == 1 and message[1] in self.pings:
                        self.answered.append(self.pings[message[1]])
            if self.held is not None and self.waits(protocol):
                self.held.append((protocol, sdu))
            else:
                self.deliver(protocol, sdu)

    def waits(self, protocol):
        """Whether stock replies of `protocol` wait until release()."""
        return protocol == BLOCK_FETCH or (protocol == CHAIN_SYNC and self.hold_headers is not None
                                           and self.headers >= self.hold_headers)

    def deliver(self, protocol, sdu):
        if protocol != CHAIN_SYNC or not self.drop_await:
            self.pass_on(protocol, sdu)
            return
        for message, reply in chain_sync_replies(self.chain_sync, sdu):
            if message != [1]:
                self.pass_on(protocol, reply)

    def pass_on(self, protocol, sdu):
        messages = self.sessions.reply(protocol, sdu)
        if protocol == CHAIN_SYNC:
            self.headers += sum(message[0] == 2 for message in messages)  # MsgRollForward
        self.note('lab', 1, protocol, sdu)
        self.target.sock.sendall(sdu)

    def release(self):
        held, self.held = self.held, None
        for protocol, sdu in held:
            self.deliver(protocol, sdu)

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

    def quiet(self, seconds, process):
        """Pass the traffic on for `seconds`."""
        end = time.monotonic() + seconds
        self.pump(lambda: time.monotonic() >= end, 'end of the quiet time', process, seconds + 10)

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


def set_valency(topology, roots, hot, warm=1):
    """Write `roots` with these valencies of the lab peer."""
    roots['localRoots'][0].update(hotValency=hot, warmValency=warm)
    topology.write_text(json.dumps(roots))


def no_hot(lab, process, topology, roots, warm=1):
    """The lab peer's hot valency goes to 0, and its warm valency to `warm`, while stock replies
    wait here; they go on HOLD seconds after the SIGHUP. Returns the replies that were due and the
    requests of the target until their replies went on."""
    due = lab.sessions.due
    lab.pump(lambda: lab.headers >= HEADERS and due[CHAIN_SYNC] and due[BLOCK_FETCH],
             'forward ChainSync and BlockFetch requests without their replies', process)
    set_valency(topology, roots, 0, warm)
    process.send_signal(signal.SIGHUP)
    lab.quiet(HOLD, process)
    waiting, sent = collections.Counter(due), collections.Counter(lab.requests)
    lab.release()
    return waiting, sent


def demote(lab, process, topology, roots, ended, done_timeout, warm=1):
    """no_hot(), then waits for MsgDone of the `ended` protocols of the target. Returns also the
    seconds from the replies until then."""
    drains = lab.sessions.drains
    waiting, sent = no_hot(lab, process, topology, roots, warm)
    started = time.monotonic()
    lab.pump(lambda: lab.sessions.drains > drains and (warm or lab.sessions.ended >= ended),
             f'MsgDone of {", ".join(NAMES[p] for p in sorted(ended))}', process, done_timeout)
    return waiting, sent, time.monotonic() - started


def stays_hot(lab, process, topology, roots):
    """A hot valency of 0 is no limit of the group: the target goes on with every hot protocol."""
    waiting, sent = no_hot(lab, process, topology, roots)
    lab.quiet(QUIET, process)
    ended = sorted(NAMES[protocol] for protocol in lab.sessions.ended)
    assert not ended and not lab.sessions.drains, f'the target ended {ended or "its hot protocols"}'
    assert lab.requests[BLOCK_FETCH, 0] > sent[BLOCK_FETCH, 0], 'the target asked for no more blocks'
    print(f'kept its root hot with a hot valency of 0, as Dingo does, with {waiting[BLOCK_FETCH]} BlockFetch '
          f'ranges and {waiting[CHAIN_SYNC]} ChainSync requests due', flush=True)


def demote_and_promote(lab, process, topology, roots, done_timeout):
    """The lab peer's hot valency goes to 0 while stock replies wait here. The target ends its hot
    protocols only with their replies, keeps the connection with KeepAlive and the reverse
    direction and, with hot valency 1 again, starts its hot protocols anew on it."""
    due, sent, drained = demote(lab, process, topology, roots, set(DONE), done_timeout)
    ranges, requests = due[BLOCK_FETCH], due[CHAIN_SYNC]
    intersects, inits = sent[CHAIN_SYNC, 4], sent[TX_SUBMISSION, 6]

    hot = lambda: sorted((key, count) for key, count in lab.requests.items() if key[0] in DONE)
    before, pings = hot(), len(lab.answered)
    if lab.duplex:
        lab.ask(KEEP_ALIVE, [0, 0x1d03])
        assert (message := lab.reply(KEEP_ALIVE, process)) == [1, 0x1d03], message
        if lab.shared:
            lab.ask(PEER_SHARING, [0, 8])
            assert (message := lab.reply(PEER_SHARING, process))[0] == 1, message
    assert lab.sessions.ended.issuperset(DONE), 'the target made the root hot during demotion'
    lab.quiet(QUIET, process)
    assert hot() == before, 'the target started a hot protocol of the demoted peer again'
    assert len(lab.answered) > pings, 'the target stopped its KeepAlive to the demoted peer'

    set_valency(topology, roots, 1)
    process.send_signal(signal.SIGHUP)
    lab.pump(lambda: lab.requests[CHAIN_SYNC, 4] > intersects and lab.requests[TX_SUBMISSION, 6] > inits,
             'new ChainSync and TxSubmission2 sessions on the same connection', process)
    print(f'demoted with {ranges} BlockFetch ranges and {requests} ChainSync requests due, ended the hot '
          f'protocols {drained:.2f} s after their replies, kept the connection with KeepAlive'
          f'{" and the reverse direction" if lab.duplex else ""}, and started them anew on it', flush=True)


def fetch(lab, process, part):
    """A reverse BlockFetch of `part` of the stock chain: the target sends the stock bytes."""
    lab.ask(BLOCK_FETCH, [0, list(part[0][0]), list(part[-1][0])])
    assert (message := lab.reply(BLOCK_FETCH, process)) == [2], message  # MsgStartBatch
    for (slot, _), block in part:
        assert lab.reply(BLOCK_FETCH, process) == [4, ('tag', 24, block)], \
            f'reverse BlockFetch differs at slot {slot}'
    assert (message := lab.reply(BLOCK_FETCH, process)) == [5], message  # MsgBatchDone


def reverse_direction(lab, process, chain, info, tx_timeout, demote):
    """Start the mini-protocols in the reverse direction and check every reply. `demote` runs while
    the forward BlockFetch waits."""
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
    if demote:
        demote()
    else:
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
        fetch(lab, process, part)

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
    """A copy of the reference configuration with this run's diffusion mode and peer sharing, and
    without hot peers beyond the local roots, so that a demoted root stays warm."""
    source = Path(os.environ['REFERENCE_CONFIG'])
    shutil.copytree(source.parent, work / 'config')
    path = work / 'config' / source.name
    changes = {'DiffusionMode': 'InitiatorOnly' if initiator_only else 'InitiatorAndResponder',
               'PeerSharing': sharing}
    text = path.read_text()
    if text.lstrip().startswith('{') and 'Configuration' in (settings := json.loads(text)):
        settings['Configuration'].setdefault('Network', {}).update(
            changes, DeadlineTargetNumberOfActivePeers=0, SyncTargetNumberOfActivePeers=0)
        path.write_text(json.dumps(settings))
        return path
    changes['TargetNumberOfActivePeers'] = 0
    if text.lstrip().startswith('{'):
        path.write_text(json.dumps(json.loads(text) | changes))
    else:
        kept = [line for line in text.splitlines() if line.split(':')[0] not in changes]
        path.write_text('\n'.join(kept + [f'{key}: {json.dumps(value)}' for key, value in changes.items()]) + '\n')
    return path


@contextlib.contextmanager
def running(args, work, config, topology, sock, env):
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
        with relay.running(command, work, 'marrow', signal.SIGTERM, env=env) as process:
            yield process
        return
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, 'rb') as read, os.fdopen(write_fd, 'wb') as write:
        command += ['--shutdown-ipc', str(read_fd)]
        with relay.running(command, work, 'stock-target', ipc=(read, write)) as process:
            yield process


def sockets():
    """(local port, remote port, state, inode) of each IPv4 TCP socket of this namespace."""
    for line in Path('/proc/net/tcp').read_text().splitlines()[1:]:
        fields = line.split()
        yield int(fields[1].split(':')[1], 16), int(fields[2].split(':')[1], 16), fields[3], fields[9]


def group(port, **extra):
    """A local root at `port` of loopback."""
    return {'accessPoints': [{'address': '127.0.0.1', 'port': port}], 'advertise': False, 'trustable': True,
            'hotValency': 1, 'warmValency': 1, **extra}


def write_roots(path, groups):
    path.write_text(json.dumps({'localRoots': groups, 'publicRoots': [], 'bootstrapPeers': None,
                                'useLedgerAfterSlot': -1}))


def peer_config(folder, sharing=False):
    """The configuration of a stock node that reads the real time: PraosMode, since in Genesis mode
    it disconnects from a peer whose AwaitReply names a tip as old as the ones of this chain."""
    path = configure(folder, False, sharing)
    text = path.read_text()
    if text.lstrip().startswith('{'):
        settings = consensus = json.loads(text)
        if 'Configuration' in settings:  # the envelope format of node 11
            consensus = settings['Configuration'].setdefault('Consensus', {})
            consensus.pop('LowLevelGenesisOptions', None)  # only for GenesisMode
        consensus['ConsensusMode'] = 'PraosMode'
        path.write_text(json.dumps(settings))
    return path


def seed(database, info):
    """A database of a stock node with the chain of the reference."""
    (database / 'immutable').mkdir(parents=True)
    source = Path(os.environ['REFERENCE_IMMUTABLE'])
    for number in range(info['chunks']):
        for suffix in ('chunk', 'primary', 'secondary'):
            shutil.copy(source / f'{number:05}.{suffix}', database / 'immutable')
    (database / 'protocolMagicId').write_text(str(info['magic']))


def synced_from(log, port):
    """Whether the ChainSync client of the stock node whose log this is follows the peer at `port`."""
    return any('ChainSync.Client' in line and f'remoteAddress = 127.0.0.1:{port}' in line
               for line in log.read_text(errors='replace').splitlines())


@contextlib.contextmanager
def stock_peer(folder, config, groups):
    """The stock node of the profile at PEER_PORT with the local roots `groups`."""
    folder.mkdir(exist_ok=True)
    topology = folder / 'topology.json'
    write_roots(topology, groups)
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, 'rb') as read, os.fdopen(write_fd, 'wb') as write:
        command = [Path(os.environ['REFERENCE_CLI']).with_name('cardano-node'), 'run', '--config', config,
                   '--topology', topology, '--database-path', folder / 'db', '--socket-path',
                   folder / 'node.socket', '--host-addr', '127.0.0.1', '--port', str(PEER_PORT),
                   '--shutdown-ipc', str(read_fd)]
        with relay.running(command, folder, 'peer', ipc=(read, write)) as process:
            yield process


def wait_for(done, what, processes, timeout):
    deadline = time.monotonic() + timeout
    while not (value := done()):
        for process in processes:
            relay.check_running(process)
        assert time.monotonic() < deadline, f'no {what} within {timeout} s'
        time.sleep(0.1)
    return value


def at_point(sock, magic, version, wanted):
    try:
        with n2c.Client(sock, magic, timeout=10, version=version) as client:
            return relay.point(client) == wanted
    except (OSError, n2c.Bad):
        return False


def direct_setup(work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    name = info['profile']
    assert not name.startswith('vector-'), 'a node with a legacy topology dials from any port'
    cardano = name.startswith('cardano-')
    env = relay.historical_clock(info, work) if cardano else None
    wanted = [info['tip']['slot'], bytes.fromhex(info['tip']['hash'])]
    return info, cardano, env, (info['magic'], 23 if cardano else 18, wanted)


def direct(args, work):
    """The source port that a stock peer sees, also after a restart; a behindFirewall root (node
    11); and, in a namespace of its own, a simultaneous dial."""
    info, cardano, env, chain = direct_setup(work)
    config = peer_config(work, args.sharing) if args.stock else configure(work, False, args.sharing)
    topology, sock = work / 'topology.json', work / 'node.socket'
    other = work / 'other'
    other.mkdir()
    settings, timeout = peer_config(other), max(args.timeout, 600)
    write_roots(topology, [group(PEER_PORT)])
    seen = lambda: {remote for local, remote, state, _ in sockets()  # the peer dials the reference itself
                    if local == PEER_PORT and state == ESTABLISHED and remote != info['port']}
    with stock_peer(other / 'peer', settings, [group(info['port'])]) as peer:
        wait_for(lambda: at_point(other / 'peer/node.socket', *chain), 'chain in the stock peer', [peer], timeout)
        for start in ('first', 'second'):
            with running(args, work, config, topology, sock, env) as process:
                ports = wait_for(seen, 'link to the stock peer', [peer, process], timeout)
                assert ports == {relay.RELAY_PORT}, f'{start} start: the stock peer sees source ports {ports}'
                wait_for(lambda: at_point(sock, *chain), 'target tip', [peer, process], timeout)
                assert seen() == {relay.RELAY_PORT}, f'{start} start: the stock peer sees source ports {seen()}'
            left = sorted({state for local, remote, state, _ in sockets()
                           if (local, remote) == (relay.RELAY_PORT, PEER_PORT)})
            print(f'{info["profile"]}: {start} start: the stock peer sees the source port {relay.RELAY_PORT}; '
                  f'kernel states of that connection after the stop: {left}', flush=True)
    follow(args, work, config, topology, sock, env, info, chain, settings, timeout)
    if cardano:  # only node 11 reads behindFirewall
        write_roots(topology, [group(PEER_PORT), group(info['port'])])
        folder = other / 'firewall'
        seed(folder / 'db', info)
        with stock_peer(folder, settings, [group(relay.RELAY_PORT, behindFirewall=True)]) as peer, \
                running(args, work, config, topology, sock, env) as process:
            wait_for(lambda: synced_from(folder / 'peer.log', relay.RELAY_PORT),
                     'ChainSync of the stock peer from its behindFirewall root', [peer, process], timeout)
            assert seen() == {relay.RELAY_PORT}, f'the stock peer sees source ports {seen()}'
        print(f'{info["profile"]}: the stock peer matched the target as its behindFirewall root and syncs from it '
              f'over the dial of the target', flush=True)
    for case in NESTED:
        # cardano-node 10.1.4 binds its listening port for every dial, so that no producer can dial
        # it back: the control of that case is node 11.
        if case == 'one-way' and args.stock and not cardano:
            continue
        folder = work / case
        folder.mkdir()
        subprocess.run(['unshare', '--user', '--map-current-user', '--keep-caps', '--net', '--', sys.executable,
                        os.path.abspath(__file__), *sys.argv[1:], '--nested', case, str(folder)], check=True)


def follow(args, work, config, topology, sock, env, info, chain, settings, timeout):
    """A stock node that syncs from origin from the target, its one local root. The target has the
    stock node as a local root too, so one connection serves both directions. The chain of the
    follower gives the target nothing: the connection stays while the follower syncs."""
    folder = work / 'other/follower'
    linked = lambda: {inode for local, remote, state, inode in sockets()
                      if state == ESTABLISHED and {local, remote} == {relay.RELAY_PORT, PEER_PORT}}
    write_roots(topology, [group(PEER_PORT)])
    with stock_peer(folder, settings, [group(relay.RELAY_PORT)]) as peer:
        # The first dial of the target reaches the follower, which is still at origin.
        wait_for(lambda: any(local == PEER_PORT and state == LISTEN for local, _, state, _ in sockets()),
                 'listener of the follower', [peer], timeout)
        with running(args, work, config, topology, sock, env) as process:
            both = [peer, process]
            first = wait_for(lambda: linked() if len(linked()) == 2 else None, 'connection with the follower', both,
                             timeout)
            wait_for(lambda: at_point(folder / 'node.socket', *chain), 'chain in the follower', both, timeout)
            assert linked() == first, f'the connection with the follower changed: {first} became {linked()}'
            # Beyond k blocks, the points of the target are all unknown to a follower at origin.
            if not args.stock and info['tip']['block'] > 2160:
                assert 'the connection stays' in (work / 'marrow.log').read_text(errors='replace'), \
                    'the target did not end its ChainSync with the follower'
    print(f'{info["profile"]}: a stock node synced from origin to block {info["tip"]["block"]} from the target '
          f'over the one connection between them, which did not change', flush=True)


def crossed(args, work):
    """Both sides dial at once: the SYNs wait until both are sent, so that the kernel makes one
    connection of the two dials (TCP simultaneous open). Runs in its own network namespace."""
    info, _, env, chain = direct_setup(work)
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    rules = [['INPUT', '-p', 'tcp', '--syn', '--dport', str(port), '-j', 'DROP']
             for port in (relay.RELAY_PORT, PEER_PORT)]
    for rule in rules:
        subprocess.run(['iptables', '-A', *rule], check=True)
    other = work / 'other'
    seed(other / 'peer/db', info)
    config = peer_config(work, args.sharing) if args.stock else configure(work, False, args.sharing)
    topology, sock = work / 'topology.json', work / 'node.socket'
    write_roots(topology, [group(PEER_PORT)])
    dials = {(relay.RELAY_PORT, PEER_PORT), (PEER_PORT, relay.RELAY_PORT)}
    link = lambda: {(local, remote) for local, remote, state, _ in sockets()
                    if state == ESTABLISHED and {local, remote} & {relay.RELAY_PORT, PEER_PORT}}
    timeout = max(args.timeout, 600)
    with stock_peer(other / 'peer', peer_config(other), [group(relay.RELAY_PORT)]) as peer, \
            running(args, work, config, topology, sock, env) as process:
        wait_for(lambda: dials <= {(local, remote) for local, remote, state, _ in sockets() if state == SYN_SENT},
                 'dials of both sides', [peer, process], timeout)
        for rule in rules:
            subprocess.run(['iptables', '-D', *rule], check=True)
        wait_for(lambda: link() == dials, 'one connection from the two dials', [peer, process], 60)
        wait_for(lambda: at_point(sock, *chain), 'target tip over the crossed connection', [peer, process], timeout)
        time.sleep(QUIET)
        assert link() == dials, f'the connections changed to {link()}'
    print(f'{info["profile"]}: both sides dialed at once: one connection, the target synced to block '
          f'{info["tip"]["block"]} over it, and it stayed for {QUIET} s', flush=True)


def one_way(args, work):
    """An InitiatorOnly local root, as an operator's block producer whose only upstream is the
    target: the target's dial takes another port, so that the producer can dial the listening one.
    The producer's dials are refused until the target's dial is up. Runs in its own network
    namespace."""
    info, _, env, chain = direct_setup(work)
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    refused = ['INPUT', '-p', 'tcp', '--syn', '--dport', str(relay.RELAY_PORT), '-j', 'REJECT',
               '--reject-with', 'tcp-reset']
    subprocess.run(['iptables', '-A', *refused], check=True)
    other = work / 'other'
    seed(other / 'producer/db', info)
    config = peer_config(work, args.sharing) if args.stock else configure(work, False, args.sharing)
    topology, sock = work / 'topology.json', work / 'node.socket'
    write_roots(topology, [group(PEER_PORT, diffusionMode='InitiatorOnly')])
    link = lambda: {(local, remote) for local, remote, state, _ in sockets()
                    if state == ESTABLISHED and {local, remote} & {relay.RELAY_PORT, PEER_PORT}}
    with stock_peer(other / 'producer', peer_config(other), [group(relay.RELAY_PORT)]) as peer, \
            running(args, work, config, topology, sock, env) as process:
        wait_for(lambda: any(remote == PEER_PORT for _, remote in link()), 'dial of the target', [peer, process],
                 max(args.timeout, 600))
        subprocess.run(['iptables', '-D', *refused], check=True)
        wait_for(lambda: at_point(sock, *chain), 'target tip over its InitiatorOnly dial', [peer, process],
                 max(args.timeout, 600))
        # Two connections, two ends each: the dial of the producer beside the one of the target.
        # The producer retries its refused dial after a back-off.
        wait_for(lambda: (PEER_PORT, relay.RELAY_PORT) in link() and len(link()) == 4,
                 'connection that the producer dialed beside the one of the target', [peer, process], 200)
    print(f'{info["profile"]}: the target dialed its InitiatorOnly root from another port, and that '
          f'producer dialed the listening port', flush=True)


NESTED = {'cross': crossed, 'one-way': one_way}  # each needs a network namespace of its own


def table(sent, sender, mode):
    return ', '.join(f'{NAMES[protocol]} {count}' for (who, bit, protocol), count in sorted(sent.items())
                     if (who, bit) == (sender, mode)) or 'none'


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    name, magic, tip = info['profile'], info['magic'], info['tip']
    cardano, legacy = name.startswith('cardano-'), name.startswith('vector-')
    if legacy and args.root_initiator_only:
        raise RuntimeError('the legacy topology has no per-root diffusion mode')
    duplex = not (legacy or args.initiator_only or args.root_initiator_only)
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    version = 23 if cardano else 20 if legacy else 18
    # The reverse direction checks Shelley headers. A cardano prefix starts in Byron, where the
    # demotion still checks the reverse KeepAlive and PeerSharing.
    reverse = duplex and not cardano
    chain = []
    if reverse:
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
    env = None if args.stock or not cardano else relay.historical_clock(info, work)
    # A legacy subscription has no hot and warm peers to move between. The cardano-node 10.1.4 of
    # the prime profiles applies a topology reload only when a DNS name of it resolves
    # (ouroboros-network 0.17 LocalRootPeers), so its control has no demotion.
    demotes = not (legacy or args.stock and name.startswith('prime-'))
    lab = Lab(LAB_PORT, info['port'], magic, duplex, args.sharing, args.timeout, demotes=demotes,
              drop_await=cardano and args.stock)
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
        with running(args, work, config, topology, sock, env) as process:
            lab.connect(process)
            print(f'{name}: {label} offered node-to-node {sorted(lab.offers)} with initiatorOnly '
                  f'{json.dumps(not duplex)} on its outbound connection; agreed {lab.version}')
            # Both run-mode relays wait a minute before the first pull.
            done_timeout = max(args.timeout, 90)
            demote = None
            if demotes and args.mode == 'serve':
                demote = lambda: stays_hot(lab, process, topology, roots)
            elif demotes:
                demote = lambda: demote_and_promote(lab, process, topology, roots, done_timeout)
            if reverse:
                reverse_direction(lab, process, chain, info, done_timeout if args.mode == 'run' else args.timeout, demote)
            elif demote:
                demote()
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
    parser.add_argument('--stock-peer', action='store_true', help='a stock node is the direct other side')
    parser.add_argument('--nested', nargs=2, metavar=('CASE', 'DIR'), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.stock == bool(args.binary) or args.stock and args.mode != 'run':
        parser.error('give a Marrow executable, or --stock without --mode serve')
    if args.initiator_only and args.mode == 'serve':
        parser.error('--initiator-only sets DiffusionMode of the run mode')
    if args.nested:
        NESTED[args.nested[0]](args, Path(args.nested[1]))
        sys.exit()
    with tempfile.TemporaryDirectory(prefix='marrow-duplex-') as directory:
        (direct if args.stock_peer else exercise)(args, Path(directory))
