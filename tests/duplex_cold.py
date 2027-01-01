#!/usr/bin/env python3
r"""Cold demotion of a dialed duplex link that the other side goes on using, in the private
reference network.

    tools/reference/reference.py --network cardano-preprod --chunks 5 -- \
        python3 tests/duplex_cold.py .build/bin/marrow
    tools/reference/reference.py --network cardano-preprod --chunks 5 -- \
        python3 tests/duplex_cold.py --stock    # control

The target, Marrow or with --stock the stock cardano-node of the reference, syncs from origin
with one local root, the lab peer of tests/duplex.py, and with established peer targets 0. The
lab peer also uses the reverse direction as a peer does: a KeepAlive ping every 5 seconds, a
ChainSync from origin that follows the target's chain, and TxSubmission2. Once the first
BlockFetch ranges are in, the lab peer holds the forward replies, and the root's hot and warm
valency go to 0 (SIGHUP): the target then has no use for it.

The target ends each client protocol of its own with MsgDone, only with no reply due:
ChainSync, BlockFetch and TxSubmission2 (at a blocking request), KeepAlive and, when agreed,
PeerSharing. It starts none of them for QUIET seconds, keeps the TCP connection and answers the
reverse KeepAlive and BlockFetch on it. With hot and warm valency 1 again, it starts them on the
same connection and syncs to the stock tip, and the reverse ChainSync, which stays open, gets
every stock header. A second connection from the target or the end of the first fails the test.
"""
import argparse
import collections
import json
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests')] + [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster')]
import duplex
import inbound
from duplex import (BLOCK_FETCH, CHAIN_SYNC, DONE, KEEP_ALIVE, LAB_PORT, NAMES, PEER_SHARING, QUIET, SAMPLE,
                    TX_SUBMISSION)
import peers
import reference
import relay

PING = 5.0  # seconds between the reverse KeepAlive pings
KEPT_DONE = {KEEP_ALIVE: 2, PEER_SHARING: 2}  # MsgDone of the client protocols that a warm peer keeps


class Sessions(duplex.Sessions):
    """All client protocols of the target: a cold demotion ends KeepAlive and PeerSharing too."""

    def __init__(self, name):
        super().__init__(name)
        self.order = []  # the protocols as the target ended them
        self.blocks, self.batches = 0, 0  # stock MsgBlock and MsgBatchDone for the target

    def request(self, protocol, tag):
        ended = protocol in self.ended
        if protocol not in KEPT_DONE:
            super().request(protocol, tag)
        elif tag == KEPT_DONE[protocol]:
            assert not self.due[protocol], f'{self.name}: the target ended {NAMES[protocol]} with a reply due'
            self.ended.add(protocol)
        else:
            self.ended.discard(protocol)
            if protocol == KEEP_ALIVE:
                self.due[protocol] += 1
        if protocol in self.ended and not ended:
            self.order.append(NAMES[protocol])

    def reply(self, protocol, sdu):
        messages = super().reply(protocol, sdu)
        if protocol == KEEP_ALIVE:
            self.due[protocol] -= sum(message[0] == 1 for message in messages)
        elif protocol == BLOCK_FETCH:
            self.blocks += sum(message[0] == 4 for message in messages)
            self.batches += sum(message[0] == 5 for message in messages)
        return messages


class Lab(duplex.Lab):
    """The lab peer of tests/duplex.py, which uses the reverse direction whenever it passes traffic
    on. Once the target ended all its client protocols, the lab peer closes its own idle
    connection to the stock node; the next request of the target opens another one."""

    def __init__(self, chain, *args, **options):
        super().__init__(*args, **options)
        self.sessions = Sessions('the target')
        self.chain = chain
        self.followed = None  # headers of the reverse ChainSync; None before follow()
        self.intersected = False  # the target answered the reverse MsgFindIntersect
        self.cookie, self.pongs = 0, 0  # reverse KeepAlive
        self.pinged, self.next_ping = None, 0.0  # time of a ping without its reply, of the next one

    def client_protocols(self):
        return {*DONE, KEEP_ALIVE, *([PEER_SHARING] if self.shared else [])}

    def from_target(self):
        super().from_target()
        if self.stock and self.sessions.ended >= self.client_protocols():
            self.select.unregister(self.stock.sock)
            self.stock.sock.close()
            self.stock = None

    def from_stock(self):
        if self.stock:  # else closed in the same round of the selector
            super().from_stock()

    def to_stock(self, sdu):
        if not self.stock:
            self.dial_stock([self.version])
        super().to_stock(sdu)

    def waits(self, protocol):
        # The first BlockFetch ranges go on: the target then has a block to serve while cold.
        # Later ones follow and wait: preprod starts with a block every 2160 slots, so the Byron
        # forecast of 2k slots from genesis gives the first range only a few blocks.
        first = self.sessions.batches and self.sessions.blocks >= 2  # the first may be the genesis EBB
        return (protocol != BLOCK_FETCH or bool(first)) and super().waits(protocol)

    def follow(self):
        """Start the reverse ChainSync at origin and the reverse KeepAlive."""
        self.followed = 0
        self.ask(CHAIN_SYNC, [4, [[]]])

    def pump(self, done, what, process, timeout=None):
        def step():
            if self.followed is not None:
                self.go_on()
            return done()
        return super().pump(step, what, process, timeout)

    def go_on(self):
        """Take the reverse replies that came and ask on: one ChainSync request is always out."""
        queue = self.replies[KEEP_ALIVE]
        while queue:
            message = queue.popleft()
            assert message == [1, self.cookie] and self.pinged is not None, f'reverse KeepAlive: {message}'
            self.pinged, self.pongs = None, self.pongs + 1
        now = time.monotonic()
        if self.pinged is None and now >= self.next_ping:
            self.cookie += 1
            self.ask(KEEP_ALIVE, [0, self.cookie])
            self.pinged, self.next_ping = now, now + PING
        assert self.pinged is None or now - self.pinged < 10, 'no reverse KeepAlive reply for 10 s'
        queue = self.replies[CHAIN_SYNC]
        while queue:
            match message := queue.popleft():
                case [1]:  # MsgAwaitReply: the request stays out
                    continue
                case [2, header, _]:
                    self.check_header(header)
                case [5, [], _] | [3, [], _] if not self.followed:  # the start at origin
                    self.intersected = True
                case _:
                    raise AssertionError(f'reverse ChainSync: {message!r:.200}')
            self.ask(CHAIN_SYNC, [0])

    def check_header(self, header):
        """`header` of a reverse MsgRollForward is the stock header of the next block."""
        (slot, _), block = self.chain[self.followed]
        era, parts = peers.block_parts(block)
        stored, wrapped = peers.decode(era)[0], ('tag', 24, parts[0])
        # Byron, stored as 0 (epoch boundary block) or 1: [0, [[stored, size], header]]; later
        # eras: [stored - 1, header].
        same = (header[0] == 0 and header[1][0][0] == stored and header[1][1] == wrapped if stored < 2
                else header == [stored - 1, wrapped])
        assert same, f'reverse ChainSync differs at block {self.followed}, slot {slot}: {header!r:.200}'
        self.followed += 1


def beyond_genesis(point):
    """Whether `point` is a block after the genesis EBB at slot 0, which the stock node adds
    without BlockFetch."""
    return bool(point) and point[0] > 0


def configure(work):
    """The duplex configuration of tests/duplex.py with peer sharing and established targets 0."""
    path = duplex.configure(work, False, True)
    settings = json.loads(path.read_text())
    settings['Configuration']['Network'].update(DeadlineTargetNumberOfEstablishedPeers=0,
                                                 SyncTargetNumberOfEstablishedPeers=0)
    path.write_text(json.dumps(settings))
    return path


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    name, magic, tip = info['profile'], info['magic'], info['tip']
    if not name.startswith('cardano-'):
        raise RuntimeError('the demotion needs a node 11 configuration and a P2P topology: use cardano-preprod')
    immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
    chain = [entry for chunk in range(info['chunks']) for entry in reference.chunk_blocks(immutable, chunk)]
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]

    config = configure(work)
    topology, sock = work / 'topology.json', work / 'node.socket'
    roots = relay.topology(name, LAB_PORT)
    topology.write_text(json.dumps(roots))
    target = 'stock cardano-node' if args.stock else 'marrow run'
    env = None if args.stock else relay.historical_clock(info, work)
    lab = Lab(chain, LAB_PORT, info['port'], magic, True, True, args.timeout, demotes=True, drop_await=args.stock)
    done_timeout = max(args.timeout, 90)  # the stock node asks for transaction ids after 60 s
    try:
        with duplex.running(args, work, config, topology, sock, env) as process:
            lab.connect(process)
            print(f'{name}: {target} offered node-to-node {sorted(lab.offers)} duplex; agreed {lab.version}')
            lab.follow()
            lab.ask(TX_SUBMISSION, [6])
            lab.pump(lambda: lab.pongs and lab.intersected, 'reverse KeepAlive and ChainSync replies', process)
            # A synchronous local query could stop the proxy for the full ChainSync
            # deadline. Use the checked reverse headers here, then read and fetch the
            # committed point below while the target is cold.
            lab.pump(lambda: lab.followed and beyond_genesis(chain[lab.followed - 1][0]),
                     'reverse header after genesis', process)

            due, _, drained = duplex.demote(lab, process, topology, roots, lab.client_protocols(), done_timeout,
                                            warm=0)
            print(f'{name}: demoted to cold with {due[BLOCK_FETCH]} BlockFetch ranges and {due[CHAIN_SYNC]} '
                  f'ChainSync requests due; ended {", ".join(lab.sessions.order)} {drained:.2f} s after their '
                  f'replies', flush=True)

            requests, pongs = collections.Counter(lab.requests), lab.pongs
            lab.quiet(QUIET, process)
            at = inbound.local_point(sock, magic)
            assert beyond_genesis(at), f'the cold target has no block: {at}'
            index = next(i for i, ((slot, header), _) in enumerate(chain) if [slot, header] == at)
            for part in (chain[:index + 1][:SAMPLE], chain[:index + 1][-SAMPLE:]):
                duplex.fetch(lab, process, part)
            if lab.shared:
                lab.ask(PEER_SHARING, [0, 8])
                assert (message := lab.reply(PEER_SHARING, process))[0] == 1, message
            assert lab.requests == requests, f'the cold target sent {dict(lab.requests - requests)}'
            print(f'{name}: cold for {QUIET} s: no request of the target; {lab.pongs - pongs} reverse KeepAlive '
                  f'replies and BlockFetch of the stock blocks up to its tip at slot {at[0]}', flush=True)

            duplex.set_valency(topology, roots, 1)
            process.send_signal(signal.SIGHUP)
            started = ((KEEP_ALIVE, 0), (TX_SUBMISSION, 6), (CHAIN_SYNC, 4), (BLOCK_FETCH, 0))
            lab.pump(lambda: all(lab.requests[key] > requests[key] for key in started),
                     'KeepAlive, TxSubmission2, ChainSync and BlockFetch on the same connection', process)
            lab.pump(inbound.polled(lambda: inbound.local_point(sock, magic) == wanted),
                     f'target tip at block {tip["block"]}', process)
            lab.pump(lambda: lab.followed == len(chain), 'reverse ChainSync up to the stock tip', process)
            duplex.fetch(lab, process, chain[-SAMPLE:])
            requested = lab.reply(TX_SUBMISSION, process, done_timeout)
            assert requested[:3] == [0, True, 0] and requested[3] > 0, requested
            print(f'{name}: hot again on the same connection, at block {tip["block"]}; the reverse ChainSync, '
                  f'open all the time, got all {lab.followed} stock headers', flush=True)
    except BaseException:
        print('last SDUs of the target connection:', *lab.trace, sep='\n  ', file=sys.stderr)
        raise
    finally:
        lab.close()
    for mode, bit in ((0, 'initiator'), (1, 'responder')):
        print(f'{name}: SDUs with the {bit} bit: from the target [{duplex.table(lab.sent, "target", mode)}], '
              f'to the target [{duplex.table(lab.sent, "lab", mode)}]')
    print(f'{name}: {target}: cold demotion of a duplex link in use passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', nargs='?', help='the Marrow executable')
    parser.add_argument('--stock', action='store_true', help='control: the target is the stock cardano-node')
    parser.add_argument('--timeout', type=int, default=60, help='seconds for each reply or step')
    parser.set_defaults(mode='run', sharing=True)
    args = parser.parse_args()
    if args.stock == bool(args.binary):
        parser.error('give a Marrow executable, or --stock')
    with tempfile.TemporaryDirectory(prefix='marrow-duplex-cold-') as directory:
        exercise(args, Path(directory))
