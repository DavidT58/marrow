#!/usr/bin/env python3
"""Correct the wall clock of a relay that catches up with, follows or restarts at the recorded
tip of a frozen stock Prime-testnet source. Only the relay under test sees the corrected clock
(tests/clock_correction.c). The host, the stock node and every monotonic deadline keep the
real time.

    python3 tools/reference/reference.py --network prime-testnet --source SRC --chunks 1 -- \\
        python3 tests/clock_correction.py MARROW [--mode serve|run]

Both launch modes:
- catching up with the wall clock in a pause of the chain, the relay adopts blocks up to its
  clock and none whose slot has not started, and it reaches the recorded tip after the
  correction (Ouroboros Consensus InFutureCheck: ChainSync holds a near-future header until
  its slot and disconnects for one more than 2 s ahead); serve mode counts that disconnection
  and warns, while its tip never leads its clock;
- a step in either direction, while it follows its upstream or across a restart, keeps the
  recorded tip and serves its stock blocks (the ChainDB does not judge stored block times).
Only serve mode has readiness (cardano-node has none). It follows Dingo 0.103.3
(internal/health/health.go, publishWallClockMetrics in ledger/state.go): not ready with the
tip more than 1,000 slots behind the wall slot, no negative gap, live all the time. Past the
era horizon Dingo keeps the gap of its last slot tick (handleBehindHorizon); Marrow extends
the last slot length, and this test requires not ready there too.
"""
import argparse
import calendar
import json
import mmap
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

import relay
from relay import n2c, reference

ROOT = Path(__file__).resolve().parents[1]
SKEW = 2  # seconds, InFutureCheck.defaultClockSkew
FAR = 30 * 86400  # past the era horizon of the recorded tip


class Clock:
    """The wall clock of the relay: the host clock plus a shared offset in seconds."""

    def __init__(self, work):
        shared = work / 'clock'
        shared.write_bytes(bytes(8))
        with shared.open('r+b') as file:
            self.offset = memoryview(mmap.mmap(file.fileno(), 8)).cast('q')
        library = work / 'clock.so'
        subprocess.run([os.getenv('CC', 'cc'), '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                        ROOT / 'tests/clock_correction.c', '-o', library, '-ldl'], check=True)
        self.env = dict(os.environ, LD_PRELOAD=str(library), LAB_CLOCK=str(shared))

    def set(self, at):
        """The relay reads `at`, in Unix seconds, now; its clock runs on from there."""
        self.offset[0] = round(at - time.time())

    def now(self):
        return time.time() + self.offset[0]


def slot_times(info, version):
    """The Unix time at which a slot starts, by the stock node's start and era history."""
    with n2c.Client(info['socket'], info['magic'], version=version) as stock:
        year, day, picos = n2c.decode(stock.query([1]))
        history = n2c.decode(stock.query([0, [2, [0]]]))
    origin = calendar.timegm((year, 1, 1, 0, 0, 0)) + (day - 1) * 86400

    def start(slot):
        era, _, params = next(row for row in reversed(history) if row[0][1] <= slot)
        return origin + (picos + era[0]) // 10**12 + (slot - era[1]) * params[1] // 1000
    return start


def local_tip(sock, magic, version):
    """The point of the local state query, or None while the socket does not answer."""
    try:
        with n2c.Client(sock, magic, timeout=10, version=version) as client:
            return relay.point(client)
    except (FileNotFoundError, ConnectionRefusedError):
        return None


def not_served(magic, point):
    """Ask the relay's node-to-node ChainSync for `point`; it must answer
    MsgIntersectNotFound [6, tip], not drop the connection."""
    with reference.Client(relay.RELAY_PORT, magic) as peer:
        peer.send(2, b'\x82\x04\x81' + reference.cbor_point(point))
        reply = peer.sdu(2)
    assert reply.startswith(b'\x82\x06'), ('the relay serves a block ahead of its clock', reply.hex())


def exercise(binary, mode, info, work):
    name, magic, tip = info['profile'], info['magic'], info['tip']
    version = 18 if name.startswith('prime-') else 20
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
    chain = [point for chunk in range(info['chunks']) for point, _ in reference.chunk_blocks(immutable, chunk)]
    assert list(chain[-1]) == wanted, 'the recorded tip ends the source prefix'
    # The longest pause between two blocks late in the prefix. Enough headers come before it
    # for several rounds of the sync.
    at = max(range(len(chain) * 7 // 10, len(chain) * 19 // 20), key=lambda i: chain[i + 1][0] - chain[i][0])
    due, future = chain[at], chain[at + 1]
    when = slot_times(info, version)
    assert when(future[0]) - when(due[0]) >= 60, 'no pause long enough to hold the clock in'

    sock, db, topology = work / 'node.socket', work / 'ledger', work / 'topology.json'
    config = os.environ['REFERENCE_CONFIG']
    if mode == 'serve':
        node = [binary, 'serve', '--cardano-config', config, '--bind-addr', '127.0.0.1', '--data-dir', db,
                '--peer-sharing=false', '--storage-mode', 'core']
    else:
        node = [binary, 'run', '--config', config, '--host-addr', '127.0.0.1', '--database-path', db]
    node += ['--topology', topology, '--socket-path', sock, '--port', str(relay.RELAY_PORT)]
    upstream = json.dumps(relay.topology(name, info['port']))
    alone = json.dumps(relay.topology(name, None))
    clock = Clock(work)

    def readiness(ready):
        """/readyz and /health of serve mode. The gap is the relay's wall slot less its tip
        slot, so it also shows that the relay reads the corrected clock."""
        if mode != 'serve':
            return
        answer = json.loads(relay.check_http(12799, '/readyz', 200 if ready else 503))
        gap = max(0, int(clock.now() - when(tip['slot'])))
        assert answer['ready'] == ready and abs(answer['tipGapSlots'] - gap) <= 2, (answer, gap)
        assert ready or answer['reason'] == 'tip_gap_exceeded', answer
        assert json.loads(relay.check_http(12799, '/health', 200))['live']

    def holds_tip():
        """The recorded tip over local state query, and its stock blocks over node-to-node."""
        assert local_tip(sock, magic, version) == wanted
        if mode == 'serve':
            assert relay.sync_metrics()['validated_slot'] == tip['slot']
        relay.check_blocks(info, relay.RELAY_PORT)

    if mode == 'run':
        # A dial before genesis can put a new network's only peers into backoff.
        with socket.create_server(('127.0.0.1', 0)) as root:
            topology.write_text(json.dumps(relay.topology(name, root.getsockname()[1])))
            clock.set(when(0) - FAR)
            with relay.running(node, work, 'before-genesis', env=clock.env) as process:
                until = time.monotonic() + 15
                while not (db / 'CURRENT').exists():
                    relay.check_running(process)
                    assert time.monotonic() < until, 'the store did not open'
                    time.sleep(0.02)
                root.settimeout(1)
                try:
                    early, _ = root.accept()
                except TimeoutError:
                    pass
                else:
                    early.close()
                    raise AssertionError('a peer was dialed before genesis')
                assert not sock.exists(), 'the local socket opened before genesis'
                clock.set(when(0) + 1)
                root.settimeout(15)
                peer, _ = root.accept()
                with peer:
                    relay.wait_tip(process, sock, magic, version, [], 15)
        print(f'{name} run: first dial and local socket after the clock reaches genesis', flush=True)

    # Catch up from origin while the wall clock is in the pause after `due`.
    topology.write_text(upstream)
    clock.set(when(due[0]) + SKEW)
    with relay.running(node, work, f'{mode}-follow', env=clock.env) as process:
        adopted, until = None, time.monotonic() + 30
        while time.monotonic() < until:
            relay.check_running(process)
            if point := local_tip(sock, magic, version):
                assert tuple(point) in chain and when(point[0]) <= clock.now(), ('ahead of the clock', point)
                if adopted is None:
                    until = time.monotonic() + 3  # a little longer: the rest must stay out
                adopted = point
            time.sleep(0.1)
        assert adopted, 'no block up to the wall clock was adopted'
        # The tip does not lead this clock: only the counter and the warning show the clock error.
        if mode == 'serve':
            until = time.monotonic() + 30
            while not (counted := relay.sync_metrics()).get('future_headers_total'):
                relay.check_running(process)
                assert time.monotonic() < until, ('no peer left for a header ahead of the clock', counted)
                time.sleep(0.1)
            assert counted['tip_ahead_slots'] == 0, counted
            log = (work / f'{mode}-follow.log').read_text(errors='replace')
            assert any('warn' in line and 'Reason.FarFutureHeader' in line for line in log.splitlines()), log[-2000:]
        assert clock.now() < when(future[0]) - SKEW, 'the observation outlived the pause'
        not_served(magic, future)
        print(f'{name} {mode}: clock after slot {due[0]}, adopted to slot {adopted[0]}, '
              f'slot {future[0]} on withheld', flush=True)

        # The correction lets the peer's next session deliver the rest.
        clock.set(when(tip['slot']) + 10)
        started = time.monotonic()
        relay.wait_tip(process, sock, magic, version, wanted, 60)
        print(f'{name} {mode}: corrected clock, recorded tip after {time.monotonic() - started:.1f} s', flush=True)
        readiness(True)
        holds_tip()

        # Steps while the relay follows its upstream: ahead past the readiness limit, then back.
        for ahead in (600, 1200, 86400, FAR):
            clock.set(when(tip['slot']) + ahead)
            readiness(ahead <= 1000)
        time.sleep(2)  # many turns of the node loop far ahead of the tip
        holds_tip()
        clock.set(when(tip['slot']) + 10)
        readiness(True)
        clock.set(when(due[0]))  # before the tip
        time.sleep(2)
        readiness(True)
        holds_tip()
        print(f'{name} {mode}: steps ahead and back keep the recorded tip while following', flush=True)

    # A restart at the recorded tip with no upstream, the clock far ahead.
    topology.write_text(alone)
    clock.set(when(tip['slot']) + FAR)
    with relay.running(node, work, f'{mode}-restart-ahead', env=clock.env) as process:
        relay.wait_tip(process, sock, magic, version, wanted, 60)
        readiness(False)
        holds_tip()
        if mode == 'serve':
            assert relay.sync_metrics()['committed_blocks_total'] == 0, 'the restart reads its own ledger'
        clock.set(when(tip['slot']) + 10)
        readiness(True)
    print(f'{name} {mode}: restart far ahead keeps the recorded tip, corrected without restart', flush=True)

    # A restart with the upstream, the clock behind the tip.
    topology.write_text(upstream)
    clock.set(when(due[0]))
    with relay.running(node, work, f'{mode}-restart-behind', env=clock.env) as process:
        relay.wait_tip(process, sock, magic, version, wanted, 60)
        time.sleep(3)  # the upstream session under the old clock
        readiness(True)
        holds_tip()
    print(f'{name} {mode}: restart behind the tip keeps and serves the recorded tip', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary')
    parser.add_argument('--mode', choices=['serve', 'run'], help='one launch mode only; default both')
    args = parser.parse_args()
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    for mode in [args.mode] if args.mode else ['serve', 'run']:
        with tempfile.TemporaryDirectory(prefix='marrow-clock-') as work:
            exercise(str(Path(args.binary).resolve()), mode, info, Path(work))
