#!/usr/bin/env python3
"""Stops of a running relay without a signal: --shutdown-ipc, --shutdown-on-block-synced and
--shutdown-on-slot-synced.

    tools/reference/reference.py --network vector-testnet --source DIR --profile-release \\
        --chunks 3 -- python3 tests/shutdown.py BINARY [--case CASE]...

Without BINARY (or with --stock), the same cases run against the stock cardano-node of the
reference. This checks the lab and the behaviour that it expects; --chunks 1 is enough for
that. Marrow must behave as Cardano.Node.Handlers.Shutdown of node 11.2.4:

- --shutdown-ipc FD: end of file on FD stops the node cleanly, exit status 0. A byte does too,
  with a line that names the unexpected input on the shutdown channel. A read error ends the
  node with a failure status. An open and silent FD stops nothing. All of this also while the
  node syncs or replays.
- --shutdown-on-block-synced N, --shutdown-on-slot-synced S: exit status 0 once the selected,
  validated tip is a block with number >= N or slot >= S, also when the stored tip passed it
  before the start. The tip of the peer, the number of stored blocks and the origin do not
  count. The closed database holds that block or a later one, at most OVERSHOOT blocks later.

The only upstream is the stock reference node, behind a proxy that can hold its blocks above a
block number while its headers, and so its tip, still arrive. It all runs in the private
network namespace of the reference, on fresh databases.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster')]
import n2c
import peers
import reference
import relay  # tests/relay.py: the topologies and the node port

PROXY_PORT = 24654
STOP_BOUND = 5.0  # seconds from the request to the end of Marrow, as for a signal in relay_restart.py
STOCK_BOUND = 30.0
CROSSED_BOUND = 60.0  # seconds for a start on a database past its target, with no peer
QUIET = 3.0  # seconds in which a node with no reason to stop must stay up
OVERSHOOT = 1024  # blocks: the processing group that reaches a target may go past it


def block_number(block):
    """The block number in the header of a serialised block [era, [header, ...]]."""
    era, at = peers.decode(block, peers.head(block, 0)[2])
    header = peers.decode(block, peers.head(block, at)[2])[0]
    if era < 2:  # Byron: the consensus data holds [difficulty], after [epoch] or [slot, key]
        return header[3][1 + era][0]
    return header[0][0]


class Blocks:
    """The gate of the proxy: blocks pass up to the number `limit` (None: all). The rest of the
    BlockFetch stream waits. ChainSync always passes, so a held node still knows the peer tip."""

    limit = None

    def __call__(self, protocol, message):
        limit = self.limit
        if limit is None or protocol != peers.BLOCK_FETCH or not message.startswith(peers.MSG_BLOCK):
            return message
        _, length, at = peers.head(message, len(peers.MSG_BLOCK))
        return peers.HOLD if block_number(message[at:at + length]) > limit else message


class Lab:
    def __init__(self, binary, work, timeout):
        info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
        if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
            raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
        self.name = info['profile']
        if not self.name.startswith(('vector-', 'prime-')):
            raise RuntimeError('use a Vector or Prime prefix')  # no historical clock here
        self.magic, self.work, self.timeout = info['magic'], work.resolve(), timeout
        self.version = 18 if self.name.startswith('prime-') else 20
        self.stock = binary is None
        self.binary = Path(os.environ['REFERENCE_CLI']).with_name('cardano-node') if self.stock \
            else Path(binary).resolve()
        self.bound = STOCK_BOUND if self.stock else STOP_BOUND
        self.config = Path(os.environ['REFERENCE_CONFIG'])
        immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
        self.chain = [(slot, block_number(block), digest)  # each stock block, oldest first
                      for chunk in range(info['chunks'])
                      for (slot, digest), block in reference.chunk_blocks(immutable, chunk)]
        self.index = {digest: i for i, (_, _, digest) in enumerate(self.chain)}
        slot, number, digest = self.chain[-1]
        assert [slot, digest.hex()] == [info['tip']['slot'], info['tip']['hash']]
        # Resumed syncs need room past the overshoot, and the thresholds need slots past blocks.
        assert len(self.chain) > 5 * OVERSHOOT and number + 2 < slot, 'the prefix is too short for these cases'
        self.gate = Blocks()
        self.link = peers.MessageLink(PROXY_PORT, info['port'], 0, self.gate, True)
        self.nodes = []
        self.complete = False  # the database 'synced' holds the whole prefix

    def release(self, limit=None):
        self.gate.limit = limit
        self.link.release()

    def at_block(self, number):
        return next(i for i, (_, n, _) in enumerate(self.chain) if n >= number)

    def at_slot(self, slot):
        return next(i for i, (s, _, _) in enumerate(self.chain) if s >= slot)

    def describe(self, i):
        return 'the origin' if i < 0 else f'block {self.chain[i][1]} at slot {self.chain[i][0]}'

    def monitored(self):
        """The configuration with the Prometheus endpoint of relay.sync_metrics, for both
        tracing systems of the lab configuration, which has none."""
        folder = self.work / 'monitored'
        shutil.copytree(self.config.parent, folder, dirs_exist_ok=True)
        path = folder / self.config.name
        text = path.read_text().replace('"Stdout HumanFormatUncoloured"',
                                        '"Stdout HumanFormatUncoloured", "PrometheusSimple 127.0.0.1 12798"')
        path.write_text(text + 'hasPrometheus: ["127.0.0.1", 12798]\n')
        return path

    def stored(self, db):
        """The tip that a closed database holds: open it again without a peer."""
        node = Node(self, db, ipc=True)
        with node.ready() as client:
            tip = node.tip(client)
        node.stop()
        return tip

    def reached(self, db, first, what):
        """The closed database holds chain[first], or a block at most OVERSHOOT later."""
        tip = self.stored(db)
        assert tip >= first and self.chain[tip][1] <= self.chain[first][1] + OVERSHOOT, \
            f'{what}: the database holds {self.describe(tip)}, the target is {self.describe(first)}'
        print(f'{self.name}: {what}: stopped with {self.describe(tip)} stored', flush=True)
        return tip

    def synced(self):
        """The database 'synced', closed at the last tip of the prefix."""
        if not self.complete:
            node = Node(self, 'synced', upstream=True, ipc=True)
            node.reach(len(self.chain) - 1)
            node.stop()
            self.complete = True
        return 'synced'


class Node:
    """One run of the node under test on the database `db`."""

    def __init__(self, lab, db, *options, upstream=False, ipc=False, config=None):
        """`ipc`: False for no --shutdown-ipc, True for a pipe that this object holds, or the
        descriptor to pass."""
        self.lab = lab
        self.socket = lab.work / f'{db}.socket'
        self.writer = None
        topology = lab.work / f'{db}.topology.json'
        topology.write_text(json.dumps(relay.topology(lab.name, PROXY_PORT if upstream else None)))
        command = [lab.binary, 'run', '--config', config or lab.config, '--topology', topology,
                   '--database-path', lab.work / db, '--socket-path', self.socket,
                   '--host-addr', '127.0.0.1', '--port', str(relay.RELAY_PORT), *map(str, options)]
        passed = ()
        if ipc is True:
            reader, self.writer = os.pipe()
            passed = (reader,)
        elif ipc is not False:
            passed = (ipc,)
        if passed:
            command += ['--shutdown-ipc', str(passed[0])]
        self.log = lab.work / f'{len(lab.nodes):02}-{db}.log'
        with self.log.open('wb') as out:
            self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=out,
                                            pass_fds=passed)
        if ipc is True:
            os.close(reader)  # the node has the only read end
        lab.nodes.append(self)

    def check(self):
        assert self.process.poll() is None, \
            f'{self.log.name}: stopped with status {self.process.returncode}, but must keep running'

    def replaying(self, total):
        """Wait until Marrow reports that it is in the first half of its replay; return the
        replayed height."""
        deadline = time.monotonic() + self.lab.timeout
        while True:
            self.check()
            try:
                page = relay.check_http(12798, '/metrics', 200).decode()
            except OSError:
                page = ''
            # The legacy answer has no labels, which relay.sync_metrics needs.
            metrics = dict(re.findall(r'^marrow_(recovery_height|recovery_target|validated_slot) (\S+)$', page, re.M))
            height = int(metrics.get('recovery_height', 0))
            if 0 < height < total / 2:
                assert int(metrics['recovery_target']) == total, metrics
                return height
            assert height == 0 and 'validated_slot' not in metrics, \
                f'{self.log.name}: the replay passed before the stop, {metrics}'
            assert time.monotonic() < deadline, f'{self.log.name}: no replay progress'
            time.sleep(0.002)

    def ready(self):
        """A node-to-client connection, once the node serves one."""
        deadline = time.monotonic() + self.lab.timeout
        while True:
            self.check()
            try:
                return n2c.Client(self.socket, self.lab.magic, timeout=10, version=self.lab.version)
            except (OSError, n2c.Bad):
                assert time.monotonic() < deadline, f'{self.log.name}: no answer on {self.socket.name}'
                time.sleep(0.01)

    def serving(self):
        """Wait until the node answers on its socket."""
        with self.ready():
            pass

    def tip(self, client):
        """The index in the stock chain of the selected tip; -1 at the origin."""
        client.send(n2c.STATE_QUERY, [9])  # MsgReAcquire of the volatile tip
        assert n2c.decode(client.receive(n2c.STATE_QUERY)) == [1]
        point = relay.point(client)
        if not point:
            return -1
        i = self.lab.index[point[1]]  # KeyError: not a block of the stock chain
        assert self.lab.chain[i][0] == point[0]
        return i

    def reach(self, index):
        """Wait until the selected tip is at `index` of the stock chain or past it."""
        deadline = time.monotonic() + self.lab.timeout
        with self.ready() as client:
            while (seen := self.tip(client)) < index:
                self.check()
                assert time.monotonic() < deadline, \
                    f'{self.log.name}: at {self.lab.describe(seen)}, not {self.lab.describe(index)}'
                time.sleep(0.002)
        return seen

    def stays(self, seconds=QUIET):
        try:
            self.process.wait(seconds)
        except subprocess.TimeoutExpired:
            return
        self.check()

    def close(self):
        """End of file on the parent channel."""
        if self.writer is not None:
            os.close(self.writer)
            self.writer = None

    def exit(self, bound=None, failed=False):
        """The node ends on its own, cleanly or with a failure; return the seconds it took."""
        bound = bound or self.lab.bound
        started = time.monotonic()
        try:
            status = self.process.wait(bound)
        except subprocess.TimeoutExpired:
            raise AssertionError(f'{self.log.name}: still running after {bound:.1f} s') from None
        seconds = time.monotonic() - started
        assert (status > 0) if failed else (status == 0), f'{self.log.name}: exit status {status}'
        if not self.lab.stock and not failed:
            assert not self.socket.exists(), f'{self.log.name}: the socket stayed after the stop'
        self.close()
        return seconds

    def stop(self, bound=None):
        self.close()
        return self.exit(bound)

    def stopped_at(self):
        """The number of stored blocks that Marrow reports at the end of its service."""
        found = re.search(r'stopping at validated height (\d+)', self.log.read_text(errors='replace'))
        assert found, f'{self.log.name}: no clean end of service'
        return int(found.group(1))


def parent_channel(lab):
    """End of file, a byte, a read error and an early end of file on --shutdown-ipc, on a node
    that waits at the peer tip. A target past that last tip never fires."""
    total, (slot, number, _) = len(lab.chain), lab.chain[-1]
    # With the epoch boundary block 0, the store holds number + 1 blocks: a comparison of the
    # target with that count fires here.
    node = Node(lab, 'synced', '--shutdown-on-block-synced', number + 1, upstream=True, ipc=True)
    node.reach(total - 1)
    node.stays()
    seconds = node.stop()
    if not lab.stock:
        assert node.stopped_at() == total
    lab.complete = True
    print(f'{lab.name}: idle at the tip, block target {number + 1}: stayed up, then parent EOF '
          f'ended it in {seconds:.2f} s', flush=True)

    node = Node(lab, 'synced', '--shutdown-on-slot-synced', slot + 1, ipc=True)
    with node.ready() as client:
        assert node.tip(client) == total - 1
    node.stays()
    os.write(node.writer, b'x')
    seconds = node.exit()
    # Stock warns: "... unexpected input in --shutdown-ipc FD: 'x'".
    warning = re.search(r'(?im)^(?=.*shutdown)(?=.*unexpected).*$', node.log.read_text(errors='replace'))
    assert warning, f'no warning about the byte in {node.log.name}'
    print(f'{lab.name}: slot target {slot + 1}: stayed up, then a byte ended it in {seconds:.2f} s '
          f'with: {warning.group(0).strip()}', flush=True)

    parent, child = socket.socketpair()
    with parent, child:
        child.send(b'x')  # unread by the parent, so that its close resets the channel
        node = Node(lab, 'synced', ipc=child.fileno())
        child.close()
        node.serving()
        node.stays(1)
        parent.close()
        seconds = node.exit(failed=True)
    print(f'{lab.name}: a reset parent channel: exit status {node.process.returncode} '
          f'in {seconds:.2f} s', flush=True)

    reader, writer = os.pipe()
    os.close(writer)
    node = Node(lab, 'synced', ipc=reader)
    os.close(reader)
    seconds = node.exit(lab.timeout)
    print(f'{lab.name}: the parent gone before the start: ended in {seconds:.2f} s', flush=True)
    assert lab.stored('synced') == total - 1


def catch_up(lab):
    """Parent EOF while the node syncs: it stops, and keeps what it committed."""
    total = len(lab.chain)
    node = Node(lab, 'catchup', upstream=True, ipc=True)
    seen = node.reach(total // 4)
    seconds = node.stop()
    stopped = None if lab.stock else node.stopped_at()
    held = lab.stored('catchup')
    assert seen <= held < total - 1, f'stopped at {lab.describe(held)} after {lab.describe(seen)} was served'
    assert stopped is None or held == stopped - 1, f'stopped at {stopped} blocks, holds {held + 1}'
    print(f'{lab.name}: parent EOF while syncing at {lab.describe(seen)}: ended in {seconds:.2f} s, '
          f'holds {lab.describe(held)}', flush=True)


def replay_stop(lab):
    """Parent EOF while a start replays the whole store for --validate-db."""
    db, total = lab.synced(), len(lab.chain)
    config = None if lab.stock else lab.monitored()
    started = time.monotonic()
    node = Node(lab, db, '--validate-db', ipc=True, config=config)
    node.serving()
    full = time.monotonic() - started
    node.stop()
    node = Node(lab, db, '--validate-db', ipc=True, config=config)
    # A stop that waits for the end of the replay takes most of the rest of the start.
    if lab.stock:  # it reports no replay progress
        time.sleep(full / 5)
        node.check()
        when, bound = f'{full / 5:.2f} s into a {full:.2f} s start', max(1.0, 0.5 * full)
    else:
        when, bound = f'at {node.replaying(total)} of {total} replayed blocks', max(0.3, 0.4 * full)
    seconds = node.stop(bound)
    assert lab.stock or 'relay listening' not in node.log.read_text(errors='replace'), 'listened after the stop'
    assert lab.stored(db) == total - 1
    print(f'{lab.name}: parent EOF {when} with --validate-db: ended in {seconds:.2f} s', flush=True)


def origin_target(lab):
    """Target 0 on an empty database while the blocks are held: only a block counts. A node
    whose empty database is at the origin waits for the first one. The stock node of a chain
    from Byron writes the epoch boundary block 0 of the genesis into an empty database, so it
    ends at once. A run without a target shows which of the two the node does."""
    lab.release(-1)
    node = Node(lab, 'empty', upstream=True, ipc=True)
    with node.ready() as client:
        empty = node.tip(client)
    node.stop()
    for kind in ('block', 'slot'):
        lab.release(-1)
        db = f'origin-{kind}'
        node = Node(lab, db, f'--shutdown-on-{kind}-synced', 0, upstream=True)
        if empty < 0:
            with node.ready() as client:
                node.stays()
                assert node.tip(client) == -1
            lab.release()
        node.exit(lab.timeout)
        lab.reached(db, 0, f'{kind} target 0, empty database at {lab.describe(empty)}')


def block_target(lab):
    """A block target below the peer tip. The selected tip is held below it, at a block whose
    slot number already passed it."""
    target = lab.chain[len(lab.chain) * 97 // 100][1]
    first, by_slot = lab.at_block(target), lab.at_slot(target)
    assert first - by_slot > 1, 'no block below the target has a slot past it'
    lab.release(lab.chain[(by_slot + first) // 2][1])
    node = Node(lab, 'block', '--shutdown-on-block-synced', target, upstream=True)
    node.reach(by_slot)
    node.stays()
    with node.ready() as client:
        seen = node.tip(client)
    assert lab.chain[seen][1] < target, f'the lab held {lab.describe(seen)}'
    lab.release()
    node.exit(lab.timeout)
    lab.reached('block', first, f'block target {target}, not met by {lab.describe(seen)}')


def slot_target(lab):
    """A slot target that no block count or block number reaches, between two blocks if the
    prefix has such a gap there, with the selected tip held before it. Then the finite last tip
    as a slot target."""
    last_slot, last_number, _ = lab.chain[-1]
    middle = (last_number + 1 + last_slot) // 2
    slots = {slot for slot, _, _ in lab.chain}
    target = next((slot for slot in range(middle, last_slot) if slot not in slots), middle)
    assert last_number + 1 < target < last_slot
    first = lab.at_slot(target)
    hold = first - 64
    lab.release(lab.chain[hold][1])
    node = Node(lab, 'slot', '--shutdown-on-slot-synced', target, upstream=True, ipc=True)
    node.reach(hold - 512)  # a node may wait for the rest of a held batch
    node.stays()
    with node.ready() as client:
        seen = node.tip(client)
    assert lab.chain[seen][0] < target, f'the lab held {lab.describe(seen)}'
    lab.release()
    node.exit(lab.timeout)  # the parent channel stays open
    lab.reached('slot', first, f'slot target {target}, not met by {lab.describe(seen)}')
    node = Node(lab, 'slot', '--shutdown-on-slot-synced', last_slot, upstream=True)
    node.exit(lab.timeout)
    lab.reached('slot', len(lab.chain) - 1, f'slot target {last_slot} at the last tip')


def resumed_target(lab):
    """Targets above and below the tip that a database already holds."""
    total, db = len(lab.chain), 'resume'
    target = lab.chain[total // 5][1]
    Node(lab, db, '--shutdown-on-block-synced', target, upstream=True).exit(lab.timeout)
    held = lab.reached(db, lab.at_block(target), f'block target {target} from an empty database')
    target = lab.chain[2 * total // 5][1]
    assert lab.chain[held][1] < target
    lab.release(lab.chain[held][1])  # no new block passes
    node = Node(lab, db, '--shutdown-on-block-synced', target, upstream=True)
    node.serving()
    node.stays()
    lab.release()
    node.exit(lab.timeout)
    held = lab.reached(db, lab.at_block(target), f'block target {target} above the stored tip')
    Node(lab, db, '--shutdown-on-block-synced', target).exit(CROSSED_BOUND)
    assert lab.stored(db) == held
    print(f'{lab.name}: block target {target} passed before the start: ended without a peer', flush=True)
    number = lab.chain[-1][1]
    Node(lab, db, '--shutdown-on-block-synced', number, upstream=True).exit(lab.timeout)
    lab.reached(db, total - 1, f'block target {number} at the last tip')


def crossed_target(lab):
    """Every kind of target that a synced database passed ends a start, with no peer."""
    db, total = lab.synced(), len(lab.chain)
    slot, number, _ = lab.chain[-1]
    middle = lab.chain[total // 2]
    for options in (('--shutdown-on-block-synced', middle[1]), ('--shutdown-on-slot-synced', middle[0]),
                    ('--shutdown-on-block-synced', number), ('--shutdown-on-slot-synced', slot),
                    ('--shutdown-on-block-synced', 0, '--validate-db')):
        seconds = Node(lab, db, *options).exit(CROSSED_BOUND)
        print(f'{lab.name}: synced database, {" ".join(map(str, options))}: ended in {seconds:.2f} s',
              flush=True)
    assert lab.stored(db) == total - 1


CASES = {'ipc': parent_channel, 'catchup': catch_up, 'replay': replay_stop, 'origin': origin_target,
         'block': block_target, 'slot': slot_target, 'resume': resumed_target, 'crossed': crossed_target}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', nargs='?', help='the Marrow executable; without it, the stock node')
    parser.add_argument('--stock', action='store_true', help='test the stock cardano-node of the reference')
    parser.add_argument('--case', action='append', choices=CASES)
    parser.add_argument('--timeout', type=float, default=180, help='seconds for a start or a sync')
    args = parser.parse_args()
    if args.stock and args.binary:
        parser.error('--stock takes no BINARY')
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='marrow-shutdown-') as directory:
        lab = Lab(args.binary, Path(directory), args.timeout)
        try:
            for name in args.case or CASES:
                lab.release()
                CASES[name](lab)
        except BaseException:
            for node in lab.nodes[-3:]:
                print(f'--- {node.log.name}: {node.process.args}\n{node.log.read_text(errors="replace")[-3000:]}',
                      file=sys.stderr)
            raise
        finally:
            for node in lab.nodes:
                if node.process.poll() is None:
                    node.process.kill()
                    node.process.wait()
                node.close()
    print(f'{lab.name}: {"stock node" if lab.stock else "Marrow"} shutdown checks passed '
          f'in {time.monotonic() - started:.0f} s')


if __name__ == '__main__':
    main()
