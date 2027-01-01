#!/usr/bin/env python3
"""The limits of node socket clients and of local state queries, `marrow run` against stock.

    tools/reference/reference.py --network vector-mainnet --source DB --chunks 100 -- \\
        python3 tests/local_limits.py BINARY [--only REGEX] [--hold SECONDS] [--keep DIR]

Marrow syncs the stock prefix through a proxy that can hold headers. A client holds the state
at the first block of chunk 20 while the other blocks arrive: more than 256 MiB of commits. The
proxy stops 40 blocks before the tip. There a downstream peer times the blocks that the proxy
releases one at a time, with and without the largest queries in progress. At the tip both node
sockets get the same queries, messages and clients. The holder asks again after --hold seconds.

Each check fails alone. stdout: a JSON report. Exit status 0: all checks pass, 1: a check
fails, 125: the harness fails.
"""
import argparse
import json
import os
import random
import re
import signal
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / part) for part in ('tools/reference', 'tools/state', 'tools/cluster', 'tests')]
import n2c        # noqa: E402  (tools/state/n2c.py)
import peers      # noqa: E402
import reference  # noqa: E402
import relay      # noqa: E402
import utxo       # noqa: E402

PROXY_PORT, RELAY_PORT = 24661, 24662
SIZES = (1, 4096, 4097, 50_000)
HELD_CHUNK = 20          # the holder acquires at the first block of this chunk
HELD_BYTES = 256 << 20   # commits behind the held state: at least the blocks
EXTRA = 40               # blocks that the proxy holds for the delivery check
LATE = 0.1               # seconds more that a block may take during the largest query
TURN = 0.05              # seconds that a trivial query may wait for the loop during them
STATE, SUBMIT, MONITOR = n2c.STATE_QUERY, 6, 9


def log(text):
    print(f'local_limits: {text}', file=sys.stderr, flush=True)


class Local(n2c.Client):
    """A node socket client with every local mini-protocol and messages of any size."""

    def __init__(self, path, magic, version, timeout=300):
        super().__init__(path, magic, timeout=timeout, version=version)
        self.received.update({SUBMIT: bytearray(), MONITOR: bytearray()})

    def send(self, protocol, *messages):
        out = bytearray()
        for message in messages:
            data = message if isinstance(message, bytes) else n2c.encode(message)
            for at in range(0, len(data), 12288):
                part = data[at:at + 12288]
                out += struct.pack('>IHH', 0, protocol, len(part)) + part
        self.socket.sendall(out)


def block_query(era, encoded):
    """MsgQuery of the era query with the already encoded `encoded` (QueryIfCurrent)."""
    return b'\x82\x03\x82\x00\x82\x00\x82' + n2c.head(0, era) + encoded


def as_list(items, tag):
    body = n2c.head(4, len(items)) + b''.join(items)
    return n2c.head(6, 258) + body if tag else body


class Sets:
    """Query sets of any size: items of the chain first, then items that no one holds."""

    def __init__(self, outputs, era):
        conway = era >= n2c.ERAS.index('Conway')
        self.conway = conway
        rng = random.Random(1)
        addresses = sorted({address for _, address in outputs})
        network = addresses[0][0] & 15
        self.addresses = addresses + [bytes([0x60 | network]) + rng.randbytes(28) for _ in range(SIZES[-1])]
        inputs = sorted(ref for ref, _ in outputs)
        self.inputs = inputs + [(rng.randbytes(32), rng.randrange(4)) for _ in range(SIZES[-1])]
        # A base address holds a stake credential: a script hash from type 2 on.
        stake = sorted({((address[0] >> 5) & 1, address[29:57]) for address in addresses
                        if len(address) == 57 and address[0] >> 4 < 4})
        self.credentials = stake + [(rng.randrange(2), rng.randbytes(28)) for _ in range(SIZES[-1])]
        self.real = (len(addresses), len(inputs), len(stake))

    def query(self, kind, size):
        """The encoded era query of `size` items of one kind."""
        if kind == 'addresses':
            body = as_list([n2c.encode(a) for a in self.addresses[:size]], self.conway)
            return b'\x82\x06' + body
        if kind == 'inputs':
            body = as_list([n2c.encode([ref[0], ref[1]]) for ref in self.inputs[:size]], self.conway)
            return b'\x82\x0f' + body
        if kind == 'delegations':
            body = as_list([n2c.encode([k, h]) for k, h in self.credentials[:size]], self.conway)
            return b'\x82\x0a' + body
        # GetStakeDelegDeposits takes a tag 258 list in the ledger's order: scripts first.
        picked = sorted(set(self.credentials[:size]), key=lambda c: (c[0] != 1, c[1]))
        return b'\x82\x16' + as_list([n2c.encode([k, h]) for k, h in picked], True)


def ask(node, message):
    """One query (MsgQuery bytes) and its result."""
    node.send(STATE, message)
    reply = node.receive(STATE)
    if reply[:2] != b'\x82\x04':
        raise utxo.Bad(f'no result: {reply[:32].hex()}')
    return reply[2:]


def compare(expected, actual):
    if expected == actual:
        return None
    at = next((i for i, (a, b) in enumerate(zip(expected, actual)) if a != b), min(len(expected), len(actual)))
    return (f'first difference at byte {at}: stock {len(expected)} B {expected[at:at + 24].hex()}, '
            f'Marrow {len(actual)} B {actual[at:at + 24].hex()}')


class Checks:
    def __init__(self, only):
        self.only, self.found = only, []

    def run(self, name, fn):
        if self.only and not re.search(self.only, name):
            return
        began = time.monotonic()
        try:
            detail = fn()
            entry = {'name': name, 'pass': True, 'detail': detail}
        except (AssertionError, OSError, utxo.Bad, ValueError, IndexError, KeyError) as error:
            entry = {'name': name, 'pass': False, 'detail': f'{type(error).__name__}: {str(error)[:600]}'}
        entry['seconds'] = round(time.monotonic() - began, 1)
        self.found.append(entry)
        log(f"{'PASS' if entry['pass'] else 'FAIL'} {name}: {str(entry['detail'])[:300]}")


class Downstream(threading.Thread):
    """A node-to-node peer that takes each new block: the header, then the body."""

    def __init__(self, magic, point):
        super().__init__(daemon=True)
        self.client = reference.Client(RELAY_PORT, magic)
        self.client.socket.settimeout(900)
        self.client.find_intersect(point)
        self.buffer, self.got, self.failure = bytearray(), {}, None
        self.arrived = threading.Condition()

    def message(self):
        while True:
            try:
                end = peers.decode(self.buffer)[1]
                message = bytes(self.buffer[:end])
                del self.buffer[:end]
                return message
            except peers.Truncated:
                self.buffer += self.client.sdu(2)

    def run(self):
        try:
            while True:
                self.client.send(2, b'\x81\x00')
                message = self.message()
                if message[:2] == b'\x81\x01':
                    message = self.message()
                if message[:2] != b'\x83\x02':
                    continue
                content = peers.decode(message)[0][1]
                info = peers.header_info(content[1][2])
                point = (info['slot'], bytes.fromhex(info['hash']))
                body = list(self.client.fetch(point, point))
                assert len(body) == 1
                with self.arrived:
                    self.got[point[1]] = time.monotonic()
                    self.arrived.notify_all()
        except (OSError, reference.Failure, AssertionError, ValueError, KeyError) as error:
            with self.arrived:
                self.failure = str(error)
                self.arrived.notify_all()

    def wait(self, digest, timeout=30):
        with self.arrived:
            if not self.arrived.wait_for(lambda: digest in self.got or self.failure, timeout):
                raise AssertionError(f'the downstream did not get {digest.hex()[:16]} in {timeout} s')
            if digest not in self.got:
                raise AssertionError(f'the downstream failed: {self.failure}')
            return self.got[digest]


class Lab:
    def __init__(self, args, work):
        self.args, self.work = args, work
        info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
        assert info['host'] == '127.0.0.1' and {n for _, n in socket.if_nameindex()} == {'lo'}
        self.info, self.magic = info, info['magic']
        self.version = 23 if info['profile'].startswith('cardano-') else 18 if info['profile'].startswith('prime-') else 20
        self.stock = info['socket']
        self.sock = work / 'node.socket'
        immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
        self.blocks = []  # (slot, header hash, bytes) of each block of the prefix
        counts = []
        for chunk in range(info['chunks']):
            found = [(slot, digest, len(data)) for (slot, digest), data in reference.chunk_blocks(immutable, chunk)]
            counts.append(len(found))
            self.blocks += found
        assert info['chunks'] > HELD_CHUNK, 'the holder needs a longer prefix'
        self.held_height = sum(counts[:HELD_CHUNK])
        self.gate_at = len(self.blocks) - EXTRA
        self.allowed = {digest for _, digest, _ in self.blocks[:self.gate_at]}
        self.link = peers.MessageLink(PROXY_PORT, info['port'], 0, self.gate, from_target=True)
        self.outputs, self.era = self.stock_outputs()
        self.sets = Sets(self.outputs, self.era)
        log(f'{len(self.blocks)} blocks, {len(self.outputs)} unspent outputs; '
            f'{self.sets.real} real addresses, inputs and stake credentials')

    def gate(self, protocol, message):
        if protocol == peers.REMOTE_CHAIN_SYNC and message[:2] == b'\x83\x02':
            content = peers.decode(message)[0][1]
            if content[0] != 0 and peers.blake2b(content[1][2]) not in self.allowed:
                return peers.HOLD
        return message

    def stock_outputs(self):
        with n2c.Client(self.stock, self.magic, version=self.version) as node:
            era = n2c.decode(node.query([0, [2, [1]]]))
            body = peers.decode(node.current_cbor(n2c.ERAS[era], [7]))[0]
        outputs = [((key[0], key[1]), out[0]) for key, out in body.items()]
        assert outputs, 'the stock node has no unspent outputs'
        return outputs, era

    def marrow(self, timeout=300):
        return Local(self.sock, self.magic, self.version, timeout)

    def reference_node(self, timeout=300):
        return Local(self.stock, self.magic, self.version, timeout)

    def block_number(self):
        with self.marrow(30) as node:
            found = n2c.decode(node.query([2]))
        return found[1] if len(found) == 2 else 0

    def wait_height(self, process, height, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            relay.check_running(process)
            try:
                if self.block_number() >= height:
                    return
            except (OSError, utxo.Bad):
                pass
            time.sleep(0.5)
        raise AssertionError(f'no block {height} in {timeout} s')

    # The held state.

    def held_queries(self, era):
        return [b'\x82\x03' + n2c.encode(q) for q in
                ([2], [3], [0, [2, [0]]], [0, [2, [1]]], [0, [0, [era, [1]]]], [0, [0, [era, [3]]]],
                 [0, [0, [era, [7]]]])]

    def hold(self):
        node = self.marrow(900)
        with n2c.Client(self.sock, self.magic, version=self.version) as probe:
            era = n2c.decode(probe.query([0, [2, [1]]]))
        queries = self.held_queries(era)
        answers = [ask(node, q) for q in queries]
        point = n2c.decode(answers[1])
        height = n2c.decode(answers[0])[1]
        log(f'holder: block {height} slot {point[0]}, era {n2c.ERAS[era]}, UTxO {len(answers[-1])} B')
        return node, queries, answers, time.monotonic(), height

    def stock_hold(self):
        node = self.reference_node(900)
        queries = self.held_queries(self.era)
        return node, queries, [ask(node, q) for q in queries], time.monotonic()

    def check_held(self, held, height, commits):
        node, queries, first, began = held[:4]
        rest = self.args.hold - (time.monotonic() - began)
        if rest > 0:
            log(f'waiting {rest:.0f} s for the held state')
            time.sleep(rest)
        for q, expected in zip(queries, first):
            difference = compare(expected, ask(node, q))
            assert not difference, f'{q.hex()[:40]}: {difference}'
        seconds = time.monotonic() - began
        assert seconds >= self.args.hold
        if commits:
            behind = sum(size for _, _, size in self.blocks[height:self.block_number()])
            assert behind >= HELD_BYTES, f'the harness: only {behind} bytes of blocks behind the held state'
            return f'{seconds:.0f} s and {behind >> 20} MiB of blocks behind block {height}: same {len(queries)} answers'
        return f'{seconds:.0f} s: same {len(queries)} answers'

    # Queries.

    def largest(self):
        return [block_query(self.era, self.sets.query(kind, SIZES[-1]))
                for kind in ('addresses', 'inputs', 'delegations', 'deposits')]

    def same(self, kind, size):
        message = block_query(self.era, self.sets.query(kind, size))
        with self.reference_node() as stock:
            expected = ask(stock, message)
        with self.marrow() as node:
            began = time.monotonic()
            actual = ask(node, message)
            seconds = time.monotonic() - began
        difference = compare(expected, actual)
        assert not difference, difference
        return f'{len(message)} B query, {len(actual)} B answer in {seconds:.2f} s'

    def pipelined(self, script, replies):
        """The replies of both sockets to `script`, all sent before the first reply is read."""
        found = {}
        for name, node in (('stock', self.reference_node()), ('Marrow', self.marrow())):
            with node:
                script(node)
                found[name] = replies(node)
        for i, (expected, actual) in enumerate(zip(found['stock'], found['Marrow'])):
            difference = compare(expected, actual)
            assert not difference, f'reply {i}: {difference}'
        return len(found['stock'])

    def pipelined_queries(self):
        big = block_query(self.era, self.sets.query('addresses', 4097))
        point = b'\x82\x03\x81\x03'

        def script(node):
            node.send(STATE, big, point, [5], [8], point)

        count = self.pipelined(script, lambda node: [node.receive(STATE) for _ in range(4)])
        return f'{count} equal replies to a large query and 4 messages behind it'

    def oversized_query(self):
        """A query past the node's size limit: the stock node answers it, Marrow closes the client
        with a log line and answers the next one."""
        inputs = as_list([n2c.encode([i.to_bytes(32, 'big'), 0]) for i in range(100_000)], False)
        message = block_query(self.era, b'\x82\x0f' + inputs)
        with self.reference_node() as stock:
            ask(stock, message)
        with self.marrow() as node:
            node.send(STATE, message)
            try:
                reply = node.receive(STATE)
            except (OSError, utxo.Bad):
                pass
            else:
                raise AssertionError(f'Marrow answered {len(reply)} B')
        with self.marrow() as node:
            ask(node, block_query(self.era, b'\x81\x01'))
        return f'{len(message)} B query: closed, and the next client got an answer'

    def spent_transaction(self):
        """The latest transaction of the chain whose form the era of the tip decodes: of that era, or
        of an earlier one from Alonzo on, since a short prefix can end in an era without one. Its
        inputs are spent."""
        immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
        for chunk in reversed(range(self.info['chunks'])):
            for _, block in reversed(list(reference.chunk_blocks(immutable, chunk))):
                era = block[1] - 1
                if not 4 <= era <= self.era:  # Alonzo on: [body, witnesses, valid, auxiliary data]
                    continue
                outer = peers.elements(block)
                inner = peers.elements(block, outer[1][0])
                bodies = peers.elements(block, inner[1][0])
                if not bodies:
                    continue
                witnesses = peers.elements(block, inner[2][0])
                if 0 in peers.decode(block, inner[3][0])[0]:  # the auxiliary data of the first
                    continue
                body = block[bodies[0][0]:bodies[0][1]]
                witness = block[witnesses[0][0]:witnesses[0][1]]
                return body, b'\x84' + body + witness + b'\xf5\xf6'
        raise AssertionError('the harness: no transaction from Alonzo on')

    def submissions(self):
        _, tx = self.spent_transaction()
        submit = b'\x82\x00\x82' + n2c.head(0, self.era) + b'\xd8\x18' + n2c.encode(tx)

        def script(node):
            node.send(SUBMIT, *[submit] * 200)

        def replies(node):
            found = [node.receive(SUBMIT) for _ in range(200)]
            assert all(reply[:2] == b'\x82\x02' for reply in found), found[0][:64].hex()
            return found

        count = self.pipelined(script, replies)
        return f'{count} equal rejections of {len(submit)} B transactions sent without waiting'

    def monitor(self):
        body, _ = self.spent_transaction()
        known = peers.blake2b(body)
        has = [7, [self.era, known]]

        def script(node):
            node.send(MONITOR, [1])
            node.send(MONITOR, *([has, [9]] * 200))

        def replies(node):
            acquired = node.receive(MONITOR)
            assert acquired[:2] == b'\x82\x02', acquired.hex()
            return [node.receive(MONITOR) for _ in range(400)]

        return f'{self.pipelined(script, replies)} equal monitor replies sent without waiting'

    def crowd(self, count):
        def run():
            answers = []
            for path in (self.stock, self.sock):
                held = []
                try:
                    for i in range(count):
                        try:
                            held.append(Local(path, self.magic, self.version, 30))
                        except (OSError, utxo.Bad) as error:
                            raise AssertionError(f'{Path(path).name}: client {i + 1} of {count}: {error}') from None
                    answers.append([node.query([3]) for node in held])
                finally:
                    for node in held:
                        node.socket.close()
            assert answers[0] == answers[1], 'other answers than the stock node'
            return f'{count} clients at once on both sockets'
        return run

    # Block delivery.

    def probe(self, times, stop):
        """The answer time of a trivial query, over and over: the node has one loop, so the worst
        one bounds its longest turn."""
        with self.marrow(60) as node:
            while not stop.is_set():
                began = time.monotonic()
                node.query([3])
                times.append(time.monotonic() - began)
                time.sleep(0.005)

    def delivery(self):
        tip = self.blocks[self.gate_at - 1]
        downstream = Downstream(self.magic, (tip[0], tip[1]))
        downstream.start()
        released = self.gate_at

        def release(count):
            nonlocal released
            taken = []
            for _ in range(count):
                digest = self.blocks[released][1]
                began = time.monotonic()
                self.allowed.add(digest)
                self.link.release()
                taken.append(downstream.wait(digest) - began)
                released += 1
                time.sleep(0.3)
            return taken

        idle = release(EXTRA // 4)
        stop, failures, answered = threading.Event(), [], []
        queries = self.largest()

        def load():
            while not stop.is_set():
                for message in queries:
                    if stop.is_set():
                        return
                    try:
                        with self.marrow() as node:
                            answered.append(len(ask(node, message)))
                    except (OSError, utxo.Bad) as error:
                        failures.append(str(error))
                        time.sleep(0.5)

        worker = threading.Thread(target=load, daemon=True)
        worker.start()
        time.sleep(0.5)
        try:
            loaded = release(EXTRA // 2)
        finally:
            stop.set()
            worker.join(timeout=600)
        assert not failures and answered, f'the largest queries failed: {failures[:2]}'
        worst_idle, worst_loaded = max(idle), max(loaded)
        figures = (f'idle max {worst_idle * 1000:.0f} ms, median {sorted(idle)[len(idle) // 2] * 1000:.0f} ms; '
                   f'during queries max {worst_loaded * 1000:.0f} ms, median '
                   f'{sorted(loaded)[len(loaded) // 2] * 1000:.0f} ms over {len(answered)} answers')
        assert worst_loaded <= worst_idle + LATE, figures
        return figures

    def turns(self):
        """The worst wait of a trivial query while the node takes each largest query alone: the
        node has one loop, so it bounds its longest turn. No block arrives."""
        # Query 5 reads every delegation; from local version 21 on it is query 37. Query 18 reads
        # the whole reward index.
        distribution = b'\x81\x05' if self.version < 21 else b'\x81\x18\x25'
        queries = dict(zip(('idle', 'addresses', 'inputs', 'delegations', 'deposits'), [None, *self.largest()]))
        queries['stake distribution'] = block_query(self.era, distribution)
        queries['reward info'] = block_query(self.era, b'\x81\x12')
        found = {}
        for name, message in queries.items():
            times, done = [], threading.Event()
            timer = threading.Thread(target=self.probe, args=(times, done), daemon=True)
            timer.start()
            try:
                if message is None:
                    time.sleep(1)
                else:
                    with self.marrow() as node:
                        for _ in range(5):
                            ask(node, message)
            finally:
                done.set()
                timer.join(timeout=60)
            found[name] = max(times)
        figures = ', '.join(f'{name} {worst * 1000:.0f} ms' for name, worst in found.items())
        assert max(found.values()) <= max(TURN, found['idle']), figures
        return figures

    def release_all(self):
        self.allowed.update(digest for _, digest, _ in self.blocks)
        self.link.release()


def exercise(args, work):
    checks = Checks(args.only)
    lab = Lab(args, work)
    name = lab.info['profile']
    upstream = work / 'topology.json'
    upstream.write_text(json.dumps(relay.topology(name, PROXY_PORT)))
    node = [args.binary, 'run', '--config', os.environ['REFERENCE_CONFIG'], '--host-addr', '127.0.0.1',
            '--database-path', work / 'ledger', '--topology', upstream, '--socket-path', lab.sock,
            '--port', str(RELAY_PORT)]
    started = time.monotonic()
    with relay.running(node, work, 'marrow', signal.SIGTERM) as process:
        lab.wait_height(process, lab.held_height, args.sync)
        stock_held = lab.stock_hold()
        held = lab.hold()
        gate = lab.blocks[lab.gate_at - 1]
        relay.wait_tip(process, lab.sock, lab.magic, lab.version, [gate[0], gate[1]], args.sync)
        log(f'at the gate after {time.monotonic() - started:.0f} s')
        checks.run('delivery: blocks to a downstream during the largest queries', lab.delivery)
        lab.release_all()
        tip = lab.info['tip']
        wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
        relay.wait_tip(process, lab.sock, lab.magic, lab.version, wanted, args.sync)
        checks.run('turns: the longest wait of a trivial query during each large query', lab.turns)
        for size in SIZES:
            for kind in ('addresses', 'inputs', 'delegations', 'deposits'):
                checks.run(f'query: {size} {kind}', lambda: lab.same(kind, size))
        checks.run('messages: queries behind a large query', lab.pipelined_queries)
        checks.run('messages: 200 submissions without waiting', lab.submissions)
        checks.run('messages: a query past the size limit', lab.oversized_query)
        checks.run('messages: 401 monitor requests without waiting', lab.monitor)
        for count in (70, 300, 600):
            checks.run(f'clients: {count} at once', lab.crowd(count))
        checks.run(f'held: the stock node after {args.hold} s', lambda: lab.check_held(stock_held, 0, False))
        checks.run(f'held: Marrow after {args.hold} s and {HELD_BYTES >> 20} MiB of commits',
                   lambda: lab.check_held(held, held[4], True))
        relay.check_running(process)
    log_text = (work / 'marrow.log').read_text(errors='replace')
    return checks.found, log_text


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary')
    parser.add_argument('--only', help='run only the checks whose names match this regex')
    parser.add_argument('--hold', type=int, default=601, help='seconds that the held state stays held')
    parser.add_argument('--sync', type=int, default=1800, help='seconds that one sync step may take')
    parser.add_argument('--keep', type=Path, help='keep the Marrow log in DIR')
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix='marrow-limits-') as directory:
        work = Path(directory)
        try:
            found, text = exercise(args, work)
        finally:
            if args.keep and (work / 'marrow.log').exists():
                args.keep.mkdir(parents=True, exist_ok=True)
                (args.keep / 'marrow.log').write_bytes((work / 'marrow.log').read_bytes())
    lines = [line for line in text.splitlines() if re.search(r'closed|released|held ledger', line)]
    report = {'pass': all(c['pass'] for c in found), 'checks': found, 'log_lines': lines[:40]}
    print(json.dumps(report, indent=1))
    return 0 if report['pass'] else 1


if __name__ == '__main__':
    for number in reference.SIGNALS:
        signal.signal(number, reference.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except reference.Stop as stop:
        sys.exit(128 + stop.signum)
    except (reference.Failure, OSError, RuntimeError) as error:
        log(f'harness: {error}')
        sys.exit(125)
