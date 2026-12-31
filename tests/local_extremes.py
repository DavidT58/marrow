#!/usr/bin/env python3
"""No request of a node socket or node-to-node client stops `marrow run`: every query tag with
extreme arguments, and extreme messages of the other protocols, on Marrow and on stock.

    tools/reference/reference.py --network prime-testnet --profile-release --source DB --chunks 65 -- \
        python3 tests/local_extremes.py BINARY [--only REGEX] [--keep DIR]

Each case goes to a new connection of both nodes. They must give the same replies, or both close
the connection. After each case Marrow still answers a new client; a case that stops it is named,
and Marrow starts again for the rest. stdout: a JSON report. Exit status 0: every case agrees,
1: a case differs or stops Marrow, 125: the harness fails.
"""
import argparse
import hashlib
import json
import os
import re
import signal
import socket
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / part) for part in ('tools/reference', 'tools/state', 'tools/cluster', 'tests')]
import local_limits  # noqa: E402
import n2c           # noqa: E402  (tools/state/n2c.py)
import peers         # noqa: E402
import reference     # noqa: E402
import relay         # noqa: E402
import utxo          # noqa: E402

N2N_PORT = 24663
STATE, CHAIN_SYNC, SUBMIT, MONITOR = n2c.STATE_QUERY, 5, 6, 9
# A reference node answers a list shorter than its form only when more bytes arrive.
REPLY_WAIT = 60
# Cases where Marrow differs from the reference on purpose or in a package of its own, and why.
KNOWN = {
    'GetCBOR 63 deep': 'Marrow reads no item nested more than 64 deep',
    'GetCBOR 64 deep': 'Marrow reads no item nested more than 64 deep',
    'GetCBOR 300 deep': 'Marrow reads no item nested more than 64 deep',
    'sync: 4096 points': "Marrow takes less chain sync input of a node socket client than the reference",
    'sync: 4097 points': "Marrow takes less chain sync input of a node socket client than the reference",
    'sync: 65536 points': "Marrow takes less chain sync input of a node socket client than the reference",
    'sync: hash of 0 bytes': 'Marrow reads only 32-byte hashes in chain sync',
    'submit: era 6': 'Marrow states an era mismatch before it decodes the transaction',
    'submit: era 7': 'Marrow states an era mismatch before it decodes the transaction',
    'query of era 7': 'Marrow reads the eighth era, as Dingo does; releases before node 11 do not',
    'start of era 7': 'Marrow reads the eighth era, as Dingo does; releases before node 11 do not',
}


def log(text):
    print(f'local_extremes: {text}', file=sys.stderr, flush=True)


def uint(n):
    return n2c.head(0, n)


def raw(data):
    return n2c.head(2, len(data)) + data


def array(*items):
    return n2c.head(4, len(items)) + b''.join(items)


def items(found, tag=True):
    return (n2c.head(6, 258) if tag else b'') + n2c.head(4, len(found)) + b''.join(found)


def digest(i, size):
    return hashlib.blake2b(i.to_bytes(8, 'big'), digest_size=size).digest()


def long_byron(path):
    """A Byron address whose derivation path has `path` bytes, with a right CRC32."""
    body = array(raw(bytes(28)), n2c.head(5, 1) + uint(1) + raw(raw(b'\x5a' * path)), uint(0))
    return array(n2c.head(6, 24) + raw(body), uint(zlib.crc32(body)))


H28, H32 = digest(1, 28), digest(1, 32)
# Arguments of any query: one value that no tag or few tags take.
SHAPES = {
    'null': b'\xf6', 'bool': b'\xf5', '0': uint(0), '1': uint(1), '65535': uint(65535),
    '65536': uint(65536), '2^32': uint(1 << 32), '2^64-1': uint((1 << 64) - 1), 'negative': b'\x20',
    'text': b'\x61x', 'bytes0': b'\x40', 'bytes28': raw(H28), 'bytes32': raw(H32),
    'bytes65535': raw(bytes(65535)), 'bytes65536': raw(bytes(65536)), 'bytes1MiB': raw(bytes(1 << 20)),
    'array0': b'\x80', 'set0': items([]), 'map0': b'\xa0', 'array-of-null': array(b'\xf6'),
    'unknown-keys': n2c.head(5, 2) + uint(9) + uint(0) + raw(H28) + uint(1),
    'nested10': b'\x81' * 10 + uint(0), 'nested63': b'\x81' * 63 + uint(0),
    'nested65': b'\x81' * 65 + uint(0), 'nested4096': b'\x81' * 4096 + uint(0),
    'nested100000': b'\x81' * 100_000 + uint(0),
    'tags100': b'\xd8\x18' * 100 + uint(0), 'indefinite0': b'\x9f\xff', 'chunks0': b'\x5f\xff',
    'break': b'\xff',
}
# The items of each argument kind: a generated one for large sets, and odd ones.
MAKE = {
    'pool': lambda i: raw(digest(i, 28)),
    'credential': lambda i: array(uint(i % 2), raw(digest(i, 28))),
    'input': lambda i: array(raw(digest(i, 32)), uint(i % 4)),
    'address': lambda i: raw(b'\x60' + digest(i, 28)),
    'target': lambda i: array(uint(0), uint(i)),
    'drep': lambda i: array(uint(i % 2), raw(digest(i, 28))),
    'action': lambda i: array(raw(digest(i, 32)), uint(i % 3)),
}
ODD = {
    'pool': {'h27': raw(H28[:27]), 'h29': raw(H28 + b'\0'), 'h0': raw(b''), 'h65536': raw(bytes(65536))},
    'credential': {
        'kind2': array(uint(2), raw(H28)), 'kind65536': array(uint(65536), raw(H28)),
        'h27': array(uint(0), raw(H28[:27])), 'one-field': array(uint(0)),
        'three-fields': array(uint(0), raw(H28), uint(0)),
    },
    'input': {
        'index65535': array(raw(H32), uint(65535)), 'index65536': array(raw(H32), uint(65536)),
        'index2^64-1': array(raw(H32), uint((1 << 64) - 1)), 'h31': array(raw(H32[:31]), uint(0)),
        'one-field': array(raw(H32)),
    },
    'address': {
        'empty': raw(b''), 'header': raw(b'\x60'), 'enterprise': raw(b'\x60' + H28),
        'base': raw(b'\x00' + H28 + H28), 'reward': raw(b'\xe0' + H28),
        'junk65535': raw(b'\x60' * 65535), 'junk65536': raw(b'\x60' * 65536),
        'byron-long': raw(long_byron(70_000)), 'byron-fits': raw(long_byron(65_000)),
        'junk1MiB': raw(b'\x80' * (1 << 20)),
    },
    'target': {
        'coin0': array(uint(0), uint(0)), 'coin1': array(uint(0), uint(1)),
        'coin2^64-1': array(uint(0), uint((1 << 64) - 1)),
        'key': array(uint(1), array(uint(0), raw(H28))), 'kind2': array(uint(2), uint(0)),
    },
    'drep': {
        'abstain': array(uint(2)), 'no-confidence': array(uint(3)), 'kind4': array(uint(4)),
        'key-without-hash': array(uint(0)), 'h27': array(uint(0), raw(H28[:27])),
    },
    'action': {
        'index65535': array(raw(H32), uint(65535)), 'index65536': array(raw(H32), uint(65536)),
        'index2^32': array(raw(H32), uint(1 << 32)), 'h31': array(raw(H32[:31]), uint(0)),
    },
}
# The argument of each query tag that takes a set, or a set or nothing ('maybe').
SETS = {2: 'target', 6: 'address', 10: 'credential', 15: 'input', 17: 'pool', 22: 'credential',
        25: 'credential', 26: 'drep', 28: 'credential', 30: 'pool', 31: 'action', 39: 'drep'}
MAYBE = {19: 'pool', 20: 'pool', 21: 'pool', 36: 'pool'}


def sets(kind, wrap):
    """(name, encoded arguments) for a set of items of `kind`, each made by `wrap`."""
    make = MAKE[kind]
    one = make(1)
    yield 'one', wrap(items([one]))
    yield 'one-untagged', wrap(items([one], False))
    yield 'twice', wrap(items([one, one]))
    yield 'descending', wrap(items(sorted([make(1), make(2)], reverse=True)))
    for size in (65535, 65536):
        yield f'{size}', wrap(items([make(i) for i in range(size)]))
    # A tagged indefinite list, and a member nested just inside the mux limit.
    yield 'indefinite', wrap(n2c.head(6, 258) + b'\x9f' + one + b'\xff')
    yield 'deep-member', wrap(items([b'\x81' * 50 + uint(0)]))
    for name, odd in ODD[kind].items():
        yield name, wrap(items([odd]))
        yield f'{name}-untagged', wrap(items([odd], False))


def arguments(tag):
    """(name, the encoded arguments after the tag) of each case of the query `tag`."""
    yield 'alone', []
    for name, shape in SHAPES.items():
        yield name, [shape]
    yield 'two', [uint(0), uint(0)]
    yield 'three', [items([]), items([]), items([])]
    if tag in SETS:
        yield from ((name, [value]) for name, value in sets(SETS[tag], lambda s: s))
    if tag in MAYBE:
        yield 'nothing', [array()]
        yield from ((f'just-{name}', [value]) for name, value in sets(MAYBE[tag], array))
    if tag == 27:
        empty = items([])
        for name, value in sets('credential', lambda s: s):
            yield f'cold-{name}', [value, empty, empty]
            yield f'hot-{name}', [empty, value, empty]
        for status in (0, 2, 3, 1 << 32):
            yield f'status-{status}', [empty, empty, items([uint(status)])]
        yield 'status-twice', [empty, empty, items([uint(1), uint(1)])]
        yield 'nested-cold', [SHAPES['nested100000'], empty, empty]
    if tag == 34:
        for kind in (0, 1, 2, 255):
            yield f'kind-{kind}', [uint(kind)]
    if tag == 35:
        yield 'pool', [raw(H28)]
        yield 'pool-h27', [raw(H28[:27])]


def block_query(era, tag, *args):
    query = array(uint(tag), *args)
    return array(uint(3), array(uint(0), array(uint(0), array(uint(era), query))))


def nested(era, depth, inner):
    for _ in range(depth):
        inner = array(uint(9), inner)
    return array(uint(3), array(uint(0), array(uint(0), array(uint(era), inner))))


def point(slot, size=32):
    return array(uint(slot), raw(digest(slot % 7, size) if size else b''))


def queries(era):
    """(name, LocalStateQuery messages) of each case."""
    for tag in list(range(41)) + [255, 65535, 65536]:
        for name, args in arguments(tag):
            yield f'tag {tag} {name}', [block_query(era, tag, *args)]
    # The immutable tip is below the live set: the UTxO queries read the address index there.
    release, immutable = array(uint(5)), array(uint(10))
    for tag in (6, 7, 15):
        for name, args in arguments(tag):
            if name != 'alone' and name in SHAPES or name in ('two', 'three'):
                continue
            yield f'immutable tag {tag} {name}', [release, immutable, block_query(era, tag, *args)]
    for depth in (1, 2, 8, 9, 63, 64, 300):
        yield f'GetCBOR {depth} deep', [nested(era, depth, array(uint(1)))]
    for name in ('byron-long', 'junk65536', 'base'):
        inner = array(uint(6), items([ODD['address'][name]]))
        yield f'GetCBOR of addresses {name}', [nested(era, 1, inner)]
    for other in (0, 1, 4, 5, 6, 7, 8, 65535, 1 << 32):
        yield f'query of era {other}', [block_query(other, 1)]
        yield f'start of era {other}', [array(uint(3), array(uint(0), array(uint(1), array(uint(0)), uint(other))))]
    for name, query in (
        ('era start without a number', array(uint(0), array(uint(1), array(uint(0))))),
        ('hard fork 2', array(uint(0), array(uint(2), array(uint(2))))),
        ('system start with an argument', array(uint(1), uint(0))),
        ('block number', array(uint(2))), ('point', array(uint(3))), ('ledger config', array(uint(4))),
        ('query 5', array(uint(5))), ('query 2^64-1', array(uint((1 << 64) - 1))), ('empty query', array()),
        ('query 1 MiB', raw(bytes(1 << 20))),
    ):
        yield name, [array(uint(3), query)]
    for name, message in (
        ('release and acquire volatile', [array(uint(5)), array(uint(8))]),
        ('release and acquire immutable', [array(uint(5)), array(uint(10))]),
        ('release and acquire the origin', [array(uint(5)), array(uint(0), array())]),
        ('reacquire the origin', [array(uint(6), array())]),
        ('reacquire slot 2^64-1', [array(uint(6), point((1 << 64) - 1))]),
        ('reacquire slot 0', [array(uint(6), point(0))]),
        ('reacquire hash of 31 bytes', [array(uint(6), point(5, 31))]),
        ('reacquire hash of 0 bytes', [array(uint(6), point(5, 0))]),
        ('reacquire a point of 3 fields', [array(uint(6), array(uint(1), raw(H32), uint(0)))]),
        ('done with an argument', [array(uint(7), uint(0))]),
        ('message 12', [array(uint(12))]), ('message 2^32', [array(uint(1 << 32))]),
    ):
        yield name, message


def local_cases(era):
    """(name, protocol, messages) for the other node-to-client protocols."""
    def intersect(points):
        return [array(uint(4), array(*points))]
    yield 'sync: no point', CHAIN_SYNC, intersect([])
    yield 'sync: origin', CHAIN_SYNC, intersect([array()])
    yield 'sync: slot 2^64-1', CHAIN_SYNC, intersect([point((1 << 64) - 1)])
    yield 'sync: hash of 0 bytes', CHAIN_SYNC, intersect([point(1, 0)])
    for count in (4096, 4097, 65536):
        yield f'sync: {count} points', CHAIN_SYNC, intersect([point(i) for i in range(count)])
    for other in (0, 6, 7, 65535):
        tx = array(uint(other), n2c.head(6, 24) + raw(b'\x84\xa0\xa0\xf5\xf6'))
        yield f'submit: era {other}', SUBMIT, [array(uint(0), tx)]
    for name, body in (('empty', b''), ('null', b'\xf6'), ('junk 65536', bytes(65536)),
                       ('nested', b'\x81' * 4096 + uint(0)), ('1 MiB', raw(bytes(1 << 20)))):
        tx = array(uint(era), n2c.head(6, 24) + raw(body))
        yield f'submit: {name}', SUBMIT, [array(uint(0), tx)]
    acquire = array(uint(1))
    for name, size in (('32', 32), ('0', 0), ('65536', 65536)):
        yield f'monitor: has a tx id of {name} bytes', MONITOR, [acquire, array(uint(7), array(uint(era), raw(bytes(size))))]
    yield 'monitor: has a tx of era 65535', MONITOR, [acquire, array(uint(7), array(uint(65535), raw(H32)))]
    yield 'monitor: sizes', MONITOR, [acquire, array(uint(9))]
    yield 'monitor: unknown message', MONITOR, [acquire, array(uint(1 << 32))]


def peer_cases(tip):
    """(name, protocol, message) for node-to-node chain sync and block fetch."""
    here = array(uint(tip['slot']), raw(bytes.fromhex(tip['hash'])))
    yield 'peer sync: 65536 points', 2, array(uint(4), array(*[point(i) for i in range(65536)]))
    yield 'peer sync: slot 2^64-1', 2, array(uint(4), array(point((1 << 64) - 1)))
    yield 'peer fetch: unknown range', 3, array(uint(0), point(1), point(2))
    yield 'peer fetch: from the tip to the origin', 3, array(uint(0), here, array())
    yield 'peer fetch: slot 2^64-1', 3, array(uint(0), point((1 << 64) - 1), here)
    yield 'peer fetch: unknown message', 3, array(uint(9))


def all_cases(era, tip):
    """(name, kind, request) of every case: see Node.replies."""
    cases = [(name, 'local', (STATE, messages, None)) for name, messages in queries(era)]
    cases += [(name, 'local', (protocol, messages, None)) for name, protocol, messages in local_cases(era)]
    cases += [(name, 'peer', (protocol, message)) for name, protocol, message in peer_cases(tip)]
    cases.append(('tag 1 at version 16', 'local', (STATE, [block_query(era, 1)], 16)))
    return cases


class Node:
    def __init__(self, path, magic, version, port):
        self.path, self.magic, self.version, self.port = path, magic, version, port

    def replies(self, kind, request):
        """The replies to one case: of the local or the node-to-node socket."""
        return self.local(*request) if kind == 'local' else self.peer(*request)

    def local(self, protocol, messages, version=None):
        replies = []
        try:
            with local_limits.Local(self.path, self.magic, version or self.version, REPLY_WAIT) as client:
                client.received.setdefault(CHAIN_SYNC, bytearray())
                for message in messages:
                    client.send(protocol, message)
                    # MsgRelease and MsgDone have no reply.
                    if protocol == STATE and message in (b'\x81\x05', b'\x81\x07'):
                        continue
                    replies.append(client.receive(protocol))
        except TimeoutError:
            replies.append('no reply')
        except (OSError, utxo.Bad):
            replies.append('closed')
        return replies

    def peer(self, protocol, message):
        try:
            with reference.Client(self.port, self.magic) as client:
                client.socket.settimeout(REPLY_WAIT)
                for at in range(0, len(message), 12288):
                    client.send(protocol, message[at:at + 12288])
                buffer = bytearray()
                while True:
                    buffer += client.sdu(protocol)
                    try:
                        end = peers.decode(buffer)[1]
                        return [bytes(buffer[:end])]
                    except peers.Truncated:
                        pass
        except TimeoutError:
            return ['no reply']
        except (OSError, reference.Failure):
            return ['closed']

    def alive(self):
        try:
            with n2c.Client(self.path, self.magic, timeout=REPLY_WAIT, version=self.version) as client:
                client.query([3])
            return True
        except (OSError, utxo.Bad):
            return False


def shown(replies):
    return ', '.join(r if isinstance(r, str) else f'{len(r)} B {r[:24].hex()}' for r in replies) or 'nothing'


class Tally:
    """The verdicts of the cases."""

    def __init__(self):
        self.agreed, self.differ, self.known, self.stopped = 0, [], [], []

    def judge(self, case, expected, actual):
        # The reference waits for the rest of a short list; Marrow refuses it.
        if expected == actual or expected[-1:] == ['no reply'] and actual[-1:] == ['closed']:
            self.agreed += 1
            return
        found = {'case': case, 'stock': shown(expected), 'marrow': shown(actual)}
        if case in KNOWN:
            self.known.append(found | {'why': KNOWN[case]})
        else:
            self.differ.append(found)
            log(f'DIFFERS {case}: stock {found["stock"]}; Marrow {found["marrow"]}')

    def report(self):
        return {'pass': not self.differ and not self.stopped,
                'cases': self.agreed + len(self.known) + len(self.differ), 'agreed': self.agreed,
                'stopped': self.stopped, 'differ': self.differ, 'known': self.known}


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    assert info['host'] == '127.0.0.1' and {n for _, n in socket.if_nameindex()} == {'lo'}
    magic, name = info['magic'], info['profile']
    version = 23 if name.startswith('cardano-') else 18 if name.startswith('prime-') else 20
    stock = Node(info['socket'], magic, version, info['port'])
    marrow = Node(work / 'node.socket', magic, version, N2N_PORT)
    with n2c.Client(stock.path, magic, version=version) as client:
        era = n2c.decode(client.query([0, [2, [1]]]))
    upstream = work / 'topology.json'
    upstream.write_text(json.dumps(relay.topology(name, info['port'])))
    command = [args.binary, 'run', '--config', os.environ['REFERENCE_CONFIG'], '--host-addr', '127.0.0.1',
               '--database-path', work / 'ledger', '--topology', upstream, '--socket-path', marrow.path,
               '--port', str(N2N_PORT)]
    tip = info['tip']
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    cases = all_cases(era, tip)
    if args.only:
        cases = [case for case in cases if re.search(args.only, case[0])]
    log(f'{len(cases)} cases, era {n2c.ERAS[era]}, version {version}')
    tally, starts = Tally(), 0
    while cases:
        starts += 1
        with relay.running(command, work, f'marrow{starts}', signal.SIGTERM) as process:
            relay.wait_tip(process, marrow.path, magic, version, wanted, args.sync)
            points = [n.local(STATE, [array(uint(5)), array(uint(10)), array(uint(3), array(uint(3)))])
                      for n in (stock, marrow)]
            if points[0] != points[1]:
                # The lab's stock node holds its whole prefix as immutable.
                cases = [case for case in cases if case[0] != 'immutable tag 7 alone']
            while cases:
                case, kind, request = cases.pop(0)
                tally.judge(case, stock.replies(kind, request), marrow.replies(kind, request))
                if not marrow.alive():
                    try:
                        process.wait(30)
                    except Exception:
                        pass
                    tally.stopped.append({'case': case, 'status': process.poll()})
                    log(f'STOPS Marrow: {case}, status {process.poll()}')
                    break
    lines = []
    for number in range(1, starts + 1):
        text = (work / f'marrow{number}.log').read_text(errors='replace')
        lines += [line for line in text.splitlines() if re.search(r'error|fail|closed a', line, re.I)]
    return tally.report() | {'log_lines': lines[:40]}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary')
    parser.add_argument('--only', help='run only the cases whose names match this regex')
    parser.add_argument('--sync', type=int, default=1800, help='seconds that one sync step may take')
    parser.add_argument('--keep', type=Path, help='keep the Marrow logs in DIR')
    args = parser.parse_args(argv)
    began = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='marrow-extremes-') as directory:
        work = Path(directory)
        try:
            report = exercise(args, work)
        finally:
            if args.keep:
                args.keep.mkdir(parents=True, exist_ok=True)
                for path in work.glob('marrow*.log'):
                    (args.keep / path.name).write_bytes(path.read_bytes())
    report['seconds'] = round(time.monotonic() - began)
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
