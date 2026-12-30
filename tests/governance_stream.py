#!/usr/bin/env python3
"""Large Conway governance replies on the node socket, compared with the stock node.

    python3 tools/reference/reference.py --network cardano-preprod --chunks 3673 -- \\
        python3 tests/governance_stream.py BINARY --database PATH

PATH is a Marrow database with the blocks up to the reference tip. Marrow runs from it with no
peer and may write its checkpoints there. The stock node is the control: each query once, all
read-only. No submission, no peer change, no synthetic data.

At the reference tip, which must be in Conway, at node-to-client 23:
  GetGovState, GetProposals with an empty filter and with two of its ids, and GetRatifyState,
  plain and in GetCBOR: the bytes of the stock node, compared as they arrive. The report has
  their sizes, SHA-256, live and snapshot vote counts, and the times to the first content and
  the last byte. The two vote sets can differ. Use --large-snapshot after the epoch boundary
  to require a large GetProposals reply too.
  For GetGovState and GetProposals: a second client polls GetChainPoint and GetCurrentPParams,
  re-acquires, releases and acquires, all quickly, while the first one takes the first bytes
  of the reply and then nothing. The held reply ends with the same bytes, and its client
  releases, acquires and reads on. Then a client closes during each of these replies, and the
  next one gets the whole reply.

--view-lifetime S starts `marrow serve` with a LocalStateQuery view lifetime of S seconds and
holds the replies longer: a reply under way keeps its view. --stock-only reads the stock node
in place of Marrow, to check the probe itself. The last line is a JSON report. Exit status: 0
pass, 1 a check fails or the tip is not in Conway.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import relay

sys.path.append(str(relay.ROOT / 'tools/clients'))
import matrix  # noqa: E402  the streaming CBOR helpers of the query matrix

n2c = relay.n2c
CONWAY = n2c.ERAS.index('Conway')
VERSION = 23
RESULT = b'\x82\x04\x81'  # MsgResult [4, [result]] of a query of the current era
FIRST = len(RESULT) + 1  # reading up to here takes the first content of a result
ACQUIRED = b'\x81\x01'
QUERY_S = 600  # one read of a large reply
IDLE_S = 1.0  # parsing starts after this pause, so that a pause within a reply is not timed
FAST_S = 1.0  # a small query does not wait for another client's large reply
BLOCKED_S = 60  # Marrow drops a large reader that takes nothing for this long


def block(query):
    """`query` of the Conway ledger."""
    return [0, [0, [CONWAY, query]]]


def session(path, magic, point):
    return matrix.connect(path, magic, VERSION, QUERY_S, point)


def read_reply(client, query):
    """The MsgResult of a stock query and the seconds to the first content and the last byte.
    matrix.Frame finds its end only when the node pauses, so that the parsing is not timed."""
    data, frame, parsed, first = bytearray(), matrix.Frame(), 0, None
    started = time.monotonic()
    client.send(n2c.STATE_QUERY, [3, query])
    while True:
        data += client.segment()
        last = time.monotonic() - started
        if first is None and len(data) >= FIRST:
            first = last
        if select.select([client.socket], [], [], IDLE_S)[0]:
            continue
        end = frame.feed(memoryview(data)[parsed:])
        if end is not None:
            break
        parsed = len(data)
    assert parsed + end == len(data) and data.startswith(RESULT), f'no result: {data[:64].hex()}'
    return data, [round(first, 3), round(last, 3)]


def compare(client, stock, at=0, upto=None):
    """Read segments of a reply from offset `at` to `upto`, by default to the end of `stock`;
    they repeat the stock MsgResult. No CBOR item has a shorter prefix that is a whole item,
    so equal bytes of the same length are the whole reply."""
    while at < (len(stock) if upto is None else upto):
        part = client.segment()
        # Compare byte buffers directly. memoryview equality walks the
        # elements in Python's format order and distorts large timings.
        expected = stock[at:at + len(part)]
        if part != expected:
            found = matrix.differ_at(part, expected, len(expected))
            offset = at + (len(expected) if found is None else found)
            with memoryview(stock) as view:
                path = matrix.locate(view[2:], offset - 2)
            raise AssertionError(
                f'differs from stock at result byte {offset - 2} of {len(stock) - 2} '
                f'({path}): stock {stock[offset:offset + 24].hex()}, '
                f'target {part[offset - at:offset - at + 24].hex()}')
        at += len(part)
    return at


def same_reply(client, query, stock):
    """Send `query`: the reply repeats `stock`. The seconds to the first content and the last
    byte."""
    started = time.monotonic()
    client.send(n2c.STATE_QUERY, [3, query])
    at = compare(client, stock, upto=FIRST)
    first = time.monotonic() - started
    compare(client, stock, at)
    return [round(first, 3), round(time.monotonic() - started, 3)]


def item_head(data, at):
    """(major type, argument, offset of the content) of the item at `at`, past its tags. The
    argument of an indefinite item is None."""
    while True:
        major, info = data[at] >> 5, data[at] & 31
        size = 1 << info - 24 if 24 <= info < 28 else 0
        value = None if info == 31 else info if info < 24 else int.from_bytes(data[at + 1:at + 1 + size])
        at += 1 + size
        if major != 6:
            return major, value, at


def skip(data, at, items=1):
    """The offset past `items` items at `at`."""
    scanner = n2c.Scanner()
    scanner.at, scanner.pending = at, [items]
    return scanner.end(data)


def item_count(data, at):
    """Count an array or map without keeping every voter's offset."""
    major, count, at = item_head(data, at)
    assert major in (4, 5)
    items = 2 if major == 5 else 1
    if count is not None:
        return count, skip(data, at, items * count) if count else at
    count = 0
    while data[at] != 0xFF:
        count += 1
        at = skip(data, at, items)
    return count, at + 1


def proposals(reply, *, live=False):
    """Action id -> committee, DRep and pool counts, in proposal order."""
    data = memoryview(reply)[len(RESULT):]
    found = {}
    at = 0
    if live:
        # GetGovState begins [[roots, live proposals], ...]. GetProposals
        # is the distinct list frozen at the last epoch boundary.
        major, fields, at = item_head(data, at)
        assert (major, fields) == (4, 7)
        major, fields, at = item_head(data, at)
        assert (major, fields) == (4, 2)
        at = skip(data, at)
    major, count, at = item_head(data, at)
    assert major == 4
    while len(found) < count if count is not None else data[at] != 0xFF:
        _, _, at = item_head(data, at)  # [id, 3 vote maps, proposal, proposed in, expires after]
        end = skip(data, at)
        tx, index = n2c.decode(bytes(data[at:end]))
        at, votes = end, []
        for _ in range(3):
            voters, at = item_count(data, at)
            votes.append(voters)
        at = skip(data, at, 3)
        found[tx, index] = votes
    return found


def ratification(reply):
    """The counts of the enacted and expired actions of a GetRatifyState MsgResult."""
    data = memoryview(reply)[len(RESULT):]
    major, fields, at = item_head(data, 0)
    assert (major, fields) == (4, 4)
    enacted, at = item_count(data, skip(data, at))
    expired, _ = item_count(data, at)
    return {'enacted': enacted, 'expired': expired}


def replies(stock, local, label, query, report):
    """Compare the plain and the GetCBOR reply to `query`. Returns the plain stock MsgResult."""
    plain = None
    for name, asked in ((label, block(query)), (f'GetCBOR({label})', block([9, query]))):
        data, stock_s = read_reply(stock, asked)
        report[name] = {'bytes': len(data) - 2, 'sha256': hashlib.sha256(memoryview(data)[2:]).hexdigest(),
                        'stock_s': stock_s, 'target_s': same_reply(local, asked, data)}
        print(f'{name}: {report[name]}', flush=True)
        plain = plain or data
    return plain


def small_reads(path, magic, point, answers, serving, done):
    """A second client while another reads a large reply: GetChainPoint, GetCurrentPParams and
    new acquisitions, each timed, until `done`. Returns the counts and longest times."""
    times = {name: [] for name in [*answers, 'MsgReAcquire, MsgRelease, MsgAcquire']}
    with matrix.connect(path, magic, VERSION, 10 * FAST_S, point) as client:
        while True:
            for name, (query, answer) in answers.items():
                started = time.monotonic()
                assert client.query(query) == answer, f'{name} differs from stock'
                times[name].append(time.monotonic() - started)
            started = time.monotonic()
            for message in ([6, point], [5], [0, point]):
                client.send(n2c.STATE_QUERY, message)
                if message != [5]:  # MsgRelease has no reply
                    assert client.receive(n2c.STATE_QUERY) == ACQUIRED, message
            times['MsgReAcquire, MsgRelease, MsgAcquire'].append(time.monotonic() - started)
            serving.set()
            if done.is_set():
                break
            done.wait(0.2)
    found = {name: {'count': len(taken), 'max_s': round(max(taken), 3)} for name, taken in times.items()}
    assert all(entry['max_s'] < FAST_S for entry in found.values()), found
    return found


def held_read(args, path, magic, point, query, stock, ratify, answers):
    """While a second client is served, the reader of a large reply takes its first bytes, then
    nothing for --hold seconds. The reply ends with the stock bytes. The reader then releases,
    acquires the point again and reads GetRatifyState."""
    serving, done = threading.Event(), threading.Event()
    with session(path, magic, point) as reader, ThreadPoolExecutor(1) as pool:
        other = pool.submit(small_reads, path, magic, point, answers, serving, done)
        try:
            assert serving.wait(10), 'the second client did not start'
            reader.send(n2c.STATE_QUERY, [3, query])
            at = compare(reader, stock, upto=FIRST)
            time.sleep(args.hold)
            started = time.monotonic()
            compare(reader, stock, at)
            rest = round(time.monotonic() - started, 3)
        finally:
            done.set()
        served = other.result()
        # With a view lifetime the old acquisition has expired: the same point is read again.
        assert relay.point(reader) == point
        reader.send(n2c.STATE_QUERY, [5])
        reader.send(n2c.STATE_QUERY, [0, point])
        assert reader.receive(n2c.STATE_QUERY) == ACQUIRED
        same_reply(reader, block([32]), ratify)
    return {'bytes_before': at - 2, 'bytes_after': len(stock) - at, 'rest_s': rest, 'second_client': served}


def read_quarter(client, query, stock):
    """Stop even inside a mux segment. The caller must close this connection."""
    client.send(n2c.STATE_QUERY, [3, query])
    at, stop = 0, len(stock) // 4
    while at < stop:
        _, protocol, size = struct.unpack('>IHH', client.exactly(8))
        assert protocol == 0x8000 | n2c.STATE_QUERY and size, (protocol, size)
        end = min(stop, at + size)
        assert client.exactly(end - at) == stock[at:end], f'different segment at byte {at}'
        at = end
    return at


def cancelled(path, magic, point, query, stock):
    """A client closes after a quarter of a large reply; the next one reads all of it."""
    with session(path, magic, point) as client:
        taken = read_quarter(client, query, stock)
    with session(path, magic, point) as client:
        return {'closed_after_bytes': taken, 'next_s': same_reply(client, query, stock)}


def wait_ready(node, sock, magic, wanted, timeout, version):
    """Marrow opens its socket when its stored ledger is ready. With no peer its point is then
    final: another point is a database of another height."""
    deadline = time.monotonic() + timeout
    while True:
        relay.check_running(node)
        try:
            with n2c.Client(sock, magic, timeout=30, version=version) as client:
                found = relay.point(client)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            if time.monotonic() > deadline:
                raise
            time.sleep(0.1)
    held = f'slot {found[0]} {found[1].hex()}' if found else 'origin'
    assert found == wanted, f'Marrow is at {held}, not at the stock tip: slot {wanted[0]} {wanted[1].hex()}'


@contextlib.contextmanager
def marrow(args, info, work, wanted, version=VERSION):
    """The socket of Marrow on the database, with no peer, at the reference tip."""
    sock, topology = work / 'node.socket', work / 'topology.json'
    topology.write_text(json.dumps(relay.topology(info['profile'], None)))
    config = os.environ['REFERENCE_CONFIG']
    if args.view_lifetime is None:
        launch = [args.binary, 'run', '--config', config, '--host-addr', '127.0.0.1', '--database-path',
                  args.database]
    else:
        launch = [args.binary, 'serve', '--cardano-config', config, '--bind-addr', '127.0.0.1', '--data-dir',
                  args.database, '--peer-sharing=false', '--storage-mode', 'core',
                  f'--local-state-query-view-max-lifetime={args.view_lifetime:g}s']
    launch += ['--topology', topology, '--socket-path', sock, '--port', str(relay.RELAY_PORT)]
    started = time.monotonic()
    with relay.running(launch, work, 'marrow', signal.SIGTERM) as node:
        wait_ready(node, sock, info['magic'], wanted, args.timeout, version)
        print(f'marrow ready after {time.monotonic() - started:.2f} s', flush=True)
        yield sock
        relay.check_running(node)


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if (info['host'] != '127.0.0.1' or {n for _, n in socket.if_nameindex()} != {'lo'}
            or not info['node'].startswith('cardano-node ')):
        raise SystemExit('run this test with the isolated cardano-node reference lab')
    tip, magic = info['tip'], info['magic']
    if tip['era'] != 'Conway':
        raise SystemExit(f'{info["profile"]}: the tip at slot {tip["slot"]} is in {tip["era"]}: '
                         'these governance queries need a Conway ledger')
    if not args.stock_only and not (args.database / 'CURRENT').is_file():
        raise SystemExit(f'{args.database} holds no Marrow database')
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    mode = 'stock' if args.stock_only else 'run' if args.view_lifetime is None else 'serve'
    report = {'network': info['profile'], 'node': info['node'], 'tip': tip, 'target': mode,
              'view_lifetime_s': args.view_lifetime, 'hold_s': args.hold, 'replies': {}}
    target = contextlib.nullcontext(info['socket']) if args.stock_only else marrow(args, info, work, wanted)
    with target as path, session(info['socket'], magic, wanted) as stock, session(path, magic, wanted) as local:
        for client in (stock, local):
            assert relay.point(client) == wanted and n2c.decode(client.query([2])) == [1, tip['block']]
        answers = {'GetChainPoint': ([3], stock.query([3])),
                   'GetCurrentPParams': (block([3]), stock.query(block([3])))}
        compared = report['replies']
        state = replies(stock, local, 'GetGovState', [24], compared)
        assert len(state) - 2 >= args.min_bytes, (
            f'GetGovState has {len(state) - 2} bytes, below --min-bytes {args.min_bytes}: a reader that '
            'pauses cannot hold the server in mid reply')
        listed_reply = replies(stock, local, 'GetProposals', [31, frozenset()], compared)
        if args.large_snapshot:
            assert len(listed_reply) - 2 >= args.min_bytes, 'the epoch snapshot is still small'
        listed = proposals(listed_reply)
        assert listed, 'no proposals in the epoch snapshot'
        chosen = frozenset((next(iter(listed)), next(reversed(listed))))
        filtered = replies(stock, local, f'GetProposals({len(chosen)} ids)', [31, chosen], compared)
        assert set(proposals(filtered)) == chosen
        ratify = replies(stock, local, 'GetRatifyState', [32], compared)
        live = proposals(state, live=True)
        report['live'] = {f'{tx.hex()}#{index}': votes for (tx, index), votes in live.items()}
        report['snapshot'] = {f'{tx.hex()}#{index}': votes for (tx, index), votes in listed.items()}
        report['ratify'] = ratification(ratify)
        for field in ('live', 'snapshot'):
            print(f'{field} votes [committee, DRep, pool] per proposal: {report[field]}', flush=True)
        large = {'GetGovState': (block([24]), state), 'GetProposals': (block([31, frozenset()]), listed_reply)}
        report['held'] = {name: held_read(args, path, magic, wanted, query, reply, ratify, answers)
                          for name, (query, reply) in large.items()}
        for name, (_, reply) in large.items():
            if len(reply) - 2 >= args.min_bytes and len(reply) > (4 << 20):
                assert report['held'][name]['bytes_after'] > 0, f'{name}: no bytes left after the hold'
        print(f'held reads of {args.hold} s: {report["held"]}', flush=True)
        report['cancel'] = {name: cancelled(path, magic, wanted, query, reply)
                            for name, (query, reply) in large.items()}
        print(f'cancel: {report["cancel"]}', flush=True)
    print(json.dumps(report), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', nargs='?', type=Path, help='the Marrow executable')
    parser.add_argument('--database', type=Path, help='a Marrow database at the reference tip')
    parser.add_argument('--view-lifetime', type=float,
                        help='start `marrow serve` with this view lifetime in seconds, below --hold')
    parser.add_argument('--hold', type=float, default=10, help='seconds that the large reader waits (10)')
    parser.add_argument('--min-bytes', type=int, default=4 << 20,
                        help='least GetGovState reply that a waiting reader holds (4 MiB)')
    parser.add_argument('--timeout', type=float, default=3600, help='seconds for Marrow to be ready (3600)')
    parser.add_argument('--large-snapshot', action='store_true', help='require at least --min-bytes for GetProposals too')
    parser.add_argument('--stock-only', action='store_true', help='read the stock node in place of Marrow')
    args = parser.parse_args()
    if args.stock_only:
        if args.binary or args.database or args.view_lifetime is not None:
            parser.error('--stock-only takes no BINARY, --database or --view-lifetime')
    elif args.binary is None or args.database is None:
        parser.error('give BINARY and --database, or --stock-only')
    if not 0 <= args.hold < BLOCKED_S - 5:
        parser.error(f'--hold must be below {BLOCKED_S - 5} s: Marrow drops a reader after {BLOCKED_S} s')
    if args.view_lifetime is not None and not 0 < args.view_lifetime < args.hold:
        parser.error('--view-lifetime must be above 0 and below --hold')
    if not args.stock_only:
        args.binary, args.database = args.binary.resolve(), args.database.resolve()
    with tempfile.TemporaryDirectory(prefix='marrow-governance-') as temp:
        exercise(args, Path(temp))
