#!/usr/bin/env python3
"""Whole-state replies of the node socket against the stock node, byte for byte, without holding
them in memory.

    python3 tools/reference/reference.py --network cardano-preprod --chunks N -- \\
        python3 tests/epoch_stream.py BINARY --database PATH [--tags 8,12,25]

PATH is a Marrow database at the reference tip, the last block of the N chunks. Marrow runs from
it with no peer, as in governance_stream.py, and may write its checkpoints there. The stock node
is the control; all reads. At the newest node-to-client version of the stock release (23 with
cardano-node 11.2.4, 20 with 10.5.3, 18 with 10.1.4), each tag of --tags is asked plain and in
GetCBOR: 8 DebugEpochState, 12 DebugNewEpochState, 25 GetDRepState of all DReps (Conway only).

The probe first reads GetCBOR into a temporary file (TMPDIR). Its definite byte string gives
the exact length of the plain reply, without parsing every voter or assuming a break between
packets. The reply must be a result of the era with the account state (tag 12: also the epoch)
that small queries give at the point (tag 25: a DRep). GetCBOR must wrap the plain reply
byte for byte. The probe compares Marrow's reply with the file as it arrives. GetChainPoint
follows each reply on its connection. Per tag, a client closes after a
quarter of the plain reply and the next one reads all of it; the connection that read the replies
then releases and acquires again.
With --contend, interrupt a large epoch answer while a GetCBOR(GetGovState) request waits,
then reverse the roles. Each waiting reader must get the complete answer and keep its point.

The report has the size and SHA-256 of each reply, and per node the seconds to its first and
last byte and the delays of a second client's GetChainPoint and GetCurrentPParams while it is
served, beside those delays before the first large query. They are measurements with no limit,
and include this probe's own work, the same for both nodes. --stock-only reads the stock node in
place of Marrow, to check the probe itself. The last line is a JSON report. Exit status: 0 pass,
1 a check fails.
"""
import argparse
import contextlib
from functools import partial
import hashlib
import json
import mmap
import os
from pathlib import Path
import socket
import statistics
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import governance_stream as governance  # the lab's Marrow, its sessions and CBOR heads

relay, matrix, n2c = governance.relay, governance.matrix, governance.n2c
NAMES = {8: 'DebugEpochState', 12: 'DebugNewEpochState', 25: 'GetDRepState'}
POINT = [3]  # GetChainPoint
PROBE_S = 0.2  # between two rounds of small queries
CHUNK = 1 << 20


def era_query(era, query):
    return [0, [0, [era, query]]]


def ask(client, query):
    """The whole MsgResult of a small query."""
    client.send(n2c.STATE_QUERY, [3, query])
    return client.receive(n2c.STATE_QUERY)


def spool(client, query, out, point, size=None):
    """Read one stock MsgResult. Find the end of GetCBOR by framing its byte string.
    The unwrapped reply must have exactly the length from that envelope."""
    frame = matrix.Frame()
    first = None
    started = time.monotonic()
    client.send(n2c.STATE_QUERY, [3, query])
    while True:
        part = client.segment()
        now = time.monotonic() - started
        out.write(part)
        first = now if first is None else first
        if size is None:
            end = frame.feed(part)
            if end is not None:
                assert end == len(part), 'trailing bytes after GetCBOR'
                break
        elif out.tell() >= size:
            assert out.tell() == size, 'extra bytes after the plain reply'
            break
    last = now
    out.flush()  # the last segment can still be buffered when mmap opens the file
    assert ask(client, POINT) == point, 'GetChainPoint after the stock reply'
    return started, first, last


def read(client, query, expected, point):
    """The target reply to `query` repeats `expected`, and the point answers after it: (send
    time, seconds to the first byte, to the last)."""
    started = time.monotonic()
    client.send(n2c.STATE_QUERY, [3, query])
    at = governance.compare(client, expected, upto=1)
    first = time.monotonic() - started
    governance.compare(client, expected, at)
    last = time.monotonic() - started
    assert ask(client, POINT) == point, 'GetChainPoint after the reply'
    return started, first, last


def expect(reply, tag, epoch, account):
    """Fail unless the stock MsgResult `reply` answers `tag` at the point."""
    assert reply[:3] == governance.RESULT, f'{NAMES[tag]}: no result of the era: {reply[:48].hex()}'
    major, fields, at = governance.item_head(reply, 3)
    if tag == 25:  # {credential: [expiry, anchor, deposit, delegators]}
        assert major == 5 and fields != 0 and reply[at] != 0xFF, f'no DRep: {reply[:48].hex()}'
        end = governance.skip(reply, at)
        kind, digest = n2c.decode(reply[at:end])
        assert kind in (0, 1) and len(digest) == 28 and governance.item_head(reply, end)[:2] == (4, 4)
        return
    if tag == 12:  # [epoch, blocks before, blocks now, EpochState, update, pools, stash]
        assert (major, fields) == (4, 7), (major, fields)
        major, found, at = governance.item_head(reply, at)
        assert (major, found) == (0, epoch), f'epoch {found}, the point is in {epoch}'
        major, fields, at = governance.item_head(reply, governance.skip(reply, at, 2))
    assert (major, fields) == (4, 4), (major, fields)  # [account, ledger, snapshots, non-myopic]
    found = n2c.decode(reply[at:governance.skip(reply, at)])
    assert found == account, f'account state {found}, at the point {account}'


def wraps(cbor, plain):
    """The GetCBOR reply holds the bytes of the plain result in tag 24."""
    size = len(plain) - 3
    head = governance.RESULT + b'\xd8\x18' + n2c.head(2, size)
    assert len(cbor) == len(head) + size and cbor[:len(head)] == head and all(
        cbor[len(head) + at:len(head) + at + CHUNK] == plain[3 + at:3 + at + CHUNK]
        for at in range(0, size, CHUNK)), (
        f'GetCBOR ({len(cbor)} B, {cbor[:32].hex()}) does not hold the plain reply ({len(plain)} B)')


def probe(client, small, done):
    """Ask the small queries every PROBE_S until `done`: {name: [(send time, seconds)]}."""
    found = {name: [] for name in small}
    while True:
        for name, (query, answer) in small.items():
            started = time.monotonic()
            assert ask(client, query) == answer, f'{name} differs from stock'
            found[name].append((started, time.monotonic() - started))
        if done.wait(PROBE_S):
            return found


def delays(found, since=0, until=float('inf')):
    """The count, median and longest delay of the small queries sent in [since, until)."""
    report = {}
    for name, rows in found.items():
        taken = [1000 * seconds for sent, seconds in rows if since <= sent < until]
        report[name] = {'count': len(taken)}
        if taken:
            report[name] |= {'median_ms': round(statistics.median(taken), 1), 'max_ms': round(max(taken), 1)}
    return report


def idle(connect, small):
    """The delays of the small queries with no large reply under way, over one second."""
    done = threading.Event()
    threading.Timer(1, done.set).start()
    with connect() as client:
        return delays(probe(client, small, done))


def serving(connect, small, transfer):
    """Time `transfer`, spool or read, while a second client of the node asks small queries."""
    done = threading.Event()
    with connect() as other, ThreadPoolExecutor(1) as pool:
        polling = pool.submit(probe, other, small, done)
        try:
            started, first, last = transfer()
        finally:
            done.set()
        found = polling.result()
    return {'first_s': round(first, 3), 'last_s': round(last, 3),
            'small_queries': delays(found, started, started + last)}


def cancelled(connect, query, expected, point):
    """A client closes after a quarter of the reply; the next one reads all of it."""
    with connect() as client:
        taken = governance.read_quarter(client, query, expected)
    with connect() as client:
        _, first, last = read(client, query, expected, point)
    return {'closed_after_bytes': taken, 'next_first_s': round(first, 3), 'next_last_s': round(last, 3)}


def queued(connect, local, point, first, next_read):
    """Wait for the second request to start before abandoning the first answer."""
    query, expected = next_read
    with connect() as reader:
        with connect() as holder:
            taken = governance.read_quarter(holder, *first)
            reader.send(n2c.STATE_QUERY, [3, query])
            at = governance.compare(reader, expected, upto=1)
            assert ask(local, POINT) == point, 'a small read during the two large reads'
        governance.compare(reader, expected, at)
        assert ask(reader, POINT) == point, 'GetChainPoint on the waiting session'
    return {'closed_after_bytes': taken, 'completed_bytes': len(expected)}


def contend(connect, stock, local, epoch, point):
    request = era_query(governance.CONWAY, [9, [24]])
    with tempfile.TemporaryFile() as reply:
        spool(stock, request, reply, point)
        with mmap.mmap(reply.fileno(), 0, access=mmap.ACCESS_READ) as expected:
            assert min(len(epoch[1]), len(expected)) > 4 << 20, 'both replies must exceed the socket buffers'
            gov = (request, expected)
            return {'epoch_first': queued(connect, local, point, epoch, gov),
                    'governance_first': queued(connect, local, point, gov, epoch)}


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if (info['host'] != '127.0.0.1' or {n for _, n in socket.if_nameindex()} != {'lo'}
            or not info['node'].startswith('cardano-node ')):
        raise SystemExit('run this test with the isolated cardano-node reference lab')
    tip, magic = info['tip'], info['magic']
    era = n2c.ERAS.index(tip['era'])
    if args.contend and (args.stock_only or era != governance.CONWAY or 8 not in args.tags):
        raise SystemExit('--contend needs a Marrow database in Conway and tag 8')
    if era == 0 or 25 in args.tags and era < governance.CONWAY:
        raise SystemExit(f'the tip at slot {tip["slot"]} is in {tip["era"]}: tags 8 and 12 need a '
                         'Shelley-based era, tag 25 needs Conway (--tags 8,12 leaves it out)')
    if not args.stock_only and not (args.database / 'CURRENT').is_file():
        raise SystemExit(f'{args.database} holds no Marrow database')
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    version = max(matrix.RELEASES[info['node'].removeprefix('cardano-node ')].versions)
    report = {'network': info['profile'], 'node': info['node'], 'version': version, 'tip': tip,
              'target': 'stock' if args.stock_only else 'marrow', 'idle': {}, 'replies': {}, 'cancel': {}}

    target = (contextlib.nullcontext(info['socket']) if args.stock_only
              else governance.marrow(args, info, work, wanted, version))
    with target as path:
        nodes = {name: partial(matrix.connect, node_socket, magic, version, governance.QUERY_S, wanted)
                 for name, node_socket in (('stock', info['socket']), ('target', path))}
        with nodes['stock']() as stock, nodes['target']() as local:
            for client in (stock, local):
                assert relay.point(client) == wanted and n2c.decode(client.query([2])) == [1, tip['block']]
            point = ask(stock, POINT)
            epoch = n2c.decode(stock.result(era, [1]))  # GetEpochNo
            account = n2c.decode(stock.result(era, [29]))  # GetAccountState
            parameters = era_query(era, [3])  # GetCurrentPParams
            small = {'GetChainPoint': (POINT, point), 'GetCurrentPParams': (parameters, ask(stock, parameters))}
            report['idle'] = {name: idle(connect, small) for name, connect in nodes.items()}
            print(f'idle: {report["idle"]}', flush=True)

            for tag in args.tags:
                inner = [25, frozenset()] if tag == 25 else [tag]
                name = NAMES[tag]
                query, wrapped_query = era_query(era, inner), era_query(era, [9, inner])
                control = partial(serving, nodes['stock'], small)
                with tempfile.TemporaryFile() as first, tempfile.TemporaryFile() as second:
                    outer = control(partial(spool, stock, wrapped_query, second, point))
                    second.seek(0)
                    header = second.read(14)  # result, tag 24 and at most nine bytes of length
                    assert header.startswith(governance.RESULT + b'\xd8\x18'), header.hex()
                    major, size, _ = governance.item_head(header, 3)
                    assert major == 2 and size is not None, 'GetCBOR needs a definite byte string'
                    plain_size = len(governance.RESULT) + size
                    direct = control(partial(spool, stock, query, first, point, plain_size))
                    with mmap.mmap(first.fileno(), 0, access=mmap.ACCESS_READ) as plain, \
                            mmap.mmap(second.fileno(), 0, access=mmap.ACCESS_READ) as wrapped:
                        expect(plain, tag, epoch, account)
                        wraps(wrapped, plain)
                        for label, request, reply, stock_times in (
                                (name, query, plain, direct),
                                (f'GetCBOR({name})', wrapped_query, wrapped, outer)):
                            entry = report['replies'][label] = {
                                'bytes': len(reply) - 2, 'sha256': hashlib.sha256(memoryview(reply)[2:]).hexdigest(),
                                'stock': stock_times,
                                'target': serving(nodes['target'], small, partial(read, local, request, reply, point))}
                            print(f'{label}: {entry}', flush=True)
                        report['cancel'][name] = cancelled(nodes['target'], query, plain, point)
                        print(f'cancel {name}: {report["cancel"][name]}', flush=True)
                        if args.contend and tag == 8:
                            report['contend'] = contend(nodes['target'], stock, local, (query, plain), point)
                            print(f'contend: {report["contend"]}', flush=True)
                assert ask(local, POINT) == point, 'the first connection after another one closed'
                local.send(n2c.STATE_QUERY, [5])
                local.send(n2c.STATE_QUERY, [0, wanted])
                assert local.receive(n2c.STATE_QUERY) == governance.ACQUIRED and ask(local, POINT) == point
    print(json.dumps(report), flush=True)


def tag_list(text):
    found = list(dict.fromkeys(int(tag) for tag in text.split(',')))
    if not set(found) <= NAMES.keys():
        raise argparse.ArgumentTypeError(f'the tags are {sorted(NAMES)}')
    return found


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', nargs='?', type=Path, help='the Marrow executable')
    parser.add_argument('--database', type=Path, help='a Marrow database at the reference tip')
    parser.add_argument('--tags', type=tag_list, default=list(NAMES), help='era query tags (8,12,25)')
    parser.add_argument('--timeout', type=float, default=3600, help='seconds for Marrow to be ready (3600)')
    parser.add_argument('--stock-only', action='store_true', help='read the stock node in place of Marrow')
    parser.add_argument('--contend', action='store_true', help='overlap two large governance and epoch reads')
    parser.set_defaults(view_lifetime=None)  # governance.marrow starts `marrow run`
    args = parser.parse_args()
    if args.stock_only:
        if args.binary or args.database:
            parser.error('--stock-only takes no BINARY or --database')
    elif args.binary is None or args.database is None:
        parser.error('give BINARY and --database, or --stock-only')
    else:
        args.binary, args.database = args.binary.resolve(), args.database.resolve()
    with tempfile.TemporaryDirectory(prefix='marrow-epoch-') as temp:
        exercise(args, Path(temp))
