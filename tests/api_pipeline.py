#!/usr/bin/env python3
"""Pipelined and concurrent requests on one Ogmios WebSocket, Marrow against the stock Ogmios
7.0.0 executable on the stock node, in the private reference network:

    python3 tools/apilab/ogmios7.py --fetch
    tools/reference/reference.py --network prime-testnet --source DIR --chunks 1 -- \\
        python3 tests/api_pipeline.py [--case supported|interleaved|all] BINARY

The stock chain does not grow, so a nextBlock past its tip waits for the whole run. Replies are
matched by id, and only the replies of one mini-protocol have an order. Nothing is submitted.

supported (the default): a pipelined chain sync whose last nextBlock requests wait at the tip,
ledger and mempool requests beside them on the same connection, chain sync on a second
connection, and a new intersection after a pipeline has drained.

interleaved: findIntersection in one write with nextBlock requests, behind them. The reference
refuses it with error 1001 and keeps its position. A findIntersection sent when a nextBlock
already waits is not refused: it gets no reply until the chain changes.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import queue
import signal
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools' / 'apilab'))
import builtin_api as api  # also puts tools/reference, tools/state and tools/clients on the path
import chain
import check
import ogmios
import ogmios7
import reference

DEADLINE = 20  # seconds for all the replies that a step waits for
QUIET = 2  # seconds in which a waiting request must stay unanswered
DEPTH = 40  # blocks from the intersection to the tip: more requests than one turn hands out
WAITING = 3  # nextBlock requests past the tip
NEXT = ('nextBlock', None)


class Client(ogmios.Session):
    """One WebSocket. A thread reads its replies, so a bounded wait never cuts a frame in two."""

    def __init__(self, port):
        self.writing = threading.Lock()  # the reader thread answers pings
        super().__init__(port, timeout=DEADLINE)
        self.socket.settimeout(None)
        self.replies = queue.Queue()
        self.reader = threading.Thread(target=self.listen, daemon=True)
        self.reader.start()

    def __exit__(self, kind, *_):
        # The server must end a connection that still has waiting requests.
        with contextlib.suppress(OSError):
            self.frame(8, b'\x03\xe8')
        self.reader.join(DEADLINE)
        held = self.reader.is_alive()
        with contextlib.suppress(OSError):
            self.socket.shutdown(socket.SHUT_RDWR)
        self.reader.join(DEADLINE)
        self.stream.close()
        self.socket.close()
        if held and kind is None:
            raise AssertionError('the server did not answer the close of the connection')

    def frame(self, opcode, payload):
        with self.writing:
            super().frame(opcode, payload)

    def listen(self):
        try:
            while True:
                self.replies.put(self.receive())
        except (OSError, ValueError, ogmios.ClientError) as error:
            self.replies.put(error)

    def send(self, requests):
        """All (method, id, params) requests in one write, without waiting for a reply."""
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
        for method, identifier, params in requests:
            self.frame(1, json.dumps(api.request(method, identifier, params)).encode())
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 0)

    def collect(self, requests):
        """One reply to each of `requests`, in the order of their arrival, and no other reply."""
        waiting = {api.text(identifier) for _, identifier, _ in requests}
        replies, until = [], time.monotonic() + DEADLINE
        while waiting:
            try:
                reply = self.replies.get(timeout=max(0, until - time.monotonic()))
            except queue.Empty:
                raise AssertionError(f'no reply in {DEADLINE} s to {sorted(waiting)}') from None
            if isinstance(reply, Exception):
                raise AssertionError(f'{reply}: no reply to {sorted(waiting)}')
            identifier = api.text(reply.get('id'))
            api.need(identifier in waiting, f'a reply that nothing waits for: {api.text(reply)[:600]}')
            waiting.remove(identifier)
            replies.append(reply)
        return replies

    def silent(self):
        """No reply arrives: each unanswered request waits."""
        try:
            reply = self.replies.get(timeout=QUIET)
        except queue.Empty:
            return
        raise AssertionError(f'a reply to a waiting request: {str(reply)[:600]}')


def named(stage, calls):
    """(method, id, params) of each (method, params) call, with string and object ids in turn."""
    return [(method, {'stage': stage, 'n': n, 'more': ['ü "\n', None, True]} if n % 2 else f'{stage} {n}', params)
            for n, (method, params) in enumerate(calls)]


def find(point):
    return 'findIntersection', {'points': [point, 'origin']}


def sync(stage, point, count):
    """findIntersection at `point`, then `count` nextBlock requests."""
    return named(stage, [find(point)] + [NEXT] * count)


def walk(points, start, forward):
    """What the replies say to findIntersection at points[start], to the nextBlock that rolls back
    to it and to `forward` more."""
    at = points[start]['id']
    blocks = points[start + 1:start + 1 + forward]
    return [('intersection', at), ('backward', at)] + [('forward', point['id']) for point in blocks]


def step(reply):
    """What a chain-sync reply says: an intersection, a rollback, a block or an error code."""
    if 'error' in reply:
        return reply['error'].get('code')
    result = reply['result']
    if 'intersection' in result:
        return 'intersection', result['intersection']['id']
    if result['direction'] == 'backward':
        return 'backward', result['point']['id']
    return 'forward', result['block']['id']


def in_order(replies, requests):
    """One mini-protocol answers in the order of its requests."""
    got = [api.text(reply['id']) for reply in replies]
    sent = [api.text(identifier) for _, identifier, _ in requests]
    api.need(got == [i for i in sent if i in got], f'replies out of request order: {got}')
    return replies


def beside_waiting(tip, references):
    """State-query and mempool requests, which do not wait for the chain."""
    missing = {'transaction': {'id': '00' * 32}, 'index': 0}
    utxo = ('queryLedgerState/utxo', {'outputReferences': references + [missing]})
    return [('queryNetwork/tip', None), ('queryNetwork/blockHeight', None), ('queryNetwork/startTime', None),
            ('queryNetwork/genesisConfiguration', {'era': 'shelley'}), ('queryLedgerState/tip', None),
            ('queryLedgerState/epoch', None), ('queryLedgerState/eraStart', None),
            ('queryLedgerState/eraSummaries', None), ('queryLedgerState/protocolParameters', None), utxo,
            ('acquireLedgerState', {'point': tip}), ('queryLedgerState/tip', None), utxo,
            ('releaseLedgerState', None), ('queryLedgerState/tip', None),
            ('acquireMempool', None), ('sizeOfMempool', None), ('hasTransaction', {'id': '00' * 32}),
            ('nextTransaction', {}), ('releaseMempool', None)]  # the reference requires params


# A case runs against one server and returns {stage: (requests, replies, expected)}. `expected`
# says what the stock replies hold, in the order of the requests, or is None where each stock reply
# only has to be a result.

def supported(port, points, references):
    start = len(points) - 1 - DEPTH
    pipeline = sync('pipeline', points[start], 1 + DEPTH + WAITING)
    beside = named('beside', beside_waiting(points[-1], references))
    other = sync('other', points[-4], 4)
    again = sync('again', points[-10], 3)
    later = sync('later', points[-3], 3)
    with Client(port) as follower:
        follower.send(pipeline)
        answered = in_order(follower.collect(pipeline[:-WAITING]), pipeline)
        stages = {'pipeline': (pipeline, answered, walk(points, start, DEPTH))}
        follower.silent()  # the last requests wait at the tip
        follower.send(beside)
        stages['beside'] = beside, follower.collect(beside), None
        with Client(port) as second:
            second.send(other)
            stages['other'] = other, in_order(second.collect(other), other), walk(points, len(points) - 4, 3)
            second.send(again)  # every earlier request has its reply
            stages['again'] = again, in_order(second.collect(again), again), walk(points, len(points) - 10, 2)
        follower.silent()
    with Client(port) as client:  # after the close of a connection with waiting requests
        client.send(later)
        stages['later'] = later, in_order(client.collect(later), later), walk(points, len(points) - 3, 2)
    return stages


def behind_answers(port, points, references):
    """findIntersection behind nextBlock requests that all get a block: the position stays."""
    first, second = len(points) - 8, len(points) - 12
    sent = named('answered', [find(points[first]), NEXT, NEXT, NEXT, find(points[second]), NEXT])
    with Client(port) as client:
        client.send(sent)
        replies = client.collect(sent)
    in_order([reply for reply in replies if 'error' not in reply], sent)  # a refusal may overtake
    wanted = walk(points, first, 3)
    return {'answered': (sent, replies, wanted[:4] + [1001] + wanted[4:])}


def behind_waiting(port, points, references):
    """findIntersection behind a nextBlock that must wait: the refusal does not wait with it."""
    sent = named('parked', [find(points[-1]), NEXT, NEXT, find(points[-12])])
    with Client(port) as client:
        client.send(sent)
        replies = client.collect([sent[0], sent[1], sent[3]])
        client.silent()
    in_order([reply for reply in replies if 'error' not in reply], sent)
    return {'parked': (sent, replies, walk(points, len(points) - 1, 0) + [1001])}


def after_waiting(port, points, references):
    """findIntersection sent after a nextBlock waits: no refusal, and no reply."""
    first = sync('held', points[-1], 2)
    with Client(port) as client:
        client.send(first)
        replies = in_order(client.collect(first[:2]), first)
        client.silent()
        client.send(named('late', [find(points[-12])]))
        client.silent()
    return {'held': (first, replies, walk(points, len(points) - 1, 0))}


CASES = {'supported': [supported], 'interleaved': [behind_answers, behind_waiting, after_waiting]}


def verify(stages):
    """The stock replies say what the case expects: an equal pair of errors must not pass."""
    for stage, (requests, replies, expected) in stages.items():
        if expected is None:
            for reply in replies:
                api.need('result' in reply, f'stock {stage}: {api.text(reply)[:600]}')
                if reply['method'] == 'queryLedgerState/utxo':
                    api.need(len(reply['result']) == 3, f'stock {stage}: {api.text(reply)[:600]}')
        else:
            got = {api.text(reply['id']): reply for reply in replies}
            said = [step(got[key]) for _, identifier, _ in requests if (key := api.text(identifier)) in got]
            api.expect(f'stock {stage}', said, expected)


def canonical(reply):
    """A reply for comparison. The entries of a UTxO result have no order."""
    if reply.get('method') == 'queryLedgerState/utxo' and 'result' in reply:
        return dict(reply, result=sorted(reply['result'], key=lambda e: (e['transaction']['id'], e['index'])))
    return reply


def compare(stock, marrow):
    """The first difference of each reply of Marrow from the stock reply with its id."""
    for stage, (_, replies, _) in stock.items():
        ours = {api.text(reply['id']): canonical(reply) for reply in marrow[stage][1]}
        for reply in replies:
            identifier = api.text(reply['id'])
            if why := check.difference(canonical(reply), ours[identifier]):
                yield f'{stage} {identifier}: {why}'


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    name, tip = info['profile'], info['tip']
    profile = next(p for p in json.loads(reference.MANIFEST.read_bytes())['profiles'] if p['name'] == name)
    config = Path(os.environ['REFERENCE_CONFIG'])
    immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
    points = [{'slot': slot, 'id': digest.hex()} for chunk in range(info['chunks'])
              for (slot, digest), _, _ in chain.indexed_blocks(immutable, chunk)]
    api.expect('oracle: the chunks end at the stock tip', points[-1], {'slot': tip['slot'], 'id': tip['hash']})
    inputs = chain.read(immutable, info['chunks'], profile, config.parent, tip['era'])
    references = [{'transaction': {'id': t.hex()}, 'index': i} for t, i, _ in inputs.unspent_outputs(3)]
    executable = ogmios7.binary(Path(os.environ.get('MARROW_CACHE', Path.home() / '.cache/marrow/m0')))
    topology, sock = work / 'topology.json', work / 'node.socket'
    topology.write_text(json.dumps(api.relay.topology(name, info['port'])))
    command = [args.binary, 'run', '--config', config, '--database-path', work / 'ledger',
               '--host-addr', '127.0.0.1', '--port', str(api.relay.RELAY_PORT), '--topology', topology,
               '--socket-path', sock, '--ogmios-port', str(api.OGMIOS_PORT)]
    version = 18 if name.startswith('prime-') else 20
    failed = []
    with api.relay.running(command, work, 'marrow', signal.SIGTERM) as process:
        api.relay.wait_tip(process, sock, info['magic'], version, [tip['slot'], bytes.fromhex(tip['hash'])],
                           args.timeout)
        api.wait_for_ogmios(process, SimpleNamespace(slot=tip['slot'], hash=tip['hash']), args.timeout)
        server = ogmios.Server(executable, info['socket'], ogmios7.configuration(config, work), ogmios7.PORT,
                               work / 'ogmios.log')
        try:
            server.wait(tip['slot'], 60)
            selected = CASES if args.case == 'all' else {args.case: CASES[args.case]}
            for case in (case for cases in selected.values() for case in cases):
                stock = case(ogmios7.PORT, points, references)
                verify(stock)
                try:
                    differences = list(compare(stock, case(api.OGMIOS_PORT, points, references)))
                except api.FAILURES as error:
                    differences = [f'{type(error).__name__}: {error}']
                api.relay.check_running(process)
                replies = sum(len(found) for _, found, _ in stock.values())
                label = f'{case.__name__}, {replies} replies'
                if differences:
                    failed.append(case.__name__)
                    print(f'{name}: FAIL {label}', *differences, sep='\n  ', flush=True)
                else:
                    print(f'{name}: ok {label}', flush=True)
        finally:
            server.stop()
    if failed:
        raise SystemExit(f'{name}: {len(failed)} cases differ from stock Ogmios: {", ".join(failed)}')
    print(f'{name}: pipelined Ogmios requests answered as stock Ogmios 7.0.0 at block {tip["block"]}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', type=Path, help='the marrow binary under test')
    parser.add_argument('--case', choices=(*CASES, 'all'), default='supported')
    parser.add_argument('--timeout', type=int, default=600, help='seconds for the relay to reach the stock tip')
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    if not args.binary.is_file():
        parser.error(f'no binary at {args.binary}')
    with tempfile.TemporaryDirectory(prefix='marrow-pipeline-') as directory:
        exercise(args, Path(directory))
