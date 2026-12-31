#!/usr/bin/env python3
"""GET /health and GET /metrics: Ogmios v7.0.0 on the stock node against Marrow's built-in service.

Run inside the private reference lab, once for each mode (the lab is in tools/reference/reference.py):

    reference.py --network prime-testnet --source DIR --chunks 1 --profile-release -- \\
        python3 tools/apilab/health_compare.py --mode run|serve --marrow BINARY --out REPORT.json

MARROW_CACHE needs profiles/, clients/ogmios-7.0.0-*/ and apilab/ (contracts.py fetch).

Three states. Each state has a new Ogmios and a new Marrow process.
  tip     real clock; the chain is far behind, so both report 202.
  synced  Ogmios reads a copy of the genesis with a later systemStart, Marrow reads a later wall
          clock through tools/reference/labclock.c. Both reads are repeated after one minute.
  origin  a second stock node and Marrow with no block.
Both servers get the same client actions in the same order. No submission and no keys.

Marrow counts sessions as v7 does in both modes. Dingo v0.103.3, which `serve` follows elsewhere,
does not count a refused upgrade, nor a POST / whose body does not arrive whole.

Exit status 1 when a difference is not in EXPECTED, or a duration or tip read of Marrow is wrong.
"""
import argparse
import calendar
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'tools/apilab'), str(ROOT / 'tests'), str(ROOT / 'tools/clients'),
                str(ROOT / 'tools/reference')]
import contracts  # noqa: E402  the project's reading of the v7 health shape and status rule
import ogmios7  # noqa: E402  the pinned v7 release and its configuration rule
import ogmios  # noqa: E402  Ogmios process wrapper and WebSocket client
import reference  # noqa: E402
import relay  # noqa: E402

REFERENCE_PORT, MARROW_PORT = ogmios7.PORT, 24661
PORTS = {'ogmios': REFERENCE_PORT, 'marrow': MARROW_PORT}
# Measures of the process runtime: GHC RTS statistics in Ogmios, /proc of Marrow.
RUNTIME = {'cpuTime', 'gcCpuTime', 'currentHeapSize', 'maxHeapSize',
           'ogmios_cpu_time', 'ogmios_gc_cpu_time', 'ogmios_current_heap_size', 'ogmios_max_heap_size'}
SYNC = {'networkSynchronization', 'ogmios_network_synchronization'}
ISO = re.compile(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$')
COUNTERS = ('activeConnections', 'totalConnections', 'totalMessages', 'totalUnrouted')
TIP = b'{"jsonrpc":"2.0","method":"queryNetwork/tip","id":1}'
UTXO = b'{"jsonrpc":"2.0","method":"queryLedgerState/utxo","id":2}'
NOT_OBSERVED = (
    'Status 500 (disconnected): Marrow is the node; its Ogmios port opens after the store recovers.',
    'Ogmios drops tip events in the 10 s after a health tick (Control/MonadClock.hs withDebouncer): no new block here.',
    'Era and epoch changes and Byron slots: the point is Babbage, epoch 0.',
    'Runtime values: GHC RTS statistics and /proc figures do not measure the same quantity.',
)


def moved(theirs, ours):
    """Holds for the counter changes `theirs` of Ogmios and `ours` of Marrow, in the order of COUNTERS."""
    return lambda a, b: (tuple(a.values()), tuple(b.values())) == (theirs, ours)


def only_cors(a, b):
    """Two replies of a surface request that differ in the CORS headers that Marrow does not send."""
    return (a['status'], a['body']) == (b['status'], b['body']) and 'access-control-allow-origin' not in b \
        and all(b.get(name) == value or name.startswith('access-control-') for name, value in a.items())


# The intended differences: (modes, state, field, test of the Ogmios and Marrow values, reason).
EXPECTED = (
    ('run serve', 'tip|synced|origin', r'session_?[dD]urations?[._](min|max)$', lambda a, b: float(a) == 0 < float(b),
     'Ogmios reports 0 (ekg-core starts both at 0 and reads a stripe that +RTS -N2 does not write); Marrow '
     'reports the real values.'),
    ('run serve', 'synced', r'^health\.status$', lambda a, b: (a, b) == (200, 202),
     'Ogmios keeps the value of its last tip change; Marrow computes it at each request, so a stopped chain '
     'becomes 202.'),
    ('run serve', 'synced', r'network_?[sS]ynchronization$', lambda a, b: float(a) == 1 and 0.99 < float(b) < 1,
     'As health.status.'),
    ('serve', 'tip|synced|origin', r'^(health|metrics)\.cors$', lambda a, b: a == '*' and b is None,
     'serve follows the CORS rules of Dingo: no header for a request without Origin.'),
    ('serve', 'surface', r'.', only_cors,
     'serve follows the CORS rules of Dingo: no header for a request without Origin.'),
    ('run serve', 'probe', r'^upgrade without Connection: upgrade$', moved((0, 1, 1, 0), (0, 1, 0, 0)),
     'Marrow upgrades only an RFC 6455 handshake: it refuses this one, a connection without a message.'),
    ('run serve', 'probe', r'^upgrade with POST$', moved((0, 1, 1, 0), (0, 1, 2, 1)),
     'Marrow serves it as a POST / with an empty body.'),
    ('run serve', 'probe totals', r'total_?[uU]nrouted$', lambda a, b: float(b) - float(a) == 1,
     'The total after the probes holds that of "upgrade with POST".'),
)


def intended(mode, state, field, a, b):
    """The reason when the difference of `a` (Ogmios) and `b` (Marrow) is intended."""
    for modes, states, pattern, holds, reason in EXPECTED:
        if mode in modes.split() and state in states.split('|') and re.search(pattern, field) and holds(a, b):
            return reason
    return None


def http_call(port, method, path, headers=None, body=None):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        data = response.read()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, data
    finally:
        connection.close()


def snapshot(port):
    out = {}
    for name in ('health', 'metrics'):
        status, headers, data = http_call(port, 'GET', '/' + name)
        out[name] = {'status': status, 'type': headers.get('content-type'),
                     'cors': headers.get('access-control-allow-origin'), 'raw': data.decode()}
    return out


def health(snap):
    return json.loads(snap['health']['raw'])


def counters(snap):
    metrics = health(snap)['metrics']
    return {**{k: metrics[k] for k in COUNTERS}, 'sessionDurations': metrics['sessionDurations']}


def settle(port, active, timeout=10):
    """The first read with `active` sessions whose counters stay the same over three reads."""
    deadline, last, same = time.monotonic() + timeout, None, 0
    while True:
        snap = snapshot(port)
        now = counters(snap)
        same = same + 1 if now == last else 0
        last = now
        if now['activeConnections'] == active and same >= 3:
            return snap
        if time.monotonic() > deadline:
            return {**snap, 'unsettled': f'wanted {active} sessions'}
        time.sleep(0.1)


def rows(text):
    """(name, type, spaces before the value, value text) of each Prometheus metric, in order."""
    lines = text.split('\n')
    if lines[-1] != '' or len(lines) % 2 != 1:
        raise ValueError('unexpected Prometheus text')
    out = []
    for kind_line, value_line in zip(lines[:-1:2], lines[1::2]):
        _, _, name, kind = kind_line.split(' ')
        sample = value_line.removeprefix(name)
        out.append((name, kind, len(sample) - len(sample.lstrip(' ')), sample.strip()))
    return out


def json_type(value):
    return 'null' if value is None else type(value).__name__


def classify(field, a, b):
    """`a` is Ogmios, `b` is Marrow."""
    name = field.rsplit('.', 1)[-1]
    if a == b and json_type(a) == json_type(b):
        return 'match'
    if name == '{keys}':
        return 'mismatch'
    if name == 'version':
        return 'identity'
    if name in RUNTIME and json_type(a) in ('int', 'float') and json_type(b) in ('int', 'float') and min(a, b) >= 0:
        return 'runtime'
    if name == 'startTime' or (name == 'lastTipUpdate' and a is not None and b is not None):
        return 'clock' if ISO.match(a) and ISO.match(b) else 'mismatch'
    if 'sessionDurations' in field or name.startswith('ogmios_session_duration'):
        # Zero on one side only is not timing. `durations` checks each server against the client clock.
        return 'mismatch' if (a == 0) != (b == 0) else 'timing'
    if name in SYNC and a is not None and b is not None and abs(a - b) <= 1.5e-5:
        return 'clock'
    return 'format' if a == b else 'mismatch'


def flat(value, prefix=''):
    """(path, leaf) of a JSON value, with the member order of each object as its own leaf."""
    if not isinstance(value, dict):
        yield prefix, value
        return
    yield prefix + '{keys}', list(value)
    for key, member in value.items():
        yield from flat(member, f'{prefix}{key}.' if isinstance(member, dict) else prefix + key)


def compare(o, m):
    """The fields that differ, with their class."""
    out = []

    def add(field, a, b, verdict=None):
        verdict = verdict or classify(field, a, b)
        if verdict != 'match':
            out.append({'field': field, 'ogmios': a, 'marrow': b, 'class': verdict})

    for name in ('health', 'metrics'):
        for key in ('status', 'type', 'cors'):
            add(f'{name}.{key}', o[name][key], m[name][key])
    a, b = dict(flat(health(o))), dict(flat(health(m)))
    for field in {**a, **b}:
        add(f'health.{field}', a.get(field, '<absent>'), b.get(field, '<absent>'))
    # The value has five decimals on the wire.
    texts = [re.search(r'"networkSynchronization":([^,}]+)', s['health']['raw'])[1] for s in (o, m)]
    if any(t != 'null' and not re.match(r'^\d\.\d{5}$', t) for t in texts):
        add('health.networkSynchronization text', *texts, verdict='mismatch')
    a, b = rows(o['metrics']['raw']), rows(m['metrics']['raw'])
    add('metrics.names and types', [r[:2] for r in a], [r[:2] for r in b])
    add('metrics.spaces', sorted({r[2] for r in a}), sorted({r[2] for r in b}))
    theirs, ours = {r[0]: r[3] for r in a}, {r[0]: r[3] for r in b}
    for name in {**theirs, **ours}:
        x, y = theirs.get(name), ours.get(name)
        if x is None or y is None:
            add(f'metrics.{name}', x, y, verdict='mismatch')
            continue
        verdict = classify(f'metrics.{name}', float(x), float(y))
        add(f'metrics.{name}', x, y, verdict='format' if verdict == 'match' and x != y else verdict)
    return out


class Steps:
    """Reads both servers and records each difference."""

    def __init__(self, contract):
        self.contract, self.steps, self.begin = contract, [], time.monotonic()

    def take(self, name, active=0, note=None):
        snaps = {who: settle(port, active) for who, port in PORTS.items()}
        problems = {}
        for who, snap in snaps.items():
            sample = {'path': '/health', 'status': snap['health']['status'], 'body': health(snap)}
            problems[who] = [f'{p.kind} {p.path}: {p.detail}'
                             for p in contracts.check_http(self.contract, sample, [])[2]]
        step = {'step': name, 'seconds': round(time.monotonic() - self.begin, 2),
                'counters': {who: counters(s) for who, s in snaps.items()},
                'differences': compare(snaps['ogmios'], snaps['marrow']), 'contract_problems': problems, **snaps}
        if note:
            step['note'] = note
        self.steps.append(step)
        shown = {who: (s['health']['status'], health(s)['networkSynchronization'],
                       *(health(s)['metrics'][k] for k in COUNTERS)) for who, s in snaps.items()}
        print(f'  {name}: status, sync, active, connections, messages, unrouted: ogmios {shown["ogmios"]} '
              f'marrow {shown["marrow"]}{" UNSETTLED" if any("unsettled" in s for s in snaps.values()) else ""}',
              flush=True)


def close(session):
    """A close with the handshake of RFC 6455: send the close frame, read the echo."""
    session.frame(8, b'\x03\xe8')
    try:
        while len(head := session.stream.read(2)) == 2:
            length = head[1] & 0x7f
            if length >= 126:
                length = int.from_bytes(session.stream.read(2 if length == 126 else 8), 'big')
            session.stream.read(length)
            if head[0] & 0x0f == 8:
                break
    finally:
        session.stream.close()
        session.socket.close()


def tip_read(session):
    replies = [session.call(method) for method in ('queryNetwork/tip', 'queryLedgerState/tip')]
    return [{'slot': r['result']['slot'], 'id': r['result']['id'][:16]} for r in replies]


def lifecycle(steps, point):
    """One WebSocket connects, reads the tip, closes; then the next one connects."""
    steps.take('0: before any WebSocket')
    lengths = {who: [] for who in PORTS}
    reads = {who: [] for who in PORTS}
    for label, hold in (('A', 2.0), ('B', 0.0)):
        sessions = {}
        for who, port in PORTS.items():
            before = time.monotonic()
            sessions[who] = (ogmios.Session(port), before, time.monotonic())
        steps.take(f'{label}: open, nothing sent', 1)
        for who, (session, _, _) in sessions.items():
            reads[who].extend(tip_read(session))
        steps.take(f'{label}: after queryNetwork/tip and queryLedgerState/tip', 1)
        time.sleep(hold)
        ends = {}
        for who, (session, _, _) in sessions.items():
            ends[who] = time.monotonic()
            close(session)
        steps.take(f'{label}: closed')
        # A server ends the session after the close echo, and before it reports 0 open sessions.
        for who, (_, before, opened) in sessions.items():
            lengths[who].append([round((ends[who] - opened) * 1000), round((time.monotonic() - before) * 1000)])
    want = {'slot': point['slot'], 'id': point['hash'][:16]}
    return {'client_session_bounds_ms': lengths,
            'tip_reads_equal_stock_tip': {who: all(r == want for r in reads[who]) for who in PORTS},
            'durations': durations(steps.steps, lengths)}


def durations(steps, lengths):
    """Each server's reported durations against the client's bounds of its own two sessions (100 ms slack)."""
    out = {}
    by_name = {s['step']: s for s in steps}
    inside = lambda v, bounds: bounds[0] - 100 <= v <= bounds[1] + 100
    for who, (a, b) in lengths.items():
        first = by_name['A: closed']['counters'][who]['sessionDurations']
        both = by_name['B: closed']['counters'][who]['sessionDurations']
        shorter, longer = sorted((a, b))
        mean = [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2]
        out[who] = {'after_A': first, 'after_B': both,
                    'mean_ok': inside(first['mean'], a) and inside(both['mean'], mean),
                    'min_ok': inside(first['min'], a) and inside(both['min'], shorter),
                    'max_ok': inside(first['max'], a) and inside(both['max'], longer)}
    return out


def post(body, path='/', length=None, extra=''):
    return (f'POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n{extra}'
            f'Content-Length: {len(body) if length is None else length}\r\n\r\n').encode() + body


def upgrade(method='GET', connection='Connection: Upgrade\r\n', version=13):
    return (f'{method} / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n{connection}'
            f'Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: {version}\r\n\r\n').encode()


def status_line(port, request):
    """Sends `request`, reads the status line of the answer and closes."""
    with socket.create_connection(('127.0.0.1', port), timeout=10) as sock:
        sock.sendall(request)
        with sock.makefile('rb') as stream:
            return stream.readline().decode().strip()


def messages(*texts):
    def action(port):
        session = ogmios.Session(port)
        replies = []
        for text in texts:
            session.frame(1, text.encode())
            reply = session.receive()
            replies.append(reply.get('error', {}).get('code', 'result'))
        close(session)
        return replies
    return action


def ping_then_tip(port):
    session = ogmios.Session(port)
    session.frame(9, b'ping')
    first, second = session.read(2)
    session.read(second & 0x7f)
    tip_read(session)
    close(session)
    return f'opcode {first & 0x0f} answers the ping'


def abrupt(port):
    session = ogmios.Session(port)
    tip_read(session)
    session.stream.close()
    session.socket.shutdown(socket.SHUT_RDWR)
    session.socket.close()
    return 'closed'


def websocket_closed(port):
    session = ogmios.Session(port)
    session.frame(1, UTXO)
    session.stream.close()
    session.socket.close()
    return 'closed'


def post_tip(port):
    status, headers, data = http_call(port, 'POST', '/', {'Content-Type': 'application/json'}, TIP)
    return [status, headers.get('content-type'), json.loads(data)['result']['slot']]


def stopped_post(sent):
    """A POST / that declares a tip read, sends `sent` bytes of it and closes after a second."""
    def action(port):
        with socket.create_connection(('127.0.0.1', port), timeout=10) as sock:
            sock.sendall(post(TIP[:sent], length=len(TIP)))
            time.sleep(1)
            return {'activeConnections while open': counters(snapshot(port))['activeConnections']}
    return action


def pipelined(port):
    with socket.create_connection(('127.0.0.1', port), timeout=30) as sock:
        sock.sendall(post(TIP) + post(TIP, extra='Connection: close\r\n'))
        with sock.makefile('rb') as stream:
            return f'{stream.read().count(b"HTTP/1.1 200")} replies of 200'


def post_closed(port):
    with socket.create_connection(('127.0.0.1', port), timeout=10) as sock:
        sock.sendall(post(UTXO))
    return 'closed'


# A dict answer holds counters that the action read: they must be equal as well.
PROBES = (
    ('HTTP POST / with queryNetwork/tip', post_tip),
    ('WebSocket: the same text that is not JSON, twice', messages('x', 'x')),
    ('WebSocket: unknown method', messages('{"jsonrpc":"2.0","method":"queryNetwork/nothing","id":1}')),
    ('WebSocket: known method, parameter of the wrong type', messages(
        '{"jsonrpc":"2.0","method":"queryLedgerState/utxo","params":{"outputReferences":5},"id":1}')),
    ('WebSocket: ping, then two tip reads', ping_then_tip),
    ('WebSocket: two tip reads, TCP closed with no close frame', abrupt),
    ('WebSocket: utxo, closed before the reply', websocket_closed),
    ('POST / with half a body, closed after 1 s', stopped_post(10)),
    ('POST / with a head and no body, closed after 1 s', stopped_post(0)),
    ('POST / with text that is not JSON',
     lambda port: status_line(port, post(b'nope', extra='Connection: close\r\n'))),
    ('POST / twice on one connection, sent together', pipelined),
    ('POST / utxo, closed before the reply', post_closed),
    ('POST /?x with a tip read', lambda port: status_line(port, post(TIP, '/?x', extra='Connection: close\r\n'))),
    ('upgrade with Sec-WebSocket-Version 8', lambda port: status_line(port, upgrade(version=8))),
    ('upgrade without Connection: upgrade', lambda port: status_line(port, upgrade(connection=''))),
    ('upgrade with POST', lambda port: status_line(port, upgrade('POST'))),
)


def side_probes():
    """Counter changes of one action each, measured between two settled reads."""
    out = []
    for name, action in PROBES:
        before = {who: counters(settle(port, 0)) for who, port in PORTS.items()}
        answers = {who: action(port) for who, port in PORTS.items()}
        after = {who: counters(settle(port, 0)) for who, port in PORTS.items()}
        delta = {who: {k: after[who][k] - before[who][k] for k in COUNTERS} for who in PORTS}
        same = delta['ogmios'] == delta['marrow'] and (
            not isinstance(answers['ogmios'], dict) or answers['ogmios'] == answers['marrow'])
        out.append({'probe': name, 'answers': answers, 'delta': delta, 'class': 'match' if same else 'mismatch'})
        shown = {who: ' '.join(f'{delta[who][k]:+}' for k in COUNTERS) for who in PORTS}
        print(f'  probe {name}: ogmios {shown["ogmios"]} marrow {shown["marrow"]} {answers}', flush=True)
    return out


SURFACE = [('GET', p, h) for p in ('/health', '/metrics') for h in (
    {}, {'Accept': 'application/json'}, {'Accept': 'text/plain'},
    {'Accept': 'application/openmetrics-text'}, {'Accept': '*/*'}, {'Accept': 'application/xml'})]
SURFACE += [(m, p, {}) for m in ('HEAD', 'POST', 'PUT', 'DELETE', 'OPTIONS') for p in ('/health', '/metrics')]
SURFACE += [('GET', p, {}) for p in ('/health?probe=1', '/metrics?probe=1', '/health/', '/metrics/', '/Health')]


def surface():
    out = []
    headers = ('content-type', 'access-control-allow-origin', 'access-control-allow-methods',
               'access-control-allow-headers', 'allow')
    for method, path, sent in SURFACE:
        got = {}
        for who, port in PORTS.items():
            status, received, data = http_call(port, method, path, sent)
            got[who] = {'status': status, 'body': bool(data), **{h: received[h] for h in headers if h in received}}
        a, b = got['ogmios'], got['marrow']
        if a['status'] != b['status'] or a['body'] != b['body'] or a['body'] and a.get('content-type') != b.get(
                'content-type') or any(b.get(h) != a[h] for h in headers if h in a):
            verdict = 'mismatch'
        else:
            verdict = 'match' if a == b else 'extra headers'
        out.append({'request': f'{method} {path}', 'accept': sent.get('Accept'), **got, 'class': verdict})
    return out


def marrow_command(args, config, topology, database, sock):
    if args.mode == 'run':
        return [args.marrow, 'run', '--config', config, '--database-path', database, '--host-addr', '127.0.0.1',
                '--port', str(relay.RELAY_PORT), '--topology', topology, '--socket-path', sock,
                '--ogmios-port', str(MARROW_PORT)]
    return [args.marrow, 'serve', '--cardano-config', config, '--topology', topology, '--data-dir', database,
            '--socket-path', sock, '--bind-addr', '127.0.0.1', '--port', str(relay.RELAY_PORT),
            '--peer-sharing=false', '--storage-mode', 'core', '--ogmios-host', '127.0.0.1',
            '--ogmios-port', str(MARROW_PORT)]


def wait_health(port, check, timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        try:
            _, _, data = http_call(port, 'GET', '/health')
            if check(json.loads(data)):
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        if time.monotonic() > deadline:
            raise RuntimeError(f'port {port}: /health did not reach the wanted state in {timeout} s')
        time.sleep(0.1)


def tip_time(session, point):
    """(Unix second of the system start, of the tip slot), from the stock node's era history."""
    start = session.call('queryNetwork/startTime')['result']
    start = calendar.timegm(time.strptime(start[:19], '%Y-%m-%dT%H:%M:%S'))
    for era in session.call('queryLedgerState/eraSummaries')['result']:
        if era['start']['slot'] <= point['slot'] and (not era.get('end') or point['slot'] < era['end']['slot']):
            length = era['parameters']['slotLength']['milliseconds']
            relative = era['start']['time']['seconds'] + (point['slot'] - era['start']['slot']) * length // 1000
            return start, start + relative
    raise RuntimeError('no era holds the tip')


def later_start(config, work, start):
    """A copy of the node configuration whose Shelley genesis starts at `start`; only Ogmios reads it."""
    folder = work / 'later-start'
    shutil.copytree(config.parent, folder)
    copy = folder / config.name
    name = re.search(r'ShelleyGenesisFile"?\s*:\s*"?([^"\s,}]+)', copy.read_text())[1]
    genesis = json.loads((folder / name).read_text())
    genesis['systemStart'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(start))
    (folder / name).write_text(json.dumps(genesis))
    return copy


def labclock(work, second):
    """tools/reference/labclock.c: the process under test sees a wall clock that starts at `second`."""
    library = work / 'clock.so'
    subprocess.run([os.getenv('CC', 'cc'), '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                    f'-DLAB_UNIX_SECOND={second}', ROOT / 'tools/reference/labclock.c', '-o', library, '-ldl'],
                   check=True)
    return dict(os.environ, LD_PRELOAD=str(library))


class Lab:
    def __init__(self, args, work):
        self.args, self.work = args, work
        self.info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
        if self.info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
            raise SystemExit('run this check inside the private reference lab')
        self.point = self.info['tip']
        self.config = Path(os.environ['REFERENCE_CONFIG'])
        self.executable = ogmios7.binary(Path(os.environ.get('MARROW_CACHE', Path.home() / '.cache/marrow/m0')))
        self.contract = contracts.load(contracts.cache_root(None), contracts.load_pins())[0]
        self.version = 23 if self.info['profile'].startswith('cardano-') else \
            18 if self.info['profile'].startswith('prime-') else 20

    def ogmios(self, config, sock, label):
        return ogmios.Server(self.executable, sock, config, REFERENCE_PORT, self.work / f'{label}-ogmios.log')

    def marrow(self, label, port, env=None):
        topology = self.work / f'{label}-topology.json'
        topology.write_text(json.dumps(relay.topology(self.info['profile'], port)))
        sock = self.work / f'{label}.socket'
        database = self.work / ('origin-db' if label == 'origin' else 'ledger')
        command = marrow_command(self.args, self.config, topology, database, sock)
        return sock, relay.running(command, self.work, f'{label}-marrow', signal.SIGTERM, env=env)

    def at_tip(self, process, sock):
        relay.wait_tip(process, sock, self.info['magic'], self.version,
                       [self.point['slot'], bytes.fromhex(self.point['hash'])], 600)
        wait_health(MARROW_PORT, lambda body: body['lastKnownTip'] != 'origin')

    def tip_state(self):
        steps = Steps(self.contract)
        sock, marrow = self.marrow('tip', self.info['port'])
        with marrow as process:
            self.at_tip(process, sock)
            server = self.ogmios(ogmios7.configuration(self.config, self.work), self.info['socket'], 'tip')
            try:
                server.wait(self.point['slot'], 60)
                matrix = surface()
                result = lifecycle(steps, self.point)
                result.update(surface=matrix, probes=side_probes())
                steps.take('after the probes')
                with ogmios.Session(REFERENCE_PORT) as session:
                    self.start, self.tip_unix = tip_time(session, self.point)
                relay.check_running(process)
            finally:
                server.stop()
        return {**result, 'steps': steps.steps}

    def synced_state(self):
        steps = Steps(self.contract)
        # Ogmios computes the value when its tip changes: 20 s past the tip at its start. Marrow computes
        # it at each request: 1 s past the tip at process start leaves 59 s for its start.
        config = later_start(self.config, self.work, int(time.time()) - (self.tip_unix - self.start) - 20)
        server = self.ogmios(config, self.info['socket'], 'synced')
        try:
            server.wait(self.point['slot'], 60)
            sock, marrow = self.marrow('synced', self.info['port'], labclock(self.work, self.tip_unix + 1))
            started = time.monotonic()
            with marrow as process:
                self.at_tip(process, sock)
                steps.take('synced: first read', note=f'{time.monotonic() - started:.1f} s after Marrow started')
                time.sleep(max(0, 66 - (time.monotonic() - started)))
                steps.take('synced: no new block, 66 s after Marrow started',
                           note=f'{time.monotonic() - started:.1f} s after Marrow started')
                relay.check_running(process)
        finally:
            server.stop()
        return {'ogmios_systemStart': 'moved so that now - systemStart = tip time + 20 s at its start',
                'marrow_clock': 'tip time + 1 s at process start', 'steps': steps.steps}

    def origin_state(self):
        steps = Steps(self.contract)
        node = Path(os.environ['REFERENCE_CLI']).with_name('cardano-node')
        sock = self.work / 'origin-node.socket'
        topology = self.work / 'origin-node-topology.json'
        topology.write_text(json.dumps(reference.EMPTY_TOPOLOGY))
        reader, writer = os.pipe()
        ipc = (os.fdopen(reader, 'rb'), os.fdopen(writer, 'wb'))
        command = [node, 'run', '--config', self.config, '--topology', topology, '--database-path',
                   self.work / 'origin-node-db', '--socket-path', sock, '--host-addr', '127.0.0.1',
                   '--port', '24653', '--shutdown-ipc', str(reader)]
        try:
            with relay.running(command, self.work, 'origin-node', ipc=ipc) as stock:
                deadline = time.monotonic() + 120
                while not sock.exists():
                    relay.check_running(stock)
                    if time.monotonic() > deadline:
                        raise RuntimeError('the second stock node opened no socket')
                    time.sleep(0.2)
                (self.work / 'origin-config').mkdir()
                server = self.ogmios(ogmios7.configuration(self.config, self.work / 'origin-config'), sock, 'origin')
                try:
                    wait_health(REFERENCE_PORT, lambda body: body['connectionStatus'] == 'connected', 120)
                    # Port 9 has no listener in the private network: Marrow stays at the origin.
                    _, marrow = self.marrow('origin', 9)
                    with marrow as process:
                        wait_health(MARROW_PORT, lambda body: True, 120)
                        time.sleep(1)
                        steps.take('origin')
                        relay.check_running(process)
                finally:
                    server.stop()
        finally:
            for end in ipc:
                end.close()
        return {'steps': steps.steps}


def summary(mode, states):
    """Each difference once for each state, field and reason, with its first example."""
    out = {}

    def add(state, field, verdict, a, b, step):
        reason = intended(mode, state, field, a, b) if verdict == 'mismatch' else None
        if not reason and verdict == 'mismatch' and step == 'after the probes':
            reason = intended(mode, 'probe totals', field, a, b)
        entry = out.setdefault((state, field, verdict, reason), {
            'state': state, 'field': field, 'class': verdict, 'ogmios': a, 'marrow': b, 'steps': []})
        if reason:
            entry['intended'] = reason
        entry['steps'].append(step)

    for state, result in states.items():
        for step in result['steps']:
            for item in step['differences']:
                add(state, item['field'], item['class'], item['ogmios'], item['marrow'], step['step'])
            for who, problems in step['contract_problems'].items():
                for problem in problems:
                    add(state, f'contract {who}', 'mismatch', problem if who == 'ogmios' else None,
                        problem if who == 'marrow' else None, step['step'])
            if 'unsettled' in step['marrow']:
                add(state, 'unsettled', 'mismatch', None, step['marrow']['unsettled'], step['step'])
        for row in result.get('surface', ()):
            if row['class'] != 'match':
                add('surface', row['request'], row['class'], row['ogmios'], row['marrow'], 'surface')
        for probe in result.get('probes', ()):
            if probe['class'] != 'match':
                add('probe', probe['probe'], probe['class'], probe['delta']['ogmios'], probe['delta']['marrow'],
                    'probe')
    return sorted(out.values(), key=lambda e: (e['class'], e['state'], e['field']))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--mode', choices=('run', 'serve'), required=True)
    parser.add_argument('--marrow', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--states', default='tip,synced,origin', help='synced needs tip before it')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='hc-') as directory:
        lab = Lab(args, Path(directory))
        version = subprocess.run([lab.executable, 'version'], capture_output=True, text=True).stdout.strip()
        states = {}
        for name in args.states.split(','):
            print(f'{args.mode}: state {name}', flush=True)
            states[name] = getattr(lab, f'{name}_state')()
        found = summary(args.mode, states)
        failures = [e for e in found if e['class'] == 'mismatch' and 'intended' not in e]
        for name, result in states.items():
            if 'durations' in result:
                measured = result['durations']['marrow']
                if not (measured['mean_ok'] and measured['min_ok'] and measured['max_ok']):
                    failures.append({'state': name, 'field': 'durations', 'marrow': measured})
                if not result['tip_reads_equal_stock_tip']['marrow']:
                    failures.append({'state': name, 'field': 'tip reads', 'marrow': False})
        report = {'schema': 'marrow-ogmios-health/2', 'mode': args.mode, 'network': lab.info['profile'],
                  'stock_node': lab.info['node'], 'chunks': lab.info['chunks'], 'point': lab.point,
                  'ogmios': {'version': version, 'archive_sha256': ogmios7.ARCHIVE[1],
                             'binary_sha256': reference.sha256(lab.executable)},
                  'marrow_sha256': reference.sha256(args.marrow), 'client_sha256': reference.sha256(__file__),
                  'command': sys.argv, 'not_observed': NOT_OBSERVED, 'failures': failures, 'summary': found,
                  'states': states}
    with args.out.open('x') as stream:
        json.dump(report, stream, indent=1)
        stream.write('\n')
    for entry in found:
        if 'intended' in entry:
            print(f'intended: {entry["state"]} {entry["field"]}: {entry["intended"]}', flush=True)
    for entry in failures:
        print(f'UNEXPECTED: {entry["state"]} {entry["field"]}: ogmios={json.dumps(entry.get("ogmios"))[:160]} '
              f'marrow={json.dumps(entry.get("marrow"))[:160]}', flush=True)
    print('other differences:', json.dumps(sorted({(e['class'], e['field']) for e in found
                                                   if e['class'] != 'mismatch'})))
    print(f'{args.mode}: {len(failures)} unexpected differences')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
