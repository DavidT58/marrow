#!/usr/bin/env python3
"""How long a relay waits after TxSubmission2 MsgInit on an inbound connection before it asks
for transaction ids, with the pinned stock releases and profiles.

    python3 tests/tx_init_delay.py [--marrow PATH] [--only REGEX] [--jobs N]

Each case starts one relay without peers on an empty database in a new user and network namespace
with loopback only, opens a node-to-node connection to it (versions 14 and 15), sends MsgInit and
measures the time to the blocking MsgRequestTxIds. KeepAlive runs on the connection all the time.
The lab sends no transaction. The first request is exact: blocking, nothing to acknowledge and 3
ids for cardano-node and Marrow `run`, 10 ids for Dingo and Marrow `serve`.

Cases per pinned cardano-node release, each with its real profile: as it is (default), with
TxSubmissionInitDelay 0 (a setting of node 11; node 10 has none), 2.5 s on node 11, MsgInit
10 s after the handshake (the delay starts with MsgInit), and an initiator-only peer on node 11.
The inventory case (node 11, delay 0) also announces 3 real ids: the relay asks for 2 bodies and
then for 3 more ids. The serve case is stock Dingo 0.103.3, which asks at once.

With --marrow each case also runs on that executable (`run`, `serve` for the serve case), and it
must do the same as the stock relay, with its delay. Exit status 1 when a case fails.

The releases and profiles come from $MARROW_CACHE (default ~/.cache/marrow/m0); a missing file is
fetched before the first namespace.
"""
import argparse
import collections
import dataclasses
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests')] + [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster')]
from duplex import KEEP_ALIVE, TX_SUBMISSION, Stream, frame
import peers
import reference

CACHE = Path(os.environ.get('MARROW_CACHE') or Path.home() / '.cache/marrow/m0').resolve()
MANIFEST = json.loads(reference.MANIFEST.read_bytes())
PROFILES = {entry['name']: entry for entry in MANIFEST['profiles']}
# One profile of each pinned cardano-node release, the release of its profile.
NODE_PROFILES = ('prime-testnet', 'vector-testnet', 'vector-mainnet', 'cardano-preprod')
PORT = 3001
PING = 5.0  # seconds between the KeepAlive pings
PONG = 5.0  # the longest wait for a KeepAlive reply
LIMIT = 90.0  # the longest wait for MsgRequestTxIds after MsgInit
DEFER = 10.0  # seconds from the handshake to a deferred MsgInit
QUIET = 2.0  # seconds without a new request that end the inventory trial
EARLY, LATE = 0.2, 1.5  # how much a measured delay may miss the expected one
# V1 requests the three fixture bodies in transaction-id order, in two
# batches. It does not wait for either batch before asking for more ids.
INVENTORY = [['txs', [0, 2]], ['ids', False, 0, 3], ['txs', [1]], ['ids', False, 0, 3]]


@dataclasses.dataclass(frozen=True)
class Case:
    name: str
    profile: str
    expected: float  # seconds from MsgInit to the blocking request of the stock relay
    setting: float | None = None  # TxSubmissionInitDelay added to the configuration
    defer: float = 0.0  # seconds from the handshake to MsgInit
    initiator_only: bool = False
    serve: bool = False
    announce: bool = False  # announce three ids after the first request

    @property
    def first_request(self):
        """The exact first MsgRequestTxIds: Dingo asks for 10 ids, cardano-node for 3."""
        return [0, True, 0, 10 if self.serve else 3]


def release(name):
    return PROFILES[name]['reference']['node']


def cases():
    for name in NODE_PROFILES:
        node = release(name)
        yield Case(f'{node}:default', name, 60)
        # Node 11 reads TxSubmissionInitDelay; node 10 has no such setting and keeps 60 s.
        yield Case(f'{node}:zero', name, 0 if node.startswith('11.') else 60, setting=0)
    yield Case('11.2.4:fraction', 'cardano-preprod', 2.5, setting=2.5)
    for name in ('vector-mainnet', 'cardano-preprod'):
        yield Case(f'{release(name)}:deferred', name, 60, defer=DEFER)
    yield Case('11.2.4:initiator-only', 'cardano-preprod', 60, initiator_only=True)
    yield Case('11.2.4:inventory', 'cardano-preprod', 0, setting=0, announce=True)
    yield Case('serve:default', 'vector-testnet', 0, serve=True)


def stock_reply_tx_ids():
    """A stock MsgReplyTxIds of pkg/txwire/fixtures_tests.blood: three real payments of Cardano
    mainnet, with their sizes."""
    text = (ROOT / 'pkg/txwire/fixtures_tests.blood').read_text()
    return bytes.fromhex(re.search(r'STOCK_REPLY_TX_IDS: str = "([0-9a-f]+)"', text)[1])


def set_delay(config, seconds):
    text = config.read_text()
    if text.lstrip().startswith('{'):  # the configuration envelope of node 11
        envelope = json.loads(text)
        envelope['Configuration'].setdefault('Network', {})['TxSubmissionInitDelay'] = seconds
        config.write_text(json.dumps(envelope, indent=1))
    else:
        config.write_text(f'{text}\nTxSubmissionInitDelay: {seconds}\n')


def command(case, target, program, folder):
    """The argv of the relay of `case`; `target` is 'stock' or 'marrow'."""
    config = folder / 'config' / PROFILES[case.profile]['config']['path']
    if case.setting is not None:
        set_delay(config, case.setting)
    legacy = PROFILES[case.profile]['peers'] == 'legacy-producers' and not case.serve
    (folder / 'topology.json').write_text(json.dumps({'Producers': []} if legacy else reference.EMPTY_TOPOLOGY))
    common = ['--topology', folder / 'topology.json', '--socket-path', folder / 's', '--port', str(PORT)]
    if not case.serve:
        return [program, 'run', '--config', config, '--database-path', folder / 'db',
                '--host-addr', '127.0.0.1', *common]
    shutil.copyfile(ROOT / f'fixtures/operator/relay-{case.profile}.yaml', folder / 'dingo.yaml')
    argv = [program, 'serve', '--config', folder / 'dingo.yaml', '--data-dir', folder / 'db', *common]
    # Dingo needs the Vector configuration and shares peers by default; Marrow has the first.
    return argv + ['--peer-sharing=false', '--cardano-config', config] if target == 'stock' else argv


def connect(node):
    end = time.monotonic() + 120
    while True:
        try:
            return socket.create_connection(('127.0.0.1', PORT), timeout=10)
        except ConnectionRefusedError:
            assert node.poll() is None, f'the relay stopped with status {node.returncode}'
            assert time.monotonic() < end, 'no relay listener within 120 s'
            time.sleep(0.1)


def converse(sock, magic, case):
    """MsgInit of TxSubmission2 on a new connection, then the time to the relay's first request;
    with `case.announce`, three ids and what the relay asks next."""
    stream = Stream('the relay', sock)
    data = [magic, case.initiator_only, 0, False]  # no peer sharing, no query
    sock.sendall(frame(0, 0, [0, {14: data, 15: data}]))
    announcement = stock_reply_tx_ids() if case.announce else b''
    version = accepted = init = request = final = None
    follow, settled = [], 0.0  # the requests after the announcement, and when they are all in
    pings, replies, cookie, next_ping = {}, [], 0, 0.0
    others = collections.Counter()
    end = time.monotonic() + 30  # the handshake
    while True:
        now = time.monotonic()
        assert now < end, f'no {"MsgRequestTxIds" if init else "handshake"} in time'
        if request is not None and final is None and now >= settled:
            final, next_ping = cookie + 1, now  # one more round trip: the connection is still good
        if version is not None:
            if init is None and now >= accepted + case.defer:
                init, end = now, now + LIMIT
                sock.sendall(frame(0, TX_SUBMISSION, [6]))
            if now >= next_ping:
                cookie += 1
                pings[cookie], next_ping = now, now + PING
                sock.sendall(frame(0, KEEP_ALIVE, [0, cookie]))
        assert not pings or now - min(pings.values()) < PONG, f'no KeepAlive reply within {PONG} s'
        wake = [end] + [sent + PONG for sent in pings.values()]
        if version is not None:
            wake.append(next_ping)
            if init is None:
                wake.append(accepted + case.defer)
            if request is not None and final is None:
                wake.append(settled)
        if not select.select([sock], [], [], max(0, min(wake) - now))[0]:
            continue
        received = stream.read()
        arrived = time.monotonic()
        for mode, protocol, sdu in received:
            for message in stream.messages(mode, protocol, sdu):
                if protocol == 0:
                    assert mode == 1 and message[0] == 1, f'the relay refused the handshake: {message}'
                    version, accepted, next_ping = message[1], arrived, arrived + 1
                elif (mode, protocol) == (1, KEEP_ALIVE):
                    assert message[0] == 1 and message[1] in pings, f'KeepAlive answered {message}'
                    replies.append((arrived, arrived - pings.pop(message[1])))
                elif (mode, protocol) == (1, TX_SUBMISSION):
                    assert init is not None, f'TxSubmission2 message {message} before MsgInit'
                    if request is None:
                        request, settled = (message, arrived), arrived
                        if announcement:
                            sock.sendall(struct.pack('>IHH', 0, TX_SUBMISSION, len(announcement)) + announcement)
                            settled = arrived + QUIET
                    else:
                        assert case.announce, f'TxSubmission2 message {message} out of turn'
                        follow.append(message)
                        settled = arrived + QUIET
                elif (mode, protocol, message[0]) == (0, KEEP_ALIVE, 0):
                    sock.sendall(frame(1, KEEP_ALIVE, [1, message[1]]))
                else:  # a mini-protocol that the relay starts on a duplex connection
                    others[f'{protocol}:{message[0]}'] += 1
        if final is not None and cookie >= final and final not in pings:
            break
    message, at = request
    assert (len(message) == 4 and message[0] == 0 and message[1] is True and message[2] == 0
            and type(message[3]) is int and message[3] > 0), f'not a first blocking MsgRequestTxIds: {message}'
    during = sum(init < t <= at for t, _ in replies)
    assert during >= int((at - init) // PING) - 1, f'{during} KeepAlive replies in {at - init:.1f} s'
    announced = [entry[0] for entry in peers.decode(announcement)[0][1]] if announcement else []
    return {'version': version, 'delay': at - init, 'handshake': at - accepted, 'request': message,
            'follow': [shape(entry, announced) for entry in follow], 'keepalives': during,
            'rtt': max(rtt for _, rtt in replies), 'others': others}


def shape(message, announced):
    """MsgRequestTxs as the indices of the announced ids; MsgRequestTxIds as blocking, ack, req."""
    if message[0] == 2:
        return ['txs', [announced.index(entry) for entry in message[1]]]
    assert message[0] == 0, f'not a request of TxSubmission2: {message}'
    return ['ids', *message[1:]]


def run_case(case, target, program, folder):
    """One relay and one connection to it; this process has a network namespace of its own."""
    for relative, source in reference.profile_files(CACHE, PROFILES[case.profile]):
        (folder / 'config' / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, folder / 'config' / relative)
    env = {'PATH': os.defpath, 'HOME': str(folder), 'MARROW_CACHE': str(CACHE),
           **{key: os.environ[key] for key in ('LD_LIBRARY_PATH', 'BLOOD_THREADS') if key in os.environ}}
    with open(folder / 'log', 'wb') as log:
        node = subprocess.Popen(['setpriv', '--pdeathsig', 'KILL', '--', *command(case, target, program, folder)],
                                cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=log,
                                stderr=subprocess.STDOUT)
    try:
        with connect(node) as sock:
            return converse(sock, PROFILES[case.profile]['network_magic'], case)
    except Exception as error:
        tail = (folder / 'log').read_text(errors='replace')[-2000:]
        raise AssertionError(f'{error}\n{tail}') from error
    finally:
        node.kill()
        node.wait()


def worker(name, target, program, folder):
    assert {interface for _, interface in socket.if_nameindex()} == {'lo'}, 'a worker needs its own namespace'
    folder = Path(folder)
    try:
        case = next(case for case in cases() if case.name == name)
        result = run_case(case, target, program, folder)
    except Exception as error:
        result = {'error': f'{type(error).__name__}: {error}'}
    (folder / 'result.json').write_text(json.dumps(result))
    return 0


def describe(result):
    if 'error' in result:
        return result['error']
    follow = f', after 3 ids {result["follow"]}' if result['follow'] else ''
    others = f', other messages from the relay {result["others"]}' if result['others'] else ''
    return (f'{result["request"]} {result["delay"]:.3f} s after MsgInit ({result["handshake"]:.3f} s after '
            f'the handshake, version {result["version"]}){follow}, {result["keepalives"]} KeepAlive replies '
            f'during the delay, slowest {result["rtt"] * 1000:.0f} ms{others}')


def within(result, expected):
    return 'error' not in result and expected - EARLY <= result['delay'] <= expected + LATE


def stock_programs(selected):
    """release or 'dingo' -> the pinned stock program, checked against its pinned identity."""
    programs = {}
    for case in selected:
        key = 'dingo' if case.serve else release(case.profile)
        if key in programs:
            continue
        if key == 'dingo':
            folder = reference.unpacked(CACHE, 'dingo-0.103.3', reference.DINGO_URL, reference.DINGO_SHA256,
                                        ['dingo'])
            programs[key] = folder / 'dingo'
            identity, pinned = subprocess.check_output([programs[key], 'version'], text=True), '0.103.3'
        else:
            pin = reference.release(MANIFEST, key)
            folder = reference.unpacked(CACHE, f'cardano-node-{key}', pin['url'], pin['sha256'],
                                        ['./bin/cardano-node'])
            programs[key] = folder / 'cardano-node'
            identity = subprocess.check_output([programs[key], '--version'], text=True)
            pinned = next(entry['commit'] for entry in MANIFEST['releases'] if entry['node'] == key)
        assert pinned in identity, f'{programs[key]} is not the pinned {key}: {identity}'
        print(f'stock {key}: {" ".join(identity.split())}', flush=True)
    return programs


def start(case, target, program, folder):
    """One case in a new user and network namespace with loopback only."""
    folder.mkdir()
    argv = [sys.executable, ROOT / 'tools/isolate/isolate.py', 'offline', '--',
            sys.executable, __file__, '--worker', case.name, target, program, folder]
    try:
        status = subprocess.run(argv, timeout=300).returncode
    except subprocess.TimeoutExpired:
        return {'error': 'the worker ran longer than 300 s'}
    path = folder / 'result.json'
    return json.loads(path.read_text()) if path.exists() else {'error': f'the worker ended with status {status}'}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--marrow', type=Path, help='also run each case on this Marrow executable')
    parser.add_argument('--only', default='', help='run the cases whose name matches this regex')
    parser.add_argument('--jobs', type=int, default=32, help='cases at the same time')
    parser.add_argument('--worker', nargs=4, help=argparse.SUPPRESS)  # CASE TARGET PROGRAM FOLDER
    args = parser.parse_args(argv)
    if args.worker:
        return worker(*args.worker)
    selected = [case for case in cases() if re.search(args.only, case.name)]
    assert selected, 'no case selected'
    programs = stock_programs(selected)
    for name in {case.profile for case in selected}:
        reference.profile_files(CACHE, PROFILES[name])  # fetched here, outside the namespaces
    marrow = args.marrow and args.marrow.resolve(strict=True)
    if marrow:
        print(f'marrow {marrow}: sha256 {reference.sha256(marrow)}', flush=True)
    results = {}
    with tempfile.TemporaryDirectory(prefix='txd-', dir='/tmp') as session, ThreadPoolExecutor(args.jobs) as pool:
        jobs = {}
        for case in selected:
            program = programs['dingo' if case.serve else release(case.profile)]
            for target, path in (('stock', program), ('marrow', marrow)):
                if path:
                    folder = Path(session) / str(len(jobs))
                    jobs[pool.submit(start, case, target, path, folder)] = (case, target)
        for done in as_completed(jobs):
            case, target = jobs[done]
            results[case.name, target] = done.result()
            print(f'{case.name} {target}: {describe(done.result())}', flush=True)
    return verdicts(selected, results, marrow is not None)


def verdicts(selected, results, compare):
    failed = []
    for case in selected:
        stock = results[case.name, 'stock']
        if not within(stock, case.expected):
            failed.append(f'{case.name} stock: expected {case.expected} s')
        if compare:
            expected = stock.get('delay', case.expected)
            if not within(results[case.name, 'marrow'], expected):
                failed.append(f'{case.name} marrow: expected {expected:.3f} s')
        for target in ('stock', 'marrow')[:1 + compare]:
            result = results[case.name, target]
            if 'error' in result:
                continue
            if result['request'] != case.first_request:
                failed.append(f'{case.name} {target}: asks {result["request"]}, not {case.first_request}')
            if case.announce and result['follow'] != INVENTORY:
                failed.append(f'{case.name} {target}: requests {result["follow"]}, not {INVENTORY}')
    print(f'\n{"case":24}{"stock delay":>12}{"ids":>5}' + (f'{"marrow delay":>14}{"ids":>5}' if compare else ''))
    for case in selected:
        row = f'{case.name:24}'
        for target, width in (('stock', 12), ('marrow', 14))[:1 + compare]:
            result = results[case.name, target]
            row += f'{"error":>{width}}{"-":>5}' if 'error' in result else (
                f'{result["delay"]:>{width}.3f}{result["request"][3]:>5}')
        print(row)
    for line in failed:
        print(f'FAIL {line}')
    print(f'tx init delay: {len(selected)} cases' + (' with stock and marrow' if compare else ' with stock')
          + (f', {len(failed)} failures' if failed else ', all passed'))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
