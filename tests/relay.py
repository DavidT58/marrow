#!/usr/bin/env python3
"""An origin sync, pinned reader and restart in the private reference network.

    tools/reference/reference.py ... -- python3 tests/relay.py BINARY [--clients]

A stock peer gives the history. An optional stock downstream sees only Marrow.
No public network, credentials, transaction generation or public submission.
"""
import argparse
import calendar
import contextlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster')]
import reference
import n2c
import peers

RELAY_PORT = 24651
DOWNSTREAM_PORT = 24652


def topology(network, port):
    if network.startswith('vector-'):
        return {'Producers': [{'addr': '127.0.0.1', 'port': port, 'valency': 1}] if port else []}
    roots = [{'accessPoints': [{'address': '127.0.0.1', 'port': port}],
              'advertise': False, 'trustable': True, 'hotValency': 1, 'warmValency': 1}]
    return {'localRoots': roots if port else [], 'publicRoots': [],
            'bootstrapPeers': None, 'useLedgerAfterSlot': -1}


def historical_clock(info, work):
    """Keep Genesis historicity checks enabled. Only the process under test
    sees the time of this capture. An old peer's AwaitReply would otherwise
    be cause to disconnect, even with the last body still in flight.
    """
    with n2c.Client(info['socket'], info['magic'], version=23) as stock:
        year, day, picos = n2c.decode(stock.query([1]))
        history = n2c.decode(stock.query([0, [2, [0]]]))
    slot = info['tip']['slot']
    start, _, params = next(row for row in reversed(history) if row[0][1] <= slot)
    genesis = calendar.timegm((year, 1, 1, 0, 0, 0)) + (day - 1) * 86400
    at = genesis + (picos + start[0]) // 10**12 + (slot - start[1]) * params[1] // 1000
    library = work / 'clock.so'
    subprocess.run([os.getenv('CC', 'cc'), '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                    f'-DLAB_UNIX_SECOND={at + 10}', ROOT / 'tools/reference/labclock.c',
                    '-o', library, '-ldl'], check=True)
    print(f'{info["profile"]}: relay wall clock starts ten seconds after slot {slot}', flush=True)
    return dict(os.environ, LD_PRELOAD=str(library))


def private_binary(binary, folder):
    """A copy of `binary` at folder/bin/marrow. A release binary loads its libraries from ../lib, so
    the copy gets them too."""
    (folder / 'bin').mkdir(parents=True)
    executable = folder / 'bin/marrow'
    shutil.copy2(binary, executable)
    library = Path(binary).resolve().parent.parent / 'lib'
    if (library / 'libmarrow_plutus.so').is_file():
        shutil.copytree(library, folder / 'lib')
    return executable


def check_running(process):
    if process.poll() is not None:
        raise RuntimeError(f'{process.args[0]} exited with {process.returncode}')


@contextlib.contextmanager
def running(command, folder, label, stop=signal.SIGINT, ipc=None, env=None):
    path = folder / f'{label}.log'
    with path.open('wb') as log:
        passed = () if ipc is None else (ipc[0].fileno(),)
        proc = subprocess.Popen(command, stdout=log, stderr=log, pass_fds=passed, env=env)
    try:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                if ipc is None:
                    proc.send_signal(stop)
                else:
                    ipc[1].close()
                try:
                    proc.wait(timeout=40)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
        if proc.returncode:
            raise RuntimeError(f'{label} exited with {proc.returncode}')
    except BaseException:
        print(f'{label}: {command}', file=sys.stderr)
        print(path.read_text(errors='replace')[-4500:], file=sys.stderr)
        raise


def point(client):
    return n2c.decode(client.query([3]))  # GetChainPoint of the acquired state


def wait_tip(process, path, magic, version, wanted, timeout):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        check_running(process)
        try:
            with n2c.Client(path, magic, timeout=10, version=version) as client:
                last = point(client)
            if last == wanted:
                return
        except (FileNotFoundError, ConnectionRefusedError):
            pass
        time.sleep(0.1)
    raise RuntimeError(f'{path} did not reach {wanted!r}; last answer {last!r}')


def check_http(port, path, status):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        conn.request('GET', path)
        response = conn.getresponse()
        data = response.read()
        assert response.status == status and data, (path, response.status, data[:256])
        return data
    finally:
        conn.close()


def sync_metrics():
    """Both tracing modes use these names. Only serve adds a network label."""
    result = {}
    for line in check_http(12798, '/metrics', 200).decode().splitlines():
        if line.startswith('marrow_'):
            key, value = line.rsplit(' ', 1)
            result[key.partition('{')[0].removeprefix('marrow_')] = float(value)
    return result


def recovery_health(relay, sock, blocks):
    """Use a prefix long enough to complete requests during startup."""
    deadline = time.monotonic() + 10
    while True:
        check_running(relay)
        try:
            live = json.loads(check_http(12799, '/health', 200))
            break
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)
    assert live['live'] and not live['ready'] and live['reason'] == 'node_starting', live
    assert json.loads(check_http(12799, '/readyz', 503))['reason'] == 'node_starting'
    sync = sync_metrics()
    assert 'validated_slot' not in sync and not sock.exists(), sync
    assert 'indexed_slot' not in sync and 'index_gap_slots' not in sync, sync
    assert 0 <= sync['recovery_height'] <= sync['recovery_target'] == blocks, sync
    assert 0 < sync['disk_available_bytes'] <= sync['disk_capacity_bytes'], sync
    print(f'restart: live but not ready during replay of {blocks} stored blocks', flush=True)


def check_blocks(info, port):
    tip = info['tip']
    with reference.Client(port, info['magic']) as peer:
        peer.find_intersect((tip['slot'], bytes.fromhex(tip['hash'])))
        count = reference.compare_blocks(peer, Path(os.environ['REFERENCE_IMMUTABLE']), info['chunks'])
        assert count > 0
    print(f'{info["profile"]}: stock block samples match over N2N {peer.version}, {count} blocks', flush=True)


def compare_local(path, info, version):
    tip = info['tip']
    queries = [[1], [2], [3], [0, [2, [0]]], [0, [2, [1]]]]
    if tip['era'] == 'Byron':
        queries.append([0, [0, [0, 0]]])
    else:
        era = n2c.ERAS.index(tip['era'])
        for q in [[0], [1], [3], [7], [11], [13], [16], [29], [9, [13]], [9, [7]], [9, [9, [7]]]]:
            queries.append([0, [0, [era, q]]])
    with n2c.Client(info['socket'], info['magic'], version=version) as stock, \
            n2c.Client(path, info['magic'], version=version) as marrow:
        for q in queries:
            expected, actual = stock.query(q), marrow.query(q)
            if expected != actual:
                at = next((i for i, (a, b) in enumerate(zip(expected, actual)) if a != b), min(len(expected), len(actual)))
                raise AssertionError(f'query {q}, v{version}, first difference at {at}: '
                                     f'stock {len(expected)} B {expected[at:at+32].hex()}, '
                                     f'Marrow {len(actual)} B {actual[at:at+32].hex()}')
        # The stock prefix ends at its immutable point, while the relay has a
        # volatile suffix. The same older slot can be too old at one and still
        # queryable at the other. Check each answer against its own window.
        for node in (stock, marrow):
            def switch(payload):
                node.send(n2c.STATE_QUERY, payload)
                return n2c.decode(node.receive(n2c.STATE_QUERY))

            assert switch([11]) == [1]
            anchor = point(node)
            assert switch([6, [tip['slot'], bytes(32)]]) == [2, 1]
            assert switch([8]) == [1]
            older = tip['slot'] - 1
            code = 0 if anchor and older < anchor[0] else 1
            assert switch([6, [older, bytes(32)]]) == [2, code]
            assert switch([0, anchor]) == [1] and point(node) == anchor
            if anchor:
                assert switch([6, []]) == [2, 0]
    print(f'{info["profile"]}: {len(queries)} exact local answers at version {version}', flush=True)


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    name, magic, tip = info['profile'], info['magic'], info['tip']
    if args.modern_clients and (name.startswith('cardano-') or tip['era'] == 'Byron'):
        raise ValueError('the version 23 conversion requires a Shelley-based Prime or Vector tip')
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    version = 23 if name.startswith('cardano-') else 18 if name.startswith('prime-') else 20
    env = historical_clock(info, work) if name.startswith('cardano-') else None
    config = Path(os.environ['REFERENCE_CONFIG'])
    if env:
        # The one isolated upstream is a trusted local root. Peer sharing
        # would make Genesis require five ledger peers, absent in this lab.
        folder = work / 'config'
        shutil.copytree(config.parent, folder)
        config = folder / config.name
        settings = json.loads(config.read_bytes())
        settings['Configuration'].setdefault('Network', {})['PeerSharing'] = False
        config.write_text(json.dumps(settings))
    sock = work / 'node.socket'
    upstream = work / 'topology.json'
    db = work / 'ledger'
    upstream.write_text(json.dumps(topology(name, None)))
    node = [args.binary, 'run', '--config', config, '--host-addr', '127.0.0.1', '--database-path', db]
    if args.mode == 'serve':
        node = [args.binary, 'serve', '--cardano-config', config, '--bind-addr', '127.0.0.1', '--data-dir', db,
                '--peer-sharing=false', '--storage-mode', 'core']
        # We keep the origin acquisition until the end of sync. Once its
        # lease expires there is no block at origin to reopen. Test expiry
        # separately in operator_contract.py, with the stock behavior.
        if args.timeout + 30 > 300:
            lifetime = args.timeout + 30
            node.extend(['--local-state-query-view-max-lifetime', f'{lifetime}s'])
            print(f'{name}: origin view lifetime {lifetime} s for the pinned read', flush=True)
    node += ['--topology', upstream, '--socket-path', sock, '--port', str(RELAY_PORT)]
    with running(node, work, 'marrow', signal.SIGTERM, env=env) as relay:
        wait_tip(relay, sock, magic, version, [], 15)
        # The client holds the origin while the first block and the tip arrive.
        with n2c.Client(sock, magic, version=version) as pinned:
            assert point(pinned) == []
            if args.mode == 'serve':
                origin = sync_metrics()
                assert origin['snapshots'] == 0, 'origin must not retain a database view'
                assert 'indexed_slot' not in origin and 'tip_gap_slots' not in origin, origin
                assert origin['sync_sessions_total'] == origin['sync_departures_total'] == 0, origin
            if name != 'prime-testnet':
                updates = pinned.query([0, [0, [0, 0]]])
            else:
                # Prime testnet starts in Babbage. The whole-state query must
                # still use genesis after the first blocks have arrived.
                epoch = pinned.query([0, [0, [n2c.ERAS.index('Babbage'), [12]]]])
            upstream.write_text(json.dumps(topology(name, info['port'])))
            started = time.monotonic()
            relay.send_signal(signal.SIGHUP)
            wait_tip(relay, sock, magic, version, wanted, args.timeout)
            print(f'{name}: origin to block {tip["block"]} in {time.monotonic()-started:.2f} s', flush=True)
            assert point(pinned) == []
            if name != 'prime-testnet':
                assert pinned.query([0, [0, [0, 0]]]) == updates
            else:
                assert pinned.query([0, [0, [n2c.ERAS.index('Babbage'), [12]]]]) == epoch
            pinned.send(n2c.STATE_QUERY, [9])
            assert n2c.decode(pinned.receive(n2c.STATE_QUERY)) == [1] and point(pinned) == wanted
        check_blocks(info, RELAY_PORT)
        if args.mode == 'serve':
            check_http(12799, '/health', 200)
            check_http(12799, '/readyz', 200 if env else 503)
            sync = sync_metrics()
            assert sync['validated_slot'] == sync['downloaded_slot'] == tip['slot'], sync
            assert sync['indexed_slot'] == tip['slot'] and sync['index_gap_slots'] == 0, sync
            assert sync['sync_sessions_total'] >= 1 and sync['deepest_rollback_blocks'] == 0, sync
            assert sync['sync_peers'] == sync['sync_sessions_total'] - sync['sync_departures_total'], sync
            assert sync['committed_blocks_total'] >= tip['block'], sync
            assert 0 < sync['commit_batches_total'] <= sync['committed_blocks_total'], sync
            for phase in ('validation', 'commit'):
                assert 0 < sync[f'max_{phase}_seconds'] <= sync[f'{phase}_seconds_total'], sync
            stages = ('input', 'selection', 'publication', 'api', 'clients', 'maintenance')
            assert sync['bulk_turns_total'] + sync['tip_turns_total'] > 0, sync
            for mode in ('bulk', 'tip'):
                peak = sync[f'max_{mode}_turn_seconds']
                parts = [sync[f'max_{mode}_turn_{stage}_seconds'] for stage in stages]
                assert abs(sum(parts) - peak) < 1e-8, (parts, peak)
                assert all(t <= sync[f'{mode}_turn_{k}_seconds_total'] for k, t in zip(stages, parts)), sync
                assert (peak > 0.05) == (sync[f'{mode}_turns_over_50ms_total'] > 0), sync
            assert 0 < sync['disk_available_bytes'] <= sync['disk_capacity_bytes'], sync
            assert sync['connections_total'] >= 3 and min(sync['received_bytes_total'], sync['sent_bytes_total']) > 0, sync
            assert sync['state_queries_total'] > 0 and sync['state_query_seconds_total'] > 0, sync
            assert sync['mempool_capacity_bytes'] == 1_048_576 and sync['mempool_revalidation_queue'] == 0, sync
            # The SIGHUP that added the upstream peer is one reload. A reload that fails counts only
            # as a failure. This clock is right, so no header is ahead of it.
            assert sync['topology_reloads_total'] == 1 and sync['topology_reload_failures_total'] == 0, sync
            assert sync['future_headers_total'] == 0, sync
            upstream.write_text('{')
            relay.send_signal(signal.SIGHUP)
            until = time.monotonic() + 10
            while not (counted := sync_metrics()).get('topology_reload_failures_total'):
                check_running(relay)
                assert time.monotonic() < until, ('the failed reload was not counted', counted)
                time.sleep(0.05)
            assert counted['topology_reloads_total'] == 1 and counted['topology_reload_failures_total'] == 1, counted
            with n2c.Client(sock, magic, version=version) as held:
                assert point(held) == wanted
                during = sync_metrics()
                assert during['snapshots'] > 0 and during['state_queries_total'] > sync['state_queries_total'], during
            print(f'{name}: network sync counters {sync}', flush=True)
        if info['node'].startswith('cardano-node'):
            compare_local(sock, info, version)
        if args.spent:
            subprocess.run([sys.executable, ROOT / 'fixtures/earlyreply/capture.py',
                            '--compare', sock], check=True, timeout=180)
        if args.downstream:
            source = Path(os.environ['REFERENCE_CLI']).with_name('cardano-node')
            only = work / 'only-relay.json'
            link = None
            if env:
                # The stock binary is static. It sees today's date and
                # disconnects on an old AwaitReply. Let the outstanding fetch
                # drain before delivering that final marker. The link does
                # not generate or change any header, block or hash.
                link = peers.Link(DOWNSTREAM_PORT + 1, RELAY_PORT, 0)
                link.rule = lambda protocol, data: protocol == peers.REMOTE_CHAIN_SYNC and data == b'\x81\x01'
                print('stock reader: delay the final historical AwaitReply until the last block', flush=True)
            only.write_text(json.dumps(topology(name, DOWNSTREAM_PORT + 1 if link else RELAY_PORT)))
            reader = work / 'reader.socket'
            command = [source, 'run', '--config', config, '--topology', only, '--host-addr', '127.0.0.1',
                       '--database-path', work / 'reader', '--socket-path', reader, '--port', str(DOWNSTREAM_PORT)]
            # The stock executable reports SIGINT as a signal exit on some
            # releases. Ask for a clean exit with its supported IPC protocol.
            rx, tx = os.pipe()
            with os.fdopen(rx, 'rb') as read, os.fdopen(tx, 'wb') as write:
                command.extend(['--shutdown-ipc', str(rx)])
                with running(command, work, 'stock-reader', ipc=(read, write)) as process:
                    wait_tip(process, reader, magic, version, wanted, args.timeout)
                    if link:
                        link.deliver()
                        assert process.poll() is None
                    check_running(relay)
                    print(f'{name}: stock downstream reached the same hash through Marrow alone', flush=True)
                    if args.matrix:
                        # Unlike the upstream ImmutableDB import, this node
                        # has the same volatile suffix as Marrow. Compare all
                        # acquisition replies as well as the ledger results.
                        print('matrix control: stock downstream from origin', flush=True)
                        subprocess.run([sys.executable, ROOT / 'tools/clients/matrix.py',
                                        *(['--serve'] if args.mode == 'serve' else []),
                                        '--reference', reader, '--socket', sock, '--json', args.matrix],
                                       check=True, timeout=600)
        dump = ['--ledger-dump'] if args.ledger_dump else []
        if args.clients:
            subprocess.run([sys.executable, ROOT / 'tools/clients/check.py', '--socket', sock,
                            *(['--pool-limit', '1048576'] if args.mode == 'serve' else []),
                            *(['--report', args.client_report] if args.client_report else []),
                            *dump,
                            *(['--only', args.only] if args.only else [])], check=True, timeout=max(300, args.timeout))
        if args.modern_clients:
            subprocess.run([sys.executable, ROOT / 'tools/clients/modern.py', '--socket', sock,
                            '--pool-limit', '1048576',
                            *(['--json', args.modern_report] if args.modern_report else []),
                            *dump,
                            *(['--only', args.only] if args.only else [])], check=True, timeout=max(1800, args.timeout))
        if args.matrix and not args.downstream:
            subprocess.run([sys.executable, ROOT / 'tools/clients/matrix.py', '--socket', sock,
                            *(['--serve'] if args.mode == 'serve' else []),
                            '--json', args.matrix], check=True, timeout=600)
    assert not sock.exists(), 'socket leaked at shutdown'
    # The restart has no upstream. It must revalidate the recovered branch, and
    # service reads from it without using a live peer as a source of answers.
    upstream.write_text(json.dumps(topology(name, None)))
    with running(node, work, 'restart', env=env) as relay:
        if args.recovery_health:
            recovery_health(relay, sock, sync['committed_blocks_total'])
        wait_tip(relay, sock, magic, version, wanted, args.timeout)
        if args.recovery_health:
            after = sync_metrics()
            assert after['validated_slot'] == tip['slot'] and after['committed_blocks_total'] == 0, after
            assert after['indexed_slot'] == tip['slot'] and after['index_gap_slots'] == 0, after
            assert after['max_commit_seconds'] == after['max_validation_seconds'] == 0, after
            assert after['sync_sessions_total'] == 0, after
            assert 'recovery_height' not in after and 'recovery_target' not in after
        check_blocks(info, RELAY_PORT)
    assert not sock.exists()
    print(f'{name}: {args.mode} passed pinned read, topology reload, cold restart, SIGTERM and SIGINT')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--mode', choices=['run', 'serve'], default='run')
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('--downstream', action='store_true')
    parser.add_argument('--clients', action='store_true')
    parser.add_argument('--ledger-dump', action='store_true',
                        help='include the external clients’ whole ledger queries on a small prefix')
    parser.add_argument('--spent', action='store_true',
                        help='compare historical spent transaction errors at the recorded tip')
    parser.add_argument('--client-report', help='write the client check results as JSON')
    parser.add_argument('--modern-clients', action='store_true',
                        help='also check Ogmios 6.15.0 and CLI 11.7 at local version 23 on Apex')
    parser.add_argument('--modern-report', help='write the version 23 results as JSON')
    parser.add_argument('--recovery-health', action='store_true',
                        help='check startup HTTP probes in serve mode on a long prefix')
    parser.add_argument('--matrix', help='compare raw queries by negotiated version and write a JSON report')
    parser.add_argument('--only', help='client probe name regex for a focused run')
    args = parser.parse_args()
    if args.ledger_dump and not (args.clients or args.modern_clients):
        parser.error('--ledger-dump requires --clients or --modern-clients')
    if args.client_report and not args.clients:
        parser.error('--client-report requires --clients')
    if args.modern_report and not args.modern_clients:
        parser.error('--modern-report requires --modern-clients')
    if args.modern_clients and args.mode != 'serve':
        parser.error('--modern-clients requires --mode serve')
    if args.recovery_health and args.mode != 'serve':
        parser.error('--recovery-health requires --mode serve')
    with tempfile.TemporaryDirectory(prefix='marrow-relay-') as directory:
        exercise(args, Path(directory))
