#!/usr/bin/env python3
"""A full data volume during sync, a restart while it is full, and recovery after space returns.

    tools/reference/reference.py --network prime-testnet --source DIR --chunks 1 -- \
        python3 tests/relay_space.py BINARY [--mode run|serve]

The data directory is on a 64 MiB tmpfs that only a child of this test and its relays see.
The relay gets every header and the first half of the bodies from the stock peer. After it
serves those blocks, the test fills the tmpfs and lets the rest through. Readers keep working
and readiness fails. The next commit cannot reach the volume, so the relay must stop with an
error and remove its socket. A start on the full volume must fail. After space returns, a
start on the same data must keep every block that a downstream saw and reach the stock tip.

A tmpfs gives only ENOSPC, not I/O errors or power loss. It is smaller than the space that
RocksDB reserves ahead for a write-ahead log, so a full volume stops the next commit.
No public network, credentials, transactions or injected code.
"""
import argparse
import contextlib
import errno
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

import relay
from relay import n2c, peers, reference
from store import private_tmpfs

SIZE = 64 << 20  # the data volume; the test never fills another one
LINK_PORT = 24653
METRICS_PORT, HEALTH_PORT = 12798, 12799


def probe(path):
    """(status, body) of a health request, or None while nothing answers."""
    connection = http.client.HTTPConnection('127.0.0.1', HEALTH_PORT, timeout=5)
    try:
        connection.request('GET', path)
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        connection.close()


def readiness(status, reason=None):
    answer = probe('/readyz')
    return answer is not None and answer[0] == status and answer[1].get('reason') == reason


def wait_for(process, what, timeout, check):
    """check() until it is true, while the relay runs."""
    deadline = time.monotonic() + timeout
    while True:
        relay.check_running(process)
        if check():
            return
        assert time.monotonic() < deadline, f'no {what} within {timeout} s'
        time.sleep(0.1)


def local_tip(sock, magic, version):
    try:
        with n2c.Client(sock, magic, version=version, timeout=10) as client:
            return relay.point(client)
    except (FileNotFoundError, ConnectionRefusedError):
        return None


def check_served(blocks, magic):
    """The relay serves exactly these blocks over node-to-node, with the stock bytes."""
    with reference.Client(relay.RELAY_PORT, magic) as peer:
        served = list(peer.fetch(blocks[0][0], blocks[-1][0]))
    assert served == [raw for _, raw in blocks], f'{len(served)} served blocks differ from the stock chain'


def fill(volume):
    """Give every free page of the small volume to one file."""
    with open(volume / 'filler', 'ab') as filler:
        for _ in range(8):
            stat = os.fstatvfs(filler.fileno())
            if (stat.f_blocks * stat.f_frsize != SIZE or SIZE > 256 << 20
                    or os.fstat(filler.fileno()).st_dev == volume.parent.stat().st_dev):
                raise RuntimeError('refusing to fill anything except the small private mount')
            if not (free := stat.f_bavail * stat.f_frsize):
                return
            try:
                os.posix_fallocate(filler.fileno(), os.fstat(filler.fileno()).st_size, free)
            except OSError as error:
                if error.errno != errno.ENOSPC:
                    raise
    raise AssertionError('the small volume did not stay full')


@contextlib.contextmanager
def started(command, work, label):
    """A relay whose exit the test checks itself. Kill it when the test stops early."""
    path = work / f'{label}.log'
    diagnostic = work / f'{label}.err'
    with path.open('wb') as log, diagnostic.open('wb') as errors:
        process = subprocess.Popen(command, stdout=log, stderr=errors)
    try:
        yield process
    except BaseException:
        print(f'{label}: {command}', file=sys.stderr)
        print(path.read_text(errors='replace')[-4500:], file=sys.stderr)
        print(diagnostic.read_text(errors='replace')[-4500:], file=sys.stderr)
        raise
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def check_closed(sock, serve):
    assert not sock.exists(), 'the relay left its socket'
    for port in [relay.RELAY_PORT, *([HEALTH_PORT, METRICS_PORT] if serve else [])]:
        with socket.socket() as client:
            assert client.connect_ex(('127.0.0.1', port)) != 0, f'port {port} still listens'


def fails_closed(process, work, label, sock, serve, served, timeout):
    """The relay stops by itself, names the full volume and leaves nothing open. It never
    reports ready. Unless it `served` before, it never opens its socket."""
    deadline = time.monotonic() + timeout
    while process.poll() is None:
        assert time.monotonic() < deadline, f'{label}: still runs after {timeout} s on a full volume'
        if serve:
            answer = probe('/readyz')
            assert answer is None or answer[0] != 200, f'{label}: ready on a full volume: {answer}'
        assert served or not sock.exists(), f'{label}: opened its socket on a full volume'
        time.sleep(0.02)
    log = (work / f'{label}.log').read_text(errors='replace')
    assert process.returncode == 1, f'{label}: exit status {process.returncode}\n{log[-4500:]}'
    errors = (work / f'{label}.err').read_text(errors='replace')
    cause = errors.splitlines()[-1].removeprefix('marrow: ')
    assert 'store I/O failure' in cause and 'No space left on device' in cause, errors
    if serve:
        lines = [json.loads(line) for line in log.splitlines()]
        assert any(line['level'] == 'error' and line['time'].endswith('Z') and line['msg'] == cause
                   for line in lines), log[-4500:]
    else:
        assert f'Z marrow error: {cause}\n' in log, log[-4500:]
    check_closed(sock, serve)


def exercise(args, work, volume):
    started_at = time.monotonic()
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    name, magic, tip = info['profile'], info['magic'], info['tip']
    version = 23 if name.startswith('cardano-') else 18 if name.startswith('prime-') else 20
    immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
    blocks = [block for chunk in range(info['chunks']) for block in reference.chunk_blocks(immutable, chunk)]
    points = [[slot, header_hash] for (slot, header_hash), _ in blocks]
    assert points[-1] == [tip['slot'], bytes.fromhex(tip['hash'])]
    assert sum(len(raw) for _, raw in blocks) < SIZE // 16, 'use a small prefix: prime-testnet, --chunks 1'
    half = len(blocks) // 2

    def note(text):
        print(f'{name}: {text} ({time.monotonic() - started_at:.1f} s)', flush=True)

    serve = args.mode == 'serve'
    config = Path(os.environ['REFERENCE_CONFIG'])
    sock = work / 'node.socket'
    upstream = work / 'topology.json'
    db = volume / 'db'
    command = [args.binary, 'run', '--config', config, '--host-addr', '127.0.0.1', '--database-path', db]
    if serve:
        command = [args.binary, 'serve', '--cardano-config', config, '--bind-addr', '127.0.0.1', '--data-dir', db,
                   '--peer-sharing=false', '--storage-mode', 'core', '--logging-format', 'json',
                   # The stock history is old. Without a wide gap the relay is never ready.
                   '--health-ready-gap-slots', str(10**12)]
    command += ['--topology', upstream, '--socket-path', sock, '--port', str(relay.RELAY_PORT)]

    first = {raw for _, raw in blocks[:half]}
    release = threading.Event()

    def gate(protocol, message):
        """Keep the bodies after the first half until the volume is full."""
        if (protocol == peers.BLOCK_FETCH and message.startswith(peers.MSG_BLOCK) and not release.is_set()
                and peers.decode(message)[0][1][2] not in first):
            return peers.HOLD
        return message

    link = peers.MessageLink(LINK_PORT, info['port'], 0, gate, from_target=True)
    upstream.write_text(json.dumps(relay.topology(name, LINK_PORT)))
    observer = peers.Observer('downstream', ('127.0.0.1', relay.RELAY_PORT), magic)
    utxo_query = [0, [0, [n2c.ERAS.index(tip['era']), [7]]]]  # the whole UTxO, read from the store
    with started(command, work, 'filling') as process:
        relay.wait_tip(process, sock, magic, version, points[half - 1], args.timeout)
        observer.start()
        wait_for(process, 'downstream copy of the first half', 30, lambda: len(observer.snapshot()) == half)
        check_served(blocks[:half], magic)
        with n2c.Client(sock, magic, version=version, timeout=10) as pinned:
            assert relay.point(pinned) == points[half - 1]
            utxo = pinned.query(utxo_query)
            if serve:
                wait_for(process, 'readiness', 15, lambda: readiness(200))
                sync = relay.sync_metrics()
                assert sync['validated_slot'] == points[half - 1][0] and sync['committed_blocks_total'] == half, sync
                assert sync['disk_available_bytes'] > 0, sync
            note(f'committed and served {half} of {len(blocks)} blocks')

            fill(volume)
            logs = list(volume.rglob('*.log'))
            assert logs and all(path.stat().st_blocks * 512 < path.stat().st_size + 4096 for path in logs), \
                'a write-ahead log holds reserved pages, so a commit could still succeed'
            # Reads need no space.
            assert pinned.query(utxo_query) == utxo and relay.point(pinned) == points[half - 1]
            assert local_tip(sock, magic, version) == points[half - 1]
            check_served(blocks[:half], magic)
            if serve:
                wait_for(process, 'database_unavailable from /readyz', 20,
                         lambda: readiness(503, 'database_unavailable'))
                status, health = probe('/health')
                assert status == 200 and health['live'], health
                assert relay.sync_metrics()['disk_available_bytes'] == 0
            relay.check_running(process)
            note('readers work on the full volume' + (', readiness fails' if serve else ''))

            release.set()
            link.release()
            fails_closed(process, work, 'filling', sock, serve, True, args.timeout)
    observer.stop()
    observer.join(5)
    seen = set(observer.blocks)
    note(f'the failed commit stopped the relay, {len(seen)} blocks seen downstream')

    fill(volume)  # closing the database returned some reserved pages
    upstream.write_text(json.dumps(relay.topology(name, None)))
    with started(command, work, 'full-restart') as process:
        fails_closed(process, work, 'full-restart', sock, serve, False, args.timeout)
    note('a start on the full volume failed closed')

    (volume / 'filler').unlink()
    with relay.running(command, work, 'recovered', signal.SIGTERM) as process:
        wait_for(process, 'recovered tip', args.timeout, lambda: local_tip(sock, magic, version) is not None)
        recovered = local_tip(sock, magic, version)
        assert recovered in points, f'recovered tip {recovered} is not on the stock chain'
        stored = points.index(recovered) + 1
        assert stored >= half, f'recovery kept {stored} of at least {half} committed blocks'
        # A block goes to peers before it is durable (DESIGN.md, durable state): the failed commit loses
        # at most the blocks that wait for it, and no more than 16 wait.
        assert seen <= {header_hash.hex() for (_, header_hash), _ in blocks[:stored + 16]}, \
            f'a downstream saw blocks past the 16 that can wait after the {stored} recovered ones'
        if serve:
            wait_for(process, 'readiness', 15, lambda: readiness(200))
            assert relay.sync_metrics()['committed_blocks_total'] == 0
        note(f'recovered {stored} blocks without an upstream')

        upstream.write_text(json.dumps(relay.topology(name, info['port'])))
        process.send_signal(signal.SIGHUP)
        relay.wait_tip(process, sock, magic, version, points[-1], args.timeout)
        check_served(blocks, magic)
        relay.compare_local(sock, info, version)
        if serve:
            sync = relay.sync_metrics()
            assert sync['validated_slot'] == tip['slot'] and sync['committed_blocks_total'] == len(blocks) - stored, sync
            assert sync['disk_available_bytes'] > 0 and readiness(200), sync
    check_closed(sock, serve)
    note(f'{args.mode} passed: caught up from block {stored} to the stock tip')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--mode', choices=['run', 'serve'], default='run')
    parser.add_argument('--timeout', type=int, default=60, help='seconds for each sync, recovery and exit')
    args = parser.parse_args()
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    if info['profile'] != 'prime-testnet' or info['chunks'] != 1:
        raise RuntimeError('this small-volume test needs prime-testnet, --chunks 1')
    with tempfile.TemporaryDirectory(prefix='marrow-space-') as directory:
        work = Path(directory)
        volume = work / 'volume'
        volume.mkdir()
        sys.stdout.flush()
        child = os.fork()
        if child == 0:
            code = 1
            try:
                # Only this child and its relays see the tmpfs. The kernel frees it with them.
                if not private_tmpfs(str(volume), SIZE):
                    raise RuntimeError('cannot mount a tmpfs in a private mount namespace')
                if volume.stat().st_dev == work.stat().st_dev:
                    raise RuntimeError('the data directory is not on a separate volume')
                exercise(args, work, volume)
                code = 0
            except BaseException:
                traceback.print_exc()
            finally:
                sys.stdout.flush()
                sys.stderr.flush()
                os._exit(code)
        return 0 if os.waitpid(child, 0)[1] == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
