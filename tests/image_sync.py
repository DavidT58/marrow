#!/usr/bin/env python3
"""Both OCI images of one recorded archive sync a non-empty chain and keep it on restart.

    tools/reference/reference.py --network prime-testnet --source SOURCE --chunks 1 -- \\
        python3 tests/image_sync.py ARCHIVE SOURCE [--api]

ARCHIVE is marrow-*-oci.tar of `tools/image/image.py build`, next to its SHA256SUMS; SOURCE is
the stock database that the reference serves. Each image runs as in tools/image/smoke.py, with
a new /data/db: first with the reference node as its one trusted upstream, then again with no
upstream. Both times its answers on the Unix socket and its sampled blocks over node-to-node
must be the stock ones. SOURCE must stay unchanged. Each container has only its own loopback;
a proxy joins its upstream port to the loopback of the reference.
With --api, both entrypoints must also serve the point through their built-in
HTTP and WebSocket listeners, before and after the restart.

Needs unprivileged user namespaces (no root, daemon or Docker). Linux x86-64 only. Python 3.12
stdlib only. Not part of the quick image smoke.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import sys
import tarfile
import tempfile
import threading
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster', 'image')]
import n2c
import peers
import reference
import relay
import smoke

UPSTREAM_PORT = 24655  # on a container's loopback: the proxy to the reference node
VERSION = 18  # node-to-client of Prime, as tests/relay.py chooses it
TIMEOUT = 120


def stock_state(immutable, chunks):
    """The size and time of each source file, and the contents of the served chunks."""
    with os.scandir(immutable) as entries:
        files = {entry.name: (entry.stat().st_size, entry.stat().st_mtime_ns) for entry in entries}
    return files, [reference.sha256(immutable / f'{chunk:05}.{suffix}')
                   for chunk in range(chunks) for suffix in reference.SUFFIXES]


def in_network(box, action):
    """Run `action` in a child that joined the user and network namespaces of `box`."""
    sys.stdout.flush()
    child = os.fork()
    if not child:
        status = 1
        try:
            smoke.join(box.pid, ('user', 'net'))
            action()
            sys.stdout.flush()
            status = 0
        except BaseException:
            traceback.print_exc()
        os._exit(status)
    assert os.waitpid(child, 0)[1] == 0, f'a step in the network of {box.argv} failed'


def pump(source, sink):
    with contextlib.suppress(OSError):
        while data := source.recv(65536):
            sink.sendall(data)
    peers.hang_up(source, sink)


def forward(server, target):
    """Accept on `server`, a socket of another network, and connect to `target` in this one."""
    try:
        while True:
            client = server.accept()[0]
            node = socket.create_connection(('127.0.0.1', target))
            for ends in ((client, node), (node, client)):
                threading.Thread(target=pump, args=ends, daemon=True).start()
    except BaseException:
        traceback.print_exc()
    os._exit(1)


@contextlib.contextmanager
def upstream(box, target):
    """127.0.0.1:UPSTREAM_PORT in `box` reaches 127.0.0.1:`target` here. A listener that a
    child makes inside the container stays in its network, and this side accepts on it."""
    near, far = socket.socketpair()
    with near, far:
        def listen():
            with socket.create_server(('127.0.0.1', UPSTREAM_PORT)) as server:
                socket.send_fds(far, [b'.'], [server.fileno()])
        in_network(box, listen)
        [descriptor] = socket.recv_fds(near, 1, 1)[1]
    with socket.socket(fileno=descriptor) as server:
        proxy = os.fork()
        if not proxy:
            forward(server, target)
    try:
        yield
    finally:
        os.kill(proxy, signal.SIGKILL)
        os.waitpid(proxy, 0)


@contextlib.contextmanager
def running(work, root, config, **options):
    """A container that must exit 0 on SIGTERM, as `docker stop` sends it."""
    with smoke.Container(work, root, config, **options) as box:
        try:
            yield box
            status = box.stop()
            assert status == 0, f'exit {status} on SIGTERM'
        except BaseException:
            print(f'{box.argv}:\n{box.output()[-4500:]}', file=sys.stderr, flush=True)
            raise


def wait_point(box, sock, magic, wanted):
    def reached():
        try:
            with n2c.Client(sock, magic, timeout=10, version=VERSION) as client:
                return relay.point(client) == wanted
        except (FileNotFoundError, ConnectionRefusedError):
            return False
    box.wait_for(reached, f'ledger at {wanted}', TIMEOUT)


def check_apis(tip):
    """Run inside the container network, with the point of the independent stock node."""
    import builtin_api as api

    point = {'slot': tip['slot'], 'id': tip['hash']}
    api.expect('HTTP tip', api.http_result('queryNetwork/tip'), point)
    with api.Session() as ws:
        api.expect('acquire', ws.result('acquireLedgerState', {'point': point}),
                   {'acquired': 'ledgerState', 'point': point})
        api.expect('height', ws.result('queryNetwork/blockHeight'), tip['block'])
        api.expect('release', ws.result('releaseLedgerState'), {'released': 'ledgerState'})
    deadline = time.monotonic() + TIMEOUT
    while True:
        status, body = api.get('/blocks/latest')
        if status != 503:
            break
        api.expect('catch-up response', body['status_code'], 503)
        assert time.monotonic() < deadline, 'Blockfrost did not finish indexing'
        time.sleep(0.1)
    api.expect('latest block', (status, body['slot'], body['height'], body['hash']),
               (200, tip['slot'], tip['block'], tip['hash']))
    api.expect('by height', api.blockfrost(f'/blocks/{tip["block"]}'), body)


def check_sync(mode, work, root, config, info, with_api):
    """One image on one new /data/db: the chain from the reference, then the same from disk."""
    name, magic, tip = info['profile'], info['magic'], info['tip']
    wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
    files = work / f'{mode}-config'
    if mode == 'cardano':  # the Apex compose service, as tools/image/smoke.py starts it
        apex = json.loads((ROOT / 'fixtures/operator/apex.json').read_bytes())
        fixture = next(entry for entry in apex if entry['profile'] == name)
        shutil.copytree(root / 'opt/marrow/share/marrow/profiles' / name, files)
        options = {'args': fixture['command'], 'env': fixture['environment']}
        socket_name, port = 'node.socket', fixture['port']
    else:
        files.mkdir()
        options = {'env': [f'CARDANO_NETWORK={name}', 'CARDANO_TOPOLOGY=/config/topology.json']}
        socket_name, port = 'dingo.socket', 3001
    if with_api:
        import builtin_api as api
        command = list(options.get('args', config.get('Cmd', [])))
        if mode == 'dingo':
            command.extend(['--storage-mode', 'api'])
        options['args'] = [*command, '--ogmios-port', str(api.OGMIOS_PORT),
                           '--blockfrost-port', str(api.BLOCKFROST_PORT)]
    data = work / f'{mode}-db'
    data.mkdir()
    options['volumes'] = {'/config': files, '/data/db': data, '/ipc': None}

    def set_upstream(upstream_port):
        (files / 'topology.json').write_text(json.dumps(relay.topology(name, upstream_port)))

    def check_answers(box, sock):
        relay.compare_local(sock, info, VERSION)
        in_network(box, lambda: relay.check_blocks(info, port))
        if with_api:
            in_network(box, lambda: check_apis(tip))
            smoke.passed(f'{mode} image: Ogmios HTTP, acquired WebSocket and Blockfrost match the stock tip')

    set_upstream(None)
    with running(work, root, config, **options) as box:
        sock = box.volumes['/ipc'] / socket_name
        wait_point(box, sock, magic, [])
        with upstream(box, info['port']):
            set_upstream(UPSTREAM_PORT)
            started = time.monotonic()
            os.kill(box.pid, signal.SIGHUP)
            wait_point(box, sock, magic, wanted)
            smoke.passed(f'{mode} image: origin to block {tip["block"]} from one upstream '
                         f'in {time.monotonic() - started:.1f} s')
            check_answers(box, sock)
    assert not sock.exists(), f'{sock} left at shutdown'
    set_upstream(None)  # the restart has only /data/db
    with running(work, root, config, **options) as box:
        sock = box.volumes['/ipc'] / socket_name
        wait_point(box, sock, magic, wanted)
        check_answers(box, sock)
    assert not sock.exists(), f'{sock} left at shutdown'
    smoke.passed(f'{mode} image: the same answers after a restart with no upstream, exit 0 on SIGTERM')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('archive', type=Path, help='the OCI archive, next to its SHA256SUMS')
    parser.add_argument('source', type=Path, help='the --source of reference.py')
    parser.add_argument('--api', action='store_true', help='also enable and check both data APIs')
    args = parser.parse_args()
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if info['profile'] != 'prime-testnet' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        parser.error('run it under tools/reference/reference.py --network prime-testnet')
    immutable = args.source / 'immutable' if (args.source / 'immutable').is_dir() else args.source
    before = stock_state(immutable, info['chunks'])
    copy = Path(os.environ['REFERENCE_IMMUTABLE'])
    for chunk in range(info['chunks']):
        blocks = f'{chunk:05}.chunk'
        assert (immutable / blocks).read_bytes() == (copy / blocks).read_bytes(), \
            f'{args.source} is not the source of this reference'
    digest = reference.sha256(args.archive)
    assert f'{digest}  {args.archive.name}' in (args.archive.parent / 'SHA256SUMS').read_text().splitlines(), \
        f'{args.archive} is not the archive that its SHA256SUMS records'
    (ROOT / '.build').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='image-sync.', dir=ROOT / '.build') as directory:
        work = Path(directory)
        with tarfile.open(args.archive) as tar:
            tar.extractall(work / 'oci', filter='data')
        images = smoke.load(work / 'oci')  # every blob digest, size and diff_id
        smoke.passed(f'{args.archive.name}: sha256 {digest} as recorded, '
                     f'{", ".join(ref for ref, _, _ in images.values())}')
        for mode, (_, config, layers) in images.items():
            root = work / mode
            root.mkdir()
            smoke.unpack(layers, root)
            check_sync(mode, work, root, config, info, args.api)
    assert stock_state(immutable, info['chunks']) == before, f'{args.source} changed'
    print('image sync: passed, stock source unchanged', flush=True)


if __name__ == '__main__':
    main()
