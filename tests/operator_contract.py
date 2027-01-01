#!/usr/bin/env python3
"""The operator contract of DESIGN.md, against real `marrow run` and `marrow serve` processes.

    tools/isolate/isolate.py offline -- \\
        python3 tests/operator_contract.py BINARY [--only REGEX] [--immutable DIR] [--reference]
    tools/reference/reference.py --network vector-testnet --source DIR --chunks 3 -- \\
        python3 tests/operator_contract.py BINARY [--only REGEX]

The first form has no peer. With --immutable, a closed ImmutableDB of Vector testnet, it also
checks restarts over stored blocks. The second form checks a running sync against the private
stock peer. The script refuses to run outside a loopback-only network namespace. The pinned
profiles must be in $MARROW_CACHE/profiles.

A parity check states what the stock release of the mode does: cardano-node for `run`, Dingo
0.103.3 for `serve`. --reference runs the parity checks against the stock programs of
$MARROW_CACHE/reference instead of BINARY, which proves the expectation; only --immutable then
still needs BINARY. Every selected check runs. The exit status is 1 when one of them fails.
"""
import argparse
import calendar
import contextlib
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools' / part) for part in ('reference', 'state')]
import n2c
import reference

CACHE = Path(os.environ.get('MARROW_CACHE') or Path.home() / '.cache/marrow/m0')
MANIFEST = json.loads(reference.MANIFEST.read_bytes())
PROFILES = {entry['name']: entry for entry in MANIFEST['profiles']}
APEX = {entry['profile']: entry for entry in json.loads((ROOT / 'fixtures/operator/apex.json').read_bytes())}
# The monitoring listeners of each pinned node configuration and the address they take.
NODE_PORTS = {
    'vector-testnet': {12788: 'loopback', 12789: 'public'},
    'vector-mainnet': {14789: 'public'},
    'prime-testnet': {12788: 'loopback', 12789: 'public'},
    'prime-mainnet': {12788: 'loopback', 12789: 'public'},
    'cardano-preprod': {12798: 'loopback'},
    'cardano-mainnet': {12798: 'loopback'},
}
EKG_PORT, HEALTH_PORT, METRICS_PORT, RELAY_PORT = 12788, 12799, 12798, 3001
PEER_RELAY_PORT = 24001  # the stock peer of reference.py owns RELAY_PORT
UMASK = 0o027  # differs from the usual 022: node mode follows the umask, Dingo mode does not
DOCKER_STOP_S = 10  # `docker stop` sends SIGKILL after this
ORIGIN_METRICS = tuple(f'cardano_node_metrics_{name}' for name in
                       ('blockNum_int', 'slotNum_int', 'epoch_int', 'slotInEpoch_int', 'density_real'))

CHECKS = []
ARGS = None
SESSION = None  # a directory for stores that several checks share
CACHED = {}


class Check:
    def __init__(self, name, run, *, stock, needs):
        self.name, self.run, self.stock, self.needs = name, run, stock, needs


def check(name, *args, stock=False, needs=None):
    """Register `fn(lab, *args)`. `stock`: also meaningful against the stock program.
    `needs`: 'immutable' or 'peer'."""
    def add(fn):
        CHECKS.append(Check(name, lambda lab: fn(lab, *args), stock=stock, needs=needs))
        return fn
    return add


# Probes of the namespace.

def bindings():
    """port -> {'public', 'loopback'} of every TCP listener."""
    found = {}
    for table, wildcard in (('/proc/net/tcp', '0' * 8), ('/proc/net/tcp6', '0' * 32)):
        for line in Path(table).read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3] == '0A':
                address, port = fields[1].split(':')
                found.setdefault(int(port, 16), set()).add('public' if address == wildcard else 'loopback')
    return found


def request(port, path, *, method='GET', headers=None, timeout=5):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def status(port, path, **options):
    """The status of a GET, or None when nothing answers."""
    try:
        return request(port, path, **options)[0]
    except (OSError, http.client.HTTPException):
        return None


def samples(port):
    """name -> value of a Prometheus exposition."""
    code, body = request(port, '/metrics')
    assert code == 200, (code, body[:200])
    found = {}
    for line in body.decode().splitlines():
        if line and not line.startswith('#'):
            found[re.split(r'[{ ]', line, maxsplit=1)[0]] = float(line.rsplit(' ', 1)[1])
    return found


def ekg_status():
    """The compose probe `curl -f 127.0.0.1:12788`. The node release tarball has no EKG page at
    `/`, which its image adds, so the stock program is asked for JSON."""
    return status(EKG_PORT, '/', headers={'Accept': 'application/json'} if ARGS.reference else {})


def query(path, magic, items, version=20):
    with n2c.Client(path, magic, timeout=30, version=version) as client:
        return [n2c.decode(client.query(item)) for item in items]


def n2c_version(name):
    return 23 if name.startswith('cardano-') else 18 if name.startswith('prime-') else 20


def digest_tree(folder):
    """relative path -> contents digest of a data directory."""
    found = {}
    for path in sorted(folder.rglob('*')):
        relative = str(path.relative_to(folder))
        found[relative] = 'dir' if path.is_dir() else hashlib.sha256(path.read_bytes()).hexdigest()
    return found


@contextlib.contextmanager
def listener(port, host='127.0.0.1'):
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen()
        yield server


# Processes and launches.

class Process:
    def __init__(self, argv, log, cwd, env):
        self.argv, self.log = [str(arg) for arg in argv], log
        with open(log, 'ab') as out:
            self.child = subprocess.Popen(self.argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                          stdout=out, stderr=subprocess.STDOUT, umask=UMASK)

    def output(self):
        return self.log.read_text(errors='replace')

    def context(self):
        return f'{" ".join(self.argv)}\n{self.output()[-2500:]}'

    def alive(self):
        return self.child.poll() is None

    def wait_for(self, ready, what, timeout=30):
        deadline = time.monotonic() + timeout
        while True:
            try:
                value = ready()
            except (OSError, http.client.HTTPException, n2c.Bad):
                value = None
            if value:
                return value
            assert self.alive(), f'exit {self.child.returncode} before {what}:\n{self.context()}'
            assert time.monotonic() < deadline, f'no {what} within {timeout} s:\n{self.context()}'
            time.sleep(0.02)

    def exit(self, timeout=30):
        try:
            return self.child.wait(timeout)
        except subprocess.TimeoutExpired:
            raise AssertionError(f'still running after {timeout} s:\n{self.context()}') from None

    def stop(self, sig=signal.SIGTERM, timeout=DOCKER_STOP_S):
        if self.alive():
            self.child.send_signal(sig)
        try:
            return self.child.wait(timeout)
        except subprocess.TimeoutExpired:
            self.kill()
            raise AssertionError(f'{sig.name} did not stop it within {timeout} s:\n{self.context()}') from None

    def kill(self):
        if self.alive():
            self.child.kill()
        self.child.wait()


class Launch:
    def __init__(self, argv, folder, sock, database, env=None, config=None):
        self.argv, self.folder, self.socket, self.database = argv, folder, sock, database
        self.env, self.config = env, config  # `config`: the node configuration of `run`


class Lab:
    """One check: its directory and processes."""

    def __init__(self):
        self.dir = Path(tempfile.mkdtemp(prefix='oc-', dir='/tmp'))
        self.processes = []

    def close(self):
        for process in self.processes:
            process.kill()
        shutil.rmtree(self.dir, ignore_errors=True)

    def env(self, **extra):
        keep = {key: os.environ[key] for key in ('LD_LIBRARY_PATH', 'BLOOD_THREADS') if key in os.environ}
        return {'PATH': os.defpath, 'HOME': str(self.dir), 'MARROW_CACHE': str(CACHE), **keep, **extra}

    def program(self, role, name=None):
        """The `cardano-node`, `dingo` or `marrow-cardano-image` program of the subject."""
        if ARGS.reference:
            if role == 'dingo':
                folder = reference.unpacked(CACHE, 'dingo-0.103.3', reference.DINGO_URL,
                                            reference.DINGO_SHA256, ['dingo'])
                return folder / 'dingo'
            assert role == 'cardano-node', role
            version = PROFILES[name]['reference']['node']
            pin = reference.release(MANIFEST, version)
            folder = reference.unpacked(CACHE, f'cardano-node-{version}', pin['url'], pin['sha256'],
                                        ['./bin/cardano-node'])
            return folder / 'cardano-node'
        link = self.dir / 'bin' / role
        if not link.is_symlink():
            link.parent.mkdir(exist_ok=True)
            link.symlink_to(Path(ARGS.binary).resolve())
        return link

    def files(self, name, folder='profile'):
        """A writable copy of the pinned configuration and genesis files; the configuration."""
        target = self.dir / folder / name
        if not target.is_dir():
            for relative, source in reference.profile_files(CACHE, PROFILES[name]):
                (target / relative).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target / relative)
        return target / PROFILES[name]['config']['path']

    def topology(self, name, dialect, port=None):
        """A topology without peers, or with the one local root 127.0.0.1:`port`."""
        if dialect == 'legacy':
            value = {'Producers': [{'addr': '127.0.0.1', 'port': port, 'valency': 1}] if port else []}
        else:
            roots = [{'accessPoints': [{'address': '127.0.0.1', 'port': port}], 'advertise': False,
                      'trustable': True, 'valency': 1}]
            value = {'localRoots': roots if port else [], 'publicRoots': [], 'bootstrapPeers': None,
                     'useLedgerAfterSlot': -1}
        path = self.dir / f'topology-{dialect}-{port or 0}.json'
        path.write_text(json.dumps(value))
        return path

    def dialect(self, name, mode):
        if ARGS.reference and mode == 'serve':
            return 'p2p'  # Dingo reads only this format
        return 'legacy' if PROFILES[name]['peers'] == 'legacy-producers' else 'p2p'

    def node(self, name, *extra, folder='node', config=None, topology=None, database=None, sock=None,
             port=RELAY_PORT):
        base = self.dir / folder
        base.mkdir(exist_ok=True)
        sock, database = sock or base / 's', database or base / 'db'
        argv = [self.program('cardano-node', name), 'run', '--config', config or self.files(name),
                '--topology', topology or self.topology(name, self.dialect(name, 'run')),
                '--database-path', database, '--socket-path', sock, '--host-addr', '127.0.0.1',
                '--port', str(port), *extra]
        return Launch(argv, base, sock, database, config=config or self.files(name))

    def image_node(self, name, folder='image'):
        """The pinned Apex compose service: `run` with its CARDANO_* variables."""
        fixture, base = APEX[name], self.dir / folder
        base.mkdir()
        sock, database = base / 'ipc/node.socket', base / 'db'
        paths = {'CARDANO_CONFIG': self.files(name), 'CARDANO_DATABASE_PATH': database,
                 'CARDANO_TOPOLOGY': self.topology(name, self.dialect(name, 'run')),
                 'CARDANO_SOCKET_PATH': sock}
        env = dict(pair.split('=', 1) for pair in fixture['environment'])
        env.update({key: str(value) for key, value in paths.items()})
        env.pop('CARDANO_LOG_DIR')
        argv = [self.program('marrow-cardano-image'), *fixture['command']]
        return Launch(argv, base, sock, database, env=self.env(**env), config=paths['CARDANO_CONFIG'])

    def dingo(self, name, *extra, folder='dingo', yaml=None, topology=None, database=None, sock=None,
              port=RELAY_PORT, cardano_config=None, peer_sharing=True):
        """`serve` with the pinned relay configuration of `name`. Dingo needs --cardano-config for
        Vector; Marrow takes it from the network name unless `cardano_config` names one."""
        base = self.dir / folder
        base.mkdir(exist_ok=True)
        config = base / 'dingo.yaml'
        config.write_text(yaml or (ROOT / f'fixtures/operator/relay-{name}.yaml').read_text())
        sock, database = sock or base / 's', database or base / 'db'
        argv = [self.program('dingo'), 'serve', '--config', config, '--data-dir', database,
                '--socket-path', sock, '--topology',
                topology or self.topology(name, self.dialect(name, 'serve'))]
        if port:
            argv += ['--port', str(port)]
        if not peer_sharing or ARGS.reference:
            argv += ['--peer-sharing=false']
        if cardano_config or ARGS.reference:
            argv += ['--cardano-config', cardano_config or self.files(name)]
        return Launch([*argv, *extra], base, sock, database)

    def start(self, launch, log='log', env=None):
        process = Process(launch.argv, launch.folder / log, launch.folder, env or launch.env or self.env())
        self.processes.append(process)
        return process


def socket_ready(process, launch, timeout=60):
    process.wait_for(lambda: launch.socket.is_socket(), 'node-to-client socket', timeout)


def node_probes_up(name, relay_port):
    ports = NODE_PORTS[name]
    return {relay_port, *ports} <= set(bindings()) and all(status(port, '/metrics') == 200 for port in ports
                                                          if port != EKG_PORT)


# Cold start on an empty data directory, without peers, then a restart on the same directory.

def check_exit(process, launch, sig=signal.SIGTERM):
    code = process.stop(sig)
    if not ARGS.reference:
        assert code == 0, f'exit {code} after {sig.name}:\n{process.context()}'
        assert not launch.socket.exists(), f'{sig.name} left the socket behind'


def node_contract(name, process, launch, relay_address, relay_port):
    socket_ready(process, launch)
    process.wait_for(lambda: node_probes_up(name, relay_port), 'the relay and monitoring listeners')
    mode = stat.S_IMODE(launch.socket.stat().st_mode)
    assert mode == 0o777 & ~UMASK, f'socket mode {mode:o}, cardano-node leaves {0o777 & ~UMASK:o}'
    expected = {relay_port: {relay_address}, **{port: {where} for port, where in NODE_PORTS[name].items()}}
    found = bindings()
    assert found == expected, f'listeners {found}, the configuration opens {expected}'
    if EKG_PORT in expected:
        assert ekg_status() == 200, 'the compose health check `curl -f 127.0.0.1:12788` fails'
    for port in NODE_PORTS[name]:
        if port != EKG_PORT:
            assert request(port, '/metrics')[1], f'empty metrics on {port}'
    genesis = json.loads((Path(launch.config).parent / PROFILES[name]['genesis']['shelley']['path']).read_bytes())
    if not ARGS.reference:
        start = query(launch.socket, genesis['networkMagic'], [[1]], n2c_version(name))[0]
        at = datetime.datetime.fromisoformat(genesis['systemStart'].replace('Z', '+00:00'))
        assert start[:2] == [at.year, at.timetuple().tm_yday], (start, genesis['systemStart'])
    with reference.Client(relay_port, genesis['networkMagic']) as peer:
        assert peer.version in (14, 15), peer.version


def cold_node(lab, name):
    if name in APEX and not ARGS.reference:
        launch = lab.image_node(name)
        address, port = 'public', APEX[name]['port']
    else:
        launch = lab.node(name)
        address, port = 'loopback', RELAY_PORT
    process = lab.start(launch)
    node_contract(name, process, launch, address, port)
    check_exit(process, launch)
    assert not bindings(), f'listeners left after the stop: {bindings()}'
    again = lab.start(launch, 'restart.log')
    node_contract(name, again, launch, address, port)
    check_exit(again, launch, signal.SIGINT)


for _name in PROFILES:
    check(f'cold:run:{_name}', _name, stock=True)(cold_node)


def dingo_contract(process, launch, ports, socket_mode=0o600):
    """The listeners, socket and probes of a node that has no peer: live, never ready."""
    socket_ready(process, launch)
    process.wait_for(lambda: set(ports) <= set(bindings()), 'listeners')
    mode = stat.S_IMODE(launch.socket.stat().st_mode)
    assert mode == socket_mode, f'socket mode {mode:o}, Dingo sets {socket_mode:o}'
    found = bindings()
    assert found == {port: {where} for port, where in ports.items()}, f'listeners {found}, Dingo opens {ports}'
    health = next((port for port in (HEALTH_PORT, 12809) if port in ports), None)
    if health is not None:
        for path in ('/health', '/healthz'):
            code, body = request(health, path)
            assert code == 200 and json.loads(body)['live'] is True, (path, code, body)
        assert request(health, '/health', method='HEAD')[0] == 200
        code, body = request(health, '/readyz')
        report = json.loads(body)
        assert code == 503 and report['live'] is True and report['ready'] is False, (code, body)
    if METRICS_PORT in ports:
        assert request(METRICS_PORT, '/metrics')[1]


def check_capacity(launch, name, expected):
    assert samples(METRICS_PORT)['dingo_mempool_capacity_bytes'] == expected
    with n2c.Client(launch.socket, PROFILES[name]['network_magic'], version=n2c_version(name)) as client:
        client.received[9] = bytearray()
        client.send(9, [1])
        assert n2c.decode(client.receive(9))[0] == 2
        client.send(9, [9])
        assert n2c.decode(client.receive(9)) == [10, [expected, 0, 0]]
        client.send(9, [3])


def cold_dingo(lab, name):
    launch = lab.dingo(name, port=None)
    ports = {RELAY_PORT: 'public', HEALTH_PORT: 'public', METRICS_PORT: 'loopback'}
    process = lab.start(launch)
    dingo_contract(process, launch, ports)
    check_capacity(launch, name, 1_048_576)
    check_exit(process, launch)
    assert not bindings(), f'listeners left after the stop: {bindings()}'
    again = lab.start(launch, 'restart.log')
    dingo_contract(again, launch, ports)
    check_capacity(launch, name, 1_048_576)
    check_exit(again, launch, signal.SIGINT)


for _name in PROFILES:
    check(f'cold:serve:{_name}', _name, stock=_name.startswith('vector-'))(cold_dingo)


@check('cold:serve:dingo-yaml-fixture', stock=True)
def cold_fixture(lab):
    """fixtures/operator/dingo.yaml as it is, but for the paths: its ports and socket mode."""
    yaml = (ROOT / 'fixtures/operator/dingo.yaml').read_text()
    launch = lab.dingo('vector-mainnet', port=None, yaml=yaml)
    process = lab.start(launch)
    dingo_contract(process, launch, {3011: 'public', 12809: 'public', METRICS_PORT: 'loopback'}, 0o660)
    check_capacity(launch, 'vector-mainnet', 2_097_152)
    check_exit(process, launch)


@check('cold:serve:private-port-and-disabled-probes', stock=True)
def cold_private(lab):
    launch = lab.dingo('vector-testnet', '--private-port', '3002', '--health-port', '0', '--metrics-port', '0',
                       port=None)
    process = lab.start(launch)
    socket_ready(process, launch)
    time.sleep(0.5)
    found = bindings()
    assert found == {RELAY_PORT: {'public'}, 3002: {'loopback'}}, found
    check_exit(process, launch)


# Marrow's own APIs, which neither stock program has on loopback: on only when asked for.

@check('cold:run:api-listeners')
def run_apis(lab):
    launch = lab.node('vector-testnet', '--ogmios-port', '1337', '--blockfrost-port', '3000')
    process = lab.start(launch)
    socket_ready(process, launch)
    expected = {RELAY_PORT: {'loopback'}, 1337: {'loopback'}, 3000: {'loopback'},
                **{port: {where} for port, where in NODE_PORTS['vector-testnet'].items()}}
    process.wait_for(lambda: bindings() == expected, 'the relay, monitoring and API listeners')
    check_exit(process, launch)
    assert not bindings(), f'listeners left after the stop: {bindings()}'


@check('cold:serve:api-listeners')
def serve_apis(lab):
    """Api storage mode serves Blockfrost on Dingo's default port; the relay stays public."""
    launch = lab.dingo('vector-testnet', '--storage-mode', 'api', '--ogmios-port', '1337', port=None)
    process = lab.start(launch)
    dingo_contract(process, launch, {RELAY_PORT: 'public', HEALTH_PORT: 'public', METRICS_PORT: 'loopback',
                                     1337: 'loopback', 3000: 'loopback'})
    check_exit(process, launch)
    assert not bindings(), f'listeners left after the stop: {bindings()}'


@check('cold:serve:api-origins', stock=True)
def browser_origins(lab):
    """Both API servers take the configured browser origin. Reuse one TCP connection."""
    origin = 'https://app.example'
    yaml = """\
network: vector-testnet
storageMode: api
bindAddr: 127.0.0.1
plugins:
  api:
    ogmios: {provider: builtin, config: {port: 1337}}
    blockfrost: {provider: builtin, config: {host: 127.0.0.1, port: 3000}}
    mesh: {provider: builtin, config: {port: 0}}
    utxorpc: {provider: builtin, config: {port: 0}}
"""
    launch = lab.dingo('vector-testnet', '--cors-allowed-origins', origin, yaml=yaml)
    process = lab.start(launch)
    socket_ready(process, launch)
    for port, path in ((1337, '/health'), (3000, '/api/v0/health')):
        process.wait_for(lambda: status(port, path), f'HTTP on {port}')
        with contextlib.closing(http.client.HTTPConnection('127.0.0.1', port, timeout=5)) as conn:
            for site, allowed in ((origin, True), ('https://other.example', False)):
                conn.request('OPTIONS', path, headers={'Origin': site, 'Access-Control-Request-Method': 'GET',
                                                       'Access-Control-Request-Headers': 'content-type, project_id'})
                reply = conn.getresponse()
                body = reply.read()
                assert reply.status == (204 if allowed else 403), (port, site, reply.status)
                assert reply.getheader('Access-Control-Allow-Origin') == (origin if allowed else None)
                assert 'Origin' in reply.getheader('Vary', '')
                if allowed:
                    assert not body
                    assert reply.getheader('Access-Control-Allow-Headers') == 'content-type, project_id'
                    assert ('Retry-After' in reply.getheader('Access-Control-Expose-Headers', '')) == (port == 3000)
                conn.request('GET', path, headers={'Origin': site})
                reply = conn.getresponse()
                reply.read()
                assert reply.getheader('Access-Control-Allow-Origin') == (origin if allowed else None)
            conn.request('GET', path)
            reply = conn.getresponse()
            reply.read()
            assert reply.getheader('Access-Control-Allow-Origin') is None
    check_exit(process, launch)


# Chain metrics of a node whose chain is at origin. Both stock programs export zeros.

def origin_metrics(lab, mode, name):
    if mode == 'run':
        launch = lab.node(name)
        port = max(NODE_PORTS[name])
    else:
        launch = lab.dingo(name)
        port = METRICS_PORT
    process = lab.start(launch)
    socket_ready(process, launch)
    process.wait_for(lambda: status(port, '/metrics') == 200, 'metrics')
    found = {}

    def complete():
        # Dingo registers zero gauges before its first chain metrics tick.
        found.clear()
        found.update(samples(port))
        if mode == 'serve' and (not found.get('dingo_epoch_length_slots') or not found.get('dingo_tip_gap_slots')):
            return False
        return all(key in found for key in ORIGIN_METRICS)
    deadline = time.monotonic() + 15
    while not complete() and time.monotonic() < deadline:
        time.sleep(0.2)
    missing = [key for key in ORIGIN_METRICS if found.get(key) != 0]
    assert not missing, f'at origin the reference exports 0 for {missing}; got {[found.get(k) for k in missing]}'
    if mode == 'serve':
        assert found.get('dingo_epoch_length_slots') == 21_600, 'missing or wrong Byron epoch length'
        assert found.get('dingo_tip_gap_slots', 0) > 0, 'the relay at origin is behind the wall clock'


check('metrics-at-origin:run:vector-testnet', 'run', 'vector-testnet', stock=True)(origin_metrics)
check('metrics-at-origin:run:vector-mainnet', 'run', 'vector-mainnet', stock=True)(origin_metrics)
check('metrics-at-origin:serve:vector-testnet', 'serve', 'vector-testnet', stock=True)(origin_metrics)


# Refusals: the launch ends before it touches the data directory or opens anything.

def refused(lab, launch, code, *words, env=None):
    process = lab.start(launch, env=env)
    got = process.exit()
    assert got == code, f'exit {got}, want {code}:\n{process.context()}'
    text = process.output()
    for word in words:
        assert word in text, f'the message lacks {word!r}:\n{process.context()}'
    assert not launch.database.exists(), f'the refused launch created {launch.database}'
    assert not launch.socket.exists() and not Path(f'{launch.socket}.lock').exists(), 'a socket or lock was left'
    assert not bindings(), bindings()


def tampered(lab, name, rehash):
    """A configuration whose Shelley genesis differs by one byte from the pinned file. With
    `rehash` the configuration declares the new hash."""
    config = lab.files(name, 'tampered')
    genesis = config.parent / PROFILES[name]['genesis']['shelley']['path']
    before = genesis.read_bytes()
    genesis.write_bytes(before + b'\n')
    if rehash:
        old, new = (hashlib.blake2b(data, digest_size=32).hexdigest() for data in (before, before + b'\n'))
        text = config.read_text()
        assert old in text, 'the configuration does not declare the Shelley hash'
        config.write_text(text.replace(old, new))
    return config


def wrong_genesis(lab, mode, name, rehash):
    config = tampered(lab, name, rehash)
    if mode == 'run':
        launch = lab.node(name, config=config)
    else:
        launch = lab.dingo(name, cardano_config=config)
    # An unnamed launch finds no profile; a named one reports the field that differs.
    refused(lab, launch, 2, ('mismatch' if mode == 'serve' else 'no-match') if rehash else 'declared-hash')


for _mode, _name in (('run', 'vector-testnet'), ('serve', 'vector-testnet'), ('run', 'cardano-preprod'),
                     ('serve', 'prime-mainnet')):
    check(f'refusal:{_mode}:{_name}:genesis-bytes', _mode, _name, False)(wrong_genesis)
    check(f'refusal:{_mode}:{_name}:genesis-rehashed', _mode, _name, True)(wrong_genesis)


@check('refusal:serve:network-names-another-chain')
def wrong_network(lab):
    launch = lab.dingo('vector-mainnet', cardano_config=lab.files('vector-testnet'))
    refused(lab, launch, 2, 'wrong-profile')


@check('refusal:serve:network-magic')
def wrong_magic(lab):
    refused(lab, lab.dingo('vector-testnet', '--network-magic', '42'), 2, 'network magic')


@check('refusal:serve:blockfrost-in-core-storage-mode')
def blockfrost_in_core_mode(lab):
    refused(lab, lab.dingo('vector-testnet', '--blockfrost-port', '3000'), 2, '--blockfrost-port')


@check('refusal:run:blockfrost-documents', 'run')
@check('refusal:serve:blockfrost-documents', 'serve')
def wrong_document(lab, mode):
    """A change of even one byte must stop startup before the database opens."""
    option = '--governance-documents'
    extra = [option, 'public.json']
    if mode == 'serve':
        launch = lab.dingo('vector-testnet', '--storage-mode', 'api', *extra)
    else:
        launch = lab.node('vector-testnet', '--blockfrost-port', '3000', *extra)
    refused(lab, launch, 1, 'public.json')
    content = '{"title":"Change the block size"}'
    digest = hashlib.blake2b(content.encode(), digest_size=32).hexdigest()
    catalog = launch.folder / 'public.json'
    catalog.write_text(json.dumps({digest: content + '\n'}))
    refused(lab, launch, 1, option, 'hash')
    catalog.write_text(json.dumps({digest: content}))
    run_and_stop(lab, launch)


@check('refusal:serve:api-on-the-relay-port')
def api_on_relay_port(lab):
    refused(lab, lab.dingo('vector-testnet', '--storage-mode', 'api', port=3000), 2,
            'plugins.api.blockfrost.config.port')


@check('refusal:run:api-beside-producer-keys')
def api_beside_producer_keys(lab):
    refused(lab, lab.node('vector-testnet', '--shelley-kes-key', '/nonexistent', '--start-as-non-producing-node',
                          '--ogmios-port', '1337'), 2, '--ogmios-port')


@check('refusal:serve:query-view-lifetime')
def bad_query_view(lab):
    launch = lab.dingo('vector-testnet', '--local-state-query-view-max-lifetime=0s')
    refused(lab, launch, 2, '--local-state-query-view-max-lifetime')


@check('refusal:serve:invalid-timeouts')
def invalid_timeouts(lab):
    launch = lab.dingo('vector-testnet', '--shutdown-timeout=0s', '--ledger-catchup-timeout=-1s',
                       '--chainsync-stall-timeout=forever')
    refused(lab, launch, 2, '--shutdown-timeout', '--ledger-catchup-timeout', '--chainsync-stall-timeout')


@check('refusal:serve:world-writable-socket-mode')
def open_socket(lab):
    refused(lab, lab.dingo('vector-testnet', '--socket-mode', '0666'), 2, '--socket-mode')


@check('refusal:run:block-production')
def producer_flag(lab):
    refused(lab, lab.node('vector-testnet', '--shelley-kes-key', '/nonexistent'), 2, '--shelley-kes-key')


@check('refusal:image:block-producer-variable')
def producer_variable(lab):
    launch = lab.image_node('prime-mainnet')
    launch.env['CARDANO_BLOCK_PRODUCER'] = 'true'
    refused(lab, launch, 2, 'CARDANO_BLOCK_PRODUCER')


@check('refusal:run:topology-missing')
def topology_missing(lab):
    refused(lab, lab.node('vector-testnet', topology=lab.dir / 'absent.json'), 1, 'absent.json')


@check('refusal:serve:topology-malformed')
def topology_malformed(lab):
    broken = lab.dir / 'broken.json'
    broken.write_text('{"Producers": [')
    refused(lab, lab.dingo('vector-testnet', topology=broken), 1, 'broken.json')


# A data directory of another chain, another program or another command stays as it is.

def refuses_store(lab, launch, *words):
    before = digest_tree(launch.database)
    process = lab.start(launch, 'refused.log')
    code = process.exit()
    assert code not in (0, None), f'exit {code}:\n{process.context()}'
    for word in words:
        assert word in process.output(), f'the message lacks {word!r}:\n{process.context()}'
    assert not launch.socket.exists() and not bindings(), 'a refused store left a listener'
    after = digest_tree(launch.database)
    changed = sorted(set(before) ^ set(after) | {key for key in before if key in after and before[key] != after[key]})
    assert not changed, f'the refused launch changed {changed}'


def run_and_stop(lab, launch):
    process = lab.start(launch)
    socket_ready(process, launch)
    check_exit(process, launch)


@check('store:same-magic-other-chain')
def same_magic(lab):
    """Vector testnet, Vector mainnet, Prime mainnet and Cardano mainnet share magic 764824073."""
    first = lab.node('vector-testnet')
    run_and_stop(lab, first)
    for other, mode in (('vector-mainnet', 'run'), ('prime-mainnet', 'serve'), ('cardano-mainnet', 'run')):
        build = lab.node if mode == 'run' else lab.dingo
        refuses_store(lab, build(other, folder=other, database=first.database), 'bound to')
    run_and_stop(lab, first)


@check('store:follower-database')
def follower_store(lab):
    """`marrow follow` keeps unvalidated blocks; `run` and `serve` never serve them."""
    launch = lab.node('vector-testnet')
    follow = Launch([ARGS.binary, 'follow', '--network', 'vector-testnet', '--peer', '127.0.0.1:9',
                     '--database-path', launch.database], launch.folder, launch.socket, launch.database)
    process = lab.start(follow, 'follow.log')
    assert process.exit() == 1 and (launch.database / 'CURRENT').is_file(), process.context()
    refuses_store(lab, launch, 'bound to')


NODE_DATABASE = ('immutable/00000.chunk', 'immutable/00000.primary', 'immutable/00000.secondary',
                 'volatile/blocks-0.dat', 'ledger/4492800_db-analyser/state', 'protocolMagicId', 'lock', 'clean')
DINGO_DATABASE = ('blob/000001.vlog', 'blob/MANIFEST', 'dingo.dbinfo', 'ledger/metadata.sqlite',
                  'immutable/chunkfile/000000', 'leios/state')


def foreign_directory(lab, mode, files):
    build = lab.node if mode == 'run' else lab.dingo
    launch = build('vector-testnet')
    for name in files:
        path = launch.database / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'764824073' if name == 'protocolMagicId' else os.urandom(64))
    refuses_store(lab, launch, 'no database')


check('store:run-on-cardano-node-database', 'run', NODE_DATABASE)(foreign_directory)
check('store:serve-on-dingo-database', 'serve', DINGO_DATABASE)(foreign_directory)


# Socket and database ownership.

@check('socket:regular-file-is-kept')
def regular_file(lab):
    launch = lab.node('vector-testnet')
    launch.socket.write_text('mine')
    process = lab.start(launch)
    assert process.exit() != 0, process.context()
    assert launch.socket.read_text() == 'mine', 'a file at the socket path was changed or removed'


@check('socket:live-listener-is-kept')
def live_listener(lab):
    """A running node without the lock file, such as the stock cardano-node, keeps its socket."""
    launch = lab.node('vector-testnet')
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(launch.socket))
        server.listen()
        inode = launch.socket.stat().st_ino
        process = lab.start(launch)
        assert process.exit() != 0, process.context()
        assert launch.socket.stat().st_ino == inode, 'the live socket was replaced'
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(launch.socket))


def second_instance(lab, shared):
    first = lab.dingo('vector-testnet')
    process = lab.start(first)
    socket_ready(process, first)
    inode = first.socket.stat().st_ino
    other = {'sock': first.socket} if shared == 'socket' else {'database': first.database}
    second = lab.dingo('vector-testnet', '--health-port', '12796', '--metrics-port', '12797', folder='second',
                       port=3005, **other)
    loser = lab.start(second)
    assert loser.exit() != 0, loser.context()
    assert process.alive() and first.socket.stat().st_ino == inode, 'the running node lost its socket'
    query(first.socket, PROFILES['vector-testnet']['network_magic'], [[3]])
    assert status(HEALTH_PORT, '/health') == 200
    check_exit(process, first)


check('socket:second-instance-same-socket', 'socket')(second_instance)
check('socket:second-instance-same-database', 'database')(second_instance)


@check('socket:stale-after-kill')
def stale_socket(lab):
    launch = lab.node('vector-testnet')
    process = lab.start(launch)
    socket_ready(process, launch)
    process.kill()
    assert launch.socket.exists()
    again = lab.start(launch, 'restart.log')
    again.wait_for(lambda: query(launch.socket, 764824073, [[3]]) == [[]], 'a socket that answers')
    check_exit(again, launch)

def local_clients(lab, mode):
    """Forty node-to-client connections at once are served, as by cardano-node and Dingo. Ogmios
    holds one for each WebSocket session, next to db-sync, wallets and `cardano-cli` probes."""
    launch = lab.node('vector-testnet') if mode == 'run' else lab.dingo('vector-testnet')
    process = lab.start(launch)
    socket_ready(process, launch)
    held = []
    try:
        for index in range(40):
            try:
                held.append(n2c.Client(launch.socket, 764824073, timeout=3, version=19))
                held[-1].query([1])
            except (OSError, n2c.Bad) as error:
                reason = f'{type(error).__name__} {error}'
                raise AssertionError(f'client {index + 1} of 40 is not served: {reason}') from None
    finally:
        for client in held:
            client.socket.close()
    check_exit(process, launch)


check('socket:run:forty-local-clients', 'run', stock=True)(local_clients)
check('socket:serve:forty-local-clients', 'serve', stock=True)(local_clients)


# Port binding.

def rebind(lab, mode):
    """A restart while the clients of the old process are still connected."""
    launch = lab.node('vector-testnet') if mode == 'run' else lab.dingo('vector-testnet')
    probe = 12788 if mode == 'run' else HEALTH_PORT
    process = lab.start(launch)
    socket_ready(process, launch)
    process.wait_for(lambda: probe in bindings(), 'probe listener')
    held = []
    try:
        for port in (RELAY_PORT, probe):
            held.append(socket.create_connection(('127.0.0.1', port), timeout=5))
        with reference.Client(RELAY_PORT, 764824073) as peer:
            check_exit(process, launch)
            held.append(peer.socket.dup())
    finally:
        for client in held:
            client.close()
    again = lab.start(launch, 'restart.log')
    socket_ready(again, launch)
    again.wait_for(lambda: {RELAY_PORT, probe} <= set(bindings()), 'the same listeners', 10)
    check_exit(again, launch)


check('ports:run:rebind-after-stop', 'run', stock=True)(rebind)
check('ports:serve:rebind-after-stop', 'serve', stock=True)(rebind)


def busy_port(lab, mode, name, port, fatal, others):
    """One port is taken. `fatal`: the reference exits; else it runs, and the listeners on
    `others` answer."""
    launch = lab.node(name) if mode == 'run' else lab.dingo(name)
    with listener(port, '0.0.0.0'):
        process = lab.start(launch)
        if fatal:
            assert process.exit() != 0, process.context()
            if not ARGS.reference:
                assert not launch.socket.exists(), 'the failed launch left its socket'
            return
        socket_ready(process, launch)
        time.sleep(1)
        assert process.alive(), f'exit {process.child.returncode} with port {port} taken:\n{process.context()}'
        if not ARGS.reference:
            assert 'continuing without it' in process.output(), 'no log entry for the missing listener'
            if port == EKG_PORT:
                assert 12789 not in bindings(), 'the legacy Prometheus server needs the EKG listener'
        for other in others:
            path = '/health' if other == HEALTH_PORT else '/metrics'
            process.wait_for(lambda: status(other, path) == 200, f'the listener on {other}')
        process.stop()


# A taken EKG port disables the EKG view of cardano-node 10.1, and its Prometheus output with it.
for _mode, _name, _port, _fatal, _others, _what in (
        ('run', 'prime-mainnet', RELAY_PORT, True, (), 'relay'),
        ('run', 'prime-mainnet', 12789, True, (), 'prometheus'),
        ('run', 'vector-mainnet', 14789, True, (), 'prometheus'),
        ('run', 'prime-mainnet', EKG_PORT, False, (), 'ekg'),
        ('serve', 'vector-testnet', RELAY_PORT, True, (), 'relay'),
        ('serve', 'vector-testnet', HEALTH_PORT, False, (METRICS_PORT,), 'health'),
        ('serve', 'vector-testnet', METRICS_PORT, False, (HEALTH_PORT,), 'metrics')):
    check(f'ports:{_mode}:{_name}:{_what}-taken', _mode, _name, _port, _fatal, _others, stock=True)(busy_port)


def idle_clients(lab, mode):
    """Forty keep-alive clients of the health or EKG port, such as scrapers that keep their
    connections, do not take the probes away."""
    launch = lab.node('vector-testnet') if mode == 'run' else lab.dingo('vector-testnet')
    port = EKG_PORT if mode == 'run' else HEALTH_PORT
    path = '/' if mode == 'run' else '/health'
    process = lab.start(launch)
    socket_ready(process, launch)
    process.wait_for(lambda: status(port, path, headers={'Accept': 'application/json'}) == 200, 'probes')
    held = []
    try:
        for _ in range(40):
            client = socket.create_connection(('127.0.0.1', port), timeout=5)
            client.sendall(f'GET {path} HTTP/1.1\r\nHost: x\r\nAccept: application/json\r\n\r\n'.encode())
            client.settimeout(0.5)
            with contextlib.suppress(socket.timeout):
                client.recv(65536)
            held.append(client)
        code = status(port, path, headers={'Accept': 'application/json'}, timeout=3)
        assert code == 200, f'the probe of {port} got {code} with 40 idle clients'
        if mode == 'serve':
            assert status(METRICS_PORT, '/metrics', timeout=3) == 200, 'metrics stopped too'
    finally:
        for client in held:
            client.close()
    check_exit(process, launch)


check('probes:run:idle-clients', 'run', stock=True)(idle_clients)
check('probes:serve:idle-clients', 'serve', stock=True)(idle_clients)


@contextlib.contextmanager
def held_connection(target, *, source='127.0.0.1', refused=False, wait=0):
    """Offer one valid version. A full listener closes the new socket before accepting it. The slot of
    a closed or refused connection is free a short time later: with `wait`, try again for that long."""
    peer = target == RELAY_PORT
    magic = PROFILES['vector-testnet']['network_magic']
    version = 14 if peer else 0x8000 + 20
    data = [magic, True, 0, False] if peer else [magic, False]
    family = socket.AF_INET if isinstance(target, int) else socket.AF_UNIX
    deadline = time.monotonic() + wait
    while True:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(4)
            # A full listener can reset a new socket before connect returns.
            try:
                if family == socket.AF_INET:
                    sock.bind((source, 0))
                    sock.connect(('127.0.0.1', target))
                else:
                    sock.connect(str(target))
                proposal = n2c.encode([0, {version: data}])
                sock.sendall(struct.pack('>IHH', 0, 0, len(proposal)) + proposal)
                first = sock.recv(8, socket.MSG_WAITALL)
            except (BrokenPipeError, ConnectionResetError):
                first = b''
            if refused:
                assert not first, f'accepted one too many connections on {target}'
            else:
                if not first and time.monotonic() < deadline:
                    time.sleep(0.05)
                    continue
                if not first:
                    raise ConnectionRefusedError(f'no slot on {target}')
                assert len(first) == 8 and first[4:6] == b'\x80\x00', first
                data = sock.recv(int.from_bytes(first[6:8]), socket.MSG_WAITALL)
                assert n2c.decode(data)[:2] == [1, version], data
            yield sock
            return


def new_slot(target):
    with held_connection(target):
        return True


@check('admission:serve:separate-client-limits', stock=True)
def separate_client_limits(lab):
    launch = lab.dingo('vector-testnet', '--private-port', '3002', '--private-bind-addr', '0.0.0.0',
                       '--max-ntc-conns', '2', '--max-ntc-connections-per-ip', '1',
                       '--max-trusted-local-ntc-conns', '1')
    process = lab.start(launch)
    socket_ready(process, launch)
    process.wait_for(lambda: 3002 in bindings(), 'the private listener')
    # Binding to all interfaces makes TCP remote, even with a loopback source.
    with held_connection(launch.socket):
        with held_connection(3002):
            with held_connection(3002, refused=True), held_connection(launch.socket, refused=True):
                with held_connection(3002, source='127.0.0.2'):
                    with held_connection(3002, source='127.0.0.3', refused=True):
                        assert status(HEALTH_PORT, '/health') == 200
        process.wait_for(lambda: new_slot(3002), 'a released TCP slot')
    process.wait_for(lambda: new_slot(launch.socket), 'a released Unix socket slot')
    check_exit(process, launch)


@check('admission:serve:shared-trusted-slots', stock=True)
def shared_trusted_slots(lab):
    launch = lab.dingo('vector-testnet', '--private-port', '3002', '--max-trusted-local-ntc-conns', '2')
    process = lab.start(launch)
    socket_ready(process, launch)
    process.wait_for(lambda: 3002 in bindings(), 'the private listener')
    with held_connection(launch.socket), held_connection(3002):
        with held_connection(launch.socket, refused=True), held_connection(3002, refused=True):
            assert process.alive()
    process.wait_for(lambda: new_slot(3002), 'a released loopback slot')
    check_exit(process, launch)


def peer_limits(lab, exempt):
    topology = lab.topology('vector-testnet', 'p2p', 3999 if exempt else None)
    launch = lab.dingo('vector-testnet', '--max-connections-per-ip', '1', '--max-inbound-conns', '2',
                       topology=topology, peer_sharing=False)
    process = lab.start(launch)
    socket_ready(process, launch)
    process.wait_for(lambda: RELAY_PORT in bindings(), 'the peer listener')
    with held_connection(RELAY_PORT):
        if not exempt:
            with held_connection(RELAY_PORT, refused=True):
                assert process.alive()
        with held_connection(RELAY_PORT, source='127.0.0.1' if exempt else '127.0.0.2', wait=2):
            with held_connection(RELAY_PORT, source='127.0.0.3', refused=True):
                with held_connection(launch.socket):
                    assert status(HEALTH_PORT, '/health') == 200
    process.wait_for(lambda: new_slot(RELAY_PORT), 'a released peer slot')
    check_exit(process, launch)


check('admission:serve:peer-limits', False, stock=True)(peer_limits)
check('admission:serve:local-root-exemption', True, stock=True)(peer_limits)


@check('admission:serve:idle-and-waiting', stock=True)
def idle_and_waiting(lab):
    """An acquired state is idle. A pending ChainSync request is not."""
    magic = PROFILES['vector-testnet']['network_magic']
    launch = lab.dingo('vector-testnet', '--trusted-ntc-idle-timeout', '750ms')
    process = lab.start(launch)
    socket_ready(process, launch)
    with n2c.Client(launch.socket, magic, timeout=4, version=20) as waiter, \
            n2c.Client(launch.socket, magic, timeout=4, version=20) as idle:
        waiter.received[5] = bytearray()
        waiter.send(5, [4, [[]]])
        assert n2c.decode(waiter.receive(5))[:2] == [5, []]
        waiter.send(5, [0])
        assert n2c.decode(waiter.receive(5))[0] == 3
        waiter.send(5, [0])
        assert n2c.decode(waiter.receive(5)) == [1]
        assert n2c.decode(idle.query([3])) == []
        # The closed socket proves that the timer has fired on this node.
        started = time.monotonic()
        assert idle.socket.recv(1) == b''
        assert time.monotonic() - started >= 0.55
        assert n2c.decode(waiter.query([3])) == []
    check_exit(process, launch)


@check('admission:serve:expired-origin', stock=True)
def expired_origin(lab):
    """At origin there is no block to reopen. The client can still explicitly reacquire."""
    magic = PROFILES['vector-testnet']['network_magic']
    launch = lab.dingo('vector-testnet', '--local-state-query-view-max-lifetime', '500ms')
    process = lab.start(launch)
    socket_ready(process, launch)
    with n2c.Client(launch.socket, magic, timeout=5, version=20) as old, \
            n2c.Client(launch.socket, magic, timeout=5, version=20) as renewed:
        assert n2c.decode(old.query([3])) == []
        assert n2c.decode(renewed.query([3])) == []
        time.sleep(0.8)
        renewed.send(n2c.STATE_QUERY, [9])
        assert n2c.decode(renewed.receive(n2c.STATE_QUERY)) == [1]
        assert n2c.decode(renewed.query([3])) == []
        old.send(n2c.STATE_QUERY, [3, [3]])
        assert old.socket.recv(1) == b'', 'the node reopened an expired acquisition without a block'
    check_exit(process, launch)


# Topology formats of the existing launch files.

def dials_root(lab, launch):
    with listener(3999) as root:
        process = lab.start(launch)
        root.settimeout(0.1)

        def accepted():
            with contextlib.suppress(socket.timeout):
                connection, _ = root.accept()
                connection.close()
                return True
        process.wait_for(accepted, 'connection to the local root', 30)
        process.stop()


@check('topology:serve:p2p-roots-on-vector', stock=True)
def dingo_p2p(lab):
    """Dingo reads only the P2P format, also for Vector: `localRoots` in the topology of an
    existing Dingo relay."""
    dials_root(lab, lab.dingo('vector-testnet', topology=lab.topology('vector-testnet', 'p2p', 3999)))


@check('topology:run:enable-p2p-on-vector', stock=True)
def node_p2p(lab):
    """A node configuration with `EnableP2P: True` reads the P2P topology format."""
    config = lab.files('vector-testnet', 'p2p')
    text = config.read_text()
    assert 'EnableP2P: False' in text
    config.write_text(text.replace('EnableP2P: False', 'EnableP2P: True'))
    dials_root(lab, lab.node('vector-testnet', config=config,
                             topology=lab.topology('vector-testnet', 'p2p', 3999)))


@check('launch:run:ghc-rts-options', stock=True)
def rts_options(lab):
    """The stock node is linked with -rtsopts: an existing unit with `+RTS -N2 -RTS` serves."""
    launch = lab.node('vector-testnet', '+RTS', '-N2', '-RTS')
    process = lab.start(launch)
    socket_ready(process, launch)
    check_exit(process, launch)


@check('signals:run:sighup-with-broken-topology')
def broken_reload(lab):
    topology = lab.dir / 'reload.json'
    topology.write_text(lab.topology('vector-testnet', 'legacy').read_text())
    launch = lab.node('vector-testnet', topology=topology)
    process = lab.start(launch)
    socket_ready(process, launch)
    topology.write_text('{"Producers": [{"addr": "127.0.0.1"')
    process.child.send_signal(signal.SIGHUP)
    process.wait_for(lambda: 'topology unchanged' in process.output(), 'a report of the bad file', 10)
    assert query(launch.socket, 764824073, [[3]]) == [[]] and ekg_status() == 200, process.context()
    with listener(3999) as root:
        topology.write_text(lab.topology('vector-testnet', 'legacy', 3999).read_text())
        root.settimeout(15)
        process.child.send_signal(signal.SIGHUP)
        root.accept()[0].close()
    check_exit(process, launch)


# Restarts from a real store, including the local checkpoint when one is immutable.

def store_of(lab):
    """A copy of one replayed Vector testnet store, and the report of the replay."""
    if 'store' not in CACHED:
        store = SESSION / 'store'
        result = subprocess.run(
            [ARGS.binary, 'replay', ARGS.immutable, '--network', 'vector-testnet', '--database-path', store,
             '--max-blocks', str(ARGS.blocks)], capture_output=True, text=True, timeout=1800, env=lab.env())
        assert result.returncode == 0, result.stderr[-2000:]
        CACHED['store'] = (store, json.loads(result.stdout))
    store, report = CACHED['store']
    return store, report


def recovering(lab, mode):
    """A launch that restarts on stored blocks, and the program while it still validates them."""
    store, report = store_of(lab)
    if ARGS.reference:
        assert mode == 'run', 'Dingo does not replay its store'
        launch = lab.node('vector-testnet')
        immutable = launch.database / 'immutable'
        immutable.mkdir(parents=True)
        for chunk in range(report['tip']['slot'] // 21600 + 1):
            for suffix in ('chunk', 'primary', 'secondary'):
                shutil.copyfile(Path(ARGS.immutable) / f'{chunk:05}.{suffix}', immutable / f'{chunk:05}.{suffix}')
        (launch.database / 'protocolMagicId').write_text(str(PROFILES['vector-testnet']['network_magic']))
        (launch.database / 'clean').touch()
    else:
        launch = lab.node('vector-testnet') if mode == 'run' else lab.dingo('vector-testnet')
        shutil.copytree(store, launch.database)
    process = lab.start(launch)
    # A checkpoint can finish in less time than a fixed startup delay.
    # Observe actual progress, not just a bound port or the absence of a socket.
    def replaying():
        assert not launch.socket.exists(), 'recovery ended before observation; raise --blocks'
        if ARGS.reference:
            return ekg_status() == 200 and status(12789, '/metrics') == 200
        state = samples(12789 if mode == 'run' else METRICS_PORT)
        assert state.get('marrow_recovery_target') == report['height'], state
        assert 'marrow_validated_slot' not in state, state
        return 0 < state['marrow_recovery_height'] < report['height']

    process.wait_for(replaying, 'validation of stored blocks')
    return launch, process, report


def probes_while_recovering(lab, mode):
    """cardano-node answers EKG while it replays; Dingo binds its health listener before its
    ledger starts and reports live, not ready."""
    launch, process, _ = recovering(lab, mode)
    if mode == 'run':
        assert ekg_status() == 200, 'no EKG while the stored blocks are validated'
        assert status(12789, '/metrics') == 200, 'no Prometheus while the stored blocks are validated'
    else:
        code = status(HEALTH_PORT, '/health')
        assert code == 200, f'/health answers {code} while the stored blocks are validated'
        assert status(HEALTH_PORT, '/readyz') == 503, 'ready while the stored blocks are validated'
    assert not launch.socket.exists(), 'recovery ended during the probes; raise --blocks'


check('startup:run:probes-during-recovery', 'run', stock=True, needs='immutable')(probes_while_recovering)
check('startup:serve:probes-during-recovery', 'serve', needs='immutable')(probes_while_recovering)


def stop_while_recovering(lab, sig):
    """`docker stop` must not have to kill a node that validates its store."""
    launch, process, _ = recovering(lab, 'run')
    began = time.monotonic()
    process.stop(sig)
    print(f'    stopped {time.monotonic() - began:.2f} s after {sig.name}')
    check_exit(process, launch, sig)


check('startup:run:sigterm-during-recovery', signal.SIGTERM, stock=True, needs='immutable')(stop_while_recovering)
check('startup:run:sigint-during-recovery', signal.SIGINT, needs='immutable')(stop_while_recovering)


@check('startup:serve:shutdown-timeout', needs='immutable')
def shutdown_budget(lab):
    """A short network drain still closes the store and releases the socket."""
    from relay_restart import StalledReader

    store, report = store_of(lab)
    launch = lab.dingo('vector-testnet', '--shutdown-timeout=200ms')
    shutil.copytree(store, launch.database)
    process = lab.start(launch)
    socket_ready(process, launch, 600)
    tip = report['tip']
    last = [tip['slot'], bytes.fromhex(tip['hash'])]
    _, block_hash, slot = reference.index_entries(Path(ARGS.immutable), 0)[0]
    first = [reference.block_slot(0, 0, slot), block_hash]
    reader = StalledReader(RELAY_PORT, PROFILES['vector-testnet']['network_magic'], first, last)
    with reader.sock:
        # Confirm that sending the large reply has stopped. The peer
        # leaves the receive window closed while the relay shuts down.
        previous = 0

        def blocked():
            nonlocal previous
            sent = samples(METRICS_PORT)['marrow_sent_bytes_total']
            quiet = sent == previous and sent > 65536
            previous = sent
            return quiet

        process.wait_for(blocked, 'a stalled BlockFetch reader')
        started = time.monotonic()
        check_exit(process, launch)
        elapsed = time.monotonic() - started
        assert 0.18 <= elapsed < 0.9, f'200 ms drain took {elapsed:.3f} s'
        assert reader.closed_by_relay()
    again = lab.start(launch, 'restart.log')
    socket_ready(again, launch, 600)
    assert query(launch.socket, PROFILES['vector-testnet']['network_magic'], [[3]]) == [last]
    check_exit(again, launch)


@check('startup:run:recovery-reaches-the-stored-tip', needs='immutable')
def recovery_completes(lab):
    store, report = store_of(lab)
    launch = lab.node('vector-testnet')
    shutil.copytree(store, launch.database)
    began = time.monotonic()
    process = lab.start(launch)
    socket_ready(process, launch, 600)
    print(f'    {report["height"]} stored blocks validated in {time.monotonic() - began:.1f} s')
    tip = query(launch.socket, 764824073, [[3]])[0]
    assert tip == [report['tip']['slot'], bytes.fromhex(report['tip']['hash'])], (tip, report['tip'])
    check_exit(process, launch)


@check('startup:run:clean-stop-mark', needs='immutable')
def clean_stop_mark(lab):
    """A stop at --shutdown-on-block-synced is a clean stop, and a start that ends early keeps the
    mark: the next start trusts the store."""
    store, _ = store_of(lab)  # a replay leaves no mark
    launch = lab.node('vector-testnet', '--shutdown-on-block-synced', '0')
    shutil.copytree(store, launch.database)
    limit = lab.start(launch)
    assert limit.exit(600) == 0, limit.context()
    launch = lab.node('vector-testnet')
    with listener(RELAY_PORT):
        early = lab.start(launch, 'early.log')
        assert early.exit(600) == 1, early.context()
    again = lab.start(launch, 'restart.log')
    socket_ready(again, launch, 600)
    assert 'the last stop was clean' in again.output(), again.context()
    check_exit(again, launch)


# A sync against the private stock peer of tools/reference/reference.py.

def peer_info():
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    assert info['profile'] == 'vector-testnet', 'run these checks with --network vector-testnet'
    return info


def era_at_tip(info):
    """(system start as Unix seconds, era history row of the tip slot) from the stock peer."""
    (year, day, picos), history = query(info['socket'], info['magic'], [[1], [0, [2, [0]]]])
    genesis = calendar.timegm((year, 1, 1, 0, 0, 0)) + (day - 1) * 86400 + picos / 10**12
    row = next(row for row in reversed(history) if row[0][1] <= info['tip']['slot'])
    return genesis, row


def tip_unix_seconds(info):
    genesis, (start, _, params) = era_at_tip(info)
    return genesis + start[0] / 10**12 + (info['tip']['slot'] - start[1]) * params[1] / 1000


def syncing(lab, info, mode='serve', folder='dingo', database=None, name='vector-testnet', env=None, log='log',
            peer=True, extra=(), yaml=None):
    topology = lab.topology(name, 'legacy', info['port'] if peer else None)
    if mode == 'serve':
        launch = lab.dingo(name, *extra, folder=folder, database=database, topology=topology, yaml=yaml,
                           port=PEER_RELAY_PORT, peer_sharing=False)
    else:
        launch = lab.node(name, *extra, folder=folder, database=database, topology=topology, port=PEER_RELAY_PORT)
    return launch, lab.start(launch, log, env=env)


def block_metric():
    return samples(METRICS_PORT).get('cardano_node_metrics_blockNum_int', 0)


def at_tip(launch, info):
    return query(launch.socket, info['magic'], [[3]])[0] == [info['tip']['slot'], bytes.fromhex(info['tip']['hash'])]


def synced_store(lab, info):
    """A copy of one database that holds the peer's chain."""
    if 'synced' not in CACHED:
        launch, process = syncing(lab, info, folder='sync')
        process.wait_for(lambda: at_tip(launch, info), 'the tip of the peer', 300)
        check_exit(process, launch)
        CACHED['synced'] = SESSION / 'synced'
        shutil.copytree(launch.database, CACHED['synced'])
    target = lab.dir / 'synced'
    shutil.copytree(CACHED['synced'], target)
    return target


@check('sync:serve:probes', needs='peer')
def sync_probes(lab):
    """/health answers within the default Kubernetes probe timeout during the whole initial sync.
    A replay of an old capture is never ready."""
    info = peer_info()
    launch, process = syncing(lab, info)
    process.wait_for(lambda: status(HEALTH_PORT, '/health') == 200, 'health')
    worst, blocks, count = 0.0, 0.0, 0
    deadline = time.monotonic() + 300
    while not at_tip(launch, info) if launch.socket.exists() else True:
        began = time.monotonic()
        code = request(HEALTH_PORT, '/health', timeout=30)[0]
        worst = max(worst, time.monotonic() - began)
        assert code == 200, f'/health {code} during the sync'
        assert status(HEALTH_PORT, '/readyz') == 503, 'ready while behind the wall clock'
        now = block_metric()
        assert now >= blocks, (blocks, now)
        blocks, count = now, count + 1
        assert process.alive() and time.monotonic() < deadline, process.context()
        time.sleep(0.05)
    print(f'    {count} probes, the slowest {worst * 1000:.0f} ms')
    assert worst < 1.0, f'a probe took {worst:.2f} s'
    check_exit(process, launch)


@check('sync:serve:tip-gap-metric', needs='peer')
def tip_gap(lab):
    """Dingo exports `dingo_tip_gap_slots`, the slots from its tip to the wall clock, while it
    follows the same closed chain. An alert on it must not go silent when the node is far behind."""
    info = peer_info()
    launch, process = syncing(lab, info)
    socket_ready(process, launch)
    process.wait_for(lambda: at_tip(launch, info), 'the tip of the peer', 300)
    time.sleep(0.5)
    found = samples(METRICS_PORT)
    gap = found.get('dingo_tip_gap_slots')
    assert gap is not None, 'no dingo_tip_gap_slots at the tip of a chain that is days behind the clock'
    expected = time.time() - tip_unix_seconds(info)
    assert abs(gap - expected) < 120, f'gap {gap:.0f}, the clock is {expected:.0f} slots past the tip'
    check_exit(process, launch)


@check('sync:serve:query-view-lifetime', needs='peer')
def refresh_view(lab):
    """Each expiry releases the physical pin. Neither the era nor the answers move to the live tip."""
    info = peer_info()
    launch, process = syncing(lab, info, database=synced_store(lab, info), peer=False,
                              env=lab.env(DINGO_LOCAL_STATE_QUERY_VIEW_MAX_LIFETIME='800ms'))
    socket_ready(process, launch, 120)
    process.wait_for(lambda: at_tip(launch, info), 'the stored tip')
    archive = Path(os.environ['REFERENCE_IMMUTABLE'])
    entries = reference.index_entries(archive, info['chunks'] - 1)
    _, digest, slot = entries[-3]
    point = [slot, digest]
    era = n2c.ERAS.index(info['tip']['era'])
    queries = [[3], [2], [0, [2, [0]]], [0, [0, [era, [13]]]]]

    def pins():
        return samples(METRICS_PORT)['marrow_snapshots']

    with n2c.Client(launch.socket, info['magic'], timeout=10, version=20) as view:
        view.send(n2c.STATE_QUERY, [6, point])
        assert n2c.decode(view.receive(n2c.STATE_QUERY)) == [1]
        before = [view.query(item) for item in queries]
        assert n2c.decode(before[0]) == point and point[0] < info['tip']['slot']
        assert pins() == 1
        for _ in range(2):
            process.wait_for(lambda: pins() == 0, 'release of the expired view', 5)
            assert [view.query(item) for item in queries] == before
            assert pins() == 1
        view.send(n2c.STATE_QUERY, [5])
        process.wait_for(lambda: pins() == 0, 'release of the reopened view')
        view.send(n2c.STATE_QUERY, [8])
        assert n2c.decode(view.receive(n2c.STATE_QUERY)) == [1]
        assert n2c.decode(view.query([3])) == [info['tip']['slot'], bytes.fromhex(info['tip']['hash'])]
        assert view.query(queries[-1]) != before[-1]
    check_exit(process, launch)


@check('sync:serve:metric-values', needs='peer')
def metric_values(lab):
    """The chain position metrics at the tip are the stock node's."""
    info = peer_info()
    launch, process = syncing(lab, info, database=synced_store(lab, info))
    socket_ready(process, launch, 120)
    process.wait_for(lambda: at_tip(launch, info), 'the tip of the peer', 60)
    time.sleep(0.5)
    found = samples(METRICS_PORT)
    era = n2c.ERAS.index(info['tip']['era'])
    number, epoch = query(info['socket'], info['magic'], [[2], [0, [0, [era, [1]]]]])
    _, (start, _, params) = era_at_tip(info)
    slot = info['tip']['slot']
    expected = {'blockNum_int': number[1], 'slotNum_int': slot, 'epoch_int': epoch[0],
                'slotInEpoch_int': (slot - start[1]) % params[0]}
    got = {key: found.get(f'cardano_node_metrics_{key}') for key in expected}
    assert got == expected, f'{got} != stock {expected}'
    check_exit(process, launch)


@check('sync:stop-kill-and-other-mode', needs='peer')
def stop_and_crash(lab):
    """SIGTERM during a sync stops it; after SIGKILL during a sync, `run` mode takes the database
    of `serve` mode and reaches the tip."""
    info = peer_info()
    launch, process = syncing(lab, info)
    process.wait_for(lambda: block_metric() > info['tip']['block'] // 6, 'a sync in progress', 120)
    assert not at_tip(launch, info), 'the sync ended before the signal'
    check_exit(process, launch)
    launch, process = syncing(lab, info, database=launch.database, log='second.log')
    process.wait_for(lambda: block_metric() > info['tip']['block'] // 2, 'a later point of the sync', 120)
    process.kill()
    assert launch.socket.exists()
    launch, process = syncing(lab, info, mode='run', database=launch.database)
    socket_ready(process, launch, 120)
    process.wait_for(lambda: at_tip(launch, info), 'the tip after a kill', 300)
    assert ekg_status() == 200
    check_exit(process, launch)


@check('sync:serve:readiness-when-isolated', needs='peer')
def isolation(lab):
    """A node at the tip is ready; without peers it turns not ready once the wall clock passes its
    tip by healthReadyGapSlots, and stays live. The node alone sees a clock that starts ten seconds
    after the captured tip."""
    info = peer_info()
    database = synced_store(lab, info)
    library = lab.dir / 'clock.so'
    subprocess.run([os.getenv('CC', 'cc'), '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                    f'-DLAB_UNIX_SECOND={int(tip_unix_seconds(info)) + 10}', ROOT / 'tools/reference/labclock.c',
                    '-o', library, '-ldl'], check=True)
    yaml = (ROOT / 'fixtures/operator/relay-vector-testnet.yaml').read_text() + 'healthReadyGapSlots: 40\n'
    launch, process = syncing(lab, info, database=database, env=lab.env(LD_PRELOAD=str(library)), yaml=yaml,
                              peer=False)
    # HTTP is already live while the stored chain is being checked. Only
    # after replay can the node report readiness at the recovered point.
    socket_ready(process, launch, 120)
    code, body = request(HEALTH_PORT, '/readyz')
    assert code == 200, f'not ready at the tip: {code} {body}'
    process.wait_for(lambda: status(HEALTH_PORT, '/readyz') == 503, 'loss of readiness', 90)
    report = json.loads(request(HEALTH_PORT, '/readyz')[1])
    assert report['reason'] == 'tip_gap_exceeded' and report['tipGapSlots'] > 40, report
    assert status(HEALTH_PORT, '/health') == 200
    check_exit(process, launch)


@check('sync:serve:peer-of-another-chain', needs='peer')
def other_chain(lab):
    """A Vector mainnet relay whose topology names a testnet peer, with the same magic: it takes
    no block, stays live and is never ready."""
    info = peer_info()
    launch, process = syncing(lab, info, name='vector-mainnet')
    socket_ready(process, launch)
    process.wait_for(lambda: 'invalid header' in process.output(), 'the refusal of the peer chain', 60)
    time.sleep(1)
    assert query(launch.socket, info['magic'], [[3]]) == [[]], 'it adopted a block of the other chain'
    assert status(HEALTH_PORT, '/health') == 200 and status(HEALTH_PORT, '/readyz') == 503
    check_exit(process, launch)


def main():
    global ARGS, SESSION
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', nargs='?', help='the marrow executable')
    parser.add_argument('--only', default='', help='run the checks whose name matches this regex')
    parser.add_argument('--immutable', help='a closed Vector testnet ImmutableDB, for the startup checks')
    parser.add_argument('--blocks', type=int, default=200_000, help='blocks of the replayed store')
    parser.add_argument('--reference', action='store_true', help='check the stock programs instead')
    ARGS = parser.parse_args()
    if ARGS.binary is None and not (ARGS.reference and not ARGS.immutable):
        parser.error('BINARY is required')
    if {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise SystemExit('run under tools/isolate/isolate.py offline or tools/reference/reference.py')
    peer = 'REFERENCE_READY' in os.environ
    selected = [entry for entry in CHECKS if (entry.needs == 'peer') == peer and re.search(ARGS.only, entry.name)
                and (entry.stock or not ARGS.reference)]
    assert selected, 'no check selected'
    failed, ran = [], 0
    with tempfile.TemporaryDirectory(prefix='oc-session-', dir='/tmp') as session:
        SESSION = Path(session)
        for entry in selected:
            if entry.needs == 'immutable' and not ARGS.immutable:
                print(f'skip {entry.name}: needs --immutable', flush=True)
                continue
            ran += 1
            began = time.monotonic()
            lab = Lab()
            try:
                entry.run(lab)
                print(f'ok   {entry.name} ({time.monotonic() - began:.1f} s)', flush=True)
            except Exception as error:
                failed.append(entry.name)
                print(f'FAIL {entry.name} ({time.monotonic() - began:.1f} s): '
                      f'{type(error).__name__}: {str(error)[:3000]}', flush=True)
            finally:
                lab.close()
    subject = 'the stock programs' if ARGS.reference else 'marrow'
    print(f'operator contract: {ran - len(failed)} of {ran} checks passed with {subject}')
    if failed:
        print('failed: ' + ', '.join(failed))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
