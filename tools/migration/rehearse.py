#!/usr/bin/env python3
"""Rehearse the DESIGN.md migration from a stock service to Marrow and back, in a closed lab.

    python3 tools/reference/reference.py --network vector-testnet --profile-release \\
        --source CHAIN_DB --chunks 6 -- \\
        python3 tools/migration/rehearse.py BUNDLE [--mode run|serve] [--report FILE]

The stock cardano-node of reference.py is the only upstream. It serves N chunks. The old service
is the stock program of the mode: cardano-node for `run`, Dingo 0.103.3 for `serve`. It starts
with K of the chunks and no peer, then stops. Marrow then gets the same launch command, volume
path and socket path:

1. Marrow refuses the old volume, and a launch with a changed genesis file. The old data does
   not change.
2. The old volume moves to a private place and an empty volume takes its path. `marrow replay`
   validates R chunks of a read-only ImmutableDB copy (from the old volume in `run` mode, from
   the reference in `serve` mode). The launch command then fetches the other chunks from the
   upstream. Marrow's ledger answers and served blocks are the upstream's.
3. Marrow stops. The old volume returns to its path, byte for byte unchanged. The old command
   first answers as before the migration, then fetches the missing blocks from the upstream.

A program is installed as a symlink with the stock name, `cardano-node` or `dingo`, to the stock
binary or to BUNDLE/bin/marrow. Only that link differs between the old and the new service.
Defaults: K is N-2 chunks and R is K-1 chunks.

On Cardano, both programs use the same single trusted root without peer sharing.
The loopback proxy holds the final historical AwaitReply until all requested bodies
arrive. It changes no points, block data, shutdown checks or validation rules.
The default uses the unmodified relay YAML. With --dingo-single-peer the
historical lab configures Dingo for a trusted root instead of Genesis bootstrap.
This is not evidence for a public bootstrap or for the unmodified Dingo settings.
Marrow always uses the consensus policy of its profile.

BUNDLE is a release bundle of tools/release/bundle.py: its directory (bin/marrow, lib/,
share/marrow) or its .tar.gz. The script refuses to run outside the loopback namespace of
reference.py. All data is copied below a new directory in /tmp that is removed at the end. No
container starts and nothing is mounted. Python stdlib only; Linux x86-64.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / part) for part in
                ('tests', 'tools/reference', 'tools/state', 'tools/cluster', 'tools/release')]
import labfiles  # noqa: E402
import n2c  # noqa: E402
import operator_contract as contract  # noqa: E402  processes, launches and probes
import reference  # noqa: E402
import relay  # noqa: E402  the chain point wait and the exact answer comparison
import smoke  # noqa: E402  the bundle check against SHA256SUMS

# Blocks of one BlockFetch range. Dingo 0.103.3 answers MsgNoBlocks for a whole chunk.
RANGE_BLOCKS = 500
CHAIN_QUERIES = [('system start', [1]), ('block number', [2]), ('chain point', [3]),
                 ('current era', [0, [2, [1]]])]
ERA_HISTORY = ('era history', [0, [2, [0]]])
# Queries of the current era, sent as QueryIfCurrent. Dingo 0.103.3 encodes the era history and
# the ENCODING_QUERIES replies differently from cardano-node.
LEDGER_QUERIES = [('ledger tip', [0]), ('epoch', [1]), ('protocol parameters', [3]), ('UTxO set', [7]),
                  ('stake pools', [16])]
ENCODING_QUERIES = [('genesis config', [11]), ('chain state', [13])]


def volume_digest(volume):
    """One SHA-256 over every entry of a stopped volume: path, type and mode, modification
    time, and size and contents of files. A renamed volume keeps its digest."""
    entries, size = [], 0
    for path in [volume, *sorted(volume.rglob('*'))]:
        found = path.lstat()
        entry = [str(path.relative_to(volume)), found.st_mode, found.st_mtime_ns]
        if stat.S_ISREG(found.st_mode):
            entry += [found.st_size, reference.sha256(path)]
            size += found.st_size
        elif stat.S_ISLNK(found.st_mode):
            entry.append(os.readlink(path))
        entries.append(entry)
    return {'sha256': hashlib.sha256(json.dumps(entries).encode()).hexdigest(), 'entries': len(entries),
            'bytes': size}


def chunk_tip(immutable, chunks):
    slot, header_hash = reference.expected_tip(immutable, chunks)
    return [slot, header_hash]


def chunk_blocks(immutable, first, end):
    return sum(len(reference.index_entries(immutable, chunk)) for chunk in range(first, end))


def refused_connection(path):
    with socket.socket(socket.AF_UNIX) as probe:
        try:
            probe.connect(str(path))
        except (FileNotFoundError, ConnectionRefusedError):
            return True
    return False


class Rehearsal:
    def __init__(self, args, info, lab, report):
        self.args, self.info, self.lab, self.report = args, info, lab, report
        self.name, self.magic, self.mode = info['profile'], info['magic'], args.mode
        self.profile = contract.PROFILES[self.name]
        self.immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
        self.old_chunks, self.replay_chunks = args.old_chunks, args.replay_chunks
        self.version = contract.n2c_version(self.name)
        self.apex = contract.APEX.get(self.name)
        self.port = self.apex['port'] if self.apex else contract.PEER_RELAY_PORT
        self.metrics = (self.apex['prometheus'] if self.apex and self.mode == 'run'
                        else contract.METRICS_PORT)
        self.link = None
        self.listeners = {info['port']}
        self.seconds = report['seconds']

        self.config = lab.files(self.name, 'config')
        if self.name in reference.CARDANO_NETWORKS:
            config = json.loads(self.config.read_bytes())
            config['Configuration'].setdefault('Network', {})['PeerSharing'] = False
            self.config.write_text(json.dumps(config))
        self.topology = self.config.parent / 'topology.json'
        self.volume = lab.dir / 'data/db'
        self.parked = lab.dir / 'volumes'
        (lab.dir / 'data').mkdir()
        self.parked.mkdir(mode=0o700)
        self.volume.mkdir(mode=0o700)
        (lab.dir / 'ipc').mkdir(mode=0o700)
        self.socket = lab.dir / 'ipc' / ('node.socket' if self.mode == 'run' else 'dingo.socket')
        if len(os.fsencode(self.socket)) > 107:
            raise RuntimeError(f'{self.socket} is too long for a Unix socket')
        self.dingo_config = self.config.parent / 'dingo.yaml'
        if self.mode == 'serve':
            shutil.copyfile(ROOT / f'fixtures/operator/relay-{self.name}.yaml', self.dingo_config)
            if args.dingo_single_peer:
                with self.dingo_config.open('a') as config:
                    config.write('\nvalidateHistorical: true\nstrictUtxoValidation: true\n'
                                 'intersectTip: false\nmithril:\n  enabled: false\n'
                                 'genesisBootstrap:\n  enabled: false\n')
            self.report['dingo_single_peer'] = args.dingo_single_peer
            self.report['dingo_yaml_sha256'] = reference.sha256(self.dingo_config)

        program = 'cardano-node' if self.mode == 'run' else 'dingo'
        # The network's stock release, and Dingo with cardano-cli 11.2.4, the only CLI release
        # that decodes its replies (tools/reference/reference.py).
        stock, dingo = (reference.inputs(contract.CACHE, contract.MANIFEST, node, self.profile, None,
                                         info['chunks'], profile_release=node == 'cardano-node',
                                         tools_only=True)[0] for node in ('cardano-node', 'dingo'))
        self.stock_cli = f'cardano-cli of cardano-node {stock["node_version"]}'
        self.clis = {self.stock_cli: stock['cli'],
                     f'cardano-cli of cardano-node {reference.CLI_RELEASE}': dingo['cli']}
        self.bundle = self.open_bundle()
        self.marrow = self.bundle / 'bin/marrow'
        old = stock['node'] if self.mode == 'run' else dingo['node']
        for install, target in (('old', old), ('new', self.marrow)):
            (lab.dir / install / 'bin').mkdir(parents=True)
            (lab.dir / install / 'bin' / program).symlink_to(target)
        self.program = program
        version = ['--version'] if self.mode == 'run' else ['version']
        self.report['stock'] = self.installed('old', version)
        self.report['marrow'] = self.installed('new', version)
        assert self.report['marrow'].startswith('marrow '), self.report['marrow']
        argv = ' '.join(str(arg) for arg in self.launch('new').argv)
        self.report['launch'] = argv.replace(str(lab.dir), '$LAB')

    def installed(self, install, arguments):
        result = subprocess.run([self.program, *arguments], env=self.launch(install).env, cwd=self.lab.dir,
                                capture_output=True, text=True, timeout=30, check=True)
        return result.stdout.splitlines()[0]

    def open_bundle(self):
        source = self.args.bundle.resolve()
        if source.is_file():
            with tarfile.open(source) as archive:
                archive.extractall(self.lab.dir / 'opt', filter='data')
            [source] = (self.lab.dir / 'opt').iterdir()
        sums = source / 'SHA256SUMS'
        if sums.is_file():
            smoke.check_sums(source)
        for part in ('bin/marrow', 'share/marrow/manifest.json'):
            if not (source / part).is_file():
                raise RuntimeError(f'{source} is not a bundle: no {part}')
        self.report['bundle'] = {'path': str(self.args.bundle), 'listed': sums.is_file(),
                                 'marrow_sha256': reference.sha256(source / 'bin/marrow')}
        if sums.is_file():
            self.report['bundle']['sha256sums_sha256'] = reference.sha256(sums)
        return source

    def launch(self, install, config=None, database=None):
        """The launch command of the service. `install` selects what its program name runs."""
        config, database = config or self.config, database or self.volume
        if self.mode == 'run':
            argv = ['cardano-node', 'run', '--config', config, '--topology', self.topology,
                    '--database-path', database, '--socket-path', self.socket,
                    '--host-addr', '0.0.0.0', '--port', str(self.port)]
        else:
            argv = ['dingo', 'serve', '--config', self.dingo_config, '--cardano-config', config,
                    '--topology', self.topology, '--data-dir', database, '--socket-path', self.socket,
                    '--bind-addr', '0.0.0.0', '--port', str(self.port), '--peer-sharing=false']
        kept = {key: os.environ[key] for key in ('LD_LIBRARY_PATH', 'BLOOD_THREADS') if key in os.environ}
        env = {'PATH': str(self.lab.dir / install / 'bin'), 'HOME': str(self.lab.dir), **kept}
        return contract.Launch(argv, self.lab.dir, self.socket, database, env=env)

    def set_peers(self, port):
        """The operator's topology file: no peer, or the one upstream at `port`."""
        if port is not None and self.name in reference.CARDANO_NETWORKS:
            if self.link is None:
                self.link = relay.peers.Link(0, port, 0)
            self.link.rule = lambda p, data: p == relay.peers.REMOTE_CHAIN_SYNC and data == b'\x81\x01'
            port = self.link.server.getsockname()[1]
            self.listeners.add(port)
        if self.mode == 'run':
            value = relay.topology(self.name, port)
        else:
            roots = [{'accessPoints': [{'address': '127.0.0.1', 'port': port}], 'advertise': False,
                      'trustable': True, 'valency': 1}]
            value = dict(reference.EMPTY_TOPOLOGY, localRoots=roots if port else [])
        self.topology.write_text(json.dumps(value))

    def timed(self, phase, work):
        started = time.monotonic()
        value = work()
        self.seconds[phase] = round(time.monotonic() - started, 2)
        print(f'migration: {phase}: {self.seconds[phase]} s', flush=True)
        return value

    def wait_tip(self, process, wanted):
        """Wait until the socket reports the chain point `wanted`."""
        try:
            relay.wait_tip(process.child, self.socket, self.magic, self.version, wanted, self.args.timeout)
            if self.link:
                self.link.deliver()
        except BaseException:
            print(process.context(), file=sys.stderr)
            raise

    def start(self, install, log, wanted):
        """Start the launch command and wait for the chain point `wanted`."""
        process = self.lab.start(self.launch(install), log)
        self.wait_tip(process, wanted)
        return process

    def stop(self, process, install):
        """SIGTERM for Marrow, the default of `docker stop`; the stop signal of the stock image
        for cardano-node."""
        sig = signal.SIGINT if install == 'old' and self.mode == 'run' else signal.SIGTERM
        code = process.stop(sig, timeout=60)
        if install == 'new':
            assert code == 0 and not self.socket.exists(), f'Marrow exit {code}:\n{process.context()}'
        elif self.mode == 'run':
            assert (self.volume / 'clean').is_file(), f'no clean shutdown, exit {code}:\n{process.context()}'
        else:
            assert code == 0, f'exit {code}:\n{process.context()}'
        assert set(contract.bindings()) <= self.listeners, contract.bindings()

    def answers(self, path=None):
        """name -> reply bytes of the chain and ledger queries at the node's tip."""
        with n2c.Client(path or self.socket, self.magic, version=self.version, timeout=120) as client:
            era = n2c.decode(client.query([0, [2, [1]]]))
            queries = [*CHAIN_QUERIES, ERA_HISTORY]
            if era:
                queries += [(name, [0, [0, [era, q]]]) for name, q in LEDGER_QUERIES + ENCODING_QUERIES]
            return {name: client.query(query) for name, query in queries}

    def clients(self, wanted):
        """The original socket as clients see it: the node-to-client versions of 16 to 23 that
        it accepts, and the stock cardano-cli releases that read the tip `wanted` from it."""
        versions = []
        for version in range(16, 24):
            try:
                with n2c.Client(self.socket, self.magic, version=version, timeout=30):
                    versions.append(version)
            except n2c.Bad:
                pass
        network = (['--mainnet'] if self.profile['network_id'] == 'Mainnet'
                   else ['--testnet-magic', str(self.magic)])
        read = []
        for name, cli in self.clis.items():
            result = subprocess.run([cli, 'query', 'tip', *network, '--socket-path', self.socket],
                                    capture_output=True, text=True, timeout=60)
            if result.returncode == 0:
                tip = json.loads(result.stdout)
                assert [tip['slot'], bytes.fromhex(tip['hash'])] == wanted, (name, tip)
                read.append(name)
        return {'versions': versions, 'tip read by': read}

    def probes(self):
        """The monitoring checks of the launch fixture."""
        if self.mode == 'run':
            checks = {port: '/' if port == contract.EKG_PORT else '/metrics'
                      for port in contract.NODE_PORTS[self.name]}
        else:
            checks = {contract.HEALTH_PORT: '/health', contract.METRICS_PORT: '/metrics'}
        for port, path in checks.items():
            headers = {'Accept': 'application/json'} if path == '/' else {}
            code = contract.status(port, path, headers=headers)
            assert code == 200, f'{port}{path} answers {code}'

    def served_blocks(self):
        """Every block of the upstream chunks over BlockFetch is the stock bytes."""
        count = 0
        with reference.Client(self.port, self.magic) as peer:
            for chunk in range(self.info['chunks']):
                blocks = list(reference.chunk_blocks(self.immutable, chunk))
                for start in range(0, len(blocks), RANGE_BLOCKS):
                    part = blocks[start:start + RANGE_BLOCKS]
                    served = list(peer.fetch(part[0][0], part[-1][0]))
                    assert served == [body for _, body in part], f'blocks of chunk {chunk} differ'
                    count += len(part)
        return count

    def dingo_load(self):
        """The old Dingo volume: the K chunks, imported by the stock `dingo load`."""
        source = self.lab.dir / 'load/immutable'
        reference.copy_chunks(self.immutable, source, self.old_chunks)
        launch = self.launch('old')
        common = launch.argv[2:launch.argv.index('--socket-path')]
        log = self.lab.dir / 'load.log'
        with open(log, 'wb') as out:
            code = subprocess.run(['dingo', 'load', *common, source], env=launch.env, cwd=self.lab.dir,
                                  stdout=out, stderr=out, timeout=self.args.timeout).returncode
        assert code == 0, f'dingo load exit {code}:\n{log.read_text(errors="replace")[-3000:]}'

    # The phases.

    def old_service(self):
        """The stock service at the point of the migration: K chunks, no peer, then stopped."""
        self.set_peers(None)
        if self.mode == 'run':
            reference.copy_chunks(self.immutable, self.volume / 'immutable', self.old_chunks)
            (self.volume / 'protocolMagicId').write_text(str(self.magic))
        else:
            self.timed('old: dingo load', self.dingo_load)
        self.old_tip = chunk_tip(self.immutable, self.old_chunks)
        process = self.timed('old: start to old tip', lambda: self.start('old', 'old.log', self.old_tip))
        self.old_clients = self.clients(self.old_tip)
        assert self.old_clients['tip read by'], 'no stock cardano-cli reads the old service'
        self.report['clients'] = {'old': self.old_clients}
        self.old_answers = self.answers()
        self.probes()
        self.stop(process, 'old')
        self.old_data = self.timed('old: digest of stopped volume', lambda: volume_digest(self.volume))
        self.report['old_volume'] = self.old_data

    def refusals(self):
        """Launches that must end before Marrow listens, and leave the old data as it is."""
        wrong = self.lab.files(self.name, 'wrong-genesis')
        genesis = wrong.parent / self.profile['genesis']['shelley']['path']
        genesis.write_bytes(genesis.read_bytes() + b'\n')
        self.report['refusals'] = []
        for case, config, words in (('old volume', None, 'no database'),
                                    ('changed genesis', wrong, 'declared-hash')):
            process = self.lab.start(self.launch('new', config=config), f'refused-{case.split()[0]}.log')
            code = self.timed(f'new: refusal of {case}', lambda: process.exit(60))
            text = process.output()
            assert code != 0 and words in text, f'{case}: exit {code}:\n{process.context()}'
            assert refused_connection(self.socket) and set(contract.bindings()) <= {self.info['port']}
            assert volume_digest(self.volume) == self.old_data, f'{case}: the old data changed'
            message = text.strip().splitlines()[-1].replace(str(self.lab.dir), '$LAB')
            self.report['refusals'].append({'case': case, 'exit': code, 'message': message})
            print(f'migration: Marrow refused {case} with exit {code}: {message}', flush=True)

    def migrate(self):
        """An empty volume at the old path: replay a shorter prefix, fetch the rest."""
        stock = self.parked / 'stock'
        self.volume.rename(stock)
        self.volume.mkdir(mode=0o700)
        # The old Dingo volume holds no complete ImmutableDB: the prefix comes from the reference.
        source = stock / 'immutable' if self.mode == 'run' else self.immutable
        copy = self.lab.dir / 'import/immutable'
        reference.copy_chunks(source, copy, self.replay_chunks)
        for path in copy.iterdir():
            path.chmod(0o444)
        copy.chmod(0o555)
        try:
            launch = self.launch('new')
            result = self.timed('new: replay of the read-only prefix', lambda: subprocess.run(
                [self.marrow, 'replay', copy, '--config', self.config, '--database-path', self.volume],
                env=launch.env, cwd=self.lab.dir, capture_output=True, text=True, timeout=self.args.timeout))
        finally:
            copy.chmod(0o755)
        assert result.returncode == 0, result.stderr[-3000:]
        replayed = json.loads(result.stdout)
        point = chunk_tip(self.immutable, self.replay_chunks)
        assert [replayed['tip']['slot'], bytes.fromhex(replayed['tip']['hash'])] == point, replayed['tip']
        blocks = [chunk_blocks(self.immutable, 0, end) for end in
                  (self.replay_chunks, self.old_chunks, self.info['chunks'])]
        assert replayed['height'] == blocks[0], (replayed['height'], blocks)
        self.report['blocks'] = {'upstream': blocks[2], 'old': blocks[1], 'replayed': blocks[0],
                                 'fetched by Marrow': blocks[2] - blocks[0],
                                 'fetched by the old program on rollback': blocks[2] - blocks[1]}

        self.set_peers(self.info['port'])
        self.tip = [self.info['tip']['slot'], bytes.fromhex(self.info['tip']['hash'])]
        process = self.lab.start(self.launch('new'), 'marrow.log')
        # Marrow listens on the socket after it revalidated the replayed blocks.
        self.timed('new: start and revalidate the replayed blocks', lambda: process.wait_for(
            lambda: not refused_connection(self.socket), 'the socket', self.args.timeout))
        self.timed('new: fetch to the tip', lambda: self.wait_tip(process, self.tip))
        metrics = self.metrics
        fetched = blocks[2] - blocks[0]
        process.wait_for(lambda: contract.samples(metrics).get('marrow_committed_blocks_total') == fetched,
                         f'{fetched} blocks committed from the upstream', 30)
        assert contract.samples(metrics)['marrow_rolled_back_blocks_total'] == 0
        clients = self.report['clients']['marrow'] = self.clients(self.tip)
        assert self.stock_cli in clients['tip read by'], clients
        old = self.old_clients
        lost = {key: sorted(set(old[key]) - set(clients[key])) for key in old}
        self.report['offered by the old service and not by Marrow'] = lost
        if self.mode == 'run':
            assert clients == old, (clients, old)
        else:
            # Only negotiate versions used by the pinned clients. They must
            # all read the same chain point after the change.
            native = range(16, self.version + 1) if self.version < 23 else ()
            assert clients['versions'] == [*native, 23], clients
            assert set(clients['tip read by']) == set(self.clis), clients
        self.timed('new: exact ledger answers', lambda: relay.compare_local(self.socket, self.info, self.version))
        self.new_answers = self.answers()
        count = self.timed('new: served block bytes', self.served_blocks)
        assert count == blocks[2], (count, blocks)
        self.report['served_blocks'] = {'marrow': count}
        self.probes()
        self.stop(process, 'new')

    def rollback(self):
        """The unchanged old volume returns to its path; the old command catches up."""
        self.volume.rename(self.parked / 'marrow')
        (self.parked / 'stock').rename(self.volume)
        assert volume_digest(self.volume) == self.old_data, 'the old data changed during the migration'
        print(f'migration: old volume unchanged, sha256 {self.old_data["sha256"]}', flush=True)
        self.set_peers(None)
        process = self.timed('rollback: start to old tip', lambda: self.start('old', 'back.log', self.old_tip))
        assert self.answers() == self.old_answers, 'the restored volume answers differently'
        self.stop(process, 'old')

        self.set_peers(self.info['port'])
        process = self.timed('rollback: start and catch up to the tip',
                             lambda: self.start('old', 'catch-up.log', self.tip))
        clients = self.report['clients']['rollback'] = self.clients(self.tip)
        assert clients == self.old_clients, (clients, self.old_clients)
        answers = self.answers()
        if self.mode == 'run':
            self.timed('rollback: exact ledger answers',
                       lambda: relay.compare_local(self.socket, self.info, self.version))
            assert answers == self.new_answers, 'Marrow and the old program answer differently'
        else:
            self.compare_dingo(answers)
        self.report['served_blocks']['rollback'] = self.timed('rollback: served block bytes', self.served_blocks)
        assert self.report['served_blocks']['rollback'] == self.report['blocks']['upstream']
        self.probes()
        self.stop(process, 'old')

    def compare_dingo(self, answers):
        """The chain and ledger values of the rolled-back Dingo are the upstream's. Replies that
        Dingo itself encodes differently from cardano-node are listed, not required."""
        upstream = self.answers(self.info['socket'])
        required = [name for name, _ in CHAIN_QUERIES + LEDGER_QUERIES if name in upstream]
        for name in required:
            actual, expected = n2c.decode(answers[name]), n2c.decode(upstream[name])
            # The v23 protocol version is a pair. Dingo still sends the two
            # numbers separately. Do not flatten any other field or list.
            if name == 'protocol parameters' and self.version == 23 and self.info['tip']['era'] != 'Conway':
                if len(actual[0]) == len(expected[0]) + 1:
                    offset = 12 if self.info['tip']['era'] == 'Babbage' else 14
                    actual[0][offset:offset + 2] = [actual[0][offset:offset + 2]]
            assert actual == expected, f'{name}: Dingo differs'

        def differences(other):
            """Each reply of other bytes: 'encoding' if it decodes to the same value."""
            return {name: 'encoding' if n2c.decode(answers[name]) == n2c.decode(other[name]) else 'value'
                    for name in answers if answers[name] != other[name]}

        self.report['answers'] = {
            'rolled-back Dingo equals the upstream node': required,
            'rolled-back Dingo differs from the upstream node': differences(upstream),
            'rolled-back Dingo differs from Marrow': differences(self.new_answers),
        }


def rehearse(args, report):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the rehearsal through tools/reference/reference.py in its isolated network')
    if info['node'] != 'cardano-node ' + contract.PROFILES[info['profile']]['reference']['node']:
        raise RuntimeError('use the profile release of cardano-node as the upstream')
    chunks = info['chunks']
    # The reference discards trailing empty chunks on a sparse history.
    # Never claim a network catch-up for two copies of the same tip.
    immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
    while chunks and not (immutable / f'{chunks-1:05}.secondary').exists():
        chunks -= 1
    if not chunks or chunk_tip(immutable, chunks) != [info['tip']['slot'], bytes.fromhex(info['tip']['hash'])]:
        raise RuntimeError('the immutable history does not end at the reference tip')
    info['chunks'] = chunks
    args.old_chunks = args.old_chunks or chunks - 2
    args.replay_chunks = args.replay_chunks or args.old_chunks - 1
    if not 1 <= args.replay_chunks <= args.old_chunks < chunks:
        raise RuntimeError(f'need 1 <= replay ({args.replay_chunks}) <= old ({args.old_chunks}) < {chunks}')
    if chunk_tip(immutable, args.old_chunks) == chunk_tip(immutable, chunks):
        raise RuntimeError('the upstream needs at least one block after the old tip')
    report.update({'profile': info['profile'], 'mode': args.mode, 'upstream': info['node'],
                   'harness': labfiles.hashes(labfiles.MIGRATION),
                   'chunks': {'upstream': chunks, 'old': args.old_chunks, 'replayed': args.replay_chunks},
                   'upstream_tip': {key: info['tip'][key] for key in ('slot', 'hash', 'block', 'era')},
                   'seconds': {}})
    lab = contract.Lab()
    started = time.monotonic()
    try:
        run = Rehearsal(args, info, lab, report)
        run.old_service()
        run.refusals()
        run.migrate()
        run.rollback()
    finally:
        lab.close()
    report['seconds']['total'] = round(time.monotonic() - started, 2)
    report['result'] = 'passed'


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('bundle', type=Path, help='release bundle directory or .tar.gz')
    parser.add_argument('--mode', choices=['run', 'serve'], default='run')
    parser.add_argument('--dingo-single-peer', action='store_true',
                        help='use the one-peer Dingo lab configuration on both sides of the change')
    parser.add_argument('--old-chunks', type=int, help='chunks of the old volume (default: N-2)')
    parser.add_argument('--replay-chunks', type=int, help='chunks replayed by Marrow (default: old-1)')
    parser.add_argument('--report', type=Path, help='write the result as JSON')
    parser.add_argument('--timeout', type=float, default=600, help='seconds for each start, load or replay')
    args = parser.parse_args()
    if args.dingo_single_peer and args.mode != 'serve':
        parser.error('--dingo-single-peer needs --mode serve')
    report = {}
    rehearse(args, report)
    if args.report:
        args.report.write_text(json.dumps(report, indent=1) + '\n')
    print(json.dumps(report, indent=1))


if __name__ == '__main__':
    main()
