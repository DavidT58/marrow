#!/usr/bin/env python3
"""Interrupt a real `marrow run` or `marrow replay --resume` checkpoint write, then check
recovery against the stock ledger.

    tools/reference/reference.py --network cardano-preprod --chunks 650 --timeout 1800 \\
        --source "$MARROW_CACHE/reference/immutable/cardano-preprod/immutable" -- \\
        python3 tests/checkpoint_fault.py BINARY [--case NAME]...

A shim over the RocksDB C API and the pwrite of the binary (tests/checkpoint_fault.c) names
each step of a checkpoint write: the batch that removes the slot's old header, each 2 MiB chunk
of its file and the batch with the new header. It tears or stops a chunk itself; in a batch, the
syscall shim of tests/relay_restart.py tears, drops or keeps it, or sends SIGTERM while it
syncs. The prefix must reach checkpoints of several chunks: preprod does from about 230,000
blocks. The stock node is the only peer of the relay and the control of every answer. All cases
take about 45 minutes on 8 cores; --case runs a few of them.

Three seeds come from `marrow replay`, killed right before the first step of a checkpoint
write: "first" has no checkpoint, and "rotate" and "rotate3" two multi-chunk checkpoints, so the
next write replaces the older one, in one slot or the other. The relay writes its own at most every k blocks and
every two minutes, so one process writes only one here. Each case copies a seed. The `import` cases continue the archive import, kill it inside a
checkpoint write, then continue again without first opening the database in a relay. No partial
state may reach stdout. A peerless relay must then serve the stock state and block samples.
The other cases let `marrow run` sync from the stock node and interrupt a checkpoint write.
Then, on the same database:
  1. a restart without a peer recovers. Until it is ready it serves nothing and its metrics
     report the replay. Then it holds the last committed block, and it loaded the newest
     published checkpoint that is immutable (or none), as the batches that reached the disk
     say.
  2. in the cases marked "full", a restart with --validate-db checks the store and replays
     from genesis: the same answers.
  3. a restart syncs on until a checkpoint newer than the one that it loaded is immutable.
     In the cases marked "tip" it first reaches the stock tip, with the stock node's answers.
  4. a last restart loads that checkpoint and answers the same.
The power-loss cases drop what no sync covered, the model of tests/relay_restart.py.
"""
import argparse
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster')] + [str(ROOT / 'tests')]
import n2c
import reference
import relay
import relay_restart

METRICS = 12798
VERSION = 23  # node-to-client of cardano-node 11
# Ledger queries of the current era; each answer is compared byte for byte.
ERA_QUERIES = [[0], [1], [3], [7], [8], [11], [12], [13], [16], [19, []], [20, []], [24], [29], [37],
               [9, [13]], [9, [7]]]

# name: (seed, write, step, stage, power loss, then, full). `write` counts the checkpoint
# writes of the process: from "rotate" write 1 replaces the older of two immutable
# checkpoints, from "rotate3" the one in the other slot. Step "clear" removes the old header,
# chunk "mid" is the middle one of the newest seed checkpoint, "head" publishes the new header.
CASES = {
    'rotate-before': ('rotate', 1, 'clear', 'before', False, 'tip', False),
    'rotate-clear-torn': ('rotate', 1, 'clear', 'torn', False, 'tip', False),
    'rotate-cleared': ('rotate', 1, 'clear', 'synced', False, 'tip', False),
    'rotate-first-torn': ('rotate', 1, '0', 'torn', False, 'tip', False),
    'rotate-middle-torn': ('rotate', 1, 'mid', 'torn', False, 'tip', False),
    'rotate-middle-power': ('rotate', 1, 'mid', 'unsynced', True, 'tip', True),
    'rotate-middle-term': ('rotate', 1, 'mid', 'term', False, 'tip', False),
    'rotate-head-torn': ('rotate', 1, 'head', 'torn', False, 'tip', True),
    'rotate-head-power': ('rotate', 1, 'head', 'unsynced', True, 'tip', False),
    'rotate-head-unsynced': ('rotate', 1, 'head', 'unsynced', False, 'tip', False),
    'rotate-head-synced': ('rotate', 1, 'head', 'synced', True, 'tip', False),
    'next-cleared': ('rotate3', 1, 'clear', 'synced', False, 'tip', False),
    'next-head-torn': ('rotate3', 1, 'head', 'torn', False, 'tip', False),
    'first-head-torn': ('first', 1, 'head', 'torn', False, 'immutable', True),
    'first-head-power': ('first', 1, 'head', 'unsynced', True, 'immutable', True),
    'first-head-synced': ('first', 1, 'head', 'synced', False, 'immutable', True),
    'first-import-torn': ('first', 1, 'head', 'torn', False, 'import', False),
    'rotate-import-power': ('rotate', 1, 'mid', 'unsynced', True, 'import', False),
    'rotate-import-synced': ('rotate', 1, 'head', 'synced', False, 'import', False),
}


class Lab:
    def __init__(self, binary, work):
        info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
        if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
            raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
        self.info, self.name, self.magic = info, info['profile'], info['magic']
        self.tip = [info['tip']['slot'], bytes.fromhex(info['tip']['hash'])]
        self.immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
        self.chain = relay_restart.Chain(self.immutable, info['chunks'])
        self.binary, self.work = binary, work.resolve()
        self.processes = []
        folder = self.work / 'config'
        source = Path(os.environ['REFERENCE_CONFIG'])
        shutil.copytree(source.parent, folder)
        self.config = folder / source.name
        settings = json.loads(self.config.read_bytes())
        node = settings['Configuration']
        # One trusted local root; peer sharing would make Genesis need ledger peers.
        node.setdefault('Network', {})['PeerSharing'] = False
        node['HermodTracing']['TraceOptions']['']['backends'].append(f'PrometheusSimple suffix 127.0.0.1 {METRICS}')
        self.config.write_text(json.dumps(settings))
        self.upstream = relay_restart.Upstream(relay_restart.PROXY_PORT, info['port'])
        self.topologies = {True: relay.topology(self.name, relay_restart.PROXY_PORT),
                           False: relay.topology(self.name, None)}
        shims = []
        for name, source in (('ckpt', ROOT / 'tests/checkpoint_fault.c'), ('faults', None)):
            if source is None:
                source = self.work / 'faults.c'
                source.write_text(relay_restart.SHIM)
            shims.append(self.work / f'{name}.so')
            subprocess.run([os.getenv('CC', 'cc'), '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                            source, '-o', shims[-1], '-ldl'], check=True)
        clock = relay.historical_clock(info, self.work)['LD_PRELOAD']
        self.shims = ' '.join(map(str, shims))  # also for replay, which needs no clock
        self.preload = f'{self.shims} {clock}'

    def database(self, name):
        db = relay_restart.Database(self.work, name, self.topologies[False])
        db.report = self.work / f'{name}.report'
        return db

    def client(self, db):
        return n2c.Client(db.socket, self.magic, timeout=120, version=VERSION)

    def environment(self, db, preload):
        return dict(os.environ, LD_PRELOAD=preload, FAULT_DIR=str(db.dir), FAULT_CONTROL=str(db.control),
                    FAULT_JOURNAL=str(db.journal), CKPT_REPORT=str(db.report))

    def seed(self, name, after):
        """A replay of the prefix, killed before the first step of the checkpoint write that
        follows `after` published multi-chunk checkpoints."""
        db = self.database(f'seed-{name}')
        env = dict(self.environment(db, self.shims), CKPT_AFTER=str(after), CKPT_TARGET='1 start before')
        command = [self.binary, 'replay', self.immutable, '--network', self.name, '--database-path', db.dir]
        started = time.monotonic()
        with (self.work / f'{db.dir.name}.log').open('wb') as out:
            process = subprocess.Popen(command, stdout=out, stderr=out, env=env)
            self.processes.append(process)
            status = process.wait(1800)
        assert status == -signal.SIGKILL, (self.work / f'{db.dir.name}.log').read_text()[-2000:]
        assert settle(db, process.pid, False)[1] == 'before'
        disk = Disk(db.report)
        published = sorted(disk.slots.values())
        assert len(published) == min(after, 2) and all(chunks > 1 and h <= disk.immutable for h, chunks in published), \
            (published, disk.immutable)
        print(f'{self.name}: seed "{name}": height {disk.height}, immutable {disk.immutable}, checkpoints '
              f'(height, chunks) {published}, killed before the next write, {time.monotonic() - started:.0f} s',
              flush=True)
        return db

    def copy(self, seed, name):
        """A fresh database with the seed's bytes, all of them on disk."""
        db = self.database(name)
        shutil.copytree(seed.dir, db.dir)
        shutil.copy(seed.report, db.report)
        files = [path.stat() for path in db.dir.iterdir()]
        db.journal.write_text(''.join(f'S {s.st_ino} {s.st_size}\n' for s in files)
                              + 'D' + ''.join(f' {s.st_ino}' for s in files) + '\n')
        return db

    def metrics(self):
        """The Prometheus samples of the relay; None while nothing listens."""
        conn = http.client.HTTPConnection('127.0.0.1', METRICS, timeout=60)
        try:
            conn.request('GET', '/metrics')
            response = conn.getresponse()
            body = response.read().decode()
        except (ConnectionError, http.client.RemoteDisconnected):
            return None
        finally:
            conn.close()
        assert response.status == 200, (response.status, body[:200])
        return {line.split('{')[0].split()[0]: int(float(line.rsplit(' ', 1)[1]))
                for line in body.splitlines() if line.startswith('marrow_') and 'build_info' not in line}


class Disk:
    """What the checkpoint and head batches of a database left on disk, from the report of
    every process that wrote it. Chunks of a checkpoint file publish nothing."""

    def __init__(self, path):
        self.slots = {}  # slot: (height, chunks) of a published header
        self.height = self.immutable = 0
        self.open = {}  # (pid, batch): (fields, stage) of a batch that did not return
        self.fired = {}  # pid: (batch, fields, stage) of the batch with the fault
        for line in path.read_text().splitlines():
            pid, kind, *values = line.split()
            if kind == 'batch':
                self.open[int(pid), values[0]] = {k: int(v) for k, v in (f.split('=') for f in values[1:])}, 'before'
            elif kind == 'fire':
                batch, _ = self.open[int(pid), values[0]]
                self.open[int(pid), values[0]] = batch, values[1]
                self.fired[int(pid)] = values[0], batch, values[1]
            elif kind in ('done', 'lost'):
                batch, _ = self.open.pop((int(pid), values[0]))
                if kind == 'done':
                    self.apply(batch)
            else:
                self.height, self.immutable = map(int, values)

    def apply(self, batch):
        if batch['clear'] >= 0:
            self.slots.pop(batch['clear'], None)
        if batch['header'] >= 0:
            self.slots[batch['header']] = batch['height'], batch['chunks']

    def checkpoint(self):
        """The height of the checkpoint that a restart loads: the newest immutable one."""
        return max((height for height, _ in self.slots.values() if height <= self.immutable), default=None)


def settle(db, pid, power):
    """The batch and stage of the fault of the process. For a killed one, record what its
    unfinished batch left: process death keeps a written batch, power loss only a synced one.
    A stopped process ("term") finished its batch."""
    disk = Disk(db.report)
    number, batch, stage = disk.fired[pid]
    assert ((pid, number) in disk.open) == (stage != 'term'), (stage, disk.open)
    if stage != 'term':
        kept = stage == 'synced' or stage == 'unsynced' and not power
        with db.report.open('a') as out:
            out.write(f'{pid} {"done" if kept else "lost"} {number}\n')
    return batch, stage


class Node(relay_restart.Relay):
    """One `marrow run` process on a database; `upstream` gives it the stock peer."""

    def __init__(self, lab, db, *options, upstream=False, target=None):
        db.runs += 1
        db.topology.write_text(json.dumps(lab.topologies[upstream]))
        self.log = lab.work / f'{db.dir.name}-{db.runs:02}.log'
        env = lab.environment(db, lab.preload)
        if target:
            env['CKPT_TARGET'] = target
        command = [lab.binary, 'run', '--config', lab.config, '--topology', db.topology,
                   '--database-path', db.dir, '--socket-path', db.socket,
                   '--host-addr', '127.0.0.1', '--port', str(relay.RELAY_PORT), *options]
        with self.log.open('wb') as out:
            self.process = subprocess.Popen(command, stdout=out, stderr=out, env=env)
        lab.processes.append(self.process)


def answers(client):
    """Every answer that the node gives at its volatile tip."""
    era = n2c.decode(client.query([0, [2, [1]]]))
    queries = [[2], [3], [0, [2, [0]]], [0, [2, [1]]]] + [[0, [0, [era, q]]] for q in ERA_QUERIES]
    return {json.dumps(q): client.query(q) for q in queries}


def same(expected, actual, what):
    assert expected.keys() == actual.keys()
    for query, value in expected.items():
        other = actual[query]
        if value != other:
            at = next((i for i, (a, b) in enumerate(zip(value, other)) if a != b), min(len(value), len(other)))
            raise AssertionError(f'{what}: query {query} differs at byte {at}: {len(value)} and {len(other)} bytes, '
                                 f'{value[at:at + 24].hex()} and {other[at:at + 24].hex()}')


def listening_port(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=5):
            return True
    except ConnectionError:
        return False


def ready(lab, db, run, height, expected, validate):
    """Watch a restart from its launch: neither socket serves before the recovery ends, then
    only the stored tip. The log names the checkpoint that it loaded, and whether it replayed
    the stored blocks or, with --validate-db, validated them."""
    wanted = lab.chain.point(height)
    recovering = served = 0
    deadline = time.monotonic() + 900
    while True:
        listening = 'relay listening at validated height' in run.log.read_text(errors='replace')
        # The sockets first: once one answers, the metrics must not report a recovery.
        served += listening_port(relay.RELAY_PORT)
        try:
            with lab.client(db) as client:
                point = relay.point(client)
        except (FileNotFoundError, ConnectionError, n2c.Bad):
            pass
        else:
            assert point == wanted, f'served {point} instead of the stored tip {wanted}'
            served += 1
        state = lab.metrics()
        if state and 'marrow_recovery_height' in state:
            assert not served, 'served the database while it recovered'
            assert 'marrow_validated_slot' not in state and state['marrow_recovery_target'] == height, state
            recovering += 1
        if listening:
            break
        assert run.process.poll() is None, run.log.read_text(errors='replace')[-2000:]
        assert time.monotonic() < deadline, 'no restart'
        time.sleep(0.02)
    log = run.log.read_text()
    if expected is None:
        doing, done = ('validating', 'validated') if validate else ('replaying', 'replayed')
        assert f'{doing} {height} stored blocks from genesis' in log and 'local checkpoint' not in log, log[-600:]
        assert f'{done} {height} stored blocks from genesis in ' in log, log[-600:]
        replayed = height
    else:
        replayed = height - expected
        assert f'replaying {height} stored blocks against local checkpoint at height {expected}' in log, log[-600:]
        assert f'recovered from local checkpoint at height {expected}; replayed {replayed} blocks in ' in log, log[-600:]
    # A recovery of a few blocks can end between two samples of the metrics.
    took = int(re.search(r'(?:replayed|validated) \d+ [a-z ]+ in (\d+) ms', log)[1])
    assert run.listening() == height and (recovering > 0 or took < 200), (run.listening(), height, recovering, took)
    with lab.client(db) as client:
        found = answers(client)
    assert n2c.decode(found['[3]']) == wanted
    state = lab.metrics()
    assert state['marrow_validated_slot'] == wanted[0] and 'marrow_recovery_height' not in state, state
    source = 'genesis' if expected is None else f'checkpoint {expected}'
    print(f'{lab.name}: {db.dir.name}: not ready in {recovering} samples; ready at height {height} from {source}, '
          f'replayed {replayed}', flush=True)
    return found


def restart(lab, db, disk, *options):
    """A restart without a peer, checked by `ready`."""
    run = Node(lab, db, *options)
    validate = '--validate-db' in options
    expected = None if validate else disk.checkpoint()
    return run, ready(lab, db, run, disk.height, expected, validate)


def compare_stock(lab, db, what):
    with lab.client(db) as local, n2c.Client(lab.info['socket'], lab.magic, timeout=120, version=VERSION) as stock:
        same(answers(stock), answers(local), f'{what}: stock and Marrow')
    relay.compare_local(db.socket, lab.info, VERSION)


def resume(lab, db, disk, expected, then):
    """Sync on until the stock tip, or until a checkpoint written since the crash is immutable."""
    seen = len(lab.upstream.found)
    run = Node(lab, db, upstream=True)
    assert run.listening() == disk.height
    lab.upstream.resumed(seen, lab.chain.point(disk.height))
    deadline = time.monotonic() + 900
    if then == 'tip':
        relay.wait_tip(run.process, db.socket, lab.magic, VERSION, lab.tip, 900)
        compare_stock(lab, db, f'{db.dir.name}: resumed to the tip')
    while True:
        now = Disk(db.report)
        if (now.checkpoint() or 0) > (expected or 0):
            break
        assert then == 'immutable', f'no checkpoint since the crash is immutable at the tip: {now.slots}'
        assert run.process.poll() is None and time.monotonic() < deadline, 'no checkpoint after the crash'
        time.sleep(0.05)
    run.stop(signal.SIGINT, 60)
    after = Disk(db.report)
    assert not after.open, after.open
    return after


def import_archive(lab, db, disk, target=None):
    """Resume at the last committed height, with or without another checkpoint interruption."""
    env = lab.environment(db, lab.shims)
    if target:
        env['CKPT_TARGET'] = target
    command = [lab.binary, 'replay', lab.immutable, '--network', lab.name, '--database-path', db.dir, '--resume']
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    lab.processes.append(process)
    out, log = process.communicate(timeout=1800)
    assert process.returncode == (-signal.SIGKILL if target else 0), log[-2000:]
    saved = disk.checkpoint() or 0
    assert (f'resumed import at height {disk.height}; local checkpoint {saved}; '
            f'replayed {disk.height - saved} blocks') in log, log[-2000:]
    if target:
        assert not out, 'an interrupted import printed a result'
    else:
        result = json.loads(out)
        assert result['state'] == 'replayed' and result['height'] == len(lab.chain.blocks), result
        assert result['tip'] == {key: lab.info['tip'][key] for key in ('block', 'slot', 'hash')}, result
    return process.pid


def exercise(lab, seeds, name, keep):
    seed_name, write, step, stage, power, then, full = CASES[name]
    db = lab.copy(seeds[seed_name], name)
    before = Disk(db.report)
    if step == 'mid':
        _, chunks = max(before.slots.values())
        step = str(chunks // 2)
    target = f'{write} {step} {stage}'
    if then == 'import':
        pid = import_archive(lab, db, before, target)
    else:
        run = Node(lab, db, upstream=True, target=target)
        run.exit(0 if stage == 'term' else -signal.SIGKILL, 900)
        pid = run.process.pid
    assert not db.control.exists(), 'the armed write or sync did not happen'
    if stage == 'term':  # a graceful stop, between the chunks of the write
        assert run.stopped_at() == Disk(db.report).height and not db.socket.exists()
    batch, fired = settle(db, pid, power)
    hit = {'clear': batch['clear'] >= 0, 'head': batch['header'] >= 0}
    assert fired == stage and (hit[step] if step in hit else batch['chunk'] == int(step)), batch
    if seed_name.startswith('rotate'):  # the older checkpoint is replaced first
        assert batch['slot'] == sorted(before.slots, key=before.slots.get)[write - 1], (batch, before.slots)
    lost = db.power_off() if power else []
    disk = Disk(db.report)
    what = ('header' if batch['header'] >= 0 else 'removal of the header' if batch['clear'] >= 0
            else f'chunk {batch["chunk"]}')
    print(f'{lab.name}: {name}: interrupted ({stage}) in {what} of write {batch["write"]} (slot {batch["slot"]}); '
          f'published on disk {sorted(disk.slots.values())}, height {disk.height}'
          f'{f", power loss dropped {lost}" if lost else ""}', flush=True)
    expected = disk.checkpoint()

    if then == 'import':
        import_archive(lab, db, disk)
        after = Disk(db.report)
        assert not after.open and after.height == len(lab.chain.blocks), (after.open, after.height)
        assert (after.checkpoint() or 0) > (expected or 0), after.slots
    else:
        run, recovered = restart(lab, db, disk)
        run.stop(signal.SIGINT, 60)
        if full:
            run, checked = restart(lab, db, disk, '--validate-db')
            same(checked, recovered, f'{name}: full validation and the checkpoint restart')
            run.stop(signal.SIGINT, 60)
        after = resume(lab, db, disk, expected, then)
    run, last = restart(lab, db, after)
    if then == 'import':
        relay.check_blocks(lab.info, relay.RELAY_PORT)
    if then in ('tip', 'import'):
        compare_stock(lab, db, f'{name}: restarted from the checkpoint after the crash')
    elif full:
        run.stop(signal.SIGINT, 60)
        run, checked = restart(lab, db, after, '--validate-db')
        same(checked, last, f'{name}: full validation and the new checkpoint')
    run.stop(signal.SIGINT, 60)
    if not keep:
        shutil.rmtree(db.dir)
    return dict(case=name, stage=stage, power=power, chunk=what, write=batch['write'], height=disk.height,
                checkpoint=expected, after=after.checkpoint(), then=then, full=full)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary')
    parser.add_argument('--case', action='append', choices=CASES)
    parser.add_argument('--keep', action='store_true', help='keep every case database')
    args = parser.parse_args()
    names = args.case or list(CASES)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='ckpt-') as directory:
        lab = Lab(args.binary, Path(directory))
        try:
            seeds = {}
            if any(CASES[name][0] == 'first' for name in names):
                seeds['first'] = lab.seed('first', 0)
            if any(CASES[name][0] == 'rotate' for name in names):
                seeds['rotate'] = lab.seed('rotate', 2)
            if any(CASES[name][0] == 'rotate3' for name in names):
                # One write later, so that the next one takes the other slot.
                seeds['rotate3'] = lab.seed('rotate3', 3)
            results = [exercise(lab, seeds, name, args.keep) for name in names]
        except BaseException:
            for log in sorted(lab.work.glob('*.log'), key=lambda p: p.stat().st_mtime)[-3:]:
                print(f'--- {log.name}\n{log.read_text(errors="replace")[-3000:]}', file=sys.stderr)
            for report in lab.work.glob('*.report'):
                print(f'--- {report.name}\n{report.read_text()[-1500:]}', file=sys.stderr)
            raise
        finally:
            for process in lab.processes:
                if process.poll() is None:
                    process.kill()
                    process.wait()
    print(json.dumps(results))
    print(f'{lab.name}: {len(results)} interrupted checkpoint writes recovered in {time.monotonic() - started:.0f} s; '
          f'{sum(r["power"] for r in results)} power-loss, {sum(r["full"] for r in results)} with full validation, '
          f'{sum(r["then"] in ("tip", "import") for r in results)} compared with stock at the tip')


if __name__ == '__main__':
    main()
