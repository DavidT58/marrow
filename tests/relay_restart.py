#!/usr/bin/env python3
"""Crash and recovery of `marrow run` while it syncs and serves validated history.

    tools/reference/reference.py --network vector-testnet --source DIR -- \\
        python3 tests/relay_restart.py BINARY [--case startup|catchup|clients|replay]...

The crash points need a prefix of 20,000 blocks or more, as the default 3 chunks of
Vector testnet (48,385 blocks). A run takes two to three minutes.

The stock reference node is the only upstream, behind a local proxy that records where
Marrow resumes. A stock downstream node and node-to-client clients see only Marrow. All
of it runs in the private network namespace of the reference, on fresh databases.

A preload shim in the Marrow process interrupts its database writes at chosen points.
SIGKILL is process death: the kernel keeps every byte that a write call took. The power
loss cases also drop the bytes and the new directory entries that no sync covered. That
is a model of power loss: it leaves out torn sectors, metadata reordering and a disk
that does not keep what it flushed.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster')]
import n2c
import peers
import reference
import relay  # tests/relay.py: the topologies, the ports and the stock processes

PROXY_PORT = 24653
STOP_BOUND = 5.0  # seconds; each of the three drains of a stopping relay takes one at most
CASES = ('startup', 'catchup', 'clients', 'replay')

SHIM = r'''
// Interrupts the database writes of one process at the armed points, and records what its
// syncs made durable.
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static ssize_t (*real_write)(int, const void *, size_t);
static int (*real_fsync)(int), (*real_fdatasync)(int), (*real_unlink)(const char *);
static int (*real_rename)(const char *, const char *);
static const char *root, *control;
static int journal = -1;
static unsigned skipped;

__attribute__((constructor)) static void setup(void) {
    if (real_write) return;
    real_fsync = dlsym(RTLD_NEXT, "fsync");
    real_fdatasync = dlsym(RTLD_NEXT, "fdatasync");
    real_unlink = dlsym(RTLD_NEXT, "unlink");
    real_rename = dlsym(RTLD_NEXT, "rename");
    real_write = dlsym(RTLD_NEXT, "write");
    root = getenv("FAULT_DIR");
    control = getenv("FAULT_CONTROL");
    const char *path = getenv("FAULT_JOURNAL");
    if (path) journal = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
}

static int inside(const char *path) {
    size_t n = root ? strlen(root) : 0;
    return n && !strncmp(path, root, n) && (!path[n] || path[n] == '/');
}

static int located(int fd, char *path, size_t size) {
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, size - 1);
    if (n < 0) return 0;
    path[n] = 0;
    return inside(path);
}

static void note(const char *line, size_t len) {
    if (journal >= 0 && real_write(journal, line, len) != (ssize_t)len) abort();
}

static void forget(ino_t inode) {
    char line[32];
    note(line, snprintf(line, sizeof line, "U %lu\n", inode));
}

static void die(void) {
    kill(getpid(), SIGKILL);
    for (;;) pause();
}

// Each line of the control file is "EVENT NAME ACTION SKIP": write, sync or rename, a part
// of the file name, what happens, and how many matching events pass first. The first line
// fires once, then the next one is armed. before, after and torn kill the process; term and
// int send it that signal and go on. Compactions of RocksDB never fire: they write tables
// and the manifest at any time, and the points of a test are the writes of the relay.
static int armed(const char *event, const char *path, char action[8]) {
    action[0] = 0;
    char thread[16] = "";
    if (pthread_getname_np(pthread_self(), thread, sizeof thread) || !strncmp(thread, "rocksdb:low", 11))
        return 0;
    int fd = control ? open(control, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) return 0;
    char text[256] = {0}, want[8], part[16];
    unsigned skip = 0;
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    if (n <= 0) return 0;  // the other thread is rewriting it
    if (sscanf(text, "%7s %15s %7s %u", want, part, action, &skip) != 4) abort();
    const char *name = strrchr(path, '/');
    if (strcmp(want, event) || !name || !strstr(name + 1, part) || skipped++ < skip) {
        action[0] = 0;
        return 0;
    }
    skipped = 0;
    const char *rest = strchr(text, '\n');
    if (rest && rest[1]) {
        fd = open(control, O_WRONLY | O_TRUNC | O_CLOEXEC);
        if (fd < 0 || real_write(fd, rest + 1, strlen(rest + 1)) < 0) abort();
        close(fd);
    } else if (real_unlink(control)) {
        action[0] = 0;  // another thread took it
        return 0;
    }
    if (!strcmp(action, "term")) kill(getpid(), SIGTERM);
    if (!strcmp(action, "int")) kill(getpid(), SIGINT);
    return 1;
}

ssize_t write(int fd, const void *data, size_t len) {
    setup();
    char path[4096], action[8] = "";
    if (fd > 2 && located(fd, path, sizeof path) && armed("write", path, action)) {
        if (!strcmp(action, "before")) die();
        if (!strcmp(action, "torn") && real_write(fd, data, len / 2) < 0) abort();
        if (!strcmp(action, "after") && real_write(fd, data, len) < 0) abort();
        if (!strcmp(action, "torn") || !strcmp(action, "after")) die();
    }
    return real_write(fd, data, len);
}

// What a successful sync made durable: the size of a file, or the entries of a directory.
static void durable(int fd, const char *path) {
    char line[16384];
    size_t len;
    struct stat s;
    if (fstat(fd, &s)) abort();
    if (!S_ISDIR(s.st_mode)) {
        len = snprintf(line, sizeof line, "S %lu %ld\n", s.st_ino, s.st_size);
    } else {
        DIR *dir = opendir(path);
        if (!dir) abort();
        len = snprintf(line, sizeof line, "D");
        for (struct dirent *e; (e = readdir(dir));)
            if (e->d_name[0] != '.' && len < sizeof line - 32)
                len += snprintf(line + len, sizeof line - len, " %lu", e->d_ino);
        closedir(dir);
        line[len++] = '\n';
    }
    note(line, len);
}

static int sync_with(int fd, int (*real)(int)) {
    char path[4096], action[8] = "";
    int ours = located(fd, path, sizeof path);
    // Faults count the syncs of writers. The sync of the logs at open is through a read-only file.
    int writer = (fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDONLY;
    if (ours && writer && armed("sync", path, action) && !strcmp(action, "before")) die();
    int result = real(fd);
    if (!result && ours) durable(fd, path);
    if (!strcmp(action, "after")) die();
    return result;
}

int fsync(int fd) { setup(); return sync_with(fd, real_fsync); }
int fdatasync(int fd) { setup(); return sync_with(fd, real_fdatasync); }

int rename(const char *from, const char *to) {
    setup();
    char action[8] = "";
    struct stat old;
    int ours = inside(to), replaced = ours && !stat(to, &old);
    if (ours && armed("rename", to, action) && !strcmp(action, "before")) die();
    int result = real_rename(from, to);
    if (!result && replaced) forget(old.st_ino);
    if (!strcmp(action, "after")) die();
    return result;
}

int unlink(const char *path) {
    setup();
    struct stat old;
    int gone = inside(path) && !lstat(path, &old);
    int result = real_unlink(path);
    if (!result && gone) forget(old.st_ino);
    return result;
}
'''


def frame(protocol, message):
    """One mux segment with `message`, as the initiator sends it."""
    payload = peers.encode(message)
    return struct.pack('>IHH', 0, protocol, len(payload)) + payload


def segments(raw):
    """Take the complete mux segments out of `raw`: (mini-protocol, payload) of each."""
    while len(raw) >= 8 and len(raw) >= 8 + (length := int.from_bytes(raw[6:8])):
        yield int.from_bytes(raw[4:6]) & 0x7FFF, bytes(raw[8:8 + length])
        del raw[:8 + length]


class Chain:
    """The stock bytes of the prefix: what each height must hold."""

    def __init__(self, immutable, chunks):
        self.blocks = [block for chunk in range(chunks)
                       for block in reference.chunk_blocks(immutable, chunk)]

    def point(self, height):
        """The tip of a chain of `height` blocks."""
        if not height:
            return []
        (slot, digest), _ = self.blocks[height - 1]
        return [slot, digest]


class Upstream(peers.Link):
    """The proxy to the stock peer. It holds nothing and records each intersection."""

    def __init__(self, port, target):
        self.found = []
        super().__init__(port, target, 0)
        self.rule = self.note

    def note(self, protocol, body):
        if protocol == peers.REMOTE_CHAIN_SYNC and body[:2] == b'\x83\x05':  # IntersectFound
            self.found.append(peers.decode(body)[0][1])
        return False

    def resumed(self, seen, point):
        deadline = time.monotonic() + 30
        while len(self.found) <= seen:
            assert time.monotonic() < deadline, 'the restarted relay did not ask the peer'
            time.sleep(0.01)
        assert self.found[seen] == point, f'resumed from {self.found[seen]}, not the stored tip {point}'


class Database:
    """A relay database, and the faults and syncs of the processes that open it."""

    def __init__(self, work, name, topology):
        self.dir = work / name
        self.socket = work / f'{name}.socket'
        self.control = work / f'{name}.fault'
        self.journal = work / f'{name}.journal'
        self.topology = work / f'{name}.topology.json'
        self.topology.write_text(json.dumps(topology))
        self.runs = 0

    def arm(self, *stages):
        """Stages (event, name part, action[, skip]) of the shim, one after the other."""
        pending = self.control.with_suffix('.next')
        pending.write_text(''.join(f'{e} {p} {a} {skip[0] if skip else 0}\n' for e, p, a, *skip in stages))
        pending.replace(self.control)  # the shim sees all of it or nothing

    def power_off(self):
        """Lose what the model of power loss loses: the bytes after the last sync of a file, and
        each file whose directory entry no sync of the directory covered. Returns what went,
        without the info logs of RocksDB, which it never syncs."""
        synced, entries = {}, set()
        for line in self.journal.read_text().splitlines():
            kind, *values = line.split()
            if kind == 'S':
                synced[int(values[0])] = int(values[1])
            elif kind == 'D':
                entries = {int(value) for value in values}
            else:  # unlinked or replaced; the inode can come back with another file
                synced.pop(int(values[0]), None)
                entries.discard(int(values[0]))
        lost = []
        for path in sorted(self.dir.iterdir()):
            status = path.stat()
            kept = synced.get(status.st_ino, 0)
            if status.st_ino not in entries:
                path.unlink()
                lost.append(path.name)
            elif status.st_size > kept:
                os.truncate(path, kept)
                lost.append(f'{path.name} -{status.st_size - kept} B')
        return [item for item in lost if not item.startswith('LOG')]


class Lab:
    def __init__(self, binary, work):
        info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
        if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
            raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
        self.name = info['profile']
        if not self.name.startswith(('vector-', 'prime-')):
            raise RuntimeError('use a Vector or Prime prefix')  # no historical clock here
        self.magic = info['magic']
        self.version = 18 if self.name.startswith('prime-') else 20
        self.era = info['tip']['era']
        self.tip = [info['tip']['slot'], bytes.fromhex(info['tip']['hash'])]
        self.chain = Chain(Path(os.environ['REFERENCE_IMMUTABLE']), info['chunks'])
        assert self.chain.point(len(self.chain.blocks)) == self.tip
        self.binary, self.work = binary, work.resolve()
        self.config = Path(os.environ['REFERENCE_CONFIG'])
        self.upstream = Upstream(PROXY_PORT, info['port'])
        self.shim = self.work / 'fault.so'
        (self.work / 'fault.c').write_text(SHIM)
        subprocess.run([os.getenv('CC', 'cc'), '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                        self.work / 'fault.c', '-o', self.shim, '-ldl'], check=True)
        self.processes = []

    def database(self, name, port=None):
        return Database(self.work, name, relay.topology(self.name, port))

    def client(self, db):
        return n2c.Client(db.socket, self.magic, timeout=10, version=self.version)


class Relay:
    """One `marrow run` process on a database."""

    def __init__(self, lab, db, *options):
        db.runs += 1
        self.log = lab.work / f'{db.dir.name}-{db.runs:02}.log'
        env = dict(os.environ, LD_PRELOAD=str(lab.shim), FAULT_DIR=str(db.dir),
                   FAULT_CONTROL=str(db.control), FAULT_JOURNAL=str(db.journal))
        command = [lab.binary, 'run', '--config', lab.config, '--topology', db.topology,
                   '--database-path', db.dir, '--socket-path', db.socket,
                   '--host-addr', '127.0.0.1', '--port', str(relay.RELAY_PORT), *options]
        with self.log.open('wb') as out:
            self.process = subprocess.Popen(command, stdout=out, stderr=out, env=env)
        lab.processes.append(self.process)

    def line(self, pattern, timeout=120):
        deadline = time.monotonic() + timeout
        while True:
            ended = self.process.poll() is not None
            found = re.search(pattern, self.log.read_text(errors='replace'))
            if found:
                return found
            assert not ended and time.monotonic() < deadline, \
                f'no {pattern!r} in {self.log.name}, status {self.process.returncode}'
            time.sleep(0.005)

    def listening(self):
        return int(self.line(r'relay listening at validated height (\d+)').group(1))

    def stopped_at(self):
        return int(self.line(r'stopping at validated height (\d+)').group(1))

    def exit(self, status, bound=STOP_BOUND):
        """Wait for the end of the process with `status`; return the seconds it took."""
        started = time.monotonic()
        try:
            self.process.wait(bound)
        except subprocess.TimeoutExpired:
            raise AssertionError(f'{self.log.name}: still running after {bound:.2f} s') from None
        assert self.process.returncode == status, \
            f'{self.log.name}: status {self.process.returncode}, not {status}'
        return time.monotonic() - started

    def stop(self, sig, bound=STOP_BOUND):
        self.process.send_signal(sig)
        return self.exit(-signal.SIGKILL if sig == signal.SIGKILL else 0, bound)


class Follower(threading.Thread):
    """A node-to-client chain follower that outlives the relay processes. Each block must be
    the stock block of the next height, and each new session must find its own tip."""

    WINDOW = 256  # pipelined requests

    def __init__(self, lab, path):
        super().__init__(daemon=True)
        self.lab, self.path = lab, path
        self.height = 0  # the client holds the first `height` stock blocks
        self.sessions = 0
        self.connected = False
        self.error = None
        self.stopping = threading.Event()
        self.start()

    def run(self):
        try:
            while not self.stopping.is_set():
                with socket.socket(socket.AF_UNIX) as sock:
                    try:
                        sock.connect(str(self.path))
                        self.connected = True
                        self.follow(sock)
                    except (FileNotFoundError, ConnectionError, EOFError):
                        self.stopping.wait(0.02)  # no relay, or it is gone
                    finally:
                        self.connected = False
        except Exception as error:
            self.error = error

    def follow(self, sock):
        sock.settimeout(0.2)
        raw, streams = bytearray(), {}

        def send(protocol, message):
            sock.sendall(frame(protocol, message))

        def receive(protocol):
            while True:
                stream = streams.setdefault(protocol, bytearray())
                if stream:
                    try:
                        message, end = peers.decode(stream)
                    except peers.Truncated:
                        pass
                    else:
                        del stream[:end]
                        return message
                if self.stopping.is_set():
                    raise EOFError
                try:
                    data = sock.recv(1 << 16)
                except TimeoutError:
                    continue
                if not data:
                    raise EOFError
                raw.extend(data)
                for number, payload in segments(raw):
                    streams.setdefault(number, bytearray()).extend(payload)

        send(0, [0, {0x8000 | version: [self.lab.magic, False] for version in range(16, 21)}])
        reply = receive(0)
        assert reply[0] == 1, f'handshake refused: {reply}'
        chain = self.lab.chain
        points = [chain.point(self.height - n) for n in (0, 1, 2, 4, 8, 16, 32, 64) if self.height > n]
        send(peers.LOCAL_CHAIN_SYNC, [4, points + [[]]])
        found = receive(peers.LOCAL_CHAIN_SYNC)
        # A relay offers a block before it is durable, so a crash can take the newest ones back.
        assert found[0] == 5, found
        while self.height > 0 and found[1] != chain.point(self.height):
            self.height -= 1
        self.sessions += 1
        outstanding = 0
        while True:
            if outstanding <= self.WINDOW // 2:  # send the requests in batches
                sock.sendall(frame(peers.LOCAL_CHAIN_SYNC, [0]) * (self.WINDOW - outstanding))
                outstanding = self.WINDOW
            message = receive(peers.LOCAL_CHAIN_SYNC)
            if message[0] == 1:  # MsgAwaitReply; the answer follows
                continue
            outstanding -= 1
            if message[0] == 3:  # only the rollback to the intersection
                assert message[1] == chain.point(self.height), \
                    f'rolled back from height {self.height} to {message[1]}'
                continue
            assert message[0] == 2, f'unexpected ChainSync reply {message[0]}'
            assert self.height < len(chain.blocks) and message[1][2] == chain.blocks[self.height][1], \
                f'the block at height {self.height + 1} differs from the stock block'
            self.height += 1

    def check(self):
        if self.error:
            raise AssertionError('the node-to-client follower failed') from self.error

    def reach(self, height, run, timeout=120):
        deadline = time.monotonic() + timeout
        while self.height < height:
            self.check()
            assert run.process.poll() is None, f'{run.log.name} ended with {run.process.returncode}'
            assert time.monotonic() < deadline, f'the follower is at height {self.height}, not {height}'
            time.sleep(0.002)

    def drain(self):
        """The height that a dead relay served, after the end of its session."""
        deadline = time.monotonic() + 10
        while self.connected:
            self.check()
            assert time.monotonic() < deadline, 'the follower is still connected to a dead relay'
            time.sleep(0.005)
        self.check()
        return self.height


class Watcher:
    """The committed height of a relay, read at the volatile tip on its node socket."""

    def __init__(self, lab, db):
        self.lab, self.db = lab, db
        self.heights = {digest: i + 1 for i, ((_, digest), _) in enumerate(lab.chain.blocks)}

    def reach(self, run, height, timeout=120):
        deadline = time.monotonic() + timeout
        with self.lab.client(self.db) as client:
            while True:
                point = relay.point(client)
                seen = self.heights[point[1]] if point else 0
                if seen >= height:
                    return seen
                assert run.process.poll() is None, f'{run.log.name} ended with {run.process.returncode}'
                assert time.monotonic() < deadline, f'the relay is at height {seen}, not {height}'
                time.sleep(0.002)
                client.send(n2c.STATE_QUERY, [9])  # MsgReAcquire of the volatile tip
                assert n2c.decode(client.receive(n2c.STATE_QUERY)) == [1]


def answers(client, era):
    """Ledger answers at the acquired point of a LocalStateQuery client."""
    queries = [[2], [3]]
    if era != 'Byron':
        queries += [[0, [0, [n2c.ERAS.index(era), [q]]]] for q in (1, 3, 7, 13)]
    return [client.query(query) for query in queries]


class StalledReader:
    """A node-to-node client that asks for every block and reads only the start of the answer."""

    def __init__(self, port, magic, first, last):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # before connect
        self.sock.settimeout(10)
        self.sock.connect(('127.0.0.1', port))
        self.sock.sendall(frame(0, [0, {version: [magic, True, 0, False] for version in (14, 15)}]))
        raw = bytearray()
        while not (replies := list(segments(raw))):
            raw += self.sock.recv(4096)
        assert peers.decode(replies[0][1])[0][0] == 1, 'handshake refused'
        self.sock.sendall(frame(3, [0, first, last]))  # BlockFetch MsgRequestRange
        assert self.sock.recv(8), 'no answer to the range request'

    def closed_by_relay(self):
        """Read what the sockets still hold, up to the end of the connection."""
        return closed_by_relay(self.sock)


def closed_by_relay(sock):
    sock.settimeout(5)
    try:
        while sock.recv(1 << 16):
            pass
    except ConnectionResetError:
        pass
    except TimeoutError:
        return False
    finally:
        sock.close()
    return True


def first_startup(lab):
    """A relay killed or stopped while it creates its database starts again on it."""
    faults = [('rename', 'CURRENT', 'before'),  # before the database exists
              ('write', '.log', 'torn'),        # half of the identity record
              ('sync', '.log', 'after'),        # the identity synced, not acknowledged
              ('sync', '.log', 'term'), ('sync', '.log', 'int')]
    for i, fault in enumerate(faults):
        kill = fault[2] not in ('term', 'int')
        for power in (False, True) if kill else (False,):
            db = lab.database(f'first-{i}-{int(power)}')
            db.arm(fault)
            Relay(lab, db).exit(-signal.SIGKILL if kill else 0)
            assert not db.control.exists(), f'{fault}: the fault did not fire'
            if not kill:
                assert not db.socket.exists(), 'a relay stopped before listening left its socket'
            lost = db.power_off() if power else []
            run = Relay(lab, db)
            assert run.listening() == 0
            with lab.client(db) as client:
                assert relay.point(client) == []
            run.stop(signal.SIGINT)
            assert not db.socket.exists()
            print(f'{lab.name}: first start, {" ".join(fault)}{" + power loss" if power else ""}: '
                  f'restarted at origin{f", lost {lost}" if lost else ""}', flush=True)


def catch_up(lab, db, follower, interrupted):
    """Sync from the stock peer to its tip; with `interrupted`, through crashes on the way."""
    total = len(lab.chain.blocks)
    if not interrupted:
        run = Relay(lab, db)
        follower.reach(total, run)
        return run

    assert total >= 20_000, f'the crash points need a longer prefix than {total} blocks'
    watcher = Watcher(lab, db)

    def restart(served, what):
        seen = len(lab.upstream.found)
        run = Relay(lab, db)
        started = time.monotonic()
        height = run.listening()
        # A crash can lose offered blocks whose commit was in flight, never a part of a commit.
        if height < served:
            print(f'{lab.name}: {what}: {served - height} offered blocks lost', flush=True)
        lab.upstream.resumed(seen, lab.chain.point(height))
        print(f'{lab.name}: {what}: served {served}, restarted at {height} in '
              f'{time.monotonic() - started:.2f} s', flush=True)
        return run, height

    def interrupt(run, at, *stages):
        seen = watcher.reach(run, int(at * total))
        db.arm(*stages)
        status = 0 if stages[-1][2] in ('term', 'int') else -signal.SIGKILL
        run.exit(status, 30 if status else 10)  # the next write, then perhaps the drain
        assert not db.control.exists(), f'{stages}: a fault did not fire'
        return max(seen, follower.drain())  # both saw offered blocks

    # The first block commit, after the identity record: written, never acknowledged.
    db.arm(('sync', '.log', 'before', 1))
    Relay(lab, db).exit(-signal.SIGKILL, 30)
    assert not db.control.exists()
    run, height = restart(follower.drain(), 'SIGKILL in the first block commit')
    assert height > 0

    # Half a log record, then a death at each step of the recovery that follows: the manifest
    # and the switch of CURRENT to it.
    served = interrupt(run, 0.12, ('write', '.log', 'torn'))
    for stage in (('write', 'MANIFEST', 'torn'), ('rename', 'CURRENT', 'before')):
        db.arm(stage)
        Relay(lab, db).exit(-signal.SIGKILL, 30)
        assert not db.control.exists(), f'the recovery had no {" ".join(stage)}'
    run, _ = restart(served, 'SIGKILL mid-record, then in each step of its recovery')

    for at, action in ((0.28, 'before'), (0.45, 'after')):
        served = interrupt(run, at, ('sync', '.log', action))
        run, height = restart(served, f'SIGKILL {action} a commit sync')

    for at, action in ((0.6, 'term'), (0.73, 'int')):
        served = interrupt(run, at, ('sync', '.log', action))
        stopped = run.stopped_at()
        run, height = restart(served, f'SIG{action.upper()} in a commit')
        assert height == stopped, f'stopped at {stopped}, restarted at {height}'

    # A supervisor that kills the drain while the final flush writes a table, or records it.
    for at, action, part in ((0.8, 'term', '.sst'), (0.85, 'int', 'MANIFEST')):
        served = interrupt(run, at, ('sync', '.log', action), ('write', part, 'torn'))
        stopped = run.stopped_at()
        run, height = restart(served, f'SIG{action.upper()}, then SIGKILL in the final {part} write')
        assert height == stopped, f'stopped at {stopped}, restarted at {height}'

    # Power loss in a commit, and between commits, after the boundary to Shelley.
    served = interrupt(run, 0.9, ('write', '.log', 'torn'))
    lost = db.power_off()
    run, _ = restart(served, f'power loss mid-record ({lost})')
    seen = watcher.reach(run, int(0.95 * total))
    run.stop(signal.SIGKILL)
    served = max(seen, follower.drain())
    lost = db.power_off()
    run, _ = restart(served, f'power loss between commits ({lost})')
    follower.reach(total, run)
    return run


def held_clients(lab, db, run, follower):
    """Stop and kill a synced relay while clients hold its state, stream and send queue."""
    total = len(lab.chain.blocks)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGKILL):
        follower.reach(total, run)  # then it waits at the tip
        held = lab.client(db)
        assert relay.point(held) == lab.tip
        before = answers(held, lab.era)
        stalled = StalledReader(relay.RELAY_PORT, lab.magic, lab.chain.point(1), lab.tip)
        time.sleep(0.2)  # the send queue of the relay fills
        seconds = run.stop(sig)
        assert closed_by_relay(held.socket), 'the held state query connection stayed open'
        assert stalled.closed_by_relay(), 'the stalled block fetch connection stayed open'
        follower.drain()
        assert db.socket.exists() == (sig == signal.SIGKILL), 'a stopped relay left its socket'
        run = Relay(lab, db)  # takes over the socket that a killed relay left
        assert run.listening() == total
        with lab.client(db) as again:
            again.send(n2c.STATE_QUERY, [6, lab.tip])  # MsgReAcquire of the same point
            assert n2c.decode(again.receive(n2c.STATE_QUERY)) == [1]
            assert answers(again, lab.era) == before, 'the same point answers differently'
        follower.reach(total, run)
        print(f'{lab.name}: {sig.name} with held clients: ended in {seconds:.2f} s, same answers '
              f'at the same point after restart', flush=True)
    return run


def exact_chain(lab, db):
    with lab.client(db) as client:
        assert relay.point(client) == lab.tip
    with reference.Client(relay.RELAY_PORT, lab.magic) as peer:
        served = list(peer.fetch(lab.chain.point(1), lab.tip))
    assert served == [block for _, block in lab.chain.blocks], 'node-to-node blocks differ'
    print(f'{lab.name}: all {len(served)} blocks match over node-to-node, tip {lab.tip[1].hex()}', flush=True)


def replay_signals(lab, db):
    """A stop while a restart replays the stored history ends the process promptly."""
    total = len(lab.chain.blocks)
    run = Relay(lab, db)
    run.line(r'replaying \d+ stored blocks')
    started = time.monotonic()
    assert run.listening() == total
    recovery = run.log.read_text()
    if 'against local checkpoint' in recovery:
        resumed = re.search(r'recovered from local checkpoint at height (\d+); replayed (\d+) blocks', recovery)
        assert resumed and sum(map(int, resumed.groups())) == total, recovery[-400:]
        print(f'{lab.name}: {resumed.group(0)}', flush=True)
    replay = time.monotonic() - started
    run.stop(signal.SIGINT)
    bound = max(0.3, 0.4 * replay)  # a stop that waits for the replay takes 0.8 of it
    for sig, options in ((signal.SIGTERM, []), (signal.SIGINT, ['--validate-db'])):
        run = Relay(lab, db, *options)
        run.line(r'validating \d+ stored blocks' if options else r'replaying \d+ stored blocks')
        if options:
            assert 'stored blocks from genesis' in run.log.read_text()
        time.sleep(replay / 5)
        seconds = run.stop(sig, bound)
        assert 'relay listening' not in run.log.read_text(), 'listened after the stop'
        print(f'{lab.name}: {sig.name} {" ".join(options)} {replay / 5:.2f} s into a {replay:.2f} s '
              f'replay: ended in {seconds:.2f} s', flush=True)
    run = Relay(lab, db)
    run.line(r'replaying \d+ stored blocks')
    time.sleep(replay / 5)
    run.stop(signal.SIGKILL)
    run = Relay(lab, db)
    assert run.listening() == total
    run.stop(signal.SIGINT)
    print(f'{lab.name}: SIGKILL during the replay: restarted at {total}', flush=True)


def exercise(lab, cases):
    if 'startup' in cases:
        first_startup(lab)
    if not set(cases) - {'startup'}:
        return
    db = lab.database('relay', PROXY_PORT)
    follower = Follower(lab, db.socket)
    if 'catchup' not in cases and 'clients' not in cases:
        run = catch_up(lab, db, follower, False)
        run.stop(signal.SIGINT)
    else:
        only = lab.work / 'only-relay.json'
        only.write_text(json.dumps(relay.topology(lab.name, relay.RELAY_PORT)))
        reader = lab.work / 'reader.socket'
        source = Path(os.environ['REFERENCE_CLI']).with_name('cardano-node')
        command = [source, 'run', '--config', lab.config, '--topology', only, '--host-addr', '127.0.0.1',
                   '--database-path', lab.work / 'reader', '--socket-path', reader,
                   '--port', str(relay.DOWNSTREAM_PORT)]
        rx, tx = os.pipe()
        with os.fdopen(rx, 'rb') as read, os.fdopen(tx, 'wb') as write:
            command.extend(['--shutdown-ipc', str(rx)])
            with relay.running(command, lab.work, 'stock-reader', ipc=(read, write)) as stock:
                run = catch_up(lab, db, follower, 'catchup' in cases)
                if 'clients' in cases:
                    run = held_clients(lab, db, run, follower)
                exact_chain(lab, db)
                relay.wait_tip(stock, reader, lab.magic, lab.version, lab.tip, 180)
                print(f'{lab.name}: the stock downstream reached the same hash through Marrow alone', flush=True)
                run.stop(signal.SIGTERM)
    follower.stopping.set()
    follower.join(5)
    follower.check()
    assert follower.height == len(lab.chain.blocks)
    print(f'{lab.name}: the node-to-client follower took {follower.height} stock blocks in order '
          f'over {follower.sessions} sessions', flush=True)
    if 'replay' in cases:
        replay_signals(lab, db)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary')
    parser.add_argument('--case', action='append', choices=CASES)
    args = parser.parse_args()
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='marrow-restart-') as directory:
        lab = Lab(args.binary, Path(directory))
        try:
            exercise(lab, args.case or CASES)
        except BaseException:
            for log in sorted(lab.work.glob('*.log'))[-3:]:
                print(f'--- {log.name}\n{log.read_text(errors="replace")[-3000:]}', file=sys.stderr)
            raise
        finally:
            for process in lab.processes:
                if process.poll() is None:
                    process.kill()
                    process.wait()
    print(f'{lab.name}: relay restart checks passed in {time.monotonic() - started:.0f} s')


if __name__ == '__main__':
    main()
