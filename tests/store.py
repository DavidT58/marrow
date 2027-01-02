#!/usr/bin/env python3
"""Crash, fault and refusal checks for the Blood store, through its proof program storecheck.

usage: python3 tests/store.py PATH-TO-STORECHECK-BINARY [--keep]

The unmodified binary runs under a seccomp filter that reports its file-changing calls
here. Each call then runs, fails with a chosen errno, or never runs because the process is
killed first. Linux x86-64 5.5+, no privileges, Python standard library only. A full
tmpfs test also runs when unprivileged user namespaces are available.

A process kill keeps the page cache. Nothing here proves behaviour after power loss.
"""

import ctypes
import errno
import fcntl
import hashlib
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

NOTIF_RECV = 0xC0502100
NOTIF_SEND = 0xC0182101
# x86-64 system calls that change files: data writes, syncs and metadata changes.
SYSCALLS = {1: "write", 18: "pwrite", 20: "writev", 74: "fsync", 75: "fdatasync", 77: "ftruncate",
            82: "rename", 83: "mkdir", 87: "unlink", 258: "mkdirat", 263: "unlinkat", 264: "renameat",
            316: "renameat2"}
LOG_CALLS = {"write", "pwrite", "writev", "fsync", "fdatasync"}
CONTINUE = 1  # SECCOMP_USER_NOTIF_FLAG_CONTINUE
TIMEOUT = 60
SKIPPED = 77


class Failure(Exception):
    pass


def expect(condition, message):
    if not condition:
        raise Failure(message)


def install_filter():
    """Report this process's file-changing calls to the returned listener descriptor."""

    class Instruction(ctypes.Structure):
        _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8), ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]

    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(Instruction))]

    numbers = sorted(SYSCALLS)
    code = [
        (0x20, 0, 0, 4),  # load the architecture
        (0x15, 1, 0, 0xC000003E),  # x86-64
        (0x06, 0, 0, 0x80000000),  # otherwise kill
        (0x20, 0, 0, 0),  # load the system call number
    ]
    code += [(0x15, len(numbers) - i, 0, number) for i, number in enumerate(numbers)]
    code += [(0x06, 0, 0, 0x7FFF0000), (0x06, 0, 0, 0x7FC00000)]  # allow, or notify
    instructions = (Instruction * len(code))(*(Instruction(*entry) for entry in code))
    program = Program(len(code), instructions)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "no_new_privs")
    listener = libc.syscall(317, 1, 8, ctypes.byref(program))  # seccomp with NEW_LISTENER
    if listener < 0:
        raise OSError(ctypes.get_errno(), "seccomp")
    return listener


class Fault:
    """One fault in the change that follows the first line on standard output.

    Points: "write" and "sync" are calls on the write-ahead log (*.log), "segwrite" and "segsync"
    calls on a segment file; "ack" is the first output after a log sync. `action` is "kill", an
    errno, or None to observe only.
    """

    def __init__(self, point=None, action=None):
        self.point, self.action = point, action
        self.trace = []
        self.armed = self.hit = False

    def __call__(self, call, path, fd):
        if not self.armed:
            self.armed = fd == 1
            return None
        if path.endswith((".log", ".seg")) and call in LOG_CALLS:
            point = "sync" if call.endswith("sync") else "write"
            if path.endswith(".seg"):
                point = "seg" + point
        elif fd == 1:
            point = "ack"
        else:
            return None
        self.trace.append(point)
        if point == self.point and (point != "ack" or "sync" in self.trace):
            self.hit = True
            return self.action
        return None


class KillAt:
    """Kill the process instead of running its k-th file-changing call."""

    def __init__(self, index):
        self.index, self.calls, self.hit = index, [], False

    def __call__(self, call, path, fd):
        self.calls.append(call)
        if len(self.calls) == self.index:
            self.hit = True
            return "kill"
        return None


class Harness:
    def __init__(self, binary, root):
        self.binary, self.root = binary, root
        self.count = 0

    def path(self, name):
        self.count += 1
        return os.path.join(self.root, f"{self.count}-{name}")

    def run(self, *args):
        done = subprocess.run([self.binary, *args], capture_output=True, text=True, timeout=TIMEOUT)
        return done.returncode, done.stdout, done.stderr

    def ok(self, *args):
        code, out, err = self.run(*args)
        expect(code == 0, f"{args[1:]} failed with {code}: {out}{err}")
        return out

    def fresh(self, name, *changes):
        """A new lab-a database with one synced write per change."""
        db = self.path(name)
        words = []
        for change in changes:
            words += (["/"] if words else []) + change.split()
        self.ok(db, "apply", "lab-a", "--create", *words)
        return db

    def copy(self, db, name):
        target = self.path(name)
        shutil.copytree(db, target)
        return target

    def dump(self, db):
        """Opening line, immutable height and every record: the whole logical content."""
        return self.ok(db, "dump", "lab-a")

    def check(self, db):
        self.ok(db, "check", "lab-a")

    def traced(self, db, change, fault):
        """Apply `change` to db under the filter; returns (exit status, stdout)."""
        args = [self.binary, db, "apply", "lab-a", *change.split()]
        out = tempfile.TemporaryFile(dir=self.root)
        ours, theirs = socket.socketpair()
        pid = os.fork()
        if pid == 0:
            try:
                ours.close()
                os.dup2(out.fileno(), 1)
                listener = install_filter()
                socket.send_fds(theirs, [b"L"], [listener])
                os.close(listener)
                os.execv(args[0], args)
            finally:
                os._exit(126)
        theirs.close()
        _, descriptors, _, _ = socket.recv_fds(ours, 1, 1)
        ours.close()
        if not descriptors:
            os.waitpid(pid, 0)
            raise Failure("the seccomp filter could not be installed")
        listener = descriptors[0]
        status = self.supervise(pid, listener, fault)
        os.close(listener)
        out.seek(0)
        return status, out.read().decode()

    def supervise(self, pid, listener, fault):
        poller = select.poll()
        poller.register(listener, select.POLLIN)
        deadline = time.monotonic() + TIMEOUT
        while True:
            for _, events in poller.poll(20):
                if events & select.POLLIN:
                    answer(pid, listener, fault)
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                return os.waitstatus_to_exitcode(status)
            if time.monotonic() > deadline:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                raise Failure("supervised run timed out")

    def hold_then_kill(self, db, change, while_held=None):
        """Apply `change`, wait until every write is acknowledged, then SIGKILL the process."""
        args = [self.binary, db, "apply", "lab-a", "--create", "--hold", *change.split()]
        process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        output = b""
        deadline = time.monotonic() + TIMEOUT
        try:
            while not output.endswith(b"holding\n"):
                ready, _, _ = select.select([process.stdout], [], [], max(deadline - time.monotonic(), 0))
                chunk = os.read(process.stdout.fileno(), 4096) if ready else b""
                if not chunk:
                    raise Failure(f"no acknowledgment: {output!r}")
                output += chunk
            if while_held:
                while_held()
        finally:
            process.kill()
            process.wait()
            process.stdin.close()
            process.stdout.close()
        return output.decode()


def answer(pid, listener, fault):
    request = bytearray(80)
    try:
        fcntl.ioctl(listener, NOTIF_RECV, request)
    except OSError:
        return  # the caller is gone
    ident, thread, _, number = struct.unpack_from("=QIIi", request)
    fd = struct.unpack_from("=Q", request, 32)[0]
    try:
        path = os.readlink(f"/proc/{thread}/fd/{fd}")
    except OSError:
        path = ""
    verdict = fault(SYSCALLS[number], path, fd)
    if verdict == "kill":
        os.kill(pid, signal.SIGKILL)
        return
    error, flags = (0, CONTINUE) if verdict is None else (-verdict, 0)
    try:
        fcntl.ioctl(listener, NOTIF_SEND, struct.pack("=QqiI", ident, 0, error, flags))
    except OSError:
        pass  # the caller is gone


def newest_log(db):
    logs = sorted(name for name in os.listdir(db) if name.endswith(".log"))
    expect(logs, "no write-ahead log")
    return os.path.join(db, logs[-1])


def log_records(data):
    """Start offsets of the logical records in a RocksDB log (32 KiB blocks, 7-byte headers)."""
    starts, offset = [], 0
    while offset + 7 <= len(data):
        left = 32768 - offset % 32768
        if left < 7:
            offset += left
            continue
        length, kind = struct.unpack_from("<HB", data, offset + 4)
        if kind == 0 and length == 0:
            break
        if kind in (1, 2):  # a whole record, or its first fragment
            starts.append(offset)
        offset += 7 + length
    return starts


def database_files(db):
    """Contents of every file in a database directory, RocksDB's info logs included."""
    result = {}
    for name in sorted(os.listdir(db)):
        with open(os.path.join(db, name), "rb") as handle:
            result[name] = hashlib.sha256(handle.read()).hexdigest()
    return result


def foreign_families(path):
    """Another program's RocksDB with a second column family, made in a child process: RocksDB
    starts threads, and this process still has to fork."""
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            rocksdb = ctypes.CDLL("librocksdb.so.8.9")
            for function in ("rocksdb_options_create", "rocksdb_open", "rocksdb_create_column_family"):
                getattr(rocksdb, function).restype = ctypes.c_void_p
            error = ctypes.c_char_p()
            options = ctypes.c_void_p(rocksdb.rocksdb_options_create())
            rocksdb.rocksdb_options_set_create_if_missing(options, 1)
            db = ctypes.c_void_p(rocksdb.rocksdb_open(options, path.encode(), ctypes.byref(error)))
            family = rocksdb.rocksdb_create_column_family(db, options, b"other", ctypes.byref(error))
            if family and not error.value:
                rocksdb.rocksdb_column_family_handle_destroy(ctypes.c_void_p(family))
                rocksdb.rocksdb_close(db)
                code = 0
        finally:
            os._exit(code)
    expect(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0, "no foreign database")


def demo(h):
    out = h.ok()
    expect("refused lab-b" in out and "reopened height=4" in out, out)


def switch_equals_direct_build(h):
    history = h.fresh("history", "A1", "A2", "A3", "A4", "A5")
    h.ok(history, "apply", "lab-a", "~A3", "B4", "B5", "B6")
    direct = h.fresh("direct", "A1 A2 A3 B4 B5 B6")
    expect(h.dump(history) == h.dump(direct), "switched and direct databases differ")
    h.check(history)

    before = h.dump(history)
    for change, reason in (("~A1 C2", "beyond the rollback window"),
                           ("~origin C1", "beyond the rollback window"),
                           ("~Z9 C1", "not on the stored chain")):
        code, out, _ = h.run(history, "apply", "lab-a", *change.split())
        expect(code == 4 and reason in out, f"{change}: {code} {out}")
    expect(h.dump(history) == before, "a refused rollback changed the database")


def foreign_and_missing_refused(h):
    db = h.fresh("bound", "A1 A2")
    files = database_files(db)
    for profile in ("lab-b", "lab-c"):
        for command in (["open", profile], ["apply", profile, "--create", "A3"]):
            code, out, err = h.run(db, *command)
            expect(code == 3 and "bound to network lab-a" in err, f"{command}: {code} {out}{err}")
    expect(database_files(db) == files, "a refused open changed database files")
    absent = h.path("absent")
    code, _, err = h.run(absent, "open", "lab-a")
    expect(code == 3 and "no database" in err and not os.path.exists(absent), f"missing: {code} {err}")
    other = h.path("other-node")
    os.makedirs(os.path.join(other, "immutable"))
    code, _, err = h.run(other, "init", "lab-a")
    expect(code == 3 and "holds immutable" in err and os.listdir(other) == ["immutable"],
           f"another data directory: {code} {err} {os.listdir(other)}")
    volume = h.path("new-volume")
    os.makedirs(os.path.join(volume, "lost+found"))
    h.ok(volume, "init", "lab-a")
    families = h.path("foreign-families")
    foreign_families(families)
    files = database_files(families)
    for verb in ("open", "init"):
        code, _, err = h.run(families, verb, "lab-a")
        expect(code == 3 and "not a Marrow store" in err, f"foreign column families, {verb}: {code} {err}")
    expect(database_files(families) == files, "a foreign database was written to")


def unreadable_or_missing_files(h):
    """A read-only directory or a missing file fails the open and leaves the chain as it was."""
    db = h.fresh("files", "A1", "A2")
    h.ok(db, "apply", "lab-a", "A3")  # a table file now holds A1 and A2
    state = h.dump(db)
    if os.geteuid() != 0:
        os.chmod(db, 0o500)
        code, _, err = h.run(db, "open", "lab-a")
        os.chmod(db, 0o700)
        expect(code == 5 and "Permission denied" in err, f"read-only directory: {code} {err}")
        expect(h.dump(db) == state, "a read-only open attempt changed the chain")
    for part, codes in (("CURRENT", (3,)), ("MANIFEST-", (5,)), (".sst", (6,))):
        broken = h.copy(db, "missing")
        names = [n for n in os.listdir(broken) if n == part or n.startswith(part) or n.endswith(part)]
        os.remove(os.path.join(broken, sorted(names)[-1]))
        files = database_files(broken)
        for verb in ("open", "init"):
            code, _, err = h.run(broken, verb, "lab-a")
            expect(code in codes + (3,), f"missing {part}, {verb}: {code} {err}")
        expect(database_files(broken) == files, f"missing {part}: the database was written to")


def acknowledged_survives_kill(h):
    db = h.path("acknowledged")

    def second_writer():
        code, out, err = h.run(db, "open", "lab-a")
        expect(code == 5 and "lock" in err.lower(), f"a second writer opened the store: {code} {out}{err}")

    out = h.hold_then_kill(db, "A1 A2 / A3", second_writer)
    expect(out.count("committed") == 2, out)
    expect(h.dump(db) == h.dump(h.fresh("reference", "A1 A2", "A3")), "acknowledged writes were lost")


def crash_at_every_call(h, base, change, reopen, states):
    """Kill before the k-th file-changing call, for every k. Each reopen must give one of the
    complete `states`, an acknowledged change must be present, and the change must then apply."""
    seen = {name: 0 for name in states}
    final = list(states)[-1]
    for k in range(1, 1000):
        db = h.copy(base, "sweep") if base else h.path("sweep")
        fault = KillAt(k)
        status, out = h.traced(db, change, fault)
        if not fault.hit:
            expect(status == 0 and "committed" in out, f"no fault: {status} {out}")
            break
        expect(status == -signal.SIGKILL, f"call {k}: exit {status}")
        state = reopen(db)
        names = [name for name, value in states.items() if value == state]
        expect(names, f"call {k} ({fault.calls[-1]}): a partial state:\n{state}")
        expect("committed" not in out or names[0] == final, f"call {k}: acknowledged change lost")
        seen[names[0]] += 1
        if names[0] != final:
            h.ok(db, "apply", "lab-a", *change.split())
            expect(reopen(db) == states[final], f"call {k}: the change did not apply after recovery")
        shutil.rmtree(db)
    else:
        raise Failure("the sweep did not finish")
    total = sum(seen.values())
    return f"{total} kill points, " + ", ".join(f"{count} reopened {name}" for name, count in seen.items())


def crash_during_switch(h, switch, background=False):
    states = {"old": switch.before, "new": switch.after}
    change = f"--soon {switch.change}" if background else switch.change
    return crash_at_every_call(h, switch.base, change, h.dump, states)


def crash_during_creation(h):
    """A kill while the database is created leaves a directory that the next create accepts."""

    def reopen(db):
        h.ok(db, "init", "lab-a")
        return h.dump(db)

    empty = h.path("empty")
    states = {"empty": reopen(empty), "created": h.dump(h.fresh("first", "A1 A2"))}
    return crash_at_every_call(h, None, "--create A1 A2", reopen, states)


class Switch:
    """A branch switch (roll back A3, append B3 B4) on a three-block database."""

    change = "~A2 B3 B4"

    def __init__(self, h):
        self.base = h.fresh("base", "A1 A2 A3")
        self.before = h.dump(self.base)
        self.after = h.dump(h.fresh("switched", "A1 A2 B3 B4"))
        expect(self.before != self.after, "the two branches are identical")

    def name(self, state):
        return "old" if state == self.before else "new" if state == self.after else "PARTIAL"


def sync_precedes_acknowledgment(h, switch):
    fault = Fault()
    db = h.copy(switch.base, "traced")
    status, out = h.traced(db, switch.change, fault)
    expect(status == 0 and "committed" in out, f"{status} {out}")
    trace = fault.trace
    expect("sync" in trace and "ack" in trace, f"no log sync or output: {trace}")
    first = trace.index("sync")
    expect("write" in trace[:first] and first < trace.index("ack") and "write" not in trace[first:],
           f"the log was not synced before the acknowledgment: {trace}")
    expect("segsync" in trace and max(i for i, p in enumerate(trace) if p == "segsync") < trace.index("write"),
           f"a segment was not synced before the log write: {trace}")
    expect(h.dump(db) == switch.after, "the traced switch did not apply")


def kill_at_each_boundary(h, switch):
    wanted = {"write": ("old",), "sync": ("old", "new"), "ack": ("new",)}
    seen = []
    for point, allowed in wanted.items():
        db = h.copy(switch.base, f"kill-{point}")
        fault = Fault(point, "kill")
        status, out = h.traced(db, switch.change, fault)
        expect(fault.hit and status == -signal.SIGKILL, f"{point}: not killed there ({status}, {fault.trace})")
        expect("committed" not in out, f"{point}: acknowledged before the kill")
        state = switch.name(h.dump(db))
        expect(state in allowed, f"{point}: reopened {state} state")
        h.check(db)
        seen.append(f"{point}={state}")
    return " ".join(seen)


def torn_log_record(h, switch):
    db = h.copy(switch.base, "unsynced")
    fault = Fault("sync", "kill")
    status, _ = h.traced(db, switch.change, fault)
    expect(fault.hit and status == -signal.SIGKILL, "not killed before the sync")
    log = newest_log(db)
    with open(log, "rb") as handle:
        data = handle.read()
    starts = log_records(data)
    expect(len(starts) == 1, f"expected one record in {log}, found {len(starts)}")
    start, end = starts[0], len(data)
    cuts = (start + 1, start + 7, (start + end) // 2, end - 1)
    for cut in cuts:
        torn = h.copy(db, f"torn-{cut}")
        os.truncate(newest_log(torn), cut)
        expect(h.dump(torn) == switch.before, f"cut at {cut}: not the old state")
        h.ok(torn, "apply", "lab-a", *switch.change.split())
        expect(h.dump(torn) == switch.after, f"cut at {cut}: the switch could not be repeated")
    return f"cuts at {', '.join(str(cut) for cut in cuts)} of {end}"


def injected_failure(h, switch, point, error, text):
    """A failed log write or sync: reported, not acknowledged, and the store refuses writes."""
    db = h.copy(switch.base, errno.errorcode[error])
    fault = Fault(point, error)
    status, out = h.traced(db, f"{switch.change} / A4", fault)
    expect(fault.hit, f"no {point} to fail: {fault.trace}")
    expect(status == 5 and text in out and "committed" not in out, f"{status} {out}")
    expect("unusable after a failed write" in out, f"a second change was not refused: {out}")
    state = switch.name(h.dump(db))
    expect(state == "old" or (point == "sync" and state == "new"), f"reopened {state} state")
    h.check(db)
    h.ok(db, "apply", "lab-a", "~A2", "C3")
    expect(h.dump(db) == h.dump(h.fresh("recovered", "A1 A2 C3")), "no recovery after the failure")
    return f"reopened {state} state, then committed"


def damaged_record_ends_recovery(h):
    """A recovery ends at the first record of the log that is damaged, as one that a power loss
    tore: the store opens at the last commit before it and takes new ones."""
    db = h.path("damaged")
    h.hold_then_kill(db, "A1 / A2")
    log = newest_log(db)
    with open(log, "rb") as handle:
        data = bytearray(handle.read())
    starts = log_records(data)
    expect(len(starts) >= 3, f"expected the identity and two commits in the log: {len(starts)}")
    data[starts[1] + 7 + 20] ^= 0xFF  # inside the first block, with the second one after it
    with open(log, "wb") as handle:
        handle.write(data)
    empty = h.path("no-blocks")
    h.ok(empty, "init", "lab-a")
    expect(h.dump(db) == h.dump(empty), "not the state before the damaged record")
    h.check(db)
    h.ok(db, "apply", "lab-a", "A1", "A2")
    expect(h.dump(db) == h.dump(h.fresh("two", "A1 A2")), "no commits after the recovery")


def soon_states(h, *names):
    """The dumps of the chain A1 to each of `names`."""
    blocks = ["A1", "A2", "A3", "A4", "A5", "A6"]
    return {name: h.dump(h.fresh(f"to-{name}", " ".join(blocks[: blocks.index(name) + 1]))) for name in names}


def rollback_into_offered_blocks(h):
    """A rollback into blocks in flight waits for them, then switches as one change."""
    db = h.fresh("soon-switch", "A1 A2 A3")
    out = h.ok(db, "apply", "lab-a", "--soon", "A4", "/", "A5", "/", "~A3", "B4", "B5")
    expect(out.count("offered") == 3 and "committed" in out, out)
    expect(h.dump(db) == h.dump(h.fresh("direct", "A1 A2 A3", "B4 B5")), "not the state of a direct build")
    h.check(db)


def crash_with_offered_blocks(h):
    """Kill before the k-th file-changing call of three background commits, for every k: each reopen
    gives a prefix of the chain, the full one once "committed" was printed."""
    base = h.fresh("soon-base", "A1 A2 A3")
    states = soon_states(h, "A3", "A4", "A5", "A6")
    seen = {name: 0 for name in states}
    for k in range(1, 1000):
        db = h.copy(base, "soon-sweep")
        fault = KillAt(k)
        status, out = h.traced(db, "--soon A4 / A5 / A6", fault)
        if not fault.hit:
            expect(status == 0 and "committed" in out, f"no fault: {status} {out}")
            break
        expect(status == -signal.SIGKILL, f"call {k}: exit {status}")
        state = h.dump(db)
        names = [name for name, value in states.items() if value == state]
        expect(names, f"call {k} ({fault.calls[-1]}): a partial state:\n{state}")
        expect("committed" not in out or names[0] == "A6", f"call {k}: acknowledged block lost")
        seen[names[0]] += 1
        rest = ["A4", "A5", "A6"][["A3", "A4", "A5", "A6"].index(names[0]):]
        if rest:
            h.ok(db, "apply", "lab-a", *rest)
        expect(h.dump(db) == states["A6"], f"call {k}: the chain did not go on after recovery")
        shutil.rmtree(db)
    else:
        raise Failure("the sweep did not finish")
    return f"{sum(seen.values())} kill points, " + ", ".join(f"{count} reopened {name}" for name, count in seen.items())


def failed_background_commit(h, point, error, text):
    """A failed sync or write of a background commit: reported, never "committed", the store refuses
    writes, and it reopens at a prefix of the chain."""
    db = h.fresh(f"soon-{point}", "A1 A2 A3")
    fault = Fault(point, error)
    status, out = h.traced(db, "--soon A4 / A5 / A6", fault)
    expect(fault.hit, f"no {point} to fail: {fault.trace}")
    expect(status == 5 and text in out and "committed" not in out, f"{status} {out}")
    states = soon_states(h, "A3", "A4")
    state = h.dump(db)
    expect(state in states.values(), f"not a prefix:\n{state}")
    h.check(db)


def stop_with_offered_blocks(h):
    """A close with blocks in flight keeps a prefix of them, and no part of the others."""
    db = h.fresh("soon-stop", "A1 A2 A3")
    out = h.ok(db, "apply", "lab-a", "--soon", "--drop", "A4", "/", "A5", "/", "A6")
    expect(out.count("offered") == 3 and "committed" not in out, out)
    states = soon_states(h, "A4", "A5", "A6")
    expect(h.dump(db) in states.values(), "not a prefix of the offered blocks")
    h.check(db)


def private_tmpfs(target, size):
    """Mount a tmpfs at target that only this process and its children see."""
    libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = os.getuid(), os.getgid()
    try:
        if libc.unshare(0x10000000 | 0x00020000) != 0:  # CLONE_NEWUSER | CLONE_NEWNS
            return False
        for name, text in (("setgroups", "deny"), ("uid_map", f"0 {uid} 1"), ("gid_map", f"0 {gid} 1")):
            with open(f"/proc/self/{name}", "w") as handle:
                handle.write(text)
    except OSError:
        return False
    return (libc.mount(None, b"/", None, 0x4000 | 0x40000, None) == 0  # MS_REC | MS_PRIVATE
            and libc.mount(b"tmpfs", target.encode(), b"tmpfs", 0, f"size={size}".encode()) == 0)


def fill_and_recover(h, mount):
    db = os.path.join(mount, "db")
    h.ok(db, "apply", "lab-a", "--create", "A1", "A2", "A3")
    before = h.dump(db)
    free = os.statvfs(mount)
    filler = os.path.join(mount, "filler")
    with open(filler, "wb") as handle:
        os.posix_fallocate(handle.fileno(), 0, free.f_bavail * free.f_frsize - 256 * 1024)
    change = ["~A2", "B3", "B4:1048576"]
    code, out, err = h.run(db, "apply", "lab-a", *change)
    expect(code == 5 and "open height=3" in out and "No space left" in out and "committed" not in out,
           f"{code} {out}{err}")
    # While the disk is full the store may refuse to open, but never shows a partial state.
    code, out, err = h.run(db, "open", "lab-a")
    expect((code == 0 and "block=A3" in out) or code == 5, f"full disk reopen: {code} {out}{err}")
    os.remove(filler)
    expect(h.dump(db) == before, "a full disk left a partial change")
    h.ok(db, "apply", "lab-a", *change)
    h.check(db)


def refused_checkpoint(h, mount):
    """A checkpoint that the volume refuses gives its space back at once: the next block is stored."""
    db = os.path.join(mount, "db")
    h.ok(db, "apply", "lab-a", "--create", "A1", "A2", "A3")
    code, out, err = h.run(db, "apply", "lab-a", "!32000000", "/", "A4:1048576")
    refused = "failed checkpoint not written: No space left on device"
    expect(code == 5 and refused in out and "committed height=4" in out, f"{code} {out}{err}")
    size = os.path.getsize(os.path.join(db, "checkpoint-0.dat"))
    expect(size == 0, f"the refused checkpoint keeps {size} bytes")
    h.check(db)


def on_small_volume(h, check, passed):
    """Runs check(h, mount) with a 16 MiB tmpfs at mount, which only a child sees."""
    mount = h.path("small")
    os.mkdir(mount)
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            if private_tmpfs(mount, "16m"):
                check(h, mount)
                code = 0
            else:
                code = SKIPPED
        except Exception as error:
            print(f"small volume: {error}", flush=True)
        finally:
            os._exit(code)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    if status == SKIPPED:
        return "SKIP: no unprivileged user namespace"
    expect(status == 0, "check on the small volume failed")
    return passed


def flip(path, offset):
    with open(path, "r+b") as handle:
        handle.seek(offset)
        byte = handle.read(1)[0]
        handle.seek(offset)
        handle.write(bytes([byte ^ 0x01]))


def segments(db, kind):
    return sorted(name for name in os.listdir(db) if name.startswith(f"{kind}-"))


def segment_rotation(h):
    """Blocks of 3,000 bytes fill a lab block segment of 4 KiB; undo segments hold 128 bytes, and
    with a window of 4 the older ones are removed."""
    db = h.fresh("segments", "A1:3000", "A2:3000", "A3:3000", "A4:3000", "A5", "A6", "A7", "A8", "A9")
    blocks, undo = segments(db, "blocks"), segments(db, "undo")
    expect(len(blocks) == 4, f"no rotation: {blocks}")
    expect(undo and "undo-000000.seg" not in undo, f"dead undo segments stay: {undo}")
    h.check(db)
    return f"{len(blocks)} block segments, undo {', '.join(undo)}"


def crash_during_rotation(h):
    """A change that starts new segments of both kinds and removes old undo segments."""
    base = h.fresh("rotating", "A1:3000", "A2:3000")
    change = "A3:3000 A4:3000 A5 A6 A7"
    states = {"old": h.dump(base), "new": h.dump(h.fresh("rotated", "A1:3000", "A2:3000", change))}
    return crash_at_every_call(h, base, change, h.dump, states)


def damaged_segments_refused(h):
    db = h.fresh("damaged-segments", "A1:3000", "A2:3000", "A3", "A4")
    flipped = h.copy(db, "flipped")
    flip(os.path.join(flipped, "blocks-000000.seg"), 10)
    code, out, err = h.run(flipped, "check", "lab-a")
    expect(code == 6 and "checksum" in err, f"a damaged block was accepted: {code} {out}{err}")
    for damage in ("removed", "cut"):
        copy = h.copy(db, damage)
        last = os.path.join(copy, segments(copy, "blocks")[-1])
        if damage == "removed":
            os.remove(last)
        else:
            os.truncate(last, os.path.getsize(last) - 1)
        code, out, err = h.run(copy, "open", "lab-a")
        expect(code == 6 and "tip block is missing" in err, f"tip segment {damage}: {code} {out}{err}")
    undone = h.copy(db, "undo-flipped")
    flip(os.path.join(undone, segments(undone, "undo")[-1]), 4)
    for args in (["check", "lab-a"], ["apply", "lab-a", "~A1", "B2"]):
        code, out, err = h.run(undone, *args)
        expect(code == 6 and "undo record" in out + err, f"a damaged undo record was used: {code} {out}{err}")
    h.check(db)
    return "damaged, removed and cut segments refused"


def main():
    arguments = [a for a in sys.argv[1:] if a != "--keep"]
    if len(arguments) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    binary = os.path.abspath(arguments[0])
    root = tempfile.mkdtemp(prefix="marrow-store-")
    h = Harness(binary, root)
    failed = 0
    switch = None

    def step(title, check, *args):
        nonlocal failed
        try:
            detail = check(h, *args)
        except (Failure, subprocess.TimeoutExpired, OSError) as error:
            failed += 1
            print(f"FAIL {title}: {error}", flush=True)
            return
        print(f"ok   {title}" + (f": {detail}" if detail else ""), flush=True)

    try:
        step("demo", demo)
        step("branch switch equals a direct build; window refusals", switch_equals_direct_build)
        step("foreign profile and missing database refused, files unchanged", foreign_and_missing_refused)
        step("read-only directory and missing files refused", unreadable_or_missing_files)
        step("acknowledged writes survive SIGKILL", acknowledged_survives_kill)
        try:
            switch = Switch(h)
        except (Failure, subprocess.TimeoutExpired) as error:
            print(f"FAIL branch switch setup: {error}")
            return 1
        step("log synced before the acknowledgment", sync_precedes_acknowledgment, switch)
        step("kill at log write, log sync and acknowledgment", kill_at_each_boundary, switch)
        step("torn last log record recovers the old state", torn_log_record, switch)
        step("fdatasync EIO", injected_failure, switch, "sync", errno.EIO, "Input/output error")
        step("log write ENOSPC", injected_failure, switch, "write", errno.ENOSPC, "No space left")
        step("segment fdatasync EIO", injected_failure, switch, "segsync", errno.EIO, "Input/output error")
        step("segment write ENOSPC", injected_failure, switch, "segwrite", errno.ENOSPC, "No space left")
        step("crash at every file-changing call of a branch switch", crash_during_switch, switch)
        step("crash at every file-changing call of a background branch switch", crash_during_switch, switch, True)
        step("crash at every file-changing call of database creation", crash_during_creation)
        step("real full disk", on_small_volume, fill_and_recover,
             "ENOSPC from a 16 MiB tmpfs, recovered after space was freed")
        step("a refused checkpoint gives its space back", on_small_volume, refused_checkpoint,
             "a 32 MB checkpoint refused on 16 MiB, the next block stored")
        step("segment rotation and undo segment removal", segment_rotation)
        step("crash at every file-changing call of a segment rotation", crash_during_rotation)
        step("damaged and missing segments refused", damaged_segments_refused)
        step("a damaged log record ends the recovery before it", damaged_record_ends_recovery)
        step("a rollback into blocks in flight", rollback_into_offered_blocks)
        step("crash at every file-changing call of background commits", crash_with_offered_blocks)
        for title, point, error, text in (("fdatasync", "sync", errno.EIO, "Input/output error"),
                                          ("log write", "write", errno.ENOSPC, "No space left"),
                                          ("segment fdatasync", "segsync", errno.EIO, "Input/output error")):
            step(f"a background commit with a failed {title}", failed_background_commit, point, error, text)
        step("a close with blocks in flight", stop_with_offered_blocks)
    finally:
        if "--keep" in sys.argv:
            print(f"kept {root}")
        else:
            shutil.rmtree(root, ignore_errors=True)
    print("store checks: " + (f"{failed} failed" if failed else "all passed"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
