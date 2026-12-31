#!/usr/bin/env python3
"""Power loss on the database folder of a real `marrow` node.

    python3 tests/power_loss.py MARROW --source PRIME_TESTNET_DB [--small MARROW_SMALL]
        [--states 20000] [--seed 1] [--jobs N] [--work DIR] [--mutants NAMES] [--kills 20]
    python3 tests/power_loss.py --patch-small TREE

MARROW is a binary of this tree. MARROW_SMALL is one of a copy of the tree that
--patch-small changed: tiny segments and frequent checkpoints, the same code. Without it,
segment rotation, undo segment removal and checkpoint rotation are not covered.

A preload shim (power_loss.c) records every file operation below the database folder of real
node processes, with its data, what they send on sockets and write to their logs, and each
RocksDB write batch. Cases: an archive import and its --resume; a relay that syncs in bulk,
then one block at a time behind a gating proxy, with a clean stop and a SIGKILL; a private
network of stock producers where the relay switches to another fork; a full disk; the recovery
of crash states, which crashes again; and a SIGKILL before a sync, then an import that goes on,
so that a later power loss can also take what the killed process never synced.

A crash state is the folder that a power loss after some operation can leave. Everything
synced is there. Of the rest, two models keep parts:
  J  ext4 data=ordered: the metadata of all files (names, sizes) in order, each sync commits
     all of it; appended data as a prefix, in 4 KiB pages, the last one cut at 512 bytes;
     overwrites in place in any order.
  W  anything in any order: any subset of the pending names (renames stay whole), pages and
     size changes; unwritten parts of a grown file hold zeros or old data; the last block can
     be cut at 512 bytes. A name is durable only once its directory is synced.
Each state is opened by the node (`marrow replay --max-blocks 1`), and must hold a committed
state not older than the last durable one: a commit that the store reported as done, or that
a log line or a report names. A block that was only offered to a peer or a local client may be
lost. The RocksDB records must equal that commit, and every block, undo record and checkpoint
it names must have the right bytes. For each distinct commit that a state recovers to, and a
sample of others, the node then replays the stored chain against its index, syncs on, and its
ledger must equal a clean replay. A state may not report a clean stop when a later write
survived. A state that fails only because RocksDB's new CURRENT reached the disk before the
name of its manifest is counted apart: no file system that orders directory operations makes
it, and the store cannot close that window.

--mutants (default all) then removes one sync at a time from the recorded operations (that
of the log after a recovery too), or moves the removal of the clean mark, and each must
produce a failing state. --kills runs
`marrow run` from a stock Prime testnet node and SIGKILLs it at random times; its end state
must equal the stock node's. Linux, standard library, a C compiler and the pinned
cardano-node releases of tools/reference; no privileges.
"""
import argparse
import collections
import ctypes
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import types

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster')] + [str(ROOT / 'tests')]
import n2c
import peers
import relay
import relay_restart

PAGE, SECTOR = 4096, 512
RELAY_PORT, PROXY_PORT = 24661, 24662
CHECK_PORTS = 25000
N2C_PRIME, N2C_PRIVATE = 18, 20  # node-to-client versions of the lab nodes
MUTANTS = ('segment-sync', 'directory-sync', 'parent-sync', 'batch-sync', 'recovery-sync', 'checkpoint-sync',
           'mark-order')

# The records of power_loss.c.
HEAD = struct.Struct('<IHHIIIIQQ')
(START, EXIST, OPEN, WRITE, TRUNCATE, ALLOC, SYNC, DIRSYNC, RENAME, LINK, UNLINK, MKDIR, RMDIR,
 SOCKET, STDIO, BATCH, BATCHED, OTHER) = range(1, 19)
Op = collections.namedtuple('Op', 'type caller pid flags a b path data end')


class Failure(Exception):
    pass


def expect(condition, message):
    if not condition:
        raise Failure(message)


def log(message):
    print(f'power_loss: {message}', file=sys.stderr, flush=True)


def read_trace(path):
    data = Path(path).read_bytes()
    ops, at = [], 0
    while at + HEAD.size <= len(data):
        magic, kind, caller, pid, path_len, data_len, flags, a, b = HEAD.unpack_from(data, at)
        expect(magic == 0x31524c50, f'{path}: bad record at {at}')
        start = at + HEAD.size
        end = start + path_len + data_len
        if end > len(data):
            break  # the process was killed while it wrote the record
        ops.append(Op(kind, caller, pid, flags, a, b, data[start:start + path_len].decode(),
                      data[start + path_len:end], end))
        at = end
    return ops


def snapshot(folder):
    """{relative path: content, None for a directory} of a folder, without the info logs of
    RocksDB; {} without the folder."""
    folder = Path(folder)
    if not folder.exists():
        return {}
    out = {'': None}
    for path in sorted(folder.rglob('*')):
        if path.name.startswith('LOG'):
            continue
        out[str(path.relative_to(folder))] = None if path.is_dir() else path.read_bytes()
    return out


def materialize(image, folder):
    shutil.rmtree(folder, ignore_errors=True)
    for path, content in image.items():  # sorted: a directory comes before its files
        target = os.path.join(folder, path) if path else folder
        if content is None:
            os.makedirs(target, exist_ok=True)
        else:
            with open(target, 'wb') as out:
                out.write(content)


def digest(image, cache=None):
    """A name for the contents of a state. `cache` keeps the hashes of unchanged files."""
    h = hashlib.sha1()
    for path, content in image.items():
        found = None if cache is None else cache.get(id(content))
        if found is None or found[0] is not content:
            found = content, b'd' if content is None else hashlib.sha1(content).digest()
            if cache is not None:
                cache[id(content)] = found
        h.update(path.encode() + b'\0' + found[1])
    return h.digest()


# --- The disk as the processes see it, and as a power loss can leave it. ---

DIRECTORY = object()


def parent_of(path):
    return '..' if path == '' else os.path.dirname(path)


class File:
    __slots__ = ('data', 'durable', 'pending')

    def __init__(self, content=b''):
        self.data = bytearray(content)
        self.durable = bytes(content)
        self.pending = []  # (op index, offset or None, bytes written or new length)

    def resize(self, seq, length):
        if length < len(self.data):
            del self.data[length:]
        else:
            self.data.extend(bytes(length - len(self.data)))
        self.pending.append((seq, None, length))

    def write(self, seq, offset, payload):
        if offset > len(self.data):
            self.data.extend(bytes(offset - len(self.data)))
        self.data[offset:offset + len(payload)] = payload
        self.pending.append((seq, offset, payload))

    def sync(self):
        self.durable = bytes(self.data)
        self.pending = []

    def pieces(self):
        """The pending changes, each write cut at page boundaries."""
        out = []
        for seq, offset, payload in self.pending:
            if offset is None:
                out.append((seq, None, payload))
                continue
            at, view = offset, memoryview(payload)
            while len(view):
                n = min(PAGE - at % PAGE, len(view))
                out.append((seq, at, view[:n]))
                at, view = at + n, view[n:]
        return out


class Disk:
    def __init__(self, image):
        self.now = {path: DIRECTORY if content is None else File(content) for path, content in image.items()}
        self.durable = dict(self.now)
        self.names = []  # (op index, [(path, object or None)]) not synced
        self.committed = 0  # J: all metadata before this op index is on disk
        self.inodes = {}

    def rename(self, seq, assignments):
        for path, obj in assignments:
            if obj is None:
                self.now.pop(path, None)
            else:
                self.now[path] = obj
        self.names.append((seq, assignments))

    def file(self, op):
        found = self.inodes.get(op.a)
        expect(isinstance(found, File), f'{op.path}: an operation on an unknown file')
        return found

    def apply(self, seq, op):
        kind = op.type
        if kind == WRITE:
            self.file(op).write(seq, op.b, op.data)
        elif kind == SYNC:
            self.file(op).sync()
            self.committed = seq
        elif kind == OPEN:
            if op.flags & 1 and not isinstance(self.now.get(op.path), File):
                self.rename(seq, [(op.path, File())])
            elif op.flags & 2:
                self.now[op.path].resize(seq, 0)
            expect(op.path in self.now, f'{op.path}: opened but not there')
            self.inodes[op.a] = self.now[op.path]
        elif kind == DIRSYNC:
            left = []
            for name_seq, assignments in self.names:
                if all(parent_of(path) == op.path for path, _ in assignments):
                    for path, obj in assignments:
                        if obj is None:
                            self.durable.pop(path, None)
                        else:
                            self.durable[path] = obj
                else:
                    left.append((name_seq, assignments))
            self.names = left
            self.committed = seq
        elif kind == RENAME:
            target = op.data.decode()
            self.rename(seq, [(op.path, None), (target, self.now[op.path])])
        elif kind == LINK:
            self.rename(seq, [(op.data.decode(), self.now[op.path])])
        elif kind in (UNLINK, RMDIR):
            self.rename(seq, [(op.path, None)])
        elif kind == MKDIR:
            self.rename(seq, [(op.path, DIRECTORY)])
        elif kind == TRUNCATE:
            self.file(op).resize(seq, op.b)
        elif kind == ALLOC:
            length = int.from_bytes(op.data, 'little')
            target = self.file(op)
            if op.flags & 2:  # FALLOC_FL_PUNCH_HOLE: zeros where there was data
                end = min(op.b + length, len(target.data))
                if end > op.b:
                    target.write(seq, op.b, bytes(end - op.b))
            elif not op.flags & 1 and op.b + length > len(target.data):  # no FALLOC_FL_KEEP_SIZE
                target.resize(seq, op.b + length)
        elif kind == START:
            self.inodes = {}
        elif kind == EXIST:
            expect(op.path in self.now, f'{op.path}: a file that no operation made')
            self.inodes[op.a] = self.now[op.path]
        elif kind == OTHER:
            raise Failure(f'the recorder cannot follow: {op.path} {op.data[:200]!r}')

    def current(self):
        """The folder as the processes see it: all writes, synced or not."""
        seen = {id(obj): bytes(obj.data) for obj in self.now.values() if isinstance(obj, File)}
        return self.image_of(self.now, seen)

    def files(self):
        """Every file that some crash state can name, in a fixed order."""
        seen, out = set(), []
        for obj in [*self.durable.values(), *(o for _, a in self.names for _, o in a), *self.now.values()]:
            if isinstance(obj, File) and id(obj) not in seen:
                seen.add(id(obj))
                out.append(obj)
        return out

    def units(self):
        """The pending things that a crash can lose, one by one: names, then pages and sizes."""
        out = [('name', i) for i in range(len(self.names))]
        for f in self.files():
            if f.pending:
                out += [('piece', f, i) for i in range(len(f.pieces()))]
        return out

    def image_of(self, namespace, contents):
        out = {}
        for path in sorted(namespace):
            obj = namespace[path]
            if path and out.get(parent_of(path), 0) is not None:
                continue  # its directory is gone
            out[path] = None if obj is DIRECTORY else contents.get(id(obj), obj.durable)
        return out

    def with_current_manifest(self, image):
        """`image` with the manifest that a new CURRENT names, when only that name was lost:
        RocksDB 8.9 renames CURRENT before it syncs the folder. None for another state."""
        name = image.get('CURRENT', b'').decode(errors='replace').rstrip('\n')
        found = self.now.get(name)
        if not name.startswith('MANIFEST-') or name in image or not isinstance(found, File) \
                or self.durable.get('CURRENT') is self.now.get('CURRENT'):
            return None
        return {**image, name: found.durable}

    def state(self, spec):
        """The image that `spec` leaves: ('none',), ('all',), ('loss', unit) or (model, seed)."""
        if spec[0] == 'none':
            return self.image_of(self.durable, {})
        if spec[0] == 'all':
            return self.current()
        if spec[0] == 'loss':
            unit = self.units()[spec[1]]
            names = [True] * len(self.names)
            skip = {}
            if unit[0] == 'name':
                names[unit[1]] = False
            else:
                skip[id(unit[1])] = unit[2]
            contents = {}
            for f in self.files():
                if f.pending:
                    pieces = f.pieces()
                    contents[id(f)] = build(f, pieces, lambda i: skip.get(id(f)) != i)
            return self.with_names(names, contents)
        model, seed = spec
        rng = random.Random(seed)
        return self.weak(rng) if model == 'W' else self.ordered(rng)

    def with_names(self, keep, contents):
        namespace = dict(self.durable)
        for kept, (_, assignments) in zip(keep, self.names):
            if kept:
                for path, obj in assignments:
                    if obj is None:
                        namespace.pop(path, None)
                    else:
                        namespace[path] = obj
        return self.image_of(namespace, contents)

    def weak(self, rng):
        q = rng.choice((0.03, 0.2, 0.5, 0.8, 0.97))
        names = [rng.random() < q for _ in self.names]
        contents = {}
        for f in self.files():
            if not f.pending:
                continue
            pieces = f.pieces()
            if rng.random() < 0.25:  # writeback in order
                cut = rng.randrange(len(pieces) + 1)
                kept = set(range(cut))
            else:
                kept = {i for i in range(len(pieces)) if rng.random() < q}
            tear = None
            writes = [i for i in kept if pieces[i][1] is not None]
            if writes and rng.random() < 0.35:
                last = max(writes)
                _, offset, payload = pieces[last]
                edge = (offset + rng.randrange(len(payload) + 1)) // SECTOR * SECTOR
                tear = last, max(edge - offset, 0)
            garbage = rng.random() < 0.4

            def fill(n, garbage=garbage):
                return rng.randbytes(n) if garbage else bytes(n)

            extend = None
            if rng.random() < 0.35:
                ends = [o + len(p) for _, o, p in pieces if o is not None]
                extend = rng.choice([len(f.data), *ends]) if ends else len(f.data)
            contents[id(f)] = build(f, pieces, kept.__contains__, tear, extend, fill)
        return self.with_names(names, contents)

    def ordered(self, rng):
        files = [f for f in self.files() if f.pending]
        parts = {id(f): f.pieces() for f in files}
        metadata = sorted([seq for seq, _ in self.names]
                          + [seq for f in files for seq, offset, _ in parts[id(f)] if offset is None])
        free = [seq for seq in metadata if seq > self.committed]
        upto = free[cut - 1] if (cut := rng.randrange(len(free) + 1)) else self.committed
        names = [seq <= upto for seq, _ in self.names]
        contents = {}
        for f in files:
            pieces = parts[id(f)]
            size = len(f.durable)
            forced, appends, overwrites = set(), [], []
            for i, (seq, offset, payload) in enumerate(pieces):
                if offset is None:
                    if seq > upto:
                        break  # the later writes went to new blocks
                    forced.add(i)
                    size = payload
                elif offset >= size or offset + len(payload) > size:
                    appends.append(i)
                else:
                    overwrites.append(i)
            count = rng.randrange(len(appends) + 1)
            kept = forced | set(appends[:count]) | {i for i in overwrites if rng.random() < 0.5}
            tear = None
            if count and rng.random() < 0.3:
                last = appends[count - 1]
                _, offset, payload = pieces[last]
                edge = (offset + rng.randrange(len(payload))) // SECTOR * SECTOR
                tear = last, max(edge - offset, 0)
            contents[id(f)] = build(f, pieces, kept.__contains__, tear)
        return self.with_names(names, contents)


def build(f, pieces, kept, tear=None, extend=None, fill=bytes):
    """The content of `f` on disk: the synced one and the kept pieces."""
    out = bytearray(f.durable)
    for i, (_, offset, payload) in enumerate(pieces):
        if not kept(i):
            continue
        if offset is None:
            if payload < len(out):
                del out[payload:]
            else:
                out.extend(fill(payload - len(out)))
            continue
        n = tear[1] if tear and tear[0] == i else len(payload)
        if not n:
            continue
        if offset > len(out):
            out.extend(fill(offset - len(out)))
        out[offset:offset + n] = payload[:n]
    if extend is not None and extend > len(out):
        out.extend(fill(extend - len(out)))
    return bytes(out)


# --- What the database holds after each write batch. ---

def parse_batch(rep):
    count, at, out = int.from_bytes(rep[8:12], 'little'), 12, []

    def take():
        nonlocal at
        length = shift = 0
        while True:
            byte = rep[at]
            at += 1
            length |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                break
        piece = rep[at:at + length]
        at += length
        return piece

    for _ in range(count):
        tag = rep[at]
        at += 1
        expect(tag in (0, 1, 15), f'a write batch with record type {tag}')
        key = take()
        if tag == 15:  # a range deletion: from key to before the end
            out.append((key, Range(take())))
        else:
            out.append((key, take() if tag == 1 else None))
    return out


Range = collections.namedtuple('Range', 'end')
# A database after a commit: its records as pl_dump gives them, and the bytes that they name.
Expected = collections.namedtuple('Expected', 'blob head mark clean ranges files')


def apply_batch(content, changes):
    for key, value in changes:
        if value is None:
            content.pop(key, None)
        elif isinstance(value, Range):
            for found in [k for k in content if key <= k < value.end]:
                del content[found]
        else:
            content[key] = value


def head_of(content):
    """(height, immutable, tip hash) of a database content; None without a head."""
    head = content.get(b'mhead')
    if head is None:
        return None
    height, immutable = struct.unpack('>QQ', head)
    tip = content[b'c' + struct.pack('>Q', height)][16:48] if height else b''
    return height, immutable, tip


def says_clean(content):
    """Whether the next open reports a clean stop (store.was_clean)."""
    mark, head = content.get(b'mclean'), head_of(content)
    return mark is not None and head is not None and mark == struct.pack('>QQ', *head[:2]) + head[2]


def header_hash(block):
    """blake2b-256 of the header of a block [era, [header, ...]]."""
    start, end = peers.elements(block, peers.elements(block)[1][0])[0]
    return peers.blake2b(block[start:end])


# --- What the outside saw. ---

class Streams:
    """The mux of each socket that the node wrote to; yields what its server side announced:
    the hash of a tip or of a served block."""

    def __init__(self):
        self.raw, self.streams = {}, {}

    def feed(self, sock, data):
        raw = self.raw.setdefault(sock, bytearray())
        raw += data
        while len(raw) >= 8:
            length = int.from_bytes(raw[6:8])
            if len(raw) < 8 + length:
                break
            number = int.from_bytes(raw[4:6])
            payload = bytes(raw[8:8 + length])
            del raw[:8 + length]
            if not number & 0x8000:
                continue  # our requests to a peer
            protocol = number & 0x7FFF
            if protocol not in (peers.REMOTE_CHAIN_SYNC, peers.LOCAL_CHAIN_SYNC, peers.BLOCK_FETCH):
                continue
            stream = self.streams.setdefault((sock, protocol), bytearray())
            stream += payload
            while stream:
                try:
                    message, end = peers.decode(stream)
                except peers.Truncated:
                    break
                del stream[:end]
                if protocol == peers.BLOCK_FETCH:
                    if message[0] == 4:
                        yield header_hash(message[1][2])
                elif message[0] in (2, 3, 5) and message[-1][0]:
                    yield bytes(message[-1][0][1])


ACK_LOG = re.compile(rb'committed block \d+ at slot \d+, ([0-9a-f]{64})')
ACK_HEIGHT = re.compile(rb'relay listening at validated height (\d+)|; (\d+) of them stored'
                        rb'|"state":"replayed".*?"height":(\d+)')


class Lane:
    """A trace and what it promises: the commits, and what was acknowledged when."""

    def __init__(self, name, ops, image, content, node, chain=None):
        self.name, self.ops, self.image, self.node = name, ops, image, node
        self.start = content  # the database content before the first operation
        self.first = 0  # the first crash point: before it, the operations of another lane
        self.batches = []  # (index of BATCH, index of BATCHED or None, ok, changes)
        self.blocks, self.undo, self.files = {}, {}, {}  # expected bytes
        # (index, mark, writes) where a clean stop was marked: the first writes of later
        # processes into the store's own files, up to the next mark.
        self.marks = []
        self.chain = chain  # the stock blocks, of a lane on a real network
        self.commit_of = {}  # block hash: the commit that added it
        self.why = {}  # required commit: the operation that first required it
        self.offers = [0, 0]  # blocks offered to peers and clients: durable then, not yet
        self.heights = []  # chain height after each commit
        self.required = []  # per op index: the oldest commit that a crash may leave
        self.newest = []  # per op index: the newest commit that it can leave
        self.cursor = 0, dict(content or {})
        self.cache = {}
        self.analyse()

    def analyse(self):
        disk = Disk(self.image)
        content = dict(self.start or {})
        self.heights = [head_of(content)[0] if head_of(content) else 0]
        self.note_places(disk, content.items())
        streams, open_batch, required, marker = Streams(), {}, 0, None
        for index, op in enumerate(self.ops):
            self.required.append(required)
            self.newest.append(len(self.batches))
            if op.type == BATCH:
                changes = parse_batch(op.data)
                open_batch[op.pid] = len(self.batches)
                self.batches.append([index, None, False, changes])
                self.note_places(disk, changes)
                apply_batch(content, changes)
                head = head_of(content)
                self.heights.append(head[0] if head else 0)
                for key, value in changes:
                    if key[:1] == b'h' and value is not None:
                        self.commit_of.setdefault(key[1:], len(self.batches))
            elif op.type == BATCHED:
                number = open_batch.pop(op.pid)
                self.batches[number][1:3] = index, bool(op.flags)
                if op.flags:
                    # The batch that creates a database acknowledges nothing: open has not returned.
                    # Chunks of a checkpoint may be written without a sync: the batch of its
                    # header syncs them. Each other batch is durable once it returns.
                    start, _, _, changes = self.batches[number]
                    durable = any(key[:1] != b'k' for key, _ in changes) or any(
                        o.type == SYNC and o.path.endswith('.log') for o in self.ops[start:index])
                    if durable and not any(key == b'mschema' for key, _ in changes):
                        required = max(required, number + 1)
                        self.why.setdefault(required, f'the batch of operation {self.batches[number][0]} returned at {index}')
                    for key, value in self.batches[number][3]:
                        if key == b'mclean' and value is not None:
                            self.marks.append((index, value, []))
                            marker = op.pid
            elif op.type == WRITE and self.marks and op.pid != marker and op.caller == 1:
                writes = self.marks[-1][2]
                if len(writes) < 16:
                    writes.append((index, op.path, op.b, op.data))
            elif op.type == SOCKET:
                # A block that a peer or a local client is offered can still be lost: the node
                # may offer it before its commit is durable.
                for block in streams.feed(op.a, op.data):
                    number = self.commit_of.get(block)
                    self.offers[number is None or self.batches[number - 1][1] is None] += 1
            elif op.type == STDIO:
                # "committed block", "N of them stored" and the height at the start promise it.
                for block in ACK_LOG.findall(op.data):
                    number = self.commit_of.get(bytes.fromhex(block.decode()))
                    expect(number is not None, f'{self.name}: reported {block.decode()}, which no commit holds')
                    required = max(required, number)
                    self.why.setdefault(required, f'operation {index} reports block {block.decode()} committed')
                for found in ACK_HEIGHT.findall(op.data):
                    height = int(next(filter(None, found)))
                    number = next((i for i, h in enumerate(self.heights) if h >= height), None)
                    expect(number is not None, f'{self.name}: acknowledged height {height}, never committed')
                    required = max(required, number)
                    self.why.setdefault(required, f'operation {index} reports height {height}: {op.data[:120]!r}')
            disk.apply(index, op)
        self.required.append(required)
        self.newest.append(len(self.batches))
        self.final = disk.current()
        self.final_content = content

    def note_places(self, disk, changes):
        """The bytes that records of a batch name, as the files hold them now."""
        for key, value in changes:
            if value is None or isinstance(value, Range):
                continue
            if key[:1] == b'c' and len(key) == 9:
                segment, offset, length = struct.unpack_from('>III', value, 48)
                if length:
                    data = bytes(disk.now[f'blocks-{segment:06}.seg'].data[offset:offset + length])
                    height = int.from_bytes(key[1:])
                    expect(header_hash(data) == value[16:48], f'{self.name}: block {height} has another hash')
                    if self.chain is not None:
                        expect(data == self.chain.blocks[height - 1][1], f'{self.name}: block {height} differs')
                    self.blocks[value[16:48]] = data
            elif key[:1] == b'u' and len(key) == 9:
                segment, offset, stored = struct.unpack_from('>III', value)
                name = f'undo-{segment:06}.seg'
                self.undo[value] = name, offset, bytes(disk.now[name].data[offset:offset + stored])
            elif key[:1] == b'k' and len(key) == 2:
                name = f'checkpoint-{key[1]}.dat'
                if name in disk.now:
                    self.files[key, value] = name, bytes(disk.now[name].data)

    def content(self, number):
        """The database content after `number` commits."""
        at, content = self.cursor
        if at > number:
            at, content = 0, dict(self.start or {})
        for changes in self.batches[at:number]:
            apply_batch(content, changes[3])
        self.cursor = number, content
        return content

    def expected(self, number):
        """What the folder must hold after `number` commits."""
        found = self.cache.get(number)
        if found is None:
            found = self.cache[number] = self.describe(self.content(number))
        return found

    def describe(self, content):
        blob = bytearray()
        ranges = collections.defaultdict(list)  # file: (start, bytes)
        files = {}
        for key in sorted(content):
            value = content[key]
            blob += struct.pack('<II', len(key), len(value))
            blob += key
            blob += value
            if key[:1] == b'c' and len(key) == 9:
                segment, offset, length = struct.unpack_from('>III', value, 48)
                if length:
                    ranges[f'blocks-{segment:06}.seg'].append((offset, self.blocks[value[16:48]]))
            elif key[:1] == b'u' and len(key) == 9:
                name, offset, data = self.undo[value]
                ranges[name].append((offset, data))
            elif key[:1] == b'k' and len(key) == 2 and (key, value) in self.files:
                name, data = self.files[key, value]
                files[name] = data
        merged = {}
        for name, parts in ranges.items():
            out = []  # adjacent records become one range to compare
            for offset, data in sorted(parts):
                if out and out[-1][0] + len(out[-1][1]) == offset:
                    out[-1][1] += data
                else:
                    out.append([offset, bytearray(data)])
            merged[name] = [(offset, bytes(data)) for offset, data in out]
        return Expected(bytes(blob), head_of(content), content.get(b'mclean'), says_clean(content), merged, files)

    def outlived_mark(self, index, mark, image):
        """A write of a later process that survived while the database still has `mark`."""
        for at, value, writes in reversed(self.marks):
            if at < index and value == mark:
                for write_at, path, offset, data in writes:
                    if write_at < index and (image.get(path) or b'')[offset:offset + len(data)] == data:
                        return f'a write of a later process to {path} survived'
                return None
        return None


# --- The checker. ---

class Lib:
    def __init__(self, shim):
        self.lib = ctypes.CDLL(str(shim))
        expect(self.lib.pl_load(b'librocksdb.so.8.9') == 0, 'librocksdb.so.8.9 does not load')
        self.lib.pl_dump.restype = ctypes.c_size_t

    def dump(self, folder):
        """(the records, None), or (None, message) when RocksDB refuses the folder."""
        out = ctypes.c_void_p()
        size = self.lib.pl_dump(os.fsencode(folder), ctypes.byref(out))
        data = ctypes.string_at(out, size)
        self.lib.pl_free(out)
        if data[0]:
            return None, data[1:].decode(errors='replace')
        return data[1:], None


def records(blob):
    content, at = {}, 0
    while at < len(blob):
        klen, vlen = struct.unpack_from('<II', blob, at)
        at += 8
        content[blob[at:at + klen]] = blob[at + klen:at + klen + vlen]
        at += klen + vlen
    return content


class Node:
    """The binary that wrote a database and how to open one of its profile."""

    def __init__(self, binary, profile_args, archive, private=False):
        self.binary, self.profile_args, self.archive = str(binary), list(profile_args), str(archive)
        self.private = private

    def open(self, folder):
        args = [self.binary, 'replay', self.archive, *self.profile_args, '--database-path', str(folder),
                '--max-blocks', '1']
        done = subprocess.run(args, capture_output=True, timeout=300)
        return done.returncode, done.stderr.decode(errors='replace').strip()[-400:]


def opened(code, message, height, private):
    """Whether this exit of `marrow replay --max-blocks 1` means that the database opened."""
    if private:  # its archive holds no block, which replay reports after the open
        return code == 1 and 'chunk 0:' in message
    if height > 1:
        return code == 1 and 'continues past the requested history' in message
    return code == 0


class Checker:
    """What every worker needs; set before the workers fork."""
    lib = None
    lanes = {}
    work = None


def check(lane, index, image, folder):
    """(None, commit) for a crash state that recovers well, else (why, None)."""
    materialize(image, folder)
    blob, refusal = Checker.lib.dump(folder)
    low, high = lane.required[index], lane.newest[index]
    node, private = lane.node, lane.node.private
    number = None
    if blob is not None:
        number = next((n for n in range(low, high + 1) if lane.expected(n).blob == blob), None)
    if number is None:
        head = head_of(records(blob)) if blob is not None else None
        if head is None:
            # No database, or one whose identity never reached the disk.
            if low > 0 or (lane.start or {}).get(b'mhead') is not None:
                return f'no database, though commit {low} was acknowledged: {refusal or "empty"}', None
            code, message = node.open(folder)
            if not opened(code, message, 0, private):
                return f'a new database is refused: exit {code}: {message}', None
            return None, 0
        older = next((n for n in range(low - 1, -1, -1)
                      if lane.heights[n] == head[0] and lane.expected(n).blob == blob), None)
        if older is not None:
            return f'commit {older} recovered, but {low} was acknowledged: {lane.why.get(low)}', None
        return f'a partial state at height {head[0]}: no commit from {low} to {high} holds it', None
    want = lane.expected(number)
    height = want.head[0] if want.head else 0
    for name, ranges in want.ranges.items():
        data = image.get(name) or b''
        for offset, expected in ranges:
            if data[offset:offset + len(expected)] != expected:
                return f'records at {offset} to {offset + len(expected)} of {name} are missing or wrong', None
    for name, expected in want.files.items():
        if image.get(name) != expected:
            return f'checkpoint {name} differs from the published one', None
    if want.clean and (why := lane.outlived_mark(index, want.mark, image)):
        return f'the last stop is reported clean, although {why}', None
    code, message = node.open(folder)
    if not opened(code, message, height, private):
        return f'the node refuses the database at height {height}: exit {code}: {message}', None
    return None, number


def walk(lane, positions):
    """(index, Disk at that index) for each of the sorted crash points `positions`."""
    disk, at = Disk(lane.image), 0
    for index in positions:
        while at < index:
            disk.apply(at, lane.ops[at])
            at += 1
        yield index, disk


def run_plan(task):
    """Check a share of a lane's plan: [(crash point, spec)] in crash point order."""
    name, plan, keep, stop_at = task
    lane = Checker.lanes[name]
    folder = os.path.join(Checker.work, f'w{os.getpid()}')
    seen, passed, failures, reps, hashes, windows, checks = set(), {}, [], {}, {}, 0, 0
    for (index, spec), (_, disk) in zip(plan, walk(lane, [index for index, _ in plan])):
        image = disk.state(spec)
        key = digest(image, hashes)
        seen.add(key)
        # A state that passed still passes while its commit is not older than what is required,
        # unless it reports a clean stop: later writes can contradict that.
        number = passed.get(key)
        if number is not None and number >= lane.required[index] and not (
                lane.marks and index > lane.marks[0][0] and lane.expected(number).clean):
            continue
        checks += 1
        why, number = check(lane, index, image, folder)
        if why and (ordered := disk.with_current_manifest(image)) and check(lane, index, ordered, folder)[0] is None:
            windows += 1  # fails only where a rename can reach the disk before an earlier new name
            continue
        if why:
            failures.append((name, index, spec, why))
            if len(failures) >= stop_at:
                break
        passed[key] = number
        if not why and keep and (number not in reps or random.Random(key).random() < 0.004):
            target = os.path.join(Checker.work, 'reps', f'{name}-{number}-{key.hex()}')
            materialize(image, target)
            reps.setdefault(number, []).append((target, number, index))
    shutil.rmtree(folder, ignore_errors=True)
    return name, seen, failures, [r for group in reps.values() for r in group], checks, windows


def plan_lane(lane, count, seed):
    """Crash points and specs for about `count` distinct states of `lane`: around each sync,
    batch and rename every single loss, all and none; then random states."""
    ops = lane.ops
    total = len(ops)
    critical = {total}
    for i, op in enumerate(ops):
        if i >= lane.first and op.type in (SYNC, DIRSYNC, RENAME, UNLINK, BATCHED):
            critical |= {i, i + 1}
    disk = Disk(lane.image)
    units, weights = [], []
    for i in range(total + 1):
        n = len(disk.units()) if i in critical else None
        if n is None:
            n = len(disk.names) + sum(len(f.pending) for f in disk.files())
        units.append(n)
        if i < total:
            disk.apply(i, ops[i])
    rng = random.Random(f'{seed}:{lane.name}')
    plan = []
    singles = [(i, ('loss', u)) for i in sorted(critical) for u in range(units[i])]
    if len(singles) > count // 2:
        singles = rng.sample(singles, count // 2)
    plan += singles
    for i in sorted(critical):
        plan += [(i, ('none',)), (i, ('all',))]
    weights = [(1 + n) ** 0.5 if n else 0.05 for n in units]
    weights[:lane.first] = [0] * lane.first
    remaining = max(count * 6 // 5 - len(plan), count // 4)
    for i in rng.choices(range(total + 1), weights, k=remaining):
        plan.append((i, (rng.choice('WWJ'), rng.getrandbits(48))))
    plan.sort(key=lambda entry: entry[0])
    return plan, len(singles)


def explore(pool, jobs, names, budgets, seed, stop_at=20, plans=None, keep=True):
    tasks, singles = [], {}
    for name in names:
        if plans is None:
            plan, singles[name] = plan_lane(Checker.lanes[name], budgets[name], seed)
        else:
            plan = plans[name]
        # Neighbouring crash points go to one worker: they share most states.
        share = jobs * 3 if len(plan) > 200 else 1
        for w in range(share):
            tasks.append((name, plan[w * len(plan) // share:(w + 1) * len(plan) // share], keep, stop_at))
    random.Random(seed).shuffle(tasks)
    seen, failures, reps, checked = collections.defaultdict(set), [], collections.defaultdict(list), collections.Counter()
    windows = collections.Counter()
    for name, digests, failed, saved, n, window in pool.imap_unordered(run_plan, tasks):
        seen[name] |= digests
        failures += failed
        reps[name] += saved
        checked[name] += n
        windows[name.split('-')[0]] += window
    return types.SimpleNamespace(seen=seen, failures=failures, reps=reps, checked=checked, singles=singles,
                                 windows=windows)


# --- The second check of a recovered state: replay against the index, sync on, same ledger. ---

def expected_ledger(node, height, cache):
    key = (node.binary, node.archive, tuple(node.profile_args), height)
    if key not in cache:
        done = subprocess.run([node.binary, 'replay', node.archive, *node.profile_args, '--max-blocks', str(height),
                               '--utxo'], capture_output=True, timeout=600)
        expect(done.returncode == 0, f'clean replay to {height}: {done.stderr.decode()[-500:]}')
        cache[key] = done.stdout
    return cache[key]


def deep_replay(task):
    """(folder, height of its commit, more blocks): the stored chain replays against the index
    and the node syncs on to the same ledger as a clean replay."""
    folder, height, more, node, want = task
    args = [node.binary, 'replay', node.archive, *node.profile_args, '--database-path', str(folder),
            '--max-blocks', str(height + more), '--utxo']
    if height:
        args.append('--resume')
    done = subprocess.run(args, capture_output=True, timeout=600)
    message = done.stderr.decode(errors='replace')
    if done.returncode:
        return folder, f'replay and sync on from height {height}: exit {done.returncode}: {message[-400:]}'
    if height and f'resumed import at height {height};' not in message:
        return folder, f'the replay did not start from height {height}: {message[-400:]}'
    if done.stdout != want:
        return folder, f'the ledger at height {height + more} differs from a clean replay'
    code, message = node.open(folder)
    if not opened(code, message, height + more, node.private):
        return folder, f'the database does not open again after the sync: exit {code}: {message}'
    return folder, None


# --- Recording. ---

def compile_shim(work):
    shim = work / 'power_loss.so'
    if not shim.exists():  # the private network's relay has it loaded
        subprocess.run([os.getenv('CC', 'cc'), '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                        '-U_FORTIFY_SOURCE', ROOT / 'tests/power_loss.c', '-o', shim, '-ldl', '-lpthread'],
                       check=True)
    return shim


class Recorder:
    """The processes on one database folder, recorded into one trace."""

    def __init__(self, shim, work, name, database=None, env=None):
        self.shim, self.name = shim, name
        self.work = work / name
        self.work.mkdir(parents=True)
        self.db = Path(database) if database else self.work / 'db'
        self.trace = self.work / 'trace'
        self.image = snapshot(self.db)
        self.env = dict(env or os.environ, LD_PRELOAD=str(shim), PL_DIR=str(self.db), PL_TRACE=str(self.trace))
        self.dumps = []  # (trace bytes, folder after a process)
        self.runs = 0

    def environment(self, **extra):
        return dict(self.env, **extra)

    def run(self, command, ok=(0,), **extra):
        self.runs += 1
        with (self.work / f'run-{self.runs}.log').open('wb') as out:
            done = subprocess.run(command, stdout=out, stderr=out, env=self.environment(**extra), timeout=600)
        text = (self.work / f'run-{self.runs}.log').read_text(errors='replace')
        expect(done.returncode in ok, f'{self.name}: exit {done.returncode}: {text[-2000:]}')
        self.after()
        return text

    def popen(self, command, **extra):
        self.runs += 1
        path = self.work / f'run-{self.runs}.log'
        with path.open('wb') as out:
            process = subprocess.Popen(command, stdout=out, stderr=out, env=self.environment(**extra))
        return types.SimpleNamespace(process=process, log=path)

    def after(self):
        self.dumps.append((self.trace.stat().st_size, snapshot(self.db)))

    def lane(self, node, chain=None, content=None):
        ops = read_trace(self.trace)
        check_complete(self.name, ops, self.image, self.dumps)
        return Lane(self.name, ops, self.image, content, node, chain)


def check_complete(name, ops, image, dumps):
    """The recorded operations give exactly the folder that each process left."""
    disk, at = Disk(image), 0
    for size, folder in dumps:
        while at < len(ops) and ops[at].end <= size:
            disk.apply(at, ops[at])
            at += 1
        seen = {path: content for path, content in disk.current().items() if not path.endswith('.lock')}
        real = {path: content for path, content in folder.items() if not path.endswith('.lock')}
        if seen != real:
            differs = sorted(p for p in seen.keys() | real.keys() if seen.get(p, 0) != real.get(p, 0))
            raise Failure(f'{name}: the recorder missed operations on {differs[:6]}')


def relay_command(binary, config, topology, db, sock, port):
    return [str(binary), 'run', '--config', str(config), '--topology', str(topology), '--database-path', str(db),
            '--socket-path', str(sock), '--host-addr', '127.0.0.1', '--port', str(port)]


class Gate:
    """The upstream proxy holds the headers above block number `limit`."""

    def __init__(self, limit):
        self.limit = limit

    def __call__(self, protocol, message):
        if protocol == peers.REMOTE_CHAIN_SYNC and message[:2] == b'\x83\x02':
            content = peers.decode(message)[0][1]
            if peers.header_info(content[1][2])['block'] > self.limit:
                return peers.HOLD
        return message


def stop(run, sig, timeout=60):
    run.process.send_signal(sig)
    status = run.process.wait(timeout)
    expect(status == (-signal.SIGKILL if sig == signal.SIGKILL else 0),
           f'{run.log.name}: status {status}: {run.log.read_text(errors="replace")[-2000:]}')


def line(run, pattern, timeout=120):
    deadline = time.monotonic() + timeout
    while True:
        ended = run.process.poll() is not None
        found = re.search(pattern, run.log.read_text(errors='replace'))
        if found:
            return found
        expect(not ended and time.monotonic() < deadline,
               f'no {pattern!r} from {run.log.name}: {run.log.read_text(errors="replace")[-2000:]}')
        time.sleep(0.01)


def record_import(lab, shim, binary, name='import'):
    recorder = Recorder(shim, lab.work, name)
    replay = [str(binary), 'replay', str(lab.immutable), '--network', 'prime-testnet', '--database-path',
              str(recorder.db), '--progress']
    recorder.run([*replay, '--max-blocks', '1100'])
    recorder.run([*replay, '--resume', '--max-blocks', '1700'])
    return recorder


def record_relay(lab, shim, binary, name, plan, mark_mutant=False, database=None):
    """A relay behind the gating proxy; `plan` is a list of steps: ('start',), ('reach', height),
    ('tip', blocks) one at a time, ('term',) or ('kill',)."""
    recorder = Recorder(shim, lab.work, name, database)
    follower = relay_restart.Follower(types.SimpleNamespace(chain=lab.chain, magic=lab.magic),
                                      recorder.work / 'socket')
    run, height = None, 0
    command = relay_command(binary, lab.config, lab.topology, recorder.db, recorder.work / 'socket', RELAY_PORT)
    lab.gate.limit = next(value for step, value in (s for s in plan if len(s) == 2) if step == 'reach') - 1
    try:
        for step, *arguments in plan:
            if step == 'start':
                run = recorder.popen(command, **({'PL_DEFER_MARK': '1'} if mark_mutant else {}))
                line(run, r'relay listening at validated height')
            elif step in ('reach', 'tip'):
                targets = [arguments[0]] if step == 'reach' else range(height + 1, height + arguments[0] + 1)
                for height in targets:
                    lab.gate.limit = height - 1  # block numbers start at 0
                    lab.proxy.release()
                    follower.reach(height, run, 300)
                    time.sleep(0.03 if step == 'tip' else 0.3)
            else:
                time.sleep(0.5)  # let checkpoint turns finish
                stop(run, signal.SIGTERM if step == 'term' else signal.SIGKILL)
                recorder.after()
                run = None
        follower.check()
    finally:
        follower.stopping.set()
        if run and run.process.poll() is None:
            run.process.kill()
            run.process.wait()
        follower.join(10)
    return recorder


DISK_SIZES = ('2m', '64m')


def disk_helper(marrow, immutable, work, shim):
    """In a child process: import on a tmpfs that fills up, then with space again."""
    mount = Path(work) / 'mnt'
    mount.mkdir()
    libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = os.getuid(), os.getgid()
    expect(libc.unshare(0x10000000 | 0x00020000) == 0, 'no unprivileged user namespace')
    for name, text in (('setgroups', 'deny'), ('uid_map', f'0 {uid} 1'), ('gid_map', f'0 {gid} 1')):
        Path(f'/proc/self/{name}').write_text(text)
    expect(libc.mount(None, b'/', None, 0x4000 | 0x40000, None) == 0, 'cannot make mounts private')
    expect(libc.mount(b'tmpfs', os.fsencode(mount), b'tmpfs', 0, f'size={DISK_SIZES[0]}'.encode()) == 0,
           f'mount: {os.strerror(ctypes.get_errno())}')
    recorder = Recorder(Path(shim), Path(work), 'disk', mount / 'db')
    replay = [marrow, 'replay', immutable, '--network', 'prime-testnet', '--database-path', str(recorder.db),
              '--progress', '--max-blocks', '2400']
    text = recorder.run(replay, ok=(1,))
    expect('No space left' in text, f'the disk did not fill: {text[-1500:]}')
    expect(libc.mount(b'tmpfs', os.fsencode(mount), b'tmpfs', 0x20, f'size={DISK_SIZES[1]}'.encode()) == 0,
           f'remount: {os.strerror(ctypes.get_errno())}')  # MS_REMOUNT
    recorder.run([*replay, '--resume'])
    (Path(work) / 'disk' / 'recorded.json').write_text(json.dumps(
        {'db': str(recorder.db), 'dumps': [size for size, _ in recorder.dumps]}))
    for i, (_, folder) in enumerate(recorder.dumps):
        materialize(folder, str(Path(work) / 'disk' / f'dump-{i}'))


def record_disk(lab, shim, binary, node):
    done = subprocess.run([sys.executable, __file__, '--disk-helper', str(binary), str(lab.immutable),
                           str(lab.work), str(shim)], capture_output=True, text=True, timeout=900)
    expect(done.returncode == 0, f'full disk: {done.stdout}{done.stderr}'[-3000:])
    folder = lab.work / 'disk'
    info = json.loads((folder / 'recorded.json').read_text())
    ops = read_trace(folder / 'trace')
    dumps = [(size, snapshot(folder / f'dump-{i}')) for i, size in enumerate(info['dumps'])]
    check_complete('disk', ops, {}, dumps)
    return Lane('disk', ops, {}, None, node, lab.chain)


FORK_K = 5


def fork_wrapper(marrow, shim, folder):
    """A `marrow` that records its `run` process; cluster.py copies it and starts it."""
    script = folder / 'marrow'
    script.write_text(f'''#!/bin/sh
d=$(dirname "$0")
[ -x "$d/marrow-real" ] || cp "{marrow}" "$d/marrow-real"
if [ "$1" = run ]; then
  prev=; for a in "$@"; do [ "$prev" = --database-path ] && db=$a; prev=$a; done
  export LD_PRELOAD="{shim}" PL_DIR="$db" PL_TRACE="{folder}/trace"
fi
exec "$d/marrow-real" "$@"
''')
    script.chmod(0o755)
    return script


def record_fork(marrow, shim, work):
    """The relay in the private network of tools/cluster.py switches to another fork."""
    folder = work / 'fork'
    folder.mkdir(parents=True)
    wrapper = fork_wrapper(marrow, shim, folder)
    with (folder / 'cluster.log').open('wb') as out:
        return subprocess.Popen([sys.executable, __file__, '--fork-helper', str(wrapper), str(folder / 'kept')],
                                stdout=out, stderr=out), folder


def fork_helper(wrapper, kept, mount=None):
    """`tools/cluster.py --relay marrow --scenario rollback`, with a switch that is always
    within k blocks: producer 1 stops once the relay's own branch has two blocks."""
    import cluster
    if mount is None:
        cluster.pinned_inputs()
        mount = tempfile.mkdtemp(prefix='marrow-fork.')
        try:
            return subprocess.run([*cluster.UNSHARE, sys.executable, __file__, '--fork-inside', wrapper, kept, mount],
                                  env={**os.environ, cluster.MOUNT_MARK: mount}).returncode
        finally:
            os.rmdir(mount)

    class Shallow(cluster.Cluster):
        def heal_when_forked(self, now):
            if self.fork is None or 'healed_at_s' in self.fork:
                return
            mine = self.observers['relay'].snapshot()
            other = self.observers[self.producers[1]].snapshot()
            common = cluster.common_prefix(mine, other)
            if self.producers[0] in self.nodes:
                if len(mine) - common >= 2:
                    self.nodes.pop(self.producers[0]).stop()
                return
            if len(other) <= len(mine):
                return
            for name in self.producers[1:]:
                for link in self.links[name]:
                    link.deliver()
            self.fork.update(healed_at_s=round(now, 1), depth=len(mine) - common,
                             majority_depth=len(other) - common, majority=[b['hash'] for b in other[common:]])

    cluster.Cluster = Shallow
    args = cluster.parse_args(['--relay', 'marrow', '--marrow', wrapper, '--scenario', 'rollback', '--k', str(FORK_K),
                               '--seconds', '75', '--keep', kept])
    return cluster.inside(args, Path(mount))


def fork_lane(status, folder, node):
    report = json.loads((folder / 'kept/report.json').read_text()) if (folder / 'kept/report.json').exists() else {}
    checks = report.get('checks', {})
    expect(status == 0 and checks.get('the relay switches within k blocks'),
           f'the private network run failed ({status}): {checks} {(folder / "cluster.log").read_text()[-3000:]}')
    ops = read_trace(folder / 'trace')
    expect(ops, 'the fork run recorded nothing')
    return Lane('fork', ops, {}, None, node)


# --- A second crash: during recovery, and after a SIGKILL and a restart. ---

def pick_recovery(lanes, count, seed):
    """Diverse crash states of the recorded lanes to recover under the recorder."""
    rng = random.Random(f'{seed}:recovery')
    out = []
    for lane in lanes:
        interesting = [i for i, op in enumerate(lane.ops) if op.type in (SYNC, DIRSYNC, RENAME, UNLINK, BATCH)]
        for index in sorted(rng.sample(interesting, min(count, len(interesting)))):
            out.append((lane, index, (rng.choice('WJ'), rng.getrandbits(48))))
    return out


def pick_kills(lanes, count, seed):
    """Points to SIGKILL a process: after a write of the log, of a segment or of a table that
    no sync covers yet. Then the next process works on what the page cache holds."""
    rng = random.Random(f'{seed}:kills')
    out = []
    for lane in lanes:
        unsynced = {}
        for i, op in enumerate(lane.ops):
            if op.type == WRITE and op.path.endswith(('.log', '.seg', '.sst', '.dat')):
                unsynced[op.path] = i + 1
            elif op.type == SYNC:
                index = unsynced.pop(op.path, None)
                if index:
                    out.append((lane, index, op.path.rsplit('.', 1)[-1]))
    logs = [k for k in out if k[2] == 'log']
    others = [k for k in out if k[2] != 'log']
    chosen = rng.sample(logs, min(count, len(logs))) + rng.sample(others, min(count // 2, len(others)))
    return [(lane, index) for lane, index, _ in chosen]


def recorder_at(shim, work, name, image):
    """A recorder for one process on the folder `image`."""
    folder = work / name
    folder.mkdir()
    materialize(image, str(folder / 'db'))
    out = Recorder.__new__(Recorder)
    out.shim, out.name, out.work, out.db = shim, name, folder, folder / 'db'
    out.trace, out.image, out.dumps, out.runs = folder / 'trace', image, [], 0
    out.env = dict(os.environ, LD_PRELOAD=str(shim), PL_DIR=str(out.db), PL_TRACE=str(out.trace))
    return out


def joined(name, lane, ops, image, content, first=0):
    out = Lane(name, ops, image, content, lane.node, lane.chain)
    out.first = first
    out.blocks = {**lane.blocks, **out.blocks}
    out.undo = {**lane.undo, **out.undo}
    out.files = {**lane.files, **out.files}
    out.cache = {}
    return out


def record_recovery(shim, work, picks):
    """Open each picked state under the recorder; lanes that start at that state."""
    lanes = []
    for number, (lane, index, spec) in enumerate(picks):
        for _, disk in walk(lane, [index]):
            image = disk.state(spec)
        recorder = recorder_at(shim, work, f'recovery-{number}', image)
        blob, _ = Checker.lib.dump(recorder.db)
        content = records(blob) if blob is not None else None
        head = head_of(content) if content is not None else None
        low, high = lane.required[index], lane.newest[index]
        number_at = next((n for n in range(low, high + 1) if lane.expected(n).blob == blob), None)
        if head is not None and number_at is None:
            continue  # a state that does not recover: the checks of its lane report it
        # Below the stored height, a replay stops right after the open, and closes the store.
        args = [lane.node.binary, 'replay', lane.node.archive, *lane.node.profile_args, '--database-path',
                str(recorder.db), '--max-blocks', '1'] + (['--resume'] if head and head[0] else [])
        recorder.run(args, ok=(0, 1))
        ops = read_trace(recorder.trace)
        check_complete(recorder.name, ops, image, recorder.dumps)
        lanes.append(joined(recorder.name, lane, ops, image, content if head else None))
    return lanes


def record_restarts(shim, work, picks):
    """SIGKILL at each picked operation, then a second process that imports on: a lane of the
    operations of both, so that a power loss in the second one can also lose what the first
    never synced."""
    lanes = []
    for number, (lane, index) in enumerate(picks):
        for _, disk in walk(lane, [index]):
            image = disk.current()
        recorder = recorder_at(shim, work, f'restart-{number}', image)
        blob, refusal = Checker.lib.dump(recorder.db)
        expect(blob is not None, f'{recorder.name}: the folder after a SIGKILL does not open: {refusal}')
        head = head_of(records(blob))
        recorder.run([lane.node.binary, 'replay', lane.node.archive, *lane.node.profile_args, '--database-path',
                      str(recorder.db), '--resume', '--max-blocks', str(head[0] + 40)], ok=(0,))
        second = read_trace(recorder.trace)
        check_complete(recorder.name, second, image, recorder.dumps)
        lanes.append(joined(recorder.name, lane, lane.ops[:index] + second, lane.image, lane.start, index))
    return lanes


# --- Mutants: one sync less. ---

def without(ops, drop):
    return [op._replace(type=0) if drop(op) else op for op in ops]


def mutated(lane, name):
    def drop(op):
        if name == 'segment-sync':
            return op.type == SYNC and op.caller == 1 and op.path.endswith('.seg')
        if name == 'directory-sync':  # of the database folder, for new segment files
            return op.type == DIRSYNC and op.caller == 1 and op.path != '..'
        if name == 'parent-sync':  # of the name of the database folder
            return op.type == DIRSYNC and op.caller == 1 and op.path == '..'
        if name == 'batch-sync':
            return op.type == SYNC and op.caller == 2 and op.path.endswith('.log')
        if name == 'recovery-sync':  # of the log that a recovery read
            return op.type == SYNC and op.caller == 1 and op.path.endswith('.log')
        return op.type == SYNC and op.path.startswith('checkpoint-')

    ops = without(lane.ops, drop)
    if all(a is b for a, b in zip(ops, lane.ops)):
        return None
    out = Lane.__new__(Lane)
    out.__dict__.update(lane.__dict__)
    out.name, out.ops = f'{name}:{lane.name}', ops
    out.cursor, out.cache = (0, dict(lane.start or {})), {}
    return out


def mutant_plan(lane):
    """Every single loss, all and none, just after each commit and sync."""
    points = sorted({i + 1 for i, op in enumerate(lane.ops) if op.type in (BATCHED, SYNC, STDIO, SOCKET, DIRSYNC)}
                    | {i for i, op in enumerate(lane.ops) if op.type in (BATCH, SYNC, DIRSYNC)})
    points = [i for i in points if i >= lane.first]
    plan = []
    for index, disk in walk(lane, points):
        units = len(disk.units())
        plan.append((index, ('none',)))
        step = max(1, units // 24)
        plan += [(index, ('loss', u)) for u in range(0, units, step)]
        plan.append((index, ('W', index)))
    return plan


# Ledger queries of the current era that node 10 and 11 answer: the parameters, the whole
# UTxO set [7], the epoch, chain and pool states.
ERA_QUERIES = ([0], [1], [3], [7], [11], [12], [13], [16], [19, []], [20, []], [29])


def ledger_answers(client):
    """Every answer at the volatile tip, byte for byte."""
    era = n2c.decode(client.query([0, [2, [1]]]))
    queries = [[2], [3]] + [[0, [0, [era, q]]] for q in ERA_QUERIES]
    return {json.dumps(q): client.query(q) for q in queries}


def same(expected, actual, what):
    for query, value in expected.items():
        expect(actual[query] == value, f'{what}: query {query} differs')


# --- SIGKILL during a long sync. ---

def kill_sync(args, work):
    """SIGKILL `marrow run` at random heights while it syncs Prime testnet, then compare."""
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    tip = info['tip']['block'] + 1
    expect(tip >= args.kill_blocks, f'the prefix holds {tip} blocks, fewer than {args.kill_blocks}')
    immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
    config = Path(os.environ['REFERENCE_CONFIG'])
    topology = work / 'kill-topology.json'
    topology.write_text(json.dumps(relay.topology('prime-testnet', info['port'])))
    db, sock = work / 'kill-db', work / 'kill.socket'
    command = relay_command(args.marrow, config, topology, db, sock, RELAY_PORT)
    rng = random.Random(f'{args.seed}:kills')
    targets = sorted(rng.sample(range(1, tip - 1000), args.kills))
    started = time.monotonic()
    heights = []

    def tip_height(run):
        try:
            with n2c.Client(sock, info['magic'], timeout=5, version=N2C_PRIME) as client:
                answer = n2c.decode(client.query([2]))  # GetChainBlockNo
                return answer[1] + 1 if answer[0] == 1 else 0
        except (OSError, ValueError, EOFError, n2c.Bad):
            expect(run.process.poll() is None, f'{run.log.name}: {run.log.read_text()[-2000:]}')
            return 0

    def start(number):
        path = work / f'kill-{number:02}.log'
        with path.open('wb') as out:
            process = subprocess.Popen(command, stdout=out, stderr=out)
        run = types.SimpleNamespace(process=process, log=path)
        line(run, r'relay listening at validated height (\d+)', 600)
        return run

    for number, target in enumerate(targets):
        run = start(number)
        while (height := tip_height(run)) < target:
            time.sleep(0.01)
        time.sleep(rng.random() * 0.2)
        stop(run, signal.SIGKILL)
        heights.append(height)
        log(f'kill {number + 1}: at height {height} or later')
    run = start(args.kills)
    deadline = time.monotonic() + 900
    while (height := tip_height(run)) < tip:
        expect(time.monotonic() < deadline, f'the relay stopped at {height} of {tip}')
        time.sleep(0.2)
    with n2c.Client(sock, info['magic'], timeout=120, version=N2C_PRIME) as local, \
            n2c.Client(info['socket'], info['magic'], timeout=120, version=N2C_PRIME) as stock:
        same(ledger_answers(stock), ledger_answers(local), 'stock and Marrow')
    relay.compare_local(sock, info, N2C_PRIME)
    stop(run, signal.SIGTERM)
    node = Node(args.marrow, ['--network', 'prime-testnet'], immutable)
    _, why = deep_replay((db, tip, 0, node, expected_ledger(node, tip, {})))
    expect(why is None, f'after the kills: {why}')
    return {'kills': args.kills, 'blocks': tip, 'heights': heights,
            'seconds': round(time.monotonic() - started)}


# --- The whole test. ---

class PrimeLab:
    def __init__(self, work, chunks):
        info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
        if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
            raise Failure('run through tools/reference/reference.py in its isolated network')
        self.info, self.magic, self.work = info, info['magic'], work
        self.immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
        self.config = Path(os.environ['REFERENCE_CONFIG'])
        self.chain = relay_restart.Chain(self.immutable, chunks)
        self.gate = Gate(10**9)
        self.proxy = peers.MessageLink(PROXY_PORT, info['port'], 0, self.gate, True)
        self.topology = work / 'topology.json'
        self.topology.write_text(json.dumps(relay.topology('prime-testnet', PROXY_PORT)))


RELAY_PLAN = [('start',), ('reach', 2140), ('tip', 40), ('term',), ('start',), ('tip', 12), ('kill',),
              ('start',), ('tip', 8), ('reach', 3000), ('term',)]
MARK_PLAN = [('start',), ('reach', 600), ('term',), ('start',), ('tip', 4), ('kill',)]
CHUNKS = 3


def inside(args, work):
    started = time.monotonic()
    lab = PrimeLab(work, CHUNKS)
    shim = compile_shim(work)
    small = args.small or args.marrow
    Checker.lib = Lib(shim)
    Checker.work = str(work / 'states')
    os.makedirs(Path(Checker.work) / 'reps')
    fake = work / 'no-archive'
    fake.mkdir()
    for part in ('chunk', 'primary', 'secondary'):
        (fake / f'00000.{part}').touch()

    prime = Node(args.marrow, ['--network', 'prime-testnet'], lab.immutable)
    prime_small = Node(small, ['--network', 'prime-testnet'], lab.immutable)
    lanes = {}
    log('recording: import')
    lanes['import'] = record_import(lab, shim, args.marrow).lane(prime, lab.chain)
    log('recording: relay')
    lanes['relay'] = record_relay(lab, shim, small, 'relay', RELAY_PLAN).lane(prime_small, lab.chain)
    log('recording: full disk')
    lanes['disk'] = record_disk(lab, shim, args.marrow, prime)
    log('waiting for the private network')
    while not (work / 'fork.done').exists():
        time.sleep(0.5)
        expect(time.monotonic() - started < 1200, 'the private network run did not end')
    kept = work / 'fork/kept'
    private = ['--config', str(kept / 'relay.json'), '--manifest', str(kept / 'manifest.json')]
    lanes['fork'] = fork_lane(int((work / 'fork.done').read_text()), work / 'fork',
                              Node(small, private, fake, private=True))

    log('recording: recoveries and restarts')
    again = record_recovery(shim, work, pick_recovery(lanes.values(), args.recoveries, args.seed))
    again += record_restarts(shim, work, pick_kills([lanes['import'], lanes['relay']], args.restarts, args.seed))
    for lane in again:
        lanes[lane.name] = lane
    Checker.lanes = lanes

    # Shares of --states: they add up to more than 1, as short traces have fewer states.
    share = {'import': 0.36, 'relay': 0.6, 'fork': 0.08, 'disk': 0.14}
    budgets = {name: int(args.states * share.get(name, 0.2 / max(1, len(again)))) for name in lanes}
    log(f'recorded in {time.monotonic() - started:.0f} s: ' + ', '.join(
        f'{name} {len(lane.ops)} operations, {len(lane.batches)} commits' for name, lane in lanes.items()
        if not name.startswith(('recovery', 'restart'))))
    failures = []
    with multiprocessing.get_context('fork').Pool(args.jobs) as pool:
        found = explore(pool, args.jobs, list(lanes), budgets, args.seed)
        failures += found.failures
        states = {name: len(digests) for name, digests in found.seen.items()}
        total = len(set().union(*found.seen.values()))
        log(f'{sum(found.checked.values())} checks of {total} distinct states, {len(failures)} failed, '
            f'{time.monotonic() - started:.0f} s')
        summarize(failures)
        deep = deep_checks(pool, lanes, found.reps, lab, args, work)
        failures += deep['failures']
        summarize(deep['failures'])
        log(f'{deep["count"]} replays of recovered states, {time.monotonic() - started:.0f} s')
        covered = coverage(lanes)
        mutants = run_mutants(args, lanes, lab, shim, small, prime_small)
    by_case = collections.Counter()
    single = collections.Counter()
    for name, count in states.items():
        case = name.split('-')[0]
        by_case[case] += count
        single[case] += found.singles.get(name, 0)
    report = {
        'pass': not failures and all(m.get('found') or m.get('vacuous') for m in mutants.values()) and total >= args.states,
        'distinct_states': total, 'states_by_case': by_case, 'single_loss_states_by_case': single,
        'replayed_recoveries': deep['count'], 'mutants': mutants, 'coverage': covered,
        # Refused only because a new CURRENT reached the disk before the manifest that it names:
        # a file system that orders directory operations, as ext4, XFS and btrfs do, cannot.
        'rocksdb_current_window': found.windows,
        'blocks_offered': {'durable': sum(l.offers[0] for l in lanes.values()),
                           'before_durable': sum(l.offers[1] for l in lanes.values())},
        'failures': [{'case': name, 'after_operation': index, 'spec': spec, 'why': why}
                     for name, index, spec, why in failures[:30]],
        'failed': len(failures), 'seconds': round(time.monotonic() - started),
    }
    print(json.dumps(report, indent=1, default=str), flush=True)
    return 0 if report['pass'] else 1


def deep_checks(pool, lanes, reps, lab, args, work):
    """Each commit that states recovered to, and a sample: replay, sync on, compare; then the
    relay's own restart for some, those with a clean mark first."""
    cache, tasks, restarts, fork, failures = {}, [], [], [], []
    for name, saved in reps.items():
        lane = lanes[name]
        saved = list({folder: (folder, number, index) for folder, number, index in saved}.values())
        chosen, taken = [], set()
        for folder, number, index in saved:
            if number not in taken:
                taken.add(number)
                chosen.append((folder, number))
        rest = [(folder, number) for folder, number, _ in saved if (folder, number) not in chosen]
        chosen += random.Random(name).sample(rest, min(len(rest), 10))
        if len(chosen) > args.deep:
            chosen = random.Random(name).sample(chosen, args.deep)
        for folder, number in chosen:
            want = lane.expected(number)
            height = want.head[0] if want.head else 0
            if lane.node.private:
                fork.append((folder, height, lane.node.binary))
            else:
                ledger = expected_ledger(lane.node, height + 16, cache)
                tasks.append((folder, height, 16, lane.node, ledger))
                if height:
                    restarts.append((not want.clean, folder, height, lane.node))
    restarts.sort(key=lambda r: (r[0], r[1]))
    restarts = [r for r in restarts if not r[0]][:20] + [r for r in restarts if r[0]][:20]
    # A replay changes its folder: the relay restarts copies.
    copies = []
    for i, (_, folder, height, node) in enumerate(restarts):
        copy = f'{folder}-restart'
        shutil.copytree(folder, copy)
        copies.append((copy, height, node))
    for folder, why in pool.imap_unordered(deep_replay, tasks):
        if why:
            failures.append((Path(folder).name, -1, folder, why))
    failures += relay_checks(copies, lab, work)
    failures += fork_checks(fork, lanes, work)
    return {'count': len(tasks) + len(copies) + len(fork), 'failures': failures}


def relay_checks(tasks, lab, work):
    """`marrow run` on recovered states: it listens at their height, syncs on from the stock
    node and answers as it does."""
    with n2c.Client(lab.info['socket'], lab.magic, timeout=60, version=N2C_PRIME) as stock:
        final, want = stock.query([3]), ledger_answers(stock)
    topology = work / 'stock-topology.json'
    topology.write_text(json.dumps(relay.topology('prime-testnet', lab.info['port'])))

    def one(number, folder, height, node):
        path, sock = work / f'restart-{number}.log', work / f'restart-{number}.socket'
        with path.open('wb') as out:
            process = subprocess.Popen(relay_command(node.binary, lab.config, topology, folder, sock,
                                                     CHECK_PORTS + 10 + number), stdout=out, stderr=out)
        run = types.SimpleNamespace(process=process, log=path)
        try:
            found = line(run, r'relay listening at validated height (\d+)')
            expect(int(found.group(1)) == height, f'listens at {found.group(1)}, not at {height}')
            sync_to(run, sock, lab.magic, N2C_PRIME, final, want)
        finally:
            process.send_signal(signal.SIGTERM)
            process.wait(60)

    failures = []
    for number, (folder, height, node) in enumerate(tasks):
        try:
            one(number, folder, height, node)
        except (AssertionError, Failure, OSError, ValueError, EOFError, n2c.Bad) as error:
            failures.append((Path(folder).name, -1, folder, f'relay restart at {height}: {error}'))
    return failures


def sync_to(run, sock, magic, version, final, want):
    """Wait until the node on `sock` is at the point `final`, then compare its answers."""
    deadline = time.monotonic() + 60
    while True:
        with n2c.Client(sock, magic, timeout=60, version=version) as client:
            if client.query([3]) == final:
                same(want, ledger_answers(client), 'recovered and reference')
                return
        expect(time.monotonic() < deadline and run.process.poll() is None,
               f'does not sync to the tip: {run.log.read_text(errors="replace")[-600:]}')
        time.sleep(0.05)


def fork_checks(tasks, lanes, work):
    """Recovered states of the private network: the relay replays them against their index,
    syncs on from a node with the final chain and answers like it."""
    if not tasks:
        return []
    kept = work / 'fork/kept'
    prefix = work / 'private-prefix'
    (prefix / 'bin').mkdir(parents=True)
    (prefix / 'share/marrow').mkdir(parents=True)
    shutil.copy2(tasks[0][2], prefix / 'bin/marrow')
    shutil.copy2(kept / 'manifest.json', prefix / 'share/marrow/manifest.json')
    marrow = prefix / 'bin/marrow'
    config = kept / 'relay.json'
    magic = json.loads((kept / 'manifest.json').read_bytes())['profiles'][0]['network_magic']
    lane = lanes['fork']
    server_db = work / 'fork-server-db'
    materialize(lane.final, str(server_db))

    def topology(path, port):
        path.write_text(json.dumps(relay.topology('private', port)))
        return path

    def run(db, sock, port, upstream, name):
        path = work / f'{name}.log'
        with path.open('wb') as out:
            process = subprocess.Popen(relay_command(marrow, config, topology(work / f'{name}.topology', upstream),
                                                     db, sock, port), stdout=out, stderr=out)
        return types.SimpleNamespace(process=process, log=path)

    server = run(server_db, work / 'server.socket', CHECK_PORTS, None, 'server')
    failures = []
    try:
        line(server, r'relay listening at validated height (\d+)')
        with n2c.Client(work / 'server.socket', magic, timeout=60, version=N2C_PRIVATE) as client:
            final = client.query([3])
            want = ledger_answers(client)
        for number, (folder, height, _) in enumerate(tasks):
            node = run(folder, work / 'check.socket', CHECK_PORTS + 1, CHECK_PORTS, f'check-{number}')
            try:
                found = line(node, r'relay listening at validated height (\d+)')
                expect(int(found.group(1)) == height, f'listens at {found.group(1)}, not at {height}')
                sync_to(node, work / 'check.socket', magic, N2C_PRIVATE, final, want)
            except (AssertionError, Failure, OSError, ValueError, EOFError, n2c.Bad) as error:
                failures.append((Path(folder).name, -1, folder, f'{error} {node.log.read_text()[-600:]}'))
            finally:
                node.process.send_signal(signal.SIGTERM)
                node.process.wait(60)
    finally:
        server.process.kill()
        server.process.wait()
    return failures


def run_mutants(args, lanes, lab, shim, small, prime_small):
    wanted = [m for m in args.mutants.split(',') if m]
    results = {}
    for name in wanted:
        expect(name in MUTANTS, f'unknown mutant {name}')
        if name == 'mark-order':
            recorder = record_relay(lab, shim, small, 'mark-order', MARK_PLAN, mark_mutant=True)
            targets = [recorder.lane(prime_small, lab.chain)]
        else:
            sources = [n for n in lanes if n.startswith('restart')] if name == 'recovery-sync' \
                else [n for n in ('import', 'relay', 'fork') if n in lanes]
            targets = [m for m in (mutated(lanes[n], name) for n in sources) if m]
        if not targets:
            results[name] = {'vacuous': 'no such sync in this store'}
            continue
        found = None
        for target in targets:
            Checker.lanes[target.name] = target
        # The pool forked before these lanes existed: a new one sees them.
        with multiprocessing.get_context('fork').Pool(args.jobs) as fresh:
            for target in targets:
                plan = mutant_plan(target)
                failures = explore(fresh, args.jobs, [target.name], {}, args.seed, stop_at=1,
                                   plans={target.name: plan}, keep=False).failures
                if failures:
                    case, index, spec, why = failures[0]
                    found = f'{case} after operation {index} {spec}: {why}'
                    break
        results[name] = {'found': found} if found else {'found': None, 'states': len(plan)}
        log(f'mutant {name}: {found or "NOT FOUND"}')
    return results


def summarize(failures):
    """The first examples of each kind of failure."""
    kinds = collections.defaultdict(list)
    for name, index, spec, why in failures:
        kind = re.sub(r'\d+|[0-9a-f]{16,}', '#', why.split(':')[0])[:100]
        kinds[(name.split('-')[0], kind)].append((name, index, spec, why))
    for (case, kind), found in sorted(kinds.items()):
        log(f'{len(found)} x {case}: {kind}')
        for name, index, spec, why in found[:2]:
            log(f'    {name} after operation {index} {spec}: {why[:400]}')


def coverage(lanes):
    """What the recorded operations did, to show that each case happened."""
    counts = collections.Counter()
    for name, lane in lanes.items():
        if name.startswith(('recovery', 'restart')):
            counts[name.split('-')[0]] += 1
            continue
        heights = lane.heights
        for number, (_, done, ok, changes) in enumerate(lane.batches):
            added = [k for k, v in changes if k[:1] == b'c' and v is not None]
            removed = [k for k, v in changes if k[:1] == b'c' and v is None]
            if any(k == b'mschema' for k, _ in changes):
                counts['databases created'] += 1
            if removed:
                counts['rollbacks'] += 1
            elif len(added) == 1:
                counts['one-block commits'] += 1
            elif added:
                counts['batch commits'] += 1
            if any(k == b'mclean' and v is not None for k, v in changes):
                counts['clean marks'] += 1
            if any(k[:1] == b'k' and v is not None for k, v in changes):
                counts['checkpoint records'] += 1
            if not ok:
                counts['failed writes'] += 1
        for op in lane.ops:
            if op.type == UNLINK and op.path.startswith('undo-'):
                counts['undo segments removed'] += 1
            elif op.type == OPEN and op.flags & 1 and op.path.startswith(('blocks-', 'undo-')):
                counts['segment files started'] += 1
        counts[f'{name} height'] = max(heights)
    return counts


def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--disk-helper':
        disk_helper(*sys.argv[2:])
        return 0
    if len(sys.argv) > 1 and sys.argv[1] in ('--fork-helper', '--fork-inside'):
        return fork_helper(*sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == '--patch-small':
        patch_small(Path(sys.argv[2]))
        return 0
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('marrow', type=Path)
    parser.add_argument('--source', type=Path, help='a Prime testnet database or its immutable folder')
    parser.add_argument('--small', type=Path, help='a binary of a tree changed by --patch-small')
    parser.add_argument('--states', type=int, default=20000, help='distinct crash states to check at least')
    parser.add_argument('--recoveries', type=int, default=4, help='states of each case that recover under the recorder')
    parser.add_argument('--restarts', type=int, default=4, help='SIGKILLs before a restart, per prime case')
    parser.add_argument('--deep', type=int, default=30, help='at most this many replays per case')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--jobs', type=int, default=len(os.sched_getaffinity(0)))
    parser.add_argument('--work', type=Path, help='a new folder for the run, kept (default: in /dev/shm, removed)')
    parser.add_argument('--mutants', default=','.join(MUTANTS))
    parser.add_argument('--kills', type=int, default=0, help='SIGKILLs of a long sync (run after the states)')
    parser.add_argument('--kill-blocks', type=int, default=200_000)
    args = parser.parse_args()
    args.marrow = args.marrow.resolve()
    args.small = args.small.resolve() if args.small else None
    mode = os.environ.get('POWER_LOSS_MODE')
    if mode == 'states':
        return inside(args, Path(os.environ['POWER_LOSS_WORK']))
    if mode == 'kills':
        report = kill_sync(args, Path(os.environ['POWER_LOSS_WORK']))
        print(json.dumps({'pass': True, **report}), flush=True)
        return 0
    expect(args.source, 'give --source')
    work = args.work or Path(tempfile.mkdtemp(prefix='marrow-power-', dir='/dev/shm'))
    work.mkdir(parents=True, exist_ok=True)
    status = 0
    reference = [sys.executable, str(ROOT / 'tools/reference/reference.py'), '--network', 'prime-testnet',
                 '--source', str(args.source)]
    this = [sys.executable, os.path.abspath(__file__), *sys.argv[1:]]
    started = time.monotonic()
    try:
        if args.states:
            process, _ = record_fork(args.small or args.marrow, compile_shim(work), work)
            inner = subprocess.Popen([*reference, '--chunks', str(CHUNKS), '--timeout', '3600', '--', *this],
                                     env=dict(os.environ, POWER_LOSS_MODE='states', POWER_LOSS_WORK=str(work)))
            code = process.wait(1800)
            (work / 'fork.done').write_text(str(code))
            status |= inner.wait(3600)
        if args.kills:
            immutable = args.source / 'immutable' if (args.source / 'immutable').is_dir() else args.source
            chunks, blocks = 1, 0  # one more chunk than the blocks need
            while blocks < args.kill_blocks:
                blocks += (immutable / f'{chunks - 1:05}.secondary').stat().st_size // 56
                chunks += 1
            done = subprocess.run([*reference, '--chunks', str(chunks), '--timeout', '3600', '--', *this],
                                  env=dict(os.environ, POWER_LOSS_MODE='kills', POWER_LOSS_WORK=str(work)))
            status |= done.returncode
    finally:
        log(f'{time.monotonic() - started:.0f} s in all')
        if not args.work and status == 0:
            shutil.rmtree(work, ignore_errors=True)
        elif status:
            log(f'kept {work}')
    return status


SMALL = {
    'pkg/store/segment.blood': [(r'pub blocks: u64 = [\d_]+', 'pub blocks: u64 = 16_384'),
                                (r'pub undo: u64 = [\d_]+', 'pub undo: u64 = 2_048')],
    'pkg/store/resume.blood': [(r'priv const CHUNK_BYTES: u64 = [\d_]+', 'priv const CHUNK_BYTES: u64 = 512')],
    'pkg/chainstore/resume.blood': [
        (r'priv const INTERVAL: u64 = [\d_]+', 'priv const INTERVAL: u64 = 256'),
        (r'std\.num\.max\(2_048u64,', 'std.num.max(64u64,'),
        (r'priv const SPACING_NS: u64 = [\d_]+', 'priv const SPACING_NS: u64 = 0'),
        (r'priv const COST_SHARE: u64 = [\d_]+', 'priv const COST_SHARE: u64 = 0'),
        (r's\.last\.saturating_add\(s\.k\)', 's.last.saturating_add(std.num.min(s.k, 256))'),
    ],
}


def patch_small(tree):
    """Small segments and frequent checkpoints in a copy of the tree; the logic stays."""
    for name, changes in SMALL.items():
        path = tree / name
        text = path.read_text()
        for pattern, replacement in changes:
            text, count = re.subn(pattern, replacement, text)
            expect(count == 1, f'{name}: {pattern} matches {count} times')
        path.write_text(text)


if __name__ == '__main__':
    sys.exit(main())
