#!/usr/bin/env python3
"""The Blockfrost history rows that two binaries build over the same stored blocks.

    index_rows.py --network cardano-preprod --database DIR --old PATH --new PATH --work DIR

DIR is a ledger database with a blockfrost index behind its tip. Each binary gets a copy of it
(tables as hard links) and runs without peers, with Blockfrost, until its index is at the tip.
Compare the rows of the indexes the nodes actually opened, key by key. Each node runs in a
private network namespace. Exit status: 0 the rows are equal; 1 they differ; 125 a binary or
the harness failed, including an incomplete scan.
"""
import argparse
import contextlib
import ctypes
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / part) for part in ("reference", "sync", "state"))]
import epoch_tip  # noqa: E402
import nodes  # noqa: E402
import reference  # noqa: E402


def copy_database(source, target):
    """A copy with hard links for the table files, which RocksDB never changes."""
    def place(src, dst):
        if src.endswith(".sst"):
            os.link(src, dst)
        else:
            shutil.copy2(src, dst)
    shutil.copytree(source, target, copy_function=place)


def active_index(pid, database):
    """RocksDB holds LOCK for the life of the writer. Older formats can still be on disk."""
    root = (database / "blockfrost").resolve()
    indexes = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            path = Path(os.readlink(fd))
        except FileNotFoundError:  # another descriptor closed during the listing
            continue
        if path.name == "LOCK" and path.parent.parent == root and path.parent.name.startswith("history-v"):
            indexes.add(path.parent.name)
    if len(indexes) != 1:
        raise reference.Failure(f"{root}: expected one active index, found {sorted(indexes)}")
    return indexes.pop()


def build(args, binary, run):
    """Run BINARY on its copy until its index is at the tip. Require a clean stop."""
    reference.activate_loopback()
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(p for p in manifest["profiles"] if p["name"] == args.network)
    _, files, _ = reference.inputs(root, manifest, "cardano-node", profile, None, 0,
                                   profile_release=True, tools_only=True)
    config = epoch_tip.configure(run, profile, files, True, False)
    (run / "empty.json").write_text(json.dumps(nodes.topology(profile["peers"], None)))
    env = dict(os.environ, LD_LIBRARY_PATH=str(binary.parent.parent / "lib"))
    node = epoch_tip.spawn([binary, "run", "--config", config, "--topology", run / "empty.json",
                            "--database-path", run / "db", "--socket-path", run / "node.socket",
                            "--host-addr", "127.0.0.1", "--port", epoch_tip.RELAY,
                            "--blockfrost-host", "127.0.0.1", "--blockfrost-port", epoch_tip.BLOCKFROST],
                           run / "node.log", env)
    try:
        began = time.monotonic()
        while time.monotonic() - began < args.timeout:
            if node.poll() is not None:
                raise reference.Failure(f"{binary} exited with {node.returncode}")
            found = epoch_tip.metrics()
            if found.get("marrow_blockfrost_current") == "1":
                return {"slot": int(found["marrow_blockfrost_slot"]),
                        "seconds": round(time.monotonic() - began, 1),
                        "index": active_index(node.pid, run / "db")}
            time.sleep(2)
        raise reference.Failure(f"{binary}: the index is not current after {args.timeout} s")
    finally:
        node.send_signal(signal.SIGINT)
        if node.wait(timeout=600):
            raise reference.Failure(f"{binary} exited with {node.returncode}")


class Rows:
    """The state records of a closed RocksDB database, read with its C library."""

    def __init__(self, library, path):
        lib = ctypes.CDLL(library)
        for name, result, arguments in (
                ("rocksdb_options_create", ctypes.c_void_p, []),
                ("rocksdb_options_destroy", None, [ctypes.c_void_p]),
                ("rocksdb_close", None, [ctypes.c_void_p]),
                ("rocksdb_free", None, [ctypes.c_void_p]),
                ("rocksdb_open_for_read_only", ctypes.c_void_p,
                 [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ubyte, ctypes.POINTER(ctypes.c_char_p)]),
                ("rocksdb_readoptions_create", ctypes.c_void_p, []),
                ("rocksdb_readoptions_destroy", None, [ctypes.c_void_p]),
                ("rocksdb_readoptions_set_verify_checksums", None, [ctypes.c_void_p, ctypes.c_ubyte]),
                ("rocksdb_create_iterator", ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_void_p]),
                ("rocksdb_iter_destroy", None, [ctypes.c_void_p]),
                ("rocksdb_iter_get_error", None, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p)]),
                ("rocksdb_iter_seek", None, [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]),
                ("rocksdb_iter_valid", ctypes.c_ubyte, [ctypes.c_void_p]),
                ("rocksdb_iter_next", None, [ctypes.c_void_p]),
                ("rocksdb_iter_key", ctypes.c_void_p, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)]),
                ("rocksdb_iter_value", ctypes.c_void_p, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)])):
            function = getattr(lib, name)
            function.restype, function.argtypes = result, arguments
        self.lib = lib
        self.path = path

    def check(self, error):
        if error:
            message = error.value.decode(errors="replace")
            self.lib.rocksdb_free(error)
            raise reference.Failure(f"{self.path}: {message}")

    def __iter__(self):
        lib, size = self.lib, ctypes.c_size_t()
        error = ctypes.c_char_p()
        with contextlib.ExitStack() as close:
            options = lib.rocksdb_options_create()
            close.callback(lib.rocksdb_options_destroy, options)
            db = lib.rocksdb_open_for_read_only(options, os.fsencode(self.path), 0, ctypes.byref(error))
            self.check(error)
            close.callback(lib.rocksdb_close, db)
            read = lib.rocksdb_readoptions_create()
            close.callback(lib.rocksdb_readoptions_destroy, read)
            lib.rocksdb_readoptions_set_verify_checksums(read, 1)
            cursor = lib.rocksdb_create_iterator(db, read)
            close.callback(lib.rocksdb_iter_destroy, cursor)
            lib.rocksdb_iter_seek(cursor, b"s", 1)
            while lib.rocksdb_iter_valid(cursor):
                key = ctypes.string_at(lib.rocksdb_iter_key(cursor, ctypes.byref(size)), size.value)
                if not key.startswith(b"s"):
                    break
                yield key, ctypes.string_at(lib.rocksdb_iter_value(cursor, ctypes.byref(size)), size.value)
                lib.rocksdb_iter_next(cursor)
            # An invalid iterator can mean either end of data or an I/O failure.
            lib.rocksdb_iter_get_error(cursor, ctypes.byref(error))
            self.check(error)


def compare(library, old, new):
    """Return the number of keys examined and the first differences."""
    with contextlib.closing(iter(Rows(library, old))) as a, contextlib.closing(iter(Rows(library, new))) as b:
        return compare_rows(a, b)


def compare_rows(a, b):
    count, differ = 0, []
    x, y = next(a, None), next(b, None)
    while x or y:
        if y is None or (x and x[0] < y[0]):
            differ.append(("only old", x[0][1:].hex()))
            x = next(a, None)
        elif x is None or y[0] < x[0]:
            differ.append(("only new", y[0][1:].hex()))
            y = next(b, None)
        else:
            if x[1] != y[1]:
                differ.append(("value", x[0][1:].hex()))
            x, y = next(a, None), next(b, None)
        count += 1
        if len(differ) > 20:
            break
    return count, differ


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--network", required=True)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--old", type=Path, required=True)
    parser.add_argument("--new", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=7200)
    parser.add_argument("--build", choices=("old", "new"), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    # The C library of the bundle finds its own dependencies only through the loader path.
    libs = str(args.new.resolve().parent.parent / "lib")
    if libs not in os.environ.get("LD_LIBRARY_PATH", "").split(":"):
        os.execve(sys.executable, [sys.executable, os.path.abspath(__file__), *argv],
                  {**os.environ, "LD_LIBRARY_PATH": libs})
    if args.build:
        result = build(args, getattr(args, args.build), args.work / args.build)
        (args.work / f"{args.build}.json").write_text(json.dumps(result))
        return 0
    builds = []
    for which in ("old", "new"):
        (args.work / which).mkdir(parents=True)
        copy_database(args.database, args.work / which / "db")
        builds.append(subprocess.Popen([*reference.UNSHARE, sys.executable, os.path.abspath(__file__), *argv,
                                        "--build", which]))
    if any([child.wait() for child in builds]):
        return 125
    library = f"{libs}/librocksdb.so.8.9"
    def index(which):
        return args.work / which / "db/blockfrost" / report[which]["index"]

    report = {which: json.loads((args.work / f"{which}.json").read_bytes()) for which in ("old", "new")}
    count, differ = compare(library, index("old"), index("new"))
    if count == 0:
        raise reference.Failure("no history rows to compare")
    report.update(rows=count, differ=differ, equal=not differ and report["old"]["slot"] == report["new"]["slot"])
    print(json.dumps(report), flush=True)
    return 0 if report["equal"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (reference.Failure, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        print(f"index_rows: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        sys.exit(125)
