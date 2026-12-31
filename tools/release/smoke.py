#!/usr/bin/env python3
"""Prove a Marrow bundle in an empty root: no host files, no toolchain, loopback only.

    python3 tools/release/smoke.py .build/bundle/marrow-VERSION-linux-x86_64-v3.tar.gz

The archive is unpacked at a new path and runs inside tools/isolate/isolate.py. Python and its
standard library drive the checks there. From this host the sandbox gets only the glibc and GCC
runtime libraries, and what Python itself needs. Linux x86-64 only. Python stdlib only.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import threading

PLUGIN = "libmarrow_plutus_go.so"
# The tip that the loopback peer reports.
SLOT, BLOCK, HASH = 123_456_789, 4_567, bytes(range(32))


def check_sums(bundle):
    listed = {path: digest for digest, path in
              (line.split("  ", 1) for line in (bundle / "SHA256SUMS").read_text().splitlines())}
    found = {path.relative_to(bundle).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
             for path in bundle.rglob("*") if path.is_file() and path != bundle / "SHA256SUMS"}
    assert found == listed, "SHA256SUMS does not describe the archive"


def resolve(target):
    """name -> file for each library that the host loader gives `target`."""
    listing = subprocess.run(["ldd", target], check=True, capture_output=True, text=True).stdout
    pairs = (line.strip().partition(" => ") for line in listing.splitlines())
    return {name: path.rsplit(" (", 1)[0] for name, arrow, path in pairs if arrow}


def outer(archive):
    import _ctypes

    root = Path(__file__).resolve().parents[2]
    (root / ".build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="smoke.", dir=root / ".build") as work:
        stage = Path(work)
        with tarfile.open(archive) as tar:
            tar.extractall(stage / "opt/elsewhere", filter="data")
        [bundle] = (stage / "opt/elsewhere").iterdir()
        check_sums(bundle)
        version = f"python{sys.version_info.major}.{sys.version_info.minor}"
        shutil.copytree(sysconfig.get_path("stdlib"), stage / "py/lib" / version, ignore_dangling_symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__", "test", "idlelib", "tkinter",
                                                      "turtledemo", "sitecustomize.py"))
        shutil.copy(__file__, stage / "smoke.py")
        python = os.path.realpath(sys.executable)
        host = resolve(python) | resolve(_ctypes.__file__)
        system = json.loads((bundle / "share/marrow/bundle.json").read_text())["requires"]["system_libraries"]
        needed = resolve(bundle / "bin/marrow")
        host |= {name: needed[name] for name in system if name in needed}
        command = [sys.executable, str(root / "tools/isolate/isolate.py"), "run", "--data", str(stage)]
        for path in sorted(set(host.values())):
            command += ["--lib", path]
        command += ["--env", "PYTHONHOME=/data/py", "--", python, "/data/smoke.py",
                    "--inside", str(bundle.relative_to(stage))]
        return subprocess.run(command).returncode


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for size, info in ((1, 24), (2, 25), (4, 26), (8, 27)):
        if value < 1 << 8 * size:
            return bytes([major << 5 | info]) + value.to_bytes(size, "big")
    raise ValueError(value)


def cbor(item):
    if isinstance(item, bool):
        return b"\xf5" if item else b"\xf4"
    if isinstance(item, int):
        return head(0, item)
    if isinstance(item, bytes):
        return head(2, len(item)) + item
    return head(4, len(item)) + b"".join(map(cbor, item))


def serve(server, magic):
    """One node-to-node session: handshake, keep-alive and chain-sync intersect."""
    connection, _ = server.accept()
    with connection, connection.makefile("rb") as stream:
        while len(header := stream.read(8)) == 8:
            _, protocol, length = struct.unpack(">IHH", header)
            payload = stream.read(length)
            if protocol == 0:  # MsgProposeVersions -> MsgAcceptVersion
                answer = cbor([1, 15, [magic, True, 0, False]])
            elif protocol == 8:  # [0, cookie] -> [1, cookie]
                answer = b"\x82\x01" + payload[2:]
            elif protocol == 2:  # MsgFindIntersect [origin] -> MsgIntersectFound
                answer = cbor([5, [], [[SLOT, HASH], BLOCK]])
            else:  # The client's TxSubmission init needs no answer.
                continue
            connection.sendall(struct.pack(">IHH", 0, protocol | 0x8000, len(answer)) + answer)


def plutus(bundle):
    """Run the shipped evaluator pair on the smallest program, and report where it came from."""
    import ctypes

    well_formed = ctypes.CDLL(str(bundle / "lib/libmarrow_plutus.so")).marrow_plutus_well_formed
    well_formed.restype = ctypes.c_int32
    well_formed.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t]
    program = bytes.fromhex("0101004981")  # (program 1.1.0 (con unit ())), FLAT
    status = well_formed(171, 3, 11, program, len(program))  # as plutus 1.71 reads it
    with open("/proc/self/maps") as maps:
        loaded = sorted({line.split()[-1] for line in maps if "libmarrow_plutus" in line})
    print(json.dumps({"status": status, "loaded": loaded}))


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def inside(relative):
    bundle = Path("/data") / relative
    share, libraries = bundle / "share/marrow", bundle / "lib"
    info = json.loads((share / "bundle.json").read_text())
    manifest = json.loads((share / "manifest.json").read_text())
    for path in ("/usr", "/home"):
        assert not os.path.exists(path), f"the host's {path} is visible"

    # Another deployment's leftovers: libraries, caches and a working directory. None may matter.
    stale = Path("/tmp/stale")
    for library in libraries.iterdir():
        write(stale / "lib" / library.name, b"not a library")
    for entry in manifest["profiles"]:
        for file in (entry["config"]["path"], entry["topology"]["path"]):
            for cache in ("cache", ".cache/marrow/m0"):
                write(stale / cache / "profiles" / entry["name"] / file, b"{")
    write(stale / "fixtures/profiles/manifest.json", b"{")
    env = {"HOME": str(stale), "MARROW_CACHE": str(stale / "cache"), "LD_LIBRARY_PATH": f"{stale}/lib:/lib"}
    os.chdir(stale)

    def marrow(*args, **extra_env):
        return subprocess.run([bundle / "bin/marrow", *args], env=env | extra_env, capture_output=True,
                              text=True, timeout=300)

    trace = marrow(LD_TRACE_LOADED_OBJECTS="1").stdout
    pairs = (line.strip().partition(" => ") for line in trace.splitlines())
    loaded = {name: os.path.realpath(path.rsplit(" (", 1)[0]) for name, arrow, path in pairs if arrow}
    for library in libraries.iterdir():
        if library.name != PLUGIN:
            assert loaded.get(library.name) == str(library), f"{library.name} resolves to {loaded.get(library.name)}"
    print(f"loader: {len(loaded)} libraries, all bundled ones from {libraries}")

    usage = marrow("--help")
    assert usage.returncode == 0 and usage.stdout.startswith("Marrow:"), usage
    assert "marrow ping IP:PORT NETWORK_MAGIC" in usage.stdout, usage
    version = marrow("--version")
    source = info["source"]
    expected = f"marrow {info['version']}\ngit rev {source['commit']}, tree {source['tree']}\n"
    assert (version.returncode, version.stdout) == (0, expected), version
    print(f"--help exit 0, --version {version.stdout.strip()!r}")

    for entry in manifest["profiles"]:
        name = entry["name"]
        found = marrow("check-config", "--network", name)
        assert found.returncode == 0, found
        explicit = marrow("check-config", "--config", share / "profiles" / name / entry["config"]["path"],
                          "--manifest", share / "manifest.json")
        assert (explicit.returncode, explicit.stdout) == (0, found.stdout), explicit
        report = json.loads(found.stdout)
        assert (report["profile"], report["magic"]) == (name, entry["network_magic"]), report
        print(f"check-config {name}: {found.stdout.strip()}")

    # follow creates its RocksDB store before it dials, so a closed port leaves a database behind.
    # The second run reopens it. Both use the bundled RocksDB.
    database = stale / "db"
    for attempt in ("create", "reopen"):
        follow = marrow("follow", "--network", manifest["profiles"][0]["name"], "--peer", "127.0.0.1:1",
                        "--database-path", database)
        assert follow.returncode == 1 and "Connection refused" in follow.stderr, follow
        assert (database / "CURRENT").is_file(), follow
        print(f"follow ({attempt}): exit 1, {follow.stderr.strip()!r}")

    magic = manifest["profiles"][0]["network_magic"]
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(60)
        peer = threading.Thread(target=serve, args=(server, magic), daemon=True)
        peer.start()
        ping = marrow("ping", f"127.0.0.1:{server.getsockname()[1]}", str(magic))
        peer.join(10)
    assert ping.returncode == 0, ping
    reply = json.loads(ping.stdout)
    assert (reply["version"], reply["tip"]) == (15, {"slot": SLOT, "hash": HASH.hex(), "block": BLOCK}), reply
    print(f"ping: {ping.stdout.strip()}")

    decoys = stale / "plutus"
    for name in ("libmarrow_plutus.so", PLUGIN):
        write(decoys / name, b"not a library")
    probe = subprocess.run([sys.executable, "/data/smoke.py", "--plutus", bundle], capture_output=True, text=True,
                           env=os.environ | {"LD_LIBRARY_PATH": f"{decoys}:/lib"}, timeout=120)
    assert probe.returncode == 0, probe
    result = json.loads(probe.stdout)
    assert result == {"status": 0, "loaded": [str(libraries / "libmarrow_plutus.so"), str(libraries / PLUGIN)]}, result
    print(f"plutus: unit program well formed, evaluator loaded from {libraries}")


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--inside":
        inside(args[1])
    elif len(args) == 2 and args[0] == "--plutus":
        plutus(Path(args[1]))
    elif len(args) == 1:
        return outer(args[0])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
