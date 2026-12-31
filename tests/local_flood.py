#!/usr/bin/env python3
"""Floods one door of the relay with requests while the producer makes a block each second, and
measures how late each block reaches a node-to-node peer of the relay. Then the same with the
stock node.

    tests/local_flood.py --marrow PREFIX [--seconds 12] [--doors door:n[:seconds],...] [--no-stock]

The doors are the local protocols, the node-to-node server side and, for Marrow only, Ogmios and
Blockfrost. Each phase floods one door with n connections; "none" is the delay without a flood.
It uses the lab of tests/damaged_input.py, in private namespaces, with no public peer.

Exit status: 0 no door delays a block of Marrow by more than --bound ms at the median; 1 a door
does, or the relay stops; 125 the harness fails."""
import argparse
import asyncio
import base64
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import damaged_input as di  # noqa: E402

di.F, di.PRODUCER_DELAY = 1.0, 0.0  # a block in each slot, and no delay on the producer's link

# A transaction peer is asked for transactions only after 60 seconds.
DOORS = ("none:1,lsq-reacquire:50,lsq-immutable:50,lsq-address:1,lsq-address:50,lsq-whole:50,lsq-params:50,"
         "cs-n2c:50,submit:50,monitor:50,n2n-cs:50,n2n-bf:50,n2n-keepalive:50,n2n-sharing:50,n2n-txsub:50:75,"
         "ogmios-ws:50,ogmios-ws-submit:50,ogmios-http:50,blockfrost:50,none:1")


def masked(text):
    """A WebSocket text frame with a mask of zeros."""
    n = len(text)
    head = b"\x81" + (bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n))
    return head + b"\x00\x00\x00\x00" + text


def build(lab):
    """What each door's connections send, as `name: (kind, setup, chunk, replies, reply tags)`."""
    ctx, key = lab.context(), lab.key
    origin = di.array(di.uint(4), di.indef([di.point(None)]))
    next_ = di.array(di.uint(0))
    query = lambda q: di.array(di.uint(3), q)
    bad = di.signed_tx(di.tx_body([(bytes([7]) * 32, 0)], [(key.address, 1_000_000)], 200_000), key)
    bech = di.bech32("addr_test", key.address)
    first, last = lab.mirror.blocks[1], lab.mirror.blocks[-1]
    acquire = di.sdu(7, di.array(di.uint(8)))
    has = di.array(di.uint(7), di.array(di.uint(di.CONWAY), di.bstr(ctx.txid)))
    monitor = di.array(di.uint(1)) + di.array(di.uint(5)) + di.array(di.uint(9)) + has + di.array(di.uint(3))
    block_range = di.array(di.uint(0), di.point((first["slot"], first["hash"])), di.point((last["slot"], last["hash"])))

    def many(protocol, message, size=12000):
        """One SDU with as many copies of `message` as fit, and one reply for each."""
        count = max(1, size // len(message))
        return di.sdu(protocol, message * count), count

    mux = {
        "lsq-reacquire": ("n2c", [acquire], many(7, di.array(di.uint(9))), None),
        "lsq-immutable": ("n2c", [acquire], many(7, di.array(di.uint(11))), None),
        "lsq-address": ("n2c", [acquire], many(7, query(di.block_query(6, di.array(di.bstr(key.address))))), None),
        "lsq-whole": ("n2c", [acquire], many(7, query(di.block_query(7)), 1200), None),
        "lsq-params": ("n2c", [acquire], many(7, query(di.block_query(3))), None),
        "cs-n2c": ("n2c", [], (di.sdu(5, origin + next_ * 50), 51), (2, 3, 5, 6)),
        "submit": ("n2c", [], many(6, di.array(di.uint(0), di.era_tx(bad))), None),
        "monitor": ("n2c", [], (di.sdu(9, monitor * 100), 400), None),
        "n2n-cs": ("n2n", [], (di.sdu(2, origin + next_ * 50), 51), (2, 3, 5, 6)),
        "n2n-bf": ("n2n", [], (di.sdu(3, block_range * 3), 3), (3, 5)),
        # These two protocols allow one request at a time.
        "n2n-keepalive": ("n2n", [], (di.sdu(8, di.array(di.uint(0), di.uint(1234))), 1), None),
        "n2n-sharing": ("sharing", [], (di.sdu(10, di.array(di.uint(0), di.uint(10))), 1), None),
        "n2n-txsub": ("txsub", [], (b"", 0), None),
    }
    doors = {name: {"kind": kind, "setup": [s.hex() for s in setup], "chunk": chunk.hex(), "replies": replies,
                    "tags": tags} for name, (kind, setup, (chunk, replies), tags) in mux.items()}
    calls = [di.rpc("queryLedgerState/utxo", {"addresses": [bech]}), di.rpc("queryNetwork/tip"),
             di.rpc("queryLedgerState/protocolParameters")]
    submit = di.rpc("submitTransaction", di.submit_params(bad))
    posts = b"".join(di.request("POST", "/", call, "application/json") for call in calls)
    gets = b"".join(di.request("GET", "/api/v0" + path) for path in (
        f"/addresses/{bech}/utxos", "/blocks/latest", "/pools", f"/addresses/{bech}/transactions", "/epochs/latest"))
    doors["ogmios-ws"] = {"kind": "ws", "chunk": b"".join(map(masked, calls * 100)).hex(), "replies": 300}
    doors["ogmios-ws-submit"] = {"kind": "ws", "chunk": (masked(submit) * 100).hex(), "replies": 100}
    doors["ogmios-http"] = {"kind": "http", "port": di.OGMIOS_PORT, "chunk": (posts * 30).hex(), "replies": 90}
    doors["blockfrost"] = {"kind": "http", "port": di.BLOCKFROST_PORT, "chunk": (gets * 20).hex(), "replies": 100}
    return {"socket": str(lab.socket("relay")), "magic": di.MAGIC, "n2c": lab.versions["n2c"],
            "n2n": lab.versions["n2n"], "doors": doors}


# A flood client, in a process of its own, so that its load does not delay the lab's clocks -----

def open_socket(spec, door):
    kind = door["kind"]
    if kind == "n2c":
        s = socket.socket(socket.AF_UNIX)
        s.connect(spec["socket"])
        s.sendall(b"".join(di.frames(0, di.n2c_proposal(spec["n2c"], spec["magic"]))))
        s.recv(65536)
    elif kind in ("n2n", "sharing", "txsub"):
        s = socket.create_connection(("127.0.0.1", di.RELAY))
        s.sendall(b"".join(di.frames(0, di.n2n_proposal(spec["n2n"], spec["magic"], sharing=int(kind == "sharing")))))
        s.recv(65536)
    else:
        s = socket.create_connection(("127.0.0.1", di.OGMIOS_PORT if kind == "ws" else door["port"]))
        if kind == "ws":
            key = base64.b64encode(os.urandom(16)).decode()
            s.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
            s.recv(65536)
    for setup in door.get("setup", ()):
        s.sendall(bytes.fromhex(setup))
        s.recv(65536)
    return s


def paced(s, door, stats, deadline):
    """Keeps about two chunks of requests in flight: more would only fill the node's buffers."""
    chunk, expect, tags = bytes.fromhex(door["chunk"]), door["replies"], door.get("tags")
    window = 1 if expect == 1 else 2 * expect
    wire = di.Wire(None, None)
    marker, tail = {"ws": b'"jsonrpc"', "http": b"HTTP/1.1 "}.get(door["kind"]), b""
    outstanding = 0
    while time.monotonic() < deadline:
        while outstanding < window:
            s.sendall(chunk)
            outstanding += expect
        data = s.recv(1 << 16)
        if not data:
            return
        if marker:
            seen = tail + data
            done = seen.count(marker)
            tail = seen[len(seen) - len(marker) + 1:]
        else:
            wire.feed(data)
            done = sum(1 for _, _, m in wire.ready if tags is None or m[1] in tags)
            wire.ready.clear()
        outstanding -= done
        stats["replies"] += done


def txsub(s, stats, deadline):
    """Answers each request of the relay at once with transactions of unknown inputs."""
    wire, pending = di.Wire(None, None), {}
    s.sendall(b"".join(di.frames(4, di.array(di.uint(6)))))
    while time.monotonic() < deadline:
        data = s.recv(1 << 16)
        if not data:
            return
        wire.feed(data)
        while wire.ready:
            _, protocol, message = wire.ready.popleft()
            if protocol != 4:
                continue
            tag, *rest = di.value(message)
            if tag == 0:
                entries = []
                for _ in range(max(1, rest[2])):
                    body = di.tx_body([(os.urandom(32), 0)], [(b"\x60" + os.urandom(28), 1_000_000)], 200_000)
                    tx = di.array(body, di.cmap(), di.TRUE, di.NULL)
                    pending[di.blake(body)] = tx
                    entries.append(di.array(di.array(di.uint(di.CONWAY), di.bstr(di.blake(body))),
                                            di.uint(len(tx) + 4)))
                s.sendall(b"".join(di.frames(4, di.array(di.uint(1), di.indef(entries)))))
            elif tag == 2:
                txs = [di.era_tx(pending.pop(entry[1])) for entry in rest[0] if entry[1] in pending]
                stats["replies"] += len(txs)
                s.sendall(b"".join(di.frames(4, di.array(di.uint(3), di.indef(txs)))))


def client(name, n, seconds, path):
    spec = json.loads(Path(path).read_text())
    door = spec["doors"][name]
    deadline = time.monotonic() + seconds
    stats = {"replies": 0, "reconnects": 0}
    sockets = []

    def connection():
        while time.monotonic() < deadline:
            try:
                s = open_socket(spec, door)
                sockets.append(s)
                (txsub(s, stats, deadline) if door["kind"] == "txsub" else paced(s, door, stats, deadline))
            except OSError:
                pass
            if time.monotonic() < deadline:  # the node closed it: a limit of its protocol
                stats["reconnects"] += 1
                time.sleep(0.1)

    for _ in range(n):
        threading.Thread(target=connection, daemon=True).start()
    time.sleep(seconds)
    for s in sockets:
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    print(json.dumps(stats), flush=True)


# The phases, in the lab ------------------------------------------------------------------------

async def flood(lab, options, cases, held, report):
    await lab.launch()
    spec = lab.run / "flood.json"
    spec.write_text(json.dumps(build(lab)))
    report["flood"] = []
    for phase in os.environ["FLOOD_DOORS"].split(","):
        door, n, *length = phase.split(":")
        seconds = float(length[0]) if length else float(os.environ["FLOOD_SECONDS"])
        if options.target == "stock" and door.startswith(("ogmios", "blockfrost")):
            continue
        start, stats = time.monotonic(), ""
        if door == "none":
            await asyncio.sleep(seconds)
        else:
            process = await asyncio.create_subprocess_exec(
                sys.executable, os.path.abspath(__file__), "--client", door, n, str(seconds), str(spec),
                stdout=asyncio.subprocess.PIPE)
            out, _ = await asyncio.wait_for(process.communicate(), seconds + 60)
            stats = out.decode().strip()
        end = time.monotonic()
        await asyncio.sleep(4)  # the last blocks arrive
        peer = lab.followers["node"]
        delays = sorted((peer.first(b["hash"]) or time.monotonic()) - b["at"]
                        for b in lab.mirror.blocks if start + 1 <= b["at"] <= end - 1)
        if not delays:
            raise di.Failure(f"the producer made no block during {phase}")
        row = {"door": door, "n": int(n), "blocks": len(delays),
               "median_ms": round(1000 * delays[len(delays) // 2]), "max_ms": round(1000 * delays[-1])}
        report["flood"].append(row)
        di.log(f"flood {json.dumps(row)} {stats}")
        lab.relay_alive()
    return True


def in_lab(argv):
    """One target in private namespaces, as tests/damaged_input.py runs: a JSON report on stdout."""
    options = di.parse_args(argv)
    di.cluster.NODE_RELEASE = options.node
    if di.cluster.MOUNT_MARK in os.environ:
        di.execute = flood
        return di.inside(options, Path(os.environ.pop(di.cluster.MOUNT_MARK)))
    di.cluster.pinned_inputs()  # fetches the inputs while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-flood.")
    try:
        return subprocess.run([*di.cluster.UNSHARE, sys.executable, os.path.abspath(__file__), "--lab", *argv],
                              env={**os.environ, di.cluster.MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


def main(argv):
    if argv[:1] == ["--client"]:
        client(argv[1], int(argv[2]), float(argv[3]), argv[4])
        return 0
    if argv[:1] == ["--lab"]:
        return in_lab(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, required=True)
    parser.add_argument("--seconds", type=float, default=12, help="of each phase with no length of its own")
    parser.add_argument("--doors", default=DOORS)
    parser.add_argument("--bound", type=int, default=50, help="ms above the median without a flood")
    parser.add_argument("--no-stock", action="store_true")
    args = parser.parse_args(argv)
    env = {**os.environ, "FLOOD_DOORS": args.doors, "FLOOD_SECONDS": str(args.seconds)}
    targets = {"marrow": ["--marrow", str(args.marrow.resolve())]}
    if not args.no_stock:
        targets["stock"] = ["--target", "stock"]
    reports = {}
    for name, target in targets.items():
        run = subprocess.run([sys.executable, os.path.abspath(__file__), "--lab", *target, "--only", "^$"],
                             env=env, stdout=subprocess.PIPE, text=True)
        try:
            reports[name] = json.loads(run.stdout)
        except ValueError:
            print(f"{name}: no report, exit status {run.returncode}", file=sys.stderr)
            return 125
    rows = reports["marrow"].get("flood", [])
    quiet = max((r["median_ms"] for r in rows if r["door"] == "none"), default=0)
    stock = {(r["door"], r["n"]): r for r in reports.get("stock", {}).get("flood", [])}
    late = [f"{r['door']}:{r['n']}" for r in rows if r["median_ms"] > quiet + args.bound]
    print(f"{'door':18} {'n':>3}  {'marrow median/max ms':>20}  {'stock median/max ms':>20}")
    for row in rows:
        other = stock.get((row["door"], row["n"]))
        theirs = f"{other['median_ms']}/{other['max_ms']}" if other else "-"
        ours = f"{row['median_ms']}/{row['max_ms']}"
        print(f"{row['door']:18} {row['n']:3}  {ours:>20}  {theirs:>20}")
    errors = {name: r["error"] for name, r in reports.items() if r.get("error")}
    print(f"late doors: {', '.join(late) or 'none'}" + (f"; errors: {errors}" if errors else ""))
    return 1 if late or errors else 0


if __name__ == "__main__":
    for signum in di.cluster.SIGNALS:
        signal.signal(signum, di.cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except di.cluster.Stop as stop:
        sys.exit(128 + stop.signum)
