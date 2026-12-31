#!/usr/bin/env python3
"""A relay with a limit of 128 descriptors under 500 connections on each listener, in the private
network of inbound_load.py.

    inbound_flood.py --marrow BUNDLE run cardano

The relay serves ChainSync to one node-to-node and one node-to-client follower. Then 500 dialers
hold connections on each of its listeners (node-to-node, node socket, metrics and, for Marrow,
Ogmios and Blockfrost), and dial again when one closes. Then they leave. After that the limit drops
to the descriptors it holds, while blocks arrive, and it is killed. Each line of output says whether
the relay stayed up and served the followers, whether it took new clients after the flood, how often
it logged that it waited, what a start with 16 descriptors gives, and whether it then restarts with
--validate-db on the same database."""

import argparse
import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import inbound_load as load
import peers

FLOOD, HOLD, LIMIT = 500, 30, 128
METRICS, OGMIOS, BLOCKFROST = 12798, 1337, 3100
LOCAL = 5


async def follower(lab, path, seen):
    """A node-to-client ChainSync client of the socket at `path`."""
    reader, writer = await asyncio.open_unix_connection(path)
    magic = lab.chain.args.magic
    writer.write(peers.frame(0, [0, {0x8000 + v: [magic, False] for v in range(16, 21)}]))
    raw, streams = bytearray(), {}
    try:
        while data := await reader.read(1 << 16):
            raw += data
            for number, payload in peers.segments(raw):
                stream = streams.setdefault(number, bytearray())
                stream += payload
                while stream:
                    try:
                        message, end = peers.decode(stream)
                    except peers.Truncated:
                        break
                    del stream[:end]
                    if number == 0:
                        assert message[0] == 1, message
                        seen.append("handshake")
                        writer.write(peers.frame(LOCAL, [4, [lab.points[-1]]]))
                    elif number == LOCAL and message[0] != 1:
                        if message[0] == 2:
                            seen.append(time.monotonic())
                        writer.write(peers.frame(LOCAL, [0]))
    finally:
        writer.close()


async def dialer(connect, hello, stop, held):
    """Hold one connection, and dial again 0.5 s after it closes."""
    while not stop.is_set():
        try:
            reader, writer = await asyncio.wait_for(connect(), 5)
        except (OSError, TimeoutError):
            await asyncio.sleep(0.5)
            continue
        held.add(writer)
        try:
            if hello:
                writer.write(hello)
            while await reader.read(4096):
                pass
        except OSError:
            pass
        held.discard(writer)
        writer.close()
        await asyncio.sleep(0.5)


async def get(port, path):
    """The status line of GET `path`, or why there is none."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 10)
        writer.write(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
        line = await asyncio.wait_for(reader.readline(), 10)
        writer.close()
        return line.decode().strip()
    except (OSError, TimeoutError) as error:
        return f"{type(error).__name__}"


async def joins(lab):
    """A new node-to-node client gets a handshake and the newest header."""
    client = load.Client(lab.chain.args.magic, "127.3.0.1")
    point = lab.points[-1]
    task = asyncio.create_task(client.run(load.RELAY, lambda: [point]))
    end = time.monotonic() + 30
    while time.monotonic() < end and not client.headers and not task.done():
        await asyncio.sleep(0.2)
    task.cancel()
    if client.writer:
        client.writer.close()
    return bool(client.headers)


async def case(lab, kind):
    socket = str(lab.chain.socket("relay"))
    api = () if kind == "cardano" else ("--ogmios-port", str(OGMIOS), "--blockfrost-port", str(BLOCKFROST))
    wrap = ("prlimit", f"--nofile={LIMIT}:{LIMIT}", "--")
    child = lab.relay(kind, 0, None, metrics=METRICS, extra=api, wrap=wrap)
    result = {"relay": kind, "limit": LIMIT, "flood_per_listener": FLOOD}
    magic = lab.chain.args.magic
    tasks = []
    try:
        await lab.synced(child)
        first = load.Client(magic, "127.3.0.2")
        tasks.append(asyncio.create_task(first.run(load.RELAY, lambda: [lab.points[-1]])))
        local = []
        tasks.append(asyncio.create_task(follower(lab, socket, local)))
        await lab.until(lambda: first.headers and len(local) > 1, 60, "header at both followers", child)
        fds = lambda: len(os.listdir(f"/proc/{child.pid}/fd"))
        result["fds_idle"] = fds()
        stop, held = asyncio.Event(), set()
        versions = {v: [magic, True, 0, False] for v in (14, 15)}
        local_versions = {0x8000 + v: [magic, False] for v in range(16, 21)}
        listeners = [(lambda: asyncio.open_connection("127.0.0.1", load.RELAY), peers.frame(0, [0, versions])),
                     (lambda: asyncio.open_unix_connection(socket), peers.frame(0, [0, local_versions])),
                     (lambda: asyncio.open_connection("127.0.0.1", METRICS), None)]
        if kind != "cardano":
            listeners += [(lambda port=port: asyncio.open_connection("127.0.0.1", port), None)
                          for port in (OGMIOS, BLOCKFROST)]
        flood = [asyncio.create_task(dialer(connect, hello, stop, held))
                 for connect, hello in listeners for _ in range(FLOOD)]
        before = (len(first.headers), len(local))
        most = 0
        for _ in range(HOLD * 2):
            await asyncio.sleep(0.5)
            if child.poll() is not None:
                break
            most = max(most, fds())
        result.update(alive=child.poll() is None, fds_most=most,
                      headers_in_flood=[len(first.headers) - before[0], len(local) - before[1]])
        stop.set()
        for writer in list(held):
            writer.close()
        await asyncio.wait(flood, timeout=15)
        for task in flood:
            task.cancel()
        await asyncio.sleep(5)
        after = (len(first.headers), len(local))
        await asyncio.sleep(10)
        result.update(followers_open=[first.closed is None, not tasks[1].done()],
                      headers_after=[len(first.headers) - after[0], len(local) - after[1]],
                      new_node_to_node=await joins(lab), metrics=await get(METRICS, "/metrics"))
        if kind != "cardano":
            result.update(ogmios=await get(OGMIOS, "/health"), blockfrost=await get(BLOCKFROST, "/health"))
        if child.poll() is not None:
            raise load.cluster.Failure(f"the relay stopped with status {child.returncode}")
        held = fds()  # leave (almost) no free descriptor while blocks arrive
        subprocess.run(["prlimit", f"--pid={child.pid}", f"--nofile={held}:{held}"], check=True)
        before = len(first.headers)
        await asyncio.sleep(20)
        result["no_free_descriptor"] = {"alive": child.poll() is None,
                                        "headers": len(first.headers) - before}
        child.kill()
    except load.cluster.Failure as error:
        result["error"] = str(error)
        lab.tail("relay")
    finally:
        for task in tasks:
            task.cancel()
        lab.stop(child)
    lines = (lab.run / "relay/node.log").read_text(errors="replace").splitlines()
    result["waited_lines"] = sum("accepting stopped" in line for line in lines)
    result["said"] = [line[:200] for line in lines
                      if "descriptor" in line.lower() or "Too many open files" in line][:3]
    short = lab.relay(kind, 0, None, extra=("--validate-db",),
                      wrap=("prlimit", "--nofile=16:16", "--"))
    await asyncio.sleep(20)
    text = (lab.run / "relay/node.log").read_text(errors="replace").strip().splitlines()
    result["start_at_16"] = {"status": short.poll(), "said": text[-1][:160] if text else ""}
    lab.stop(short)
    again = lab.relay(kind, 0, None, extra=("--validate-db",))
    try:
        await lab.synced(again)
        result["restart_validates_and_follows"] = True
    except load.cluster.Failure as error:
        result["restart_validates_and_follows"] = str(error)
        lab.tail("relay")
    finally:
        lab.stop(again)
    print(json.dumps(result), flush=True)


async def run_cases(args, run):
    lab = load.Lab(args, run)
    try:
        await lab.start()
        for kind in args.case:
            load.log(f"flood {kind}")
            await case(lab, kind)
    finally:
        for child in lab.processes:
            if child.poll() is None:
                lab.stop(child)


if __name__ == "__main__":
    sys.exit(load.main(sys.argv[1:], run_cases, __file__))
