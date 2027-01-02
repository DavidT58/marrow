#!/usr/bin/env python3
"""Block delay while clients send estimates of 16 full budgets without a pause.

    evaluate_load.py --marrow PATH [--mode run|serve] [--clients 20] [--window S] [--rounds N]

The network of api_load.py: a stock producer, Marrow with its built-in Ogmios, and a stock node
behind it, loopback only. Windows alternate between a baseline and the load. Each client keeps a
WebSocket and sends evaluateTransaction again as soon as it has the answer: 16 spends of a
PlutusV3 script that never ends, given as additional outputs, so that each estimate takes 16
full budgets. After the windows, 20 clients leave while their estimates wait, and then one more
client sends an estimate. At the end the relay is stopped while the clients still send.

Pass: under the load the median delay producer to relay stays below 20 ms and the maximum below
100 ms, each answer is the failure of all 16 scripts by their budget, the estimate after the
clients left takes less than 3 estimates alone plus 0.5 s, and the stop takes at most 2 s.
"""

import argparse
import ctypes
import hashlib
import json
import os
import re
import signal
import sys
import tempfile
import subprocess
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import api_load  # noqa: E402
from api_load import cluster, forkproof, genesis11, ogmios  # noqa: E402
import chain  # noqa: E402  bech32 of tools/clients

SCRIPTS = 16


def cbor(item):
    def head(major, value):
        if value < 24:
            return bytes([major << 5 | value])
        width = 1 if value < 0x100 else 2 if value < 0x10000 else 4 if value < 0x100000000 else 8
        return bytes([major << 5 | {1: 24, 2: 25, 4: 26, 8: 27}[width]]) + value.to_bytes(width, "big")

    if item is None:
        return b"\xf6"
    if item is True:
        return b"\xf5"
    if isinstance(item, int):
        return head(0, item)
    if isinstance(item, bytes):
        return head(2, len(item)) + item
    if isinstance(item, list):
        return head(4, len(item)) + b"".join(map(cbor, item))
    return head(5, len(item)) + b"".join(cbor(k) + cbor(v) for k, v in item.items())


def request():
    """The params of evaluateTransaction: 16 spends of a script that never ends."""
    # (program 1.1.0 [(lam x [x x]) (lam x [x x])])
    script = cbor(bytes.fromhex("010100323001001230010011"))
    address = b"\x70" + hashlib.blake2b(b"\x03" + script, digest_size=28).digest()
    owner = bytes([0xAA] * 32)
    body = {0: [[owner, i] for i in range(SCRIPTS)], 1: [], 2: 0}
    # Each redeemer is [spend, index, Constr 0 [], budget]; the budget is not used.
    redeemers = bytes([0x80 | SCRIPTS]) + b"".join(
        b"\x84" + cbor(0) + cbor(i) + bytes.fromhex("d87980") + cbor([1, 1]) for i in range(SCRIPTS))
    witnesses = b"\xa2" + cbor(5) + redeemers + cbor(7) + cbor([script])
    transaction = b"\x84" + cbor(body) + witnesses + b"\xf5\xf6"
    bech = chain.bech32("addr_test", address)
    outputs = [{"transaction": {"id": owner.hex()}, "index": i, "address": bech,
                "value": {"ada": {"lovelace": 5_000_000}}} for i in range(SCRIPTS)]
    return {"transaction": {"cbor": transaction.hex()}, "additionalUtxo": outputs}


BUDGET = re.compile(r"overspending the budget\.\nThe budget when the machine terminated was:\n"
                    r"\(\{cpu: (-?\d+)\n\| mem: (-?\d+)\}\)")


def expected(answer):
    """Ogmios 7 reports one 3012 for each spend, with the remaining CPU and memory."""
    error = answer.get("error")
    if not isinstance(error, dict) or error.get("code") != 3010:
        return False
    failures = error.get("data")
    if not isinstance(failures, list) or len(failures) != SCRIPTS:
        return False
    seen = set()
    for failure in failures:
        if not isinstance(failure, dict):
            return False
        validator, cause = failure.get("validator"), failure.get("error")
        if not isinstance(validator, dict) or validator.get("purpose") != "spend":
            return False
        if not isinstance(cause, dict) or cause.get("code") != 3012:
            return False
        index, data = validator.get("index"), cause.get("data")
        if type(index) is not int or not isinstance(data, dict):
            return False
        detail = data.get("validationError")
        left = isinstance(detail, str) and BUDGET.search(detail)
        if not left or min(map(int, left.groups())) >= 0:
            return False
        seen.add(index)
    return seen == set(range(SCRIPTS))


class Clients:
    def __init__(self, count, port):
        self.stop, self.lock = threading.Event(), threading.Lock()
        self.took, self.wrong, self.params, self.port = [], [], request(), port
        self.threads = [threading.Thread(target=self.send, daemon=True) for _ in range(count)]
        for thread in self.threads:
            thread.start()

    def send(self):
        try:
            with ogmios.Session(self.port, timeout=60) as session:
                while not self.stop.is_set():
                    sent = time.monotonic()
                    answer = session.call("evaluateTransaction", self.params)
                    with self.lock:
                        self.took.append(time.monotonic() - sent)
                        if not expected(answer) and len(self.wrong) < 5:
                            self.wrong.append(json.dumps(answer)[:600])
        except (OSError, ValueError, ogmios.ClientError) as error:
            with self.lock:
                if not self.stop.is_set():
                    self.wrong.append(f"{type(error).__name__}: {error}")

    def finish(self):
        self.stop.set()
        for thread in self.threads:
            thread.join(60)


def estimate_after_leave(count, port, wrong):
    """The time of one estimate alone, and of one after `count` clients left theirs."""
    params = request()

    def timed():
        with ogmios.Session(port, timeout=60) as session:
            sent = time.monotonic()
            answer = session.call("evaluateTransaction", params)
            elapsed = time.monotonic() - sent
            if not expected(answer):
                wrong.append(json.dumps(answer)[:1000])
            return elapsed

    alone = sorted(timed() for _ in range(3))[1]
    sessions = [ogmios.Session(port, timeout=60) for _ in range(count)]
    for session in sessions:
        session.frame(1, json.dumps({"jsonrpc": "2.0", "method": "evaluateTransaction",
                                     "params": params, "id": 0}).encode())
    time.sleep(0.2)
    for session in sessions:
        session.__exit__()
    return alone, timed()


class EvaluateLoad(api_load.ApiLoad):
    def apis_ready(self):
        self.apis = ("ogmios", "blockfrost")
        super().apis_ready()
        self.apis = ("evaluate",)

    def window(self, round_, condition):
        clients = Clients(self.options.clients, api_load.PORTS["ogmios"]) if condition == "evaluate" else None
        begin = time.monotonic()
        while time.monotonic() < begin + self.options.window:
            self.check_alive()
            time.sleep(0.5)
        end = time.monotonic()
        if clients:
            clients.finish()
        self.windows.append({"condition": condition, "begin": begin, "end": end, "clients": clients})
        cluster.log(f"round {round_ + 1}: {condition} done")
        self.pause(api_load.SETTLE)

    def report(self):
        timed_errors = []
        alone, after_leave = estimate_after_leave(self.options.clients, api_load.PORTS["ogmios"], timed_errors)
        # The stop of the relay while the clients send.
        clients = Clients(self.options.clients, api_load.PORTS["ogmios"])
        time.sleep(3)
        clients.stop.set()
        relay = self.nodes["relay"].process
        began = time.monotonic()
        relay.send_signal(signal.SIGTERM)
        relay.wait(30)
        stop_s = time.monotonic() - began

        made = api_load.recorded(self.observers["producer1"])[1]
        relayed = api_load.recorded(self.observers["relay"])[1]
        summary = {}
        for condition in ("baseline", "evaluate"):
            delays, missing, took, wrong = [], 0, [], []
            for window in self.windows:
                if window["condition"] != condition:
                    continue
                for block, at in made.items():
                    if window["begin"] <= at < window["end"]:
                        if block in relayed:
                            delays.append(1000 * (relayed[block] - at))
                        else:
                            missing += 1
                if window["clients"]:
                    took += window["clients"].took
                    wrong += window["clients"].wrong
            delays.sort()
            summary[condition] = {
                "blocks": len(delays), "missing": missing,
                "median_ms": round(delays[len(delays) // 2], 1) if delays else None,
                "p99_ms": round(delays[int(len(delays) * 0.99)], 1) if delays else None,
                "max_ms": round(delays[-1], 1) if delays else None,
            }
            if condition == "evaluate":
                wrong.extend(timed_errors)
                took.sort()
                summary[condition].update(
                    answers=len(took), wrong=wrong[:5],
                    answer_median_s=round(took[len(took) // 2], 3) if took else None)
        load = summary["evaluate"]
        passed = (load["blocks"] > 0 and not load["missing"] and load["median_ms"] < 20
                  and load["max_ms"] < 100 and load["answers"] > 0 and not load["wrong"] and stop_s <= 2
                  and after_leave < 3 * alone + 0.5)
        return {"verdict": "pass" if passed else "fail", "stop_s": round(stop_s, 3),
                "estimate_alone_s": round(alone, 3), "after_leave_s": round(after_leave, 3), **summary}


def inside(args, run):
    isolation = forkproof.isolation()
    if isolation["routes"]:
        cluster.log(f"not a private network namespace: {isolation}")
        return 125
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the nodes get no capabilities
    os.umask(0o077)
    network = argparse.Namespace(
        producers=1, relay="marrow", marrow=args.marrow, scenario="api-load", k=api_load.K, f=api_load.F,
        epoch=api_load.EPOCH, conway_epoch=0, magic=api_load.MAGIC, delay=0, keep=None, tx=False)
    lab = EvaluateLoad(args, network, run, *cluster.pinned_inputs(), None)
    status, report = 125, {}
    try:
        lab.execute()
        report = lab.report()
        status = 0 if report["verdict"] == "pass" else 1
    except (forkproof.Stopped, cluster.NodeExit, cluster.Stop) as error:
        cluster.log(f"stopped: {error}")
        lab.log_tails()
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        lab.close()
    print(json.dumps(report, indent=1), flush=True)
    return status


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--marrow", dest="binary", required=True, type=Path)
    parser.add_argument("--mode", choices=("run", "serve"), default="run")
    parser.add_argument("--clients", type=int, default=20)
    parser.add_argument("--window", type=int, default=45)
    parser.add_argument("--rounds", type=int, default=2)
    args = parser.parse_args(argv)
    args.binary = args.binary.resolve()
    args.marrow, args.relay = args.binary, "marrow"
    args.reconnecting, args.rate, args.late_ms = 0, 1.0, 1000
    cluster.NODE_RELEASE = genesis11.NODE_RELEASE
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    genesis11.pinned_inputs()
    cluster.pinned_inputs()
    mount = tempfile.mkdtemp(prefix="marrow-evaluateload.")
    try:
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, cluster.MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    sys.exit(main(sys.argv[1:]))
