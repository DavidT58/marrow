#!/usr/bin/env python3
"""Paired read benchmark of one data API, Ogmios or Blockfrost: Marrow against Dingo.

    workload.py freeze DRAFT MANIFEST [--oracle URL] [--source TEXT]
    workload.py run MANIFEST REPORT --marrow URL --dingo URL
        [--marrow-pid PID]... [--dingo-pid PID]... [--marrow-data DIR] [--dingo-data DIR]
        [--probe]
    workload.py grade REPORT

Servers and oracle listen on the private loopback: http://127.0.0.1:PORT[/PREFIX] (Blockfrost
normally has the prefix /api/v0; a WebSocket has none). The driver sends read requests only.

A manifest fixes the API, the exact chain point, each request and its expected answer, the
ordered mix of the common and of the large reads, and the load: transport, connection reuse,
concurrency, offered rates, run time, latency and error limits. freeze turns a draft (schema
marrow-api-draft/1) into a manifest: it replaces each expected "value" or "body_file" by the
digest of its canonical JSON and takes what a draft does not give from the --oracle server
at the same point. --source says where the expected values come from.

run asks both servers each request (a warm-up call, then the counted one). A request that
Dingo does not answer correctly gets no ratio: both servers replay the mixes without it. Each
round then runs, for each workload, both servers in alternate order. First the latency run:
the same requests at the same times (open loop: request n is due at n/rate; `concurrency`
load processes, each with one connection and one request in flight; the latency counts from
the due time if no connection was free). Then a search of the highest offered rate within the
limits (the ladder, then bisection). The servers must stay at the point; run checks their tip
before the load and after each part.
For a speed verdict, use Vector mainnet data and give both server PIDs and data folders. The
servers need the same CPUs, separate from the client. In each step, work outside the lab may
use at most 5% of the server CPUs, 5% of all CPUs of the host and 20 MB/s of the disk of
the server's data, the limits of the sync benchmark (tools/sync/report.py). The lab is the
unit of nodes.lab_unit that holds this driver and both servers: a delegated system service, as
paired.py needs. A step with more is void: run measures it again, up to four times, whatever
its result was. The report keeps each void try, and a wrong answer in it still counts. A
step without one of these measurements makes the verdict unproven; the answers are still
checked. A busy response can bound a rate. An incorrect response or a restart invalidates
the comparison, even in a step above the sustained rate.

The grade follows ROADMAP "Data APIs", for common and for large reads: median p95 at most 80%
of Dingo's, sustained correct responses per second at least 120%, no p99 regression. A wrong,
failed or late answer is infinitely slow. The verdict is unproven if anything that the
comparison needs is missing or unreliable. Exit status: 0 pass, 1 fail, 2 unproven or refused
input.

Not covered: a moving tip and rollbacks, relay propagation under load, index delay,
evaluation and submission.
"""
import argparse
from collections import Counter
import contextlib
from decimal import Decimal
import hashlib
import json
import math
import multiprocessing
import os
from pathlib import Path
import platform
import re
import socket
import statistics
import sys
import time
from urllib.parse import urlsplit

sys.dont_write_bytecode = True  # leave the worktree of the lab modules unchanged
ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools" / name) for name in ("clients", "reference", "sync")]
import nodes  # noqa: E402
import ogmios  # noqa: E402
import report as sync_report  # noqa: E402

DRAFT_SCHEMA = "marrow-api-draft/1"
MANIFEST_SCHEMA = "marrow-api-manifest/1"
REPORT_SCHEMA = "marrow-api-report/1"
TARGETS = ("marrow", "dingo")
CLASSES = ("common", "large")
READS = ("queryLedgerState/", "queryNetwork/")  # the Ogmios methods that a manifest may send
P95_MOST = 0.80
SUSTAINED_LEAST = 1.20
MIN_ROUNDS = 4  # and even, so that each server runs first equally often
MIN_SAMPLES = 100  # below this a p99 is a single request
RESOLUTION = 1.025  # default largest gap between the highest passing and the lowest failing rate
BUSY_CLIENT = 0.8  # of one CPU for one load process, or of all of the driver's CPUs
# What work outside the lab may use in one step (the sync benchmark's limits), how more
# reads in a report, and what a missing value lacks.
QUIET = {key: (sync_report.QUIET[key][0], used, lacking) for key, used, lacking in (
    ("foreign_cpu_fraction", "{:.1%} of the server CPUs", "competing CPU use"),
    ("host_foreign_cpu_fraction", "{:.1%} of all CPUs of the host", "other CPU use on the host"),
    ("foreign_disk_mb_s", "{:.1f} MB/s of the server's disk", "other disk work"))}
VOID_MOST = 4  # tries of one step that may be lost to such work
EXIT = {"pass": 0, "fail": 1, "unproven": 2}
FAILURES = (OSError, ValueError, ogmios.ClientError)  # ValueError: a malformed answer
NOTHING = object()  # no JSON value


class Refused(Exception):
    """The input or the setup cannot give a comparison."""


def require(condition, message):
    if not condition:
        raise Refused(message)


def fields(value, name, required, optional=()):
    require(isinstance(value, dict), f"{name} is not an object")
    require(not (missing := set(required) - value.keys()), f"{name} lacks {sorted(missing)}")
    require(not (unknown := value.keys() - set(required) - set(optional)),
            f"{name} has unknown members {sorted(unknown)}")


def number(value, name, least, kind=(int, float)):
    require(isinstance(value, kind) and not isinstance(value, bool) and least <= value < math.inf,
            f"{name} must be {'an integer' if kind is int else 'a number'} of at least {least}")


def validate(manifest, frozen):
    """Refuse a manifest, or with frozen=False a draft, that cannot give a comparison."""
    fields(manifest, "manifest", ("schema", "api", "point", "requests", "workloads", "load"),
           ("network", "source"))
    schema = MANIFEST_SCHEMA if frozen else DRAFT_SCHEMA
    require(manifest["schema"] == schema, f"the schema must be {schema}: "
            + ("run takes a frozen manifest" if frozen else "freeze takes a draft"))
    api = manifest["api"]
    require(api in ("blockfrost", "ogmios"), "api must be blockfrost or ogmios")
    require(not frozen or manifest.get("source"), "no source of the expected values")
    point = manifest["point"]
    fields(point, "point", ("slot", "id"), ("height",))
    number(point["slot"], "point.slot", 0, int)
    require(isinstance(point["id"], str) and re.fullmatch("[0-9a-f]{64}", point["id"]),
            "point.id must be a block hash of 64 hex digits")
    if "height" in point:
        number(point["height"], "point.height", 0, int)
    requests = manifest["requests"]
    require(isinstance(requests, dict) and requests, "requests must be a non-empty object")
    for name, entry in requests.items():
        validate_request(api, name, entry, frozen)

    load = manifest["load"]
    fields(load, "load", ("transport", "persistent", "concurrency", "timeout_ms", "rounds"),
           ("acquire", "settle_s", "max_lag_ms"))
    require(load["transport"] in ("http", "websocket"), "load.transport: http or websocket")
    require(isinstance(load["persistent"], bool) and isinstance(load.get("acquire", False), bool),
            "load.persistent and load.acquire must be booleans")
    if load["transport"] == "websocket":
        require(api == "ogmios" and load["persistent"],
                "only Ogmios has WebSockets, and their sessions persist")
    else:
        require(not load.get("acquire"), "only a WebSocket session can acquire the point")
    for name in ("concurrency", "timeout_ms", "rounds"):
        number(load[name], f"load.{name}", 1, int)
    require(load["concurrency"] <= 256, "load.concurrency: at most 256 load processes")
    number(load.get("settle_s", 1), "load.settle_s", 0)
    number(load.get("max_lag_ms", 5), "load.max_lag_ms", 0)

    workloads = manifest["workloads"]
    require(isinstance(workloads, dict) and workloads and workloads.keys() <= set(CLASSES),
            "workloads are common and large")
    for name, spec in workloads.items():
        fields(spec, name, ("mix", "rate", "duration_s", "warmup", "limits"),
               ("ladder", "resolution"))
        require(isinstance(spec["mix"], list) and spec["mix"]
                and all(item in requests for item in spec["mix"]),
                f"{name}.mix must list requests")
        number(spec["rate"], f"{name}.rate", 0.1)
        number(spec["duration_s"], f"{name}.duration_s", 0.001)
        number(spec["warmup"], f"{name}.warmup", 0, int)
        limits = spec["limits"]
        fields(limits, f"{name}.limits", ("p95_ms", "p99_ms"), ("error_ratio",))
        number(limits["p95_ms"], f"{name}.limits.p95_ms", 0.001)
        number(limits["p99_ms"], f"{name}.limits.p99_ms", 0.001)
        number(limits.get("error_ratio", 0), f"{name}.limits.error_ratio", 0)
        ladder = spec.get("ladder", [])
        require(isinstance(ladder, list), f"{name}.ladder must be a list")
        for rate in ladder:
            number(rate, f"{name}.ladder", 0.1)
        require(ladder == sorted(set(ladder)), f"{name}.ladder must rise")
        number(spec.get("resolution", RESOLUTION), f"{name}.resolution", 1.01)
    unused = requests.keys() - {item for spec in workloads.values() for item in spec["mix"]}
    require(not unused, f"requests in no mix: {sorted(unused)}")


def validate_request(api, name, entry, frozen):
    require(re.fullmatch(r"[A-Za-z0-9._-]+", name), f"bad request name {name!r}")
    if api == "blockfrost":
        fields(entry, name, ("path", "expect"), ("ignore", "unordered"))
        require(isinstance(entry["path"], str) and re.fullmatch(r"/[!\"$-~]*", entry["path"]),
                f"{name}.path must start with / and have no space or #")
    else:
        fields(entry, name, ("method", "expect"), ("params", "ignore", "unordered"))
        require(str(entry["method"]).startswith(READS), f"{name}: only ledger and network queries")
        require(isinstance(entry.get("params", {}), dict), f"{name}.params must be an object")
    for rule in ("ignore", "unordered"):
        paths = entry.get(rule, [])
        require(isinstance(paths, list) and all(
            isinstance(path, str) and (path.startswith("/") or path == "" and rule == "unordered")
            for path in paths), f"{name}.{rule} must list JSON pointers")
    expect = entry["expect"]
    given = () if frozen else ("value", "body_file")
    if api == "blockfrost":
        fields(expect, f"{name}.expect", ("status",), ("digest", *given))
        number(expect["status"], f"{name}.expect.status", 200, int)
        require(not frozen or expect["status"] >= 300 or "digest" in expect,
                f"{name}: no expected body")
    else:
        fields(expect, f"{name}.expect", (), ("digest", "error_code", *given))
        require(not frozen or "digest" in expect or "error_code" in expect,
                f"{name}: no expected answer")
    require(len(expect.keys() & {"digest", "value", "body_file"}) <= 1,
            f"{name}: give one of digest, value and body_file")
    if "digest" in expect:
        require(re.fullmatch("sha256:[0-9a-f]{64}", str(expect["digest"])), f"{name}: bad digest")


def parse(data):
    """JSON with exact numbers; a duplicate member or a non-finite number is an error."""
    def members(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("duplicate object member")
        return value

    def constant(text):
        raise ValueError(f"not JSON: {text}")

    return json.loads(data, parse_float=Decimal, parse_constant=constant,
                      object_pairs_hook=members)


def canonical(value):
    """One text for each JSON value: sorted members, numbers by value and not by spelling."""
    if isinstance(value, dict):
        return "{%s}" % ",".join(f"{json.dumps(key)}:{canonical(value[key])}"
                                 for key in sorted(value))
    if isinstance(value, list):
        return "[%s]" % ",".join(map(canonical, value))
    if isinstance(value, bool) or not isinstance(value, (int, Decimal)):
        return json.dumps(value)
    sign, digits, exponent = Decimal(value).as_tuple()
    text = "".join(map(str, digits)).rstrip("0")
    if not text:
        return "0"
    return f"{'-' * sign}{text}e{exponent + len(digits) - len(text)}"


def pointer(path):
    return [part.replace("~1", "/").replace("~0", "~") for part in path.split("/")[1:]]


def walk(node, parts):
    """The values at a JSON pointer, where * matches each member."""
    if not parts:
        yield node
        return
    head, rest = parts[0], parts[1:]
    if isinstance(node, dict):
        children = node.values() if head == "*" else [node[head]] if head in node else []
    elif isinstance(node, list):
        children = (node if head == "*"
                    else node[int(head):int(head) + 1] if head.isdigit() else [])
    else:
        children = []
    for child in children:
        yield from walk(child, rest)


def digest(value, entry):
    """The digest of an answer under the frozen comparison rules of its request."""
    for path in entry.get("ignore", ()):
        *parents, last = pointer(path)
        for node in walk(value, parents):
            if isinstance(node, dict):
                node.pop(last, None)
    for path in sorted(entry.get("unordered", ()), key=lambda path: -len(pointer(path))):
        for node in walk(value, pointer(path)):
            if isinstance(node, list):
                node.sort(key=canonical)
    return "sha256:" + hashlib.sha256(canonical(value).encode()).hexdigest()


def judge(api, name, entry, status, body):
    """(outcome, status label, digest) of one answer against its frozen expectation."""
    expect = entry["expect"]
    try:
        value = parse(body)
    except ValueError:
        value = NOTHING
    if api == "blockfrost":
        label, want = str(status), expect["status"]
        error_object = isinstance(value, dict) and value.get("status_code") == status
        if status != want:
            no_route = status in (405, 501) or status == 404 and not error_object
            return ("unavailable" if want < 300 and no_route else "status"), label, None
        if "digest" not in expect:  # an expected error: its text is free, its shape is not
            return ("ok" if error_object else "wrong"), label, None
        if value is NOTHING:
            return "wrong", label, None
        got = digest(value, entry)
        return ("ok" if got == expect["digest"] else "wrong"), label, got
    label = "ws" if status is None else str(status)
    if not (isinstance(value, dict) and value.get("jsonrpc") == "2.0" and value.get("id") == name
            and ("result" in value) != ("error" in value)):
        return ("unavailable" if status in (404, 405, 501) else "protocol"), label, None
    if "error" in value:
        error = value["error"] if isinstance(value["error"], dict) else {}
        label = f"rpc:{error.get('code')}"
        if "error_code" not in expect:
            return ("unavailable" if error.get("code") == -32601 else "status"), label, None
        got = digest(error.get("data"), entry) if "digest" in expect else None
        right = error.get("code") == expect["error_code"] and got == expect.get("digest")
        return ("ok" if right else "wrong"), label, got
    if "error_code" in expect:
        return "wrong", label, None
    if status not in (None, 200):
        return "status", label, None
    got = digest(value["result"], entry)
    return ("ok" if got == expect["digest"] else "wrong"), label, got


def rpc(method, ident, params=None):
    request = {"jsonrpc": "2.0", "method": method, "id": ident}
    if params is not None:
        request["params"] = params
    return json.dumps(request, separators=(",", ":")).encode()


def request_of(api, name, entry):
    """The frozen request: (HTTP method, path below the base URL, body)."""
    if api == "blockfrost":
        return "GET", entry["path"], None
    return "POST", "/", rpc(entry["method"], name, entry.get("params"))


class Http:
    """One HTTP/1.1 connection; without persistence, a new one for each request.

    Minimal on purpose: http.client spends about 150 µs of CPU on each answer, more than a
    fast server takes, and every latency would hold that time."""

    def __init__(self, port, prefix, timeout, persistent):
        self.port, self.prefix, self.timeout, self.persistent = port, prefix, timeout, persistent
        self.socket = self.stream = None

    def open(self):
        if self.persistent and self.socket is None:
            self.connect()

    def connect(self):
        self.socket = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.stream = self.socket.makefile("rb")

    def exchange(self, request):
        method, path, body = request
        head = [f"{method} {self.prefix}{path} HTTP/1.1", f"Host: 127.0.0.1:{self.port}",
                "Accept: application/json"]
        if body is not None:
            head += ["Content-Type: application/json", f"Content-Length: {len(body)}"]
        if not self.persistent:
            head.append("Connection: close")
        message = "\r\n".join(head).encode() + b"\r\n\r\n" + (body or b"")
        reused = self.socket is not None
        try:
            return self.send(message)
        except (BrokenPipeError, ConnectionResetError):
            self.close()
            if not reused:
                raise
            return self.send(message)  # a server may close an idle connection at any time

    def send(self, message):
        if self.socket is None:
            self.connect()
        self.socket.sendall(message)
        version, status = self.line().split(maxsplit=2)[:2]
        length, chunked, closing = None, False, version != b"HTTP/1.1"
        while (line := self.line()) not in (b"\r\n", b"\n"):
            name, _, value = line.partition(b":")
            name, value = name.strip().lower(), value.strip().lower()
            if name == b"content-length":
                length = int(value)
            elif name == b"transfer-encoding":
                chunked = value.endswith(b"chunked")
            elif name == b"connection":
                closing = value == b"close"
        if chunked:
            data = self.chunks()
        elif length is not None:
            data = self.read(length)
        else:
            data, closing = self.stream.read(), True
        if closing or not self.persistent:
            self.close()
        return int(status), data

    def line(self):
        line = self.stream.readline()
        if not line.endswith(b"\n"):
            raise ConnectionResetError("the server closed the connection")
        return line

    def read(self, count):
        data = self.stream.read(count)
        if len(data) != count:
            raise ConnectionResetError("the server closed the connection")
        return data

    def chunks(self):
        data = bytearray()
        while size := int(self.line().split(b";")[0], 16):
            data += self.read(size)
            self.line()
        while self.line() not in (b"\r\n", b"\n"):  # trailers
            pass
        return data

    def close(self):
        if self.socket is not None:
            self.stream.close()
            self.socket.close()
            self.socket = self.stream = None


def receive(session):
    """One WebSocket message, undecoded: ogmios.Session.receive would decode it in the timing."""
    message = bytearray()
    while True:
        first, second = session.read(2)
        length = second & 0x7F
        if length >= 126:
            length = int.from_bytes(session.read(2 if length == 126 else 8), "big")
        payload = session.read(length)
        if first & 0x0F == 8:
            raise ogmios.ClientError(f"the server closed the WebSocket: {payload[2:][:200]!r}")
        if first & 0x0F == 9:
            session.frame(10, payload)
        elif first & 0x0F != 10:
            message += payload
            if first & 0x80:
                return message


class WebSocket:
    """One Ogmios WebSocket session, which first acquires the point if `acquire` names it."""

    def __init__(self, port, timeout, acquire):
        self.port, self.timeout, self.acquire, self.session = port, timeout, acquire, None

    def open(self):
        self.session = ogmios.Session(self.port, self.timeout)
        if self.acquire:
            self.session.frame(1, rpc("acquireLedgerState", "acquire", {"point": self.acquire}))
            answer = receive(self.session)
            try:
                point = parse(answer)["result"]["point"]
                acquired = all(point[key] == value for key, value in self.acquire.items())
            except (ValueError, LookupError, TypeError):
                acquired = False
            if not acquired:
                self.close()
                raise ogmios.ClientError(f"the point was not acquired: {bytes(answer[:300])!r}")

    def exchange(self, request):
        if self.session is None:
            self.open()
        self.session.frame(1, request[2])
        return None, receive(self.session)

    def close(self):
        if self.session is not None:
            self.session.__exit__(None, None, None)
            self.session = None


def loopback(url, name):
    """(port, path prefix) of a server on the private loopback; anything else is refused."""
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        port = None
    require(parts.scheme == "http" and port and parts.netloc == f"127.0.0.1:{port}"
            and not parts.query and not parts.fragment,
            f"{name} must be http://127.0.0.1:PORT[/PREFIX], not {url}")
    return port, parts.path.rstrip("/")


def connector(manifest, port, prefix, factor=1, acquire=True):
    """A new session to one server with the transport of the manifest."""
    load, point = manifest["load"], manifest["point"]
    timeout = load["timeout_ms"] / 1000 * factor
    if load["transport"] == "http":
        return Http(port, prefix, timeout, load["persistent"])
    require(not prefix, "a WebSocket URL has no path")
    pinned = acquire and load.get("acquire")
    return WebSocket(port, timeout, {"slot": point["slot"], "id": point["id"]} if pinned else None)


def at_point(manifest, session):
    """None at the frozen point, else (moved, reason); moved is False when no tip came."""
    point = manifest["point"]
    if manifest["api"] == "blockfrost":
        want = {"slot": point["slot"], "hash": point["id"]}
        if "height" in point:
            want["height"] = point["height"]
        checks = [("/blocks/latest", ("GET", "/blocks/latest", None), want)]
    else:
        checks = [(method, ("POST", "/", rpc(method, "point")),
                   {"slot": point["slot"], "id": point["id"]})
                  for method in ("queryNetwork/tip", "queryLedgerState/tip")]
        if "height" in point:
            method = "queryNetwork/blockHeight"
            checks.append((method, ("POST", "/", rpc(method, "point")), point["height"]))
    try:
        for name, request, want in checks:
            status, data = session.exchange(request)
            got = parse(data)
            if manifest["api"] == "ogmios":
                got = got.get("result") if isinstance(got, dict) else None
            if status not in (None, 200) or got is None:
                return False, f"{name} gives HTTP {status} and no tip"
            if isinstance(want, dict) and isinstance(got, dict):
                got = {key: got.get(key) for key in want}
            if got != want:
                return True, f"{name} is {str(got)[:200]}, not {want}"
    except FAILURES as error:
        return False, f"no tip: {error}"
    finally:
        session.close()
    return None


def process_times(pids):
    """(CPU ticks, start time) of each process, or None for one that is gone."""
    found = {}
    for pid in pids:
        try:
            stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        except (FileNotFoundError, ProcessLookupError):
            found[pid] = None
            continue
        gone = stat[0] in ("Z", "X")
        found[pid] = None if gone else (int(stat[11]) + int(stat[12]), int(stat[19]))
    return found


def cpu_seconds(before, after):
    """CPU time of all processes between two samples; None if one exited or restarted."""
    if any(first is None or after[pid] is None or after[pid][1] != first[1]
           for pid, first in before.items()):
        return None
    return sum(after[pid][0] - first[0] for pid, first in before.items()) / os.sysconf("SC_CLK_TCK")


def cpu_set(pids):
    """CPUs available to the processes of one server at the start of the run."""
    return sorted(set().union(*(os.sched_getaffinity(pid) for pid in pids)))


def lab_of(pids):
    """The unit that holds this driver, the processes `pids` and nothing else (nodes.lab_unit),
    so that all other use of the host is other work. None without one: in a login session, or
    with a server outside the unit."""
    try:
        unit = nodes.lab_unit(nodes.cgroup_of("self"))
        if unit is not None and all(nodes.cgroup_of(pid).is_relative_to(unit) for pid in pids):
            return unit
    except (OSError, IndexError):  # no cgroup version 2 to read
        pass
    return None


def counters(cpus, lab, disk):
    """Running totals around a step: the time, the busy time of the server CPUs, and the CPU
    time of the host and the bytes on the disk outside the lab (NaN without a proof)."""
    return (time.monotonic(), nodes.busy_seconds(cpus), nodes.other_cpu_seconds(lab),
            nodes.other_disk_bytes(lab, disk))


def foreign_work(before, after, used, cpus):
    """The QUIET values of the step between two counters(); None without a proof. `used` is
    the CPU time of the target's processes on the server `cpus`."""
    window, busy, others, traffic = (stop - start for start, stop in zip(before, after))

    def share(amount, capacity):
        return None if math.isnan(amount) else max(0, amount) / window / capacity

    return {"foreign_cpu_fraction": share(busy - used, len(cpus)) if cpus and used is not None
            else None,
            "host_foreign_cpu_fraction": share(others, os.cpu_count()),
            "foreign_disk_mb_s": share(traffic, 1e6)}


def percentile(latency_us, percent):
    """The nearest-rank percentile in ms; a request without a correct answer is infinitely slow."""
    ordered = sorted(math.inf if value < 0 else value for value in latency_us)
    return ordered[(percent * len(ordered) + 99) // 100 - 1] / 1000


def load_worker(pipe, inherited, connect, counter, order, requests):
    """One load process with its own connection; it runs each phase that the parent sends."""
    for other in inherited:  # the parent's ends, so that its exit ends the pipe
        other.close()
    session = connect()
    with contextlib.suppress(*FAILURES):  # the load records what cannot connect
        session.open()
    pipe.send(None)
    clock = time.perf_counter
    latest = {}  # request -> its last answer body: identical answers are passed back once
    for first, stop, begin, rate, last in iter(pipe.recv, None):
        results, free, used = [], begin, time.process_time()
        while True:
            with counter.get_lock():
                n = counter.value
                counter.value = n + 1
            if n >= stop:
                break
            due = begin + (n - first) / rate
            now = clock()
            if now > last:
                continue  # an overloaded server: the rest stays unsent
            if due > now:
                time.sleep(due - now)
            sent = clock()
            try:
                status, body = session.exchange(requests[order[n]])
            except FAILURES as error:
                done = clock()
                session.close()
                answer = "timeout" if isinstance(error, TimeoutError) else "error"
            else:
                done = clock()
                if latest.get(order[n]) == body:
                    body = latest[order[n]]
                else:
                    latest[order[n]] = body
                answer = status, body
            lag = max(0, round((sent - max(due, free)) * 1e6))
            results.append((n, answer, done - sent + max(0.0, free - due), lag, done))
            free = done
        pipe.send((results, time.process_time() - used))
    session.close()


def drive(connect, workers, order, requests, rate, timeout, judge_one, warmup=0, pids=(), cpus=(),
          lab=None, disk=None):
    """Send order[n] at the offered rate from `workers` processes, each with one connection and
    one request in flight. The first `warmup` requests are not measured.

    A latency runs from the send. A request that found no free connection when it was due also
    counts that wait, so a slow server cannot hide its queue. The time a load process needs to
    wake up is the lag, not a latency. Threads would share one interpreter lock, which adds
    milliseconds at a few thousand requests per second. Answers are checked after the run."""
    context = multiprocessing.get_context("fork")
    counter = context.Value("q", 0)
    pipes, processes = [], []

    def phase(first, stop):
        counter.value = first
        begin = time.perf_counter() + 0.02
        last = begin + (stop - first) / rate + timeout
        for pipe in pipes:
            pipe.send((first, stop, begin, rate, last))
        return begin, [pipe.recv() for pipe in pipes]

    try:
        for _ in range(workers):
            ours, theirs = context.Pipe()
            process = context.Process(
                target=load_worker, daemon=True,
                args=(theirs, [*pipes, ours], connect, counter, order, requests))
            process.start()
            theirs.close()
            pipes.append(ours)
            processes.append(process)
        for pipe in pipes:
            pipe.recv()  # connected
        if warmup:
            phase(0, warmup)
        start = counters(cpus, lab, disk)
        before = process_times(pids)
        begin, answers = phase(warmup, len(order))
        used = cpu_seconds(before, process_times(pids))
        foreign = foreign_work(start, counters(cpus, lab, disk), used, cpus)
        for pipe in pipes:
            pipe.send(None)
    except (EOFError, BrokenPipeError) as error:  # not a verdict on a server
        raise Refused("a load process failed; its traceback is above") from error
    finally:
        for pipe in pipes:
            pipe.close()
        for process in processes:
            process.join(10)
            if process.is_alive():
                process.kill()

    count = len(order) - warmup
    latency = [-1] * count  # microseconds; -1 without a correct answer
    labels, lags, end = [("unsent", "-")] * count, [0] * count, begin
    for results, _ in answers:
        for n, answer, elapsed, lag, done in results:
            measured = n - warmup
            lags[measured], end = lag, max(end, done)
            if isinstance(answer, str):
                labels[measured] = answer, "-"
                continue
            outcome, label, _ = judge_one(order[n], *answer)
            # Count a temporary refusal against the error and latency limits.
            # It is not a wrong value, even when a search goes past capacity.
            if outcome == "status" and label in ("429", "503", "rpc:-32000"):
                outcome = "busy"
            labels[measured] = outcome, label
            if outcome == "ok":
                latency[measured] = round(elapsed * 1e6)
    outcomes = Counter(outcome for outcome, _ in labels)
    seconds = max(end - begin, count / rate)
    spent = [cpu for _, cpu in answers]
    return {
        "rate": rate, "count": count, "latency_us": latency,
        "outcomes": dict(outcomes), "statuses": dict(Counter(label for _, label in labels)),
        "failures": [[n, order[warmup + n], *labels[n]]
                     for n in range(count) if latency[n] < 0][:20],
        "seconds": round(seconds, 3), "correct_rps": round(outcomes["ok"] / seconds, 1),
        "lag_p99_ms": percentile(lags, 99),
        # The busiest load process, or all of them on the driver's CPUs if that is higher.
        "client_cpu": round(max(max(spent), sum(spent) / len(os.sched_getaffinity(0)))
                            / seconds, 3),
        "cpu_s": used if pids else None, "process_lost": bool(pids) and used is None, **foreign,
    }


def client_limited(run, load):
    return run["lag_p99_ms"] > load["max_lag_ms"] or run["client_cpu"] > BUSY_CLIENT


def step_verdict(run, limits, load):
    """pass or fail of one offered rate; client when the load generator was the limit."""
    if client_limited(run, load):
        return "client"
    errors = sum(value < 0 for value in run["latency_us"])
    if (errors > limits["error_ratio"] * run["count"]
            or percentile(run["latency_us"], 95) > limits["p95_ms"]
            or percentile(run["latency_us"], 99) > limits["p99_ms"]):
        return "fail"
    return "pass"


def search(ladder, resolution, step):
    """The highest passing and the lowest failing offered rate: the ladder, then bisection."""
    steps, low, high = [], None, None

    def attempt(rate):
        steps.append(step(rate))
        return steps[-1]["verdict"]

    for rate in ladder:
        verdict = attempt(rate)
        if verdict != "pass":
            high = rate if verdict == "fail" else None
            break
        low = rate
    while low and high and high / low > resolution:
        rate = round(math.sqrt(low * high), 3)
        if not low < rate < high:
            break
        verdict = attempt(rate)
        if verdict == "client":
            break
        if verdict == "pass":
            low = rate
        else:
            high = rate
    sustained = next((one["correct_rps"] for one in steps if one["rate"] == low), 0.0)
    return {"highest_pass": low, "lowest_fail": high, "sustained_rps": sustained, "steps": steps}


def ask(session, name, request, judge_one):
    """The preflight answer of one server: a warm-up call, then the counted one."""
    for _ in range(2):
        started = time.perf_counter()
        try:
            status, body = session.exchange(request)
        except FAILURES as error:
            session.close()
            answer = {"outcome": "timeout" if isinstance(error, TimeoutError) else "error",
                      "status": "-", "detail": str(error)[:500]}
            continue
        elapsed = (time.perf_counter() - started) * 1000
        outcome, label, got = judge_one(name, status, body)
        answer = {"outcome": outcome, "status": label, "ms": round(elapsed, 3),
                  "bytes": len(body), "digest": got}
        if outcome != "ok":
            answer["detail"] = bytes(body[:500]).decode(errors="replace")
    session.close()
    return answer


def run_benchmark(manifest, manifest_sha256, urls, pids, probe=False, log=lambda text: None,
                  data=None):
    """Measure both servers with one frozen manifest; the report holds the grade. `data` maps
    each server to its data folder, whose disk other work must leave alone."""
    api, point, requests = manifest["api"], manifest["point"], manifest["requests"]
    load = {"acquire": False, "settle_s": 1.0, "max_lag_ms": 5.0, **manifest["load"]}
    bases = {target: loopback(urls[target], f"--{target}") for target in TARGETS}
    require(bases["marrow"][0] != bases["dingo"][0], "marrow and dingo need their own ports")
    data = {target: (data or {}).get(target) for target in TARGETS}
    for target in TARGETS:
        require(None not in process_times(pids[target]).values(),
                f"a --{target}-pid process does not run")
        require(data[target] is None or os.path.isdir(data[target]),
                f"--{target}-data {data[target]} is not a folder")
    lab = lab_of([pid for target in TARGETS for pid in pids[target]]) if all(pids.values()) else None
    wire = {name: request_of(api, name, entry) for name, entry in requests.items()}
    checked = {}  # (server, request, status) -> (body, judge() of it)
    report = {
        "schema": REPORT_SCHEMA,
        "driver_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "manifest": {"sha256": manifest_sha256, "api": api, "network": manifest.get("network"),
                     "point": point, "source": manifest["source"]},
        "load": load,
        "workloads": {name: {"resolution": RESOLUTION, "ladder": [], **spec,
                             "limits": {"error_ratio": 0.0, **spec["limits"]}}
                      for name, spec in manifest["workloads"].items()},
        "targets": {target: {"url": urls[target], "pids": pids[target],
                             "cpus": cpu_set(pids[target]),
                             "disk": nodes.disk_of(data[target]) if data[target] else None}
                    for target in TARGETS},
        "host": {"platform": platform.platform(), "cpus": sorted(os.sched_getaffinity(0)),
                 "lab": str(lab) if lab else None},
        "point_mismatches": [], "preflight": {}, "excluded": {}, "latency_runs": [],
        "ladders": [], "void": [],
    }

    def session(target, factor=1, acquire=True):
        return connector(manifest, *bases[target], factor, acquire)

    def judge_for(target):
        def judge_one(name, status, body):
            last = checked.get((target, name, status))
            if last is None or last[0] != body:
                verdict = judge(api, name, requests[name], status, body)
                last = checked[target, name, status] = body, verdict
            return last[1]
        return judge_one

    def stationary(when, target):
        if found := at_point(manifest, session(target, acquire=False)):
            moved, reason = found
            report["point_mismatches"].append(
                {"when": when, "target": target, "moved": moved, "reason": reason})
        return found is None

    def offer(part, target, spec, rate, warmup=0):
        replayed = spec["replayed"]
        order = [replayed[n % len(replayed)]
                 for n in range(warmup + max(1, round(rate * spec["duration_s"])))]
        for left in range(VOID_MOST, -1, -1):
            run = drive(lambda: session(target), load["concurrency"], order, wire, rate,
                        load["timeout_ms"] / 1000, judge_for(target), warmup, pids[target],
                        report["targets"][target]["cpus"], lab, report["targets"][target]["disk"])
            noisy = any(run[key] is not None and run[key] > most
                        for key, (most, _, _) in QUIET.items())
            if not left or run["process_lost"] or not noisy:
                return run
            report["void"].append({**part, "target": target, **{key: run[key] for key in (
                "rate", "count", "outcomes", "statuses", "process_lost", *QUIET)}})
            time.sleep(load["settle_s"])

    def rate_step(part, target, spec, rate):
        run = offer(part, target, spec, rate)
        run["verdict"] = step_verdict(run, spec["limits"], load)
        for percent in (95, 99):
            value = percentile(run["latency_us"], percent)
            run[f"p{percent}_ms"] = None if value == math.inf else value
        del run["latency_us"]
        time.sleep(load["settle_s"])
        return run

    def measure():
        for turn in range(load["rounds"]):
            order = TARGETS if turn % 2 == 0 else TARGETS[::-1]
            for name, spec in report["workloads"].items():
                if not spec["replayed"]:
                    continue
                part = {"workload": name, "round": turn}
                for target in order:
                    log(f"round {turn} {name}: latency of {target}")
                    report["latency_runs"].append({**part, "target": target, **offer(
                        part, target, spec, spec["rate"], spec["warmup"])})
                    if not stationary(f"after round {turn} {name} latency", target):
                        return
                    time.sleep(load["settle_s"])
                if not spec["ladder"]:
                    continue
                for target in order:
                    log(f"round {turn} {name}: sustained rate of {target}")
                    report["ladders"].append({**part, "target": target, **search(
                        spec["ladder"], spec["resolution"],
                        lambda rate: rate_step(part, target, spec, rate))})
                    if not stationary(f"after round {turn} {name} rates", target):
                        return

    if all([stationary("before the load", target) for target in TARGETS]):
        log("preflight")
        for index, name in enumerate(requests):
            report["preflight"][name] = {
                target: ask(session(target, factor=10), name, wire[name], judge_for(target))
                for target in (TARGETS if index % 2 == 0 else TARGETS[::-1])}
        report["excluded"] = {
            name: f"dingo {answers['dingo']['outcome']} ({answers['dingo']['status']})"
            for name, answers in report["preflight"].items()
            if answers["dingo"]["outcome"] != "ok"}
        for spec in report["workloads"].values():
            spec["replayed"] = [name for name in spec["mix"] if name not in report["excluded"]]
        if not probe:
            measure()
    report["grade"] = grade(report)
    return report


def spread(values):
    """The median and range over the rounds; null stands for a percentile of failed requests."""
    if not values:
        return None
    picked = {"median": statistics.median(values), "min": min(values), "max": max(values)}
    return {key: None if value == math.inf else round(value, 3) for key, value in picked.items()}


def ratio(values):
    """Marrow's median over Dingo's, or None if either has no finite, positive one."""
    if not values["marrow"] or not values["dingo"]:
        return None
    ours, theirs = (statistics.median(values[target]) for target in TARGETS)
    return None if ours == math.inf or theirs in (0, math.inf) else ours / theirs


def decide(failed, unproven):
    return "fail" if failed else "unproven" if unproven else "pass"


def grade_workload(report, name, spec, comparable):
    load, limits = report["load"], spec["limits"]
    failed, unproven = [], []
    runs = [run for run in report["latency_runs"] if run["workload"] == name]
    ladders = [entry for entry in report["ladders"] if entry["workload"] == name]
    void = [entry for entry in report.get("void", []) if entry["workload"] == name]
    windows = [*runs, *(step for entry in ladders for step in entry["steps"])]
    worst = {}
    for key, (most, used, lacking) in QUIET.items():
        known = [value for run in windows
                 if isinstance(value := run.get(key), (int, float)) and 0 <= value < math.inf]
        worst[key] = max(known, default=None)
        if worst[key] is not None and worst[key] > most:
            unproven.append(f"other work used up to {used.format(worst[key])}")
        if len(known) < len(windows):
            unproven.append(f"missing measurements of {lacking}")
    fair = comparable and not unproven

    # The failing step is evidence too: a server that returns bad data
    # above some rate has not established a latency-limited capacity.
    incorrect = False
    for group in (runs, ladders, void):
        for entry in group:
            target = entry["target"]
            where = f"round {entry['round']} {target}"
            if "steps" in entry:
                where += " throughput search"
                parts = entry["steps"]
            else:
                parts = (entry,)
            bad = sum(part["outcomes"].get(kind, 0) for part in parts
                      for kind in ("wrong", "protocol", "unavailable", "status"))
            stopped = any(part.get("process_lost") for part in parts)
            reasons = failed if target == "marrow" else unproven
            if bad:
                reasons.append(f"{where}: {bad} incorrect replies")
            if stopped:
                reasons.append(f"{where}: a server process exited or restarted")
            incorrect |= bool(bad or stopped)
    replayed = spec.get("replayed", [])
    planned = sorted((turn, target) for turn in range(load["rounds"]) for target in TARGETS)

    complete = sorted((run["round"], run["target"]) for run in runs) == planned
    if "replayed" in spec and not replayed:
        unproven.append("dingo answers none of its requests correctly")
    if not complete:
        unproven.append("latency runs are missing")
    # Weak evidence makes a slow ratio unproven, not a failure. A wrong answer fails.
    sound = fair and complete and all(run["count"] >= MIN_SAMPLES and not client_limited(run, load)
                                      for run in runs)
    reference_failed = incorrect
    for run in runs:
        where = f"round {run['round']} {run['target']}"
        marrow, limited = run["target"] == "marrow", client_limited(run, load)
        if limited:
            unproven.append(f"{where}: the load generator was the limit (lag p99 "
                            f"{run['lag_p99_ms']} ms, CPU {run['client_cpu']})")
        if run["count"] < MIN_SAMPLES:
            unproven.append(f"{where}: {run['count']} samples, fewer than {MIN_SAMPLES}")
        errors = sum(value < 0 for value in run["latency_us"])
        lost = errors > limits["error_ratio"] * run["count"]
        if lost:  # the server's fault only if the load generator kept up
            (failed if marrow and not limited else unproven).append(
                f"{where}: {errors} of {run['count']} requests had no correct answer")
        reference_failed |= not marrow and lost
    result = {"mix": len(spec["mix"]), "replayed": sum(item in replayed for item in spec["mix"])}
    result.update({f"max_{key}": value for key, value in worst.items()}, void_tries=len(void))
    percentiles = {
        percent: {target: [percentile(run["latency_us"], percent)
                           for run in runs if run["target"] == target] for target in TARGETS}
        for percent in (95, 99)}
    for percent, values in percentiles.items():
        if values["dingo"] and statistics.median(values["dingo"]) in (0, math.inf):
            reference_failed = True
            unproven.append(f"dingo has no finite positive p{percent}")
    for percent, values in percentiles.items():
        result[f"p{percent}_ms"] = {target: spread(values[target]) for target in TARGETS}
        result[f"p{percent}_ratio"] = None if reference_failed else ratio(values)
    if not reference_failed and all(percentiles[95].values()):
        slow = []
        if (p95 := result["p95_ratio"]) is not None and p95 > P95_MOST:
            slow.append(f"p95 is {p95:.3f} of dingo's, above {P95_MOST}")
        ours, theirs = (statistics.median(percentiles[99][target]) for target in TARGETS)
        if ours > theirs:
            slow.append(f"p99 regression: {ours:.3f} ms against {theirs:.3f} ms")
        (failed if sound else unproven).extend(slow)

    sustained = {target: [entry["sustained_rps"] for entry in ladders
                          if entry["target"] == target] for target in TARGETS}
    result["sustained_rps"] = {target: spread(sustained[target]) for target in TARGETS}
    result["sustained_ratio"] = result["marrow_limit_reached"] = None
    if not spec["ladder"]:
        unproven.append("no throughput ladder")
    elif sorted((entry["round"], entry["target"]) for entry in ladders) != planned:
        unproven.append("throughput searches are missing")
    else:
        # A limit is known when a rate failed and the passing rate below it is close enough.
        dingo_known, marrow_known, enough_steps, slow = True, True, True, []
        for entry in ladders:
            where = f"round {entry['round']} {entry['target']}"
            low, high = entry["highest_pass"], entry["lowest_fail"]
            known = high is not None and (low is None or high / low <= spec["resolution"])
            if any(step["count"] < MIN_SAMPLES for step in entry["steps"]):
                enough_steps = False
                unproven.append(f"{where}: a rate step has fewer than {MIN_SAMPLES} samples")
            if entry["target"] == "marrow":
                marrow_known &= known
                if low is None and high is not None:
                    slow.append(f"{where}: marrow sustains no offered rate")
            elif low is None or not known:
                dingo_known = False
                limited = any(step.get("verdict") == "client" for step in entry["steps"])
                unproven.append(f"{where}: dingo's sustained rate is not bounded (passed {low}, "
                                f"failed {high} requests/s): "
                                + ("the load generator was the limit" if limited
                                   else "adjust the ladder"))
        if dingo_known and not reference_failed:
            result["marrow_limit_reached"] = marrow_known  # else the ratio is a lower bound
            result["sustained_ratio"] = measured = ratio(sustained)
            if measured is not None and measured < SUSTAINED_LEAST:
                short = f"sustains {measured:.3f} of dingo's rate, below {SUSTAINED_LEAST}"
                if not marrow_known:
                    unproven.append(f"{short}, but marrow's own limit was not reached")
                elif ceiling("marrow", ladders) > SUSTAINED_LEAST * statistics.median(sustained["dingo"]):
                    unproven.append(f"{short}, but the rate search straddles the threshold")
                else:
                    slow.append(short)
            elif (measured is not None and statistics.median(sustained["marrow"])
                  < SUSTAINED_LEAST * ceiling("dingo", ladders)):
                unproven.append("the rate search straddles the threshold")
        (failed if fair and enough_steps and not reference_failed else unproven).extend(slow)

    cpu = {target: [run["cpu_s"] * 1000 / run["outcomes"]["ok"] for run in runs
                    if run["target"] == target and run["cpu_s"] is not None
                    and run["outcomes"].get("ok")] for target in TARGETS}
    result["cpu_ms_per_correct"] = {target: spread(cpu[target]) for target in TARGETS}
    result["cpu_ratio"] = None if reference_failed else ratio(cpu)

    samples = {target: {} for target in TARGETS}
    for run in runs:
        for n, value in enumerate(run["latency_us"]):
            request = replayed[(spec["warmup"] + n) % len(replayed)]
            samples[run["target"]].setdefault(request, []).append(value)
    by_request = {request: {target: percentile(samples[target][request], 95)
                            for target in TARGETS if request in samples[target]}
                  for request in dict.fromkeys(replayed)}
    result["p95_ms_by_request"] = {
        request: {target: None if value == math.inf else value for target, value in pair.items()}
        for request, pair in by_request.items() if pair}
    result["slower"] = [request for request, pair in by_request.items()
                        if len(pair) == 2 and pair["marrow"] > pair["dingo"]]
    result["verdict"] = decide(failed, unproven or not comparable)
    result.update(failed=failed, unproven=unproven)
    return result


def ceiling(target, ladders):
    """Median of the first failing rates, only for a bounded search in every round."""
    return statistics.median(entry["lowest_fail"] for entry in ladders if entry["target"] == target)


def grade(report):
    """pass, fail or unproven for each workload and in all, with the reasons."""
    moved, failed, unproven = [], [], []
    for entry in report["point_mismatches"]:
        where = f"({entry['when']}, {entry['target']}): {entry['reason']}"
        if entry["moved"]:
            moved.append(f"point mismatch {where}")
        else:
            unproven.append(f"no tip {where}")
    targets = report.get("targets", {})
    sets = [set(targets.get(name, {}).get("cpus", ())) for name in TARGETS]
    if report["latency_runs"] or report["ladders"]:
        if report["manifest"].get("network") != "vector-mainnet":
            unproven.append("the speed comparison needs Vector mainnet data")
        if not all(sets):
            unproven.append("missing server CPU sets: give both server PIDs")
        elif sets[0] != sets[1]:
            unproven.append("the two servers did not have the same CPU set")
        if any(cpus.intersection(report["host"]["cpus"]) for cpus in sets if cpus):
            unproven.append("the load driver shares CPUs with a server")
    rounds = report["load"]["rounds"]
    if rounds < MIN_ROUNDS or rounds % 2:
        unproven.append(f"{rounds} rounds: run an even number, at least {MIN_ROUNDS}")
    for name, answers in report["preflight"].items():
        answer = answers["marrow"]
        if answer["outcome"] != "ok":
            failed.append(f"marrow answers {name} wrongly: {answer['outcome']} "
                          f"({answer['status']})")
    comparable = not (moved or unproven)
    unproven += [f"no {name} workload" for name in CLASSES if name not in report["workloads"]]
    workloads = {name: grade_workload(report, name, spec, comparable)
                 for name, spec in report["workloads"].items()}
    for name, entry in workloads.items():
        for reasons, kind in ((failed, "failed"), (unproven, "unproven")):
            reasons += [f"{name}: {reason}" for reason in entry.pop(kind)]
        if moved:  # answers from another point prove nothing
            entry["verdict"] = "unproven"
    return {"verdict": "unproven" if moved else decide(failed, unproven),
            "reasons": moved + failed + unproven, "workloads": workloads}


def shown(entry):
    if entry is None:
        return "-"
    median, low, high = ("failed" if entry[key] is None else f"{entry[key]:.3f}"
                         for key in ("median", "min", "max"))
    return f"{median} [{low}-{high}]"


def render(report):
    manifest, load, result = report["manifest"], report["load"], report["grade"]
    point = manifest["point"]
    title = " ".join(filter(None, (manifest["api"], manifest.get("network"))))
    lines = [
        f"{title} at slot {point['slot']} ({point['id'][:16]}), "
        f"manifest {manifest['sha256'][:16]}",
        f"{load['transport']}{' acquired' if load['acquire'] else ''}, "
        f"{'persistent' if load['persistent'] else 'new'} connections, "
        f"concurrency {load['concurrency']}, {load['rounds']} rounds"]
    lines += [f"no ratio for {name}: {reason}" for name, reason in report["excluded"].items()]
    for name, entry in result["workloads"].items():
        lines += ["", f"{name}: {entry['replayed']} of {entry['mix']} mix entries compared, "
                      f"{entry['verdict']}",
                  f"  {'median [min-max]':<22} {'marrow':>28} {'dingo':>28} {'ratio':>8}"]
        for label, key, measured in (
                ("p95 ms", "p95_ms", "p95_ratio"), ("p99 ms", "p99_ms", "p99_ratio"),
                ("sustained correct/s", "sustained_rps", "sustained_ratio"),
                ("CPU ms per correct", "cpu_ms_per_correct", "cpu_ratio")):
            value = "-" if entry[measured] is None else f"{entry[measured]:.3f}"
            if measured == "sustained_ratio" and entry["marrow_limit_reached"] is False:
                value = f">={value}"
            lines.append(f"  {label:<22} {shown(entry[key]['marrow']):>28} "
                         f"{shown(entry[key]['dingo']):>28} {value:>8}")
        if entry["slower"]:
            lines.append(f"  marrow p95 slower for: {', '.join(entry['slower'])}")
        if entry["void_tries"]:
            lines.append(f"  {entry['void_tries']} tries measured again: other work on the host")
    lines += ["", f"verdict: {result['verdict']}"]
    lines += [f"  - {reason}" for reason in result["reasons"]]
    return "\n".join(lines)


def captured(api, name, expect, status, body):
    """The value to freeze from an oracle answer, which must have the declared status."""
    answer = parse(body)
    if api == "blockfrost":
        require(status == expect["status"],
                f"{name}: the oracle answers HTTP {status}, not {expect['status']}")
        return answer if status < 300 else NOTHING
    require(isinstance(answer, dict) and answer.get("id") == name,
            f"{name}: the oracle answer is not for this request")
    if "error_code" in expect:
        error = answer.get("error")
        require(isinstance(error, dict) and error.get("code") == expect["error_code"],
                f"{name}: the oracle does not answer error {expect['error_code']}")
        return error.get("data", NOTHING)
    require("result" in answer and status in (None, 200),
            f"{name}: the oracle answers {str(answer)[:300]}")
    return answer["result"]


def freeze(draft_path, manifest_path, oracle=None, source=None):
    """Write the manifest of a draft: each expected answer becomes a digest."""
    require(not manifest_path.exists(), f"{manifest_path} exists: a manifest is never replaced")
    data = draft_path.read_bytes()
    draft, exact = json.loads(data), parse(data)  # exact: inline values keep their numbers
    validate(draft, frozen=False)
    api = draft["api"]
    source = source or draft.get("source")
    require(source, "give --source: where the expected values come from")

    def stationary():
        if found := at_point(draft, connector(draft, *base, acquire=False)):
            raise Refused(f"the oracle is not at the point: {found[1]}")

    session = None
    if oracle:
        base = loopback(oracle, "--oracle")
        stationary()
        session = connector(draft, *base, factor=10)
    with contextlib.closing(session) if session else contextlib.nullcontext():
        for name, entry in draft["requests"].items():
            expect, value = entry["expect"], NOTHING
            if "body_file" in expect:
                value = parse((draft_path.parent / expect.pop("body_file")).read_bytes())
            elif "value" in expect:
                del expect["value"]
                value = exact["requests"][name]["expect"]["value"]
            elif "digest" not in expect and session:
                status, body = session.exchange(request_of(api, name, entry))
                value = captured(api, name, expect, status, body)
            if value is not NOTHING:
                expect["digest"] = digest(value, entry)
    if oracle:
        stationary()
    draft.update(schema=MANIFEST_SCHEMA, source=source)
    validate(draft, frozen=True)
    with manifest_path.open("x") as out:
        json.dump(draft, out, indent=1)
        out.write("\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("freeze", help="write a manifest from a draft")
    command.add_argument("draft", type=Path)
    command.add_argument("manifest", type=Path)
    command.add_argument("--oracle", help="a reference server at the same point")
    command.add_argument("--source", help="where the expected values come from")
    command = commands.add_parser("run", help="measure Marrow and Dingo and grade them")
    command.add_argument("manifest", type=Path)
    command.add_argument("report", type=Path)
    for target in TARGETS:
        command.add_argument(f"--{target}", required=True, metavar="URL")
        command.add_argument(f"--{target}-pid", type=int, action="append", default=[],
                             help="a server process for CPU accounting; repeatable")
        command.add_argument(f"--{target}-data", type=Path,
                             help="its data folder; other work on that disk is measured")
    command.add_argument("--probe", action="store_true",
                         help="check the point and each request, without load")
    command = commands.add_parser("grade", help="grade a saved report again")
    command.add_argument("report", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "freeze":
            freeze(args.draft, args.manifest, args.oracle, args.source)
            print(f"{args.manifest}: sha256 "
                  f"{hashlib.sha256(args.manifest.read_bytes()).hexdigest()}")
            return 0
        if args.command == "run":
            require(not args.report.exists() and args.report.parent.is_dir(),
                    f"{args.report}: give a new report file in an existing folder")
            data = args.manifest.read_bytes()
            manifest = json.loads(data)
            validate(manifest, frozen=True)
            report = run_benchmark(
                manifest, hashlib.sha256(data).hexdigest(),
                {target: getattr(args, target) for target in TARGETS},
                {target: getattr(args, f"{target}_pid") for target in TARGETS},
                args.probe, lambda text: print(text, file=sys.stderr, flush=True),
                {target: getattr(args, f"{target}_data") for target in TARGETS})
            with args.report.open("x") as out:
                json.dump(report, out, indent=1, allow_nan=False)
        else:
            report = json.loads(args.report.read_bytes())
            require(isinstance(report, dict) and report.get("schema") == REPORT_SCHEMA,
                    f"not a {REPORT_SCHEMA} report")
            report["grade"] = grade(report)
    except (Refused, *FAILURES) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    print(render(report))
    return EXIT[report["grade"]["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
