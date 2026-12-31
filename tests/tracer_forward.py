#!/usr/bin/env python3
"""Real cardano-tracer 10.1.4, 10.5.3 and 11.2.4 against Marrow's forwarder.

    tracer_forward.py --driver BIN [--releases 10.5.3,...]
    reference.py --network NETWORK --profile-release --source DB -- tracer_forward.py --marrow BIN

With --marrow, a stock node and Marrow follow the reference node of reference.py, each with its own
cardano-tracer and the same configuration with the `Forwarder` backend. Marrow forwards no metric
name that the stock node does not forward, with the same type on Prometheus; its lines reach the
ForHuman and ForMachine files. It comes back after a restart of the tracer and of the node, runs
and serves blocks without a tracer and while the tracer is stopped for 60 s, with flat memory.

With --driver, BIN is `tracerforwardcheck` (pkg/tracerforwardcheck); node 11 is also checked with
the `HOST:PORT` forms. Each tracer comes from the pinned release
archive of fixtures/profiles/manifest.json; the archives of 10.1.4 and 10.4.1 hold no
cardano-tracer, so node 10.1.4 is checked with the tracer of 10.5.3. For each node release the
node connects to the tracer and the tracer connects to the node. The tracer must name the node, show its metrics on Prometheus and
EKG and write its lines to ForHuman and ForMachine files, again after a restart of the tracer.
Then the tracer stops (SIGSTOP) for 60 s: the forwarder keeps turning within 1 ms and reconnects.
"""

import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/reference"))
import reference  # noqa: E402  (the pinned release archives)

MAGIC = 764824073
# The metrics of the driver, by their forwarded names without the prefix.
DRIVER_METRICS = ["blockNum_int", "slotNum_int", "epoch_int", "slotInEpoch_int", "density_real", "forks_counter",
                  "peerSelection_KnownPeers_int", "connectionManager_inboundConns_int", "node_start_time_int",
                  "cardano_build_info"]


# Node 11 forwards only when the configuration names the `Forwarder` backend.
CONFIG_11 = """\
TraceOptions:
  "":
    severity: Notice
    detail: DNormal
    backends: ["Stdout MachineFormat", "EKGBackend", "Forwarder"]
"""


# The tracer that checks each node release.
TRACERS = {"10.1.4": "10.5.3", "10.5.3": "10.5.3", "11.2.4": "11.2.4"}


class Failure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise Failure(message)


def cache():
    return Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()


def tracer_binary(version):
    manifest = json.loads(reference.MANIFEST.read_text())
    pin = reference.release(manifest, version)
    folder = reference.unpacked(cache(), f"cardano-tracer-{version}", pin["url"], pin["sha256"],
                                ["./bin/cardano-tracer"])
    return folder / "cardano-tracer"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Tracer:
    """One cardano-tracer with ForHuman and ForMachine logs, EKG and Prometheus."""

    def __init__(self, binary, folder, sock, node_connects, release, magic=MAGIC):
        self.folder, self.binary = folder, binary
        folder.mkdir(parents=True, exist_ok=True)
        self.ekg, self.prometheus = free_port(), free_port()
        network = ({"tag": "AcceptAt", "contents": str(sock)} if node_connects
                   else {"tag": "ConnectTo", "contents": [str(sock)]})
        logs = [{"logRoot": str(folder / kind), "logMode": "FileMode", "logFormat": kind}
                for kind in ("ForHuman", "ForMachine")]
        config = {"networkMagic": magic, "network": network, "logging": logs,
                  "hasEKG": {"epHost": "127.0.0.1", "epPort": self.ekg},
                  "hasPrometheus": {"epHost": "127.0.0.1", "epPort": self.prometheus}}
        # A 10.1 node cannot read the request for changed metrics only, which the tracers from
        # 10.2 on send by default; the 10.1 tracer asks for all of them.
        if release.startswith("10.1."):
            config["ekgRequestFull"] = True
        (folder / "tracer.json").write_text(json.dumps(config))
        self.process = None

    def start(self):
        out = open(self.folder / "tracer.out", "ab")
        self.process = subprocess.Popen([self.binary, "--config", self.folder / "tracer.json"],
                                        stdout=out, stderr=subprocess.STDOUT)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGCONT)
            self.process.terminate()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def get(self, port, path):
        request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.read().decode()

    def nodes(self):
        """{node name: path} of the Prometheus service."""
        body = self.get(self.prometheus, "/")
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return {name: link for link, name in re.findall(r'href="([^"]*)"[^>]*>([^<]*)<', body)}

    def metrics(self, path):
        text = self.get(self.prometheus, "/" + path.lstrip("/"))
        return {line.split()[0].split("{")[0] for line in text.splitlines() if line and not line.startswith("#")}

    def types(self, path):
        """{metric name: Prometheus type}."""
        text = self.get(self.prometheus, "/" + path.lstrip("/"))
        return {words[2]: words[3] for words in map(str.split, text.splitlines()) if words[:2] == ["#", "TYPE"]}

    def path(self, name):
        nodes = self.nodes()
        return nodes.get(name) or nodes.get(name.replace(":", "_"))

    def ekg_names(self, path):
        tree = json.loads(self.get(self.ekg, "/" + path.strip("/")))
        names = set()

        def walk(node, prefix):
            if isinstance(node, dict) and set(node) >= {"type", "val"}:
                names.add(prefix)
                return
            for key, value in node.items():
                walk(value, f"{prefix}.{key}" if prefix else key)

        walk(tree, "")
        return names

    def logged(self, kind, needle):
        root = self.folder / kind
        return any(needle in path.read_text(errors="replace") for path in root.rglob("*") if path.is_file())


def until(seconds, what, probe):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            found = probe()
            if found:
                return found
        except (OSError, ValueError, KeyError, reference.Failure) as error:
            last = error
        time.sleep(0.5)
    raise Failure(f"no {what} after {seconds} s ({last})")


def node_name(release, port):
    """What cardano-node calls itself without `TraceOptionNodeName`."""
    return f"127.0.0.1:{port}" if release.startswith("10.1.") else f"{socket.gethostname()}_{port}"


def forwarded(tracer, release, seconds):
    """The node is listed under its name, with the metrics and the lines."""
    path = until(seconds, "node on Prometheus", lambda: tracer.path(node_name(release, 3001)))
    prefix = "" if release == "10.1.4" else "cardano_node_metrics_"
    expected = {prefix + name for name in DRIVER_METRICS}
    until(20, "driver metrics", lambda: expected <= tracer.metrics(path))
    dotted = "" if release == "10.1.4" else "cardano.node.metrics."
    for name in ("peerSelection.KnownPeers_int", "node.start.time_int", "blockNum_int"):
        check(dotted + name in tracer.ekg_names(path), f"EKG lacks {dotted + name}: {sorted(tracer.ekg_names(path))[:40]}")
    for kind, needle in (("ForHuman", "committed block"), ("ForMachine", '"ChainDB.AddBlockEvent.AddedToCurrentChain"'
                                                          if release != "10.1.4" else '"AddedToCurrentChain"'),
                         ("ForMachine", "driver warning"), ("ForHuman", "driver line")):
        until(20, f"{needle} in {kind}", lambda: tracer.logged(kind, needle))


def turns(out):
    """(turns, longest in us, turns above 1 ms) of the driver's last report."""
    reports = re.findall(r"turns=(\d+) max_us=(\d+) over_1ms=(\d+)", out.read_text(errors="replace"))
    check(reports, f"driver printed no turns: {out.read_text(errors='replace')[-2000:]}")
    return tuple(int(value) for value in reports[-1])


# ── A stock node and Marrow behind the reference node of reference.py ─────────

TRACE_OPTIONS = {"": {"severity": "Notice", "detail": "DNormal",
                      "backends": ["Stdout MachineFormat", "EKGBackend", "Forwarder"]}}
# Stock names that Marrow has no value for: the GHC runtime and compiler.
RUNTIME = re.compile(r"rts|RTS|Stat_|haskell_compiler|cardano_node_metrics_(Stat|RTS)")


def forwarding_config(source, folder, release):
    """A copy of the reference node's configuration with the `Forwarder` backend."""
    shutil.copytree(source.parent, folder / "config")
    config = folder / "config" / source.name
    text = config.read_text()
    if text.lstrip().startswith("{"):  # the envelope of node 11
        document = json.loads(text)
        document["Configuration"]["HermodTracing"] = {"TraceOptions": TRACE_OPTIONS}
        config.write_text(json.dumps(document, indent=1) + "\n")
        return config
    out, skip = [], False
    for line in text.splitlines():
        key = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)\s*:", line)
        if key:
            skip = key[1] in ("TraceOptions", "UseTraceDispatcher", "TurnOnLogging")
        if not skip:
            out.append(line)
    out += ["TurnOnLogging: true", "UseTraceDispatcher: true", "TraceOptions: " + json.dumps(TRACE_OPTIONS)]
    config.write_text("\n".join(out) + "\n")
    return config


class Node:
    """A node that follows the reference node; `binary` is stock cardano-node or Marrow."""

    def __init__(self, binary, folder, config, port, tracer_socket, direction="connect"):
        folder.mkdir(parents=True, exist_ok=True)
        self.binary, self.folder, self.port = binary, folder, port
        upstream = {"address": os.environ["REFERENCE_HOST"], "port": int(os.environ["REFERENCE_PORT"])}
        manifest = json.loads(reference.MANIFEST.read_text())
        profile = next(p for p in manifest["profiles"] if p["name"] == os.environ["REFERENCE_PROFILE"])
        if profile["peers"] == "p2p":
            topology = {"localRoots": [{"accessPoints": [upstream], "advertise": False, "trustable": True,
                                        "valency": 1}], "publicRoots": [], "bootstrapPeers": None,
                        "useLedgerAfterSlot": -1}
        else:
            topology = {"Producers": [{"addr": upstream["address"], "port": upstream["port"], "valency": 1}]}
        (folder / "topology.json").write_text(json.dumps(topology))
        self.argv = [str(binary), "run", "--config", str(config), "--topology", str(folder / "topology.json"),
                     "--database-path", str(folder / "db"), "--socket-path", str(folder / "n"),
                     "--host-addr", "127.0.0.1", "--port", str(port),
                     f"--tracer-socket-path-{direction}", str(tracer_socket)]
        self.name = node_name(os.environ["REFERENCE_NODE_RELEASE"], port)
        self.process = None

    def start(self):
        out = open(self.folder / "node.log", "ab")
        self.process = subprocess.Popen(self.argv, cwd=self.folder, stdout=out, stderr=subprocess.STDOUT)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(60)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def resident_kb(self):
        status = Path(f"/proc/{self.process.pid}/status").read_text()
        return int(re.search(r"VmRSS:\s+(\d+)", status)[1])

    def serves(self):
        """The reference tip, over the node-to-node protocol."""
        log = self.folder / "node.log"
        check(self.process.poll() is None, f"{self.binary.name} ended: {log.read_text(errors='replace')[-600:]}")
        tip = (int(os.environ["REFERENCE_TIP_SLOT"]), bytes.fromhex(os.environ["REFERENCE_TIP_HASH"]))
        with reference.Client(self.port, int(os.environ["REFERENCE_MAGIC"])) as client:
            client.find_intersect(tip)
        return True


def at_block(tracer, name, prefix, minimum):
    # Without a name: the one node of the tracer.
    path = tracer.path(name) if name else next(iter(tracer.nodes().values()), None)
    if not path:
        return None
    text = tracer.get(tracer.prometheus, "/" + path.lstrip("/"))
    block = re.search(rf"^{prefix}blockNum_int (\d+)", text, re.M)
    return path if block and int(block[1]) >= minimum else None


def compare(marrow, stock, marrow_path, stock_path):
    """Every name and Prometheus type of Marrow is one of the stock node."""
    for kind, names in (("Prometheus", lambda t, p: t.metrics(p)), ("EKG", lambda t, p: t.ekg_names(p))):
        ours, theirs = names(marrow, marrow_path), names(stock, stock_path)
        extra = sorted(ours - theirs)
        check(not extra, f"{kind}: names that the stock node lacks: {extra}")
        missing = sorted(name for name in theirs - ours if not RUNTIME.search(name))
        print(f"  {kind}: {len(ours)} of {len(theirs)} stock names; without the runtime, missing {missing}", flush=True)
    ours, theirs = marrow.types(marrow_path), stock.types(stock_path)
    wrong = {name: (kind, theirs[name]) for name, kind in ours.items() if name in theirs and theirs[name] != kind}
    check(not wrong, f"Prometheus types differ (marrow, stock): {wrong}")


def watch(node, seconds):
    """The resident kilobytes of `node` every 10 s, which serves the chain all the time."""
    samples = [node.resident_kb()]
    for _ in range(seconds // 10):
        time.sleep(10)
        node.serves()
        samples.append(node.resident_kb())
    return samples


def settle(node):
    """Waits until the memory of `node` stops growing, at most 3 minutes."""
    last = node.resident_kb()
    for _ in range(18):
        time.sleep(10)
        now = node.resident_kb()
        if now - last < 1_000:
            return
        last = now


def node_scenario(args, work):
    release = os.environ["REFERENCE_NODE_RELEASE"]
    magic = int(os.environ["REFERENCE_MAGIC"])
    stock_binary = Path(os.environ["REFERENCE_CLI"]).parent / "cardano-node"
    tracer_bin = tracer_binary(TRACERS.get(release, "10.5.3"))
    source = Path(os.environ["REFERENCE_CONFIG"])
    config = forwarding_config(source, work, release)
    # The envelope of node 11 and node 10.1 have no metrics prefix.
    text = config.read_text()
    envelope = text.lstrip().startswith("{") and "Configuration" in json.loads(text)
    prefix = "" if release == "10.1.4" or envelope else "cardano_node_metrics_"
    tracers = {name: Tracer(tracer_bin, work / f"t-{name}", work / f"{name}.sock", True, release, magic)
               for name in ("stock", "marrow")}
    nodes = {name: Node(binary, work / name, config, free_port(), work / f"{name}.sock")
             for name, binary in (("stock", stock_binary), ("marrow", args.marrow))}
    marrow, tracer = nodes["marrow"], tracers["marrow"]
    try:
        # Without a tracer the node runs and serves the chain.
        marrow.start()
        until(600, "Marrow serving without a tracer", marrow.serves)
        for each in tracers.values():
            each.start()
        nodes["stock"].start()
        tip = int(os.environ["REFERENCE_TIP_BLOCK"])
        path = until(300, "Marrow at the tip on Prometheus", lambda: at_block(tracer, marrow.name, prefix, tip))
        # The stock node only has to hold blocks: names do not depend on how far it is.
        stock_path = until(300, "blocks of the stock node", lambda: at_block(tracers["stock"], None, prefix, 1))
        print(f"  nodes: Marrow {sorted(tracer.nodes())}, stock {sorted(tracers['stock'].nodes())}", flush=True)
        time.sleep(15)
        compare(tracer, tracers["stock"], path, stock_path)
        for kind, needle in (("ForMachine", '"ns":"Marrow.Node"' if release != "10.1.4" else '["Marrow","Node"]'),
                             ("ForHuman", "relay listening")):
            until(20, f"{needle} in {kind}", lambda: tracer.logged(kind, needle))
        check(tracer.logged("ForMachine", "AddedToCurrentChain"), "no new tip in ForMachine")
        print("  pass: serves without a tracer, names, metrics, lines", flush=True)
        tracer.stop()
        time.sleep(3)
        tracer.start()
        until(70, "Marrow after a tracer restart", lambda: tracer.path(marrow.name))
        marrow.stop()
        check(marrow.process.returncode == 0, f"Marrow stopped with {marrow.process.returncode}")
        until(20, "the shutdown line", lambda: tracer.logged("ForHuman", "stopping at validated height"))
        marrow.start()
        until(120, "Marrow after its restart", lambda: at_block(tracer, marrow.name, prefix, tip))
        print("  pass: tracer restart, node restart", flush=True)
        # Once the restarted node has settled, the same time with the tracer running and stopped.
        settle(marrow)
        running = watch(marrow, args.stall)
        tracer.process.send_signal(signal.SIGSTOP)
        stopped = watch(marrow, args.stall)
        tracer.process.send_signal(signal.SIGCONT)
        memory = f"memory {stopped[-1] - stopped[0]:+} kB while stopped {stopped}, {running[-1] - running[0]:+} kB before"
        check(stopped[-1] - stopped[0] < running[-1] - running[0] + 10_000, memory)
        tracer.stop()
        tracer.start()
        until(70, "Marrow after the stall", lambda: tracer.path(marrow.name))
        print(f"  pass: tracer stopped {args.stall} s, blocks served, {memory}", flush=True)
        tracer.process.send_signal(signal.SIGSTOP)
        time.sleep(15)
        started = time.monotonic()
        marrow.stop()
        seconds = time.monotonic() - started
        tracer.process.send_signal(signal.SIGCONT)
        stopped = f"status {marrow.process.returncode} after {seconds:.1f} s"
        check(marrow.process.returncode == 0 and seconds < 10, f"the stop with a stopped tracer: {stopped}")
        print(f"  pass: stop while the tracer is stopped, {stopped}", flush=True)
        # The other direction: Marrow listens and the tracer connects.
        sock = work / "accept.sock"
        nodes["accept"] = Node(args.marrow, work / "accept", config, free_port(), sock, "accept")
        tracers["accept"] = Tracer(tracer_bin, work / "t-accept", sock, False, release, magic)
        nodes["accept"].start()
        tracers["accept"].start()
        until(300, "Marrow that listens for the tracer",
              lambda: at_block(tracers["accept"], nodes["accept"].name, prefix, tip))
        print("  pass: the tracer connects to Marrow", flush=True)
    except Failure:
        for name, each in tracers.items():
            try:
                for node, path in each.nodes().items():
                    names = sorted(each.metrics(path))
                    print(f"--- {name}: node {node}, {len(names)} metrics: {' '.join(names)}", flush=True)
            except OSError as error:
                print(f"--- {name} Prometheus: {error}")
        raise
    finally:
        for each in nodes.values():
            each.stop()
        for each in tracers.values():
            each.stop()
        for name in ("marrow", "stock"):
            log = work / name / "node.log"
            if log.is_file():
                print(f"--- {name} node.log\n" + "\n".join(log.read_text(errors="replace").splitlines()[-6:]))


def scenario(args, release, tracer_bin, mode, work):
    node_connects = mode.startswith("connect")
    # `-net`: the `HOST:PORT` form of node 11.
    sock = f"127.0.0.1:{free_port()}" if mode.endswith("net") else work / "s"
    tracer = Tracer(tracer_bin, work / "tracer", sock, node_connects, release)
    out = work / "driver.out"
    process = None
    result = {}
    config = "-"
    if release.startswith("11."):
        config = work / "node.yaml"
        config.write_text(CONFIG_11)
    try:
        tracer.start()
        process = subprocess.Popen([args.driver, release, str(MAGIC), config, mode.split("-")[0], str(sock), "900"],
                                   stdout=open(out, "wb"), stderr=subprocess.STDOUT)
        forwarded(tracer, release, 30)
        result["first"] = True
        tracer.stop()
        time.sleep(2)
        shutil.rmtree(work / "tracer/ForHuman", ignore_errors=True)
        shutil.rmtree(work / "tracer/ForMachine", ignore_errors=True)
        tracer.start()
        # A tracer that listens on TCP cannot bind its port again for 60 s.
        again = 150 if mode == "connect-net" else 70
        forwarded(tracer, release, again)
        result["tracer restart"] = True
        if node_connects:
            tracer.process.send_signal(signal.SIGSTOP)
            time.sleep(args.stall)
            tracer.process.send_signal(signal.SIGCONT)
            tracer.stop()
            tracer.start()
            forwarded(tracer, release, again)
            result[f"stalled {args.stall} s"] = True
        check(process.poll() is None, f"driver ended: {out.read_text(errors='replace')[-2000:]}")
        time.sleep(5.5)
        count, worst, over = turns(out)
        # A wait for the tracer would last seconds; other work on the host delays a turn a little.
        check(over * 200 <= count and worst < 50_000, f"{over} of {count} turns above 1 ms, longest {worst} us")
        result[f"turns={count} max_us={worst} over_1ms={over}"] = True
        for line in [line for line in out.read_text(errors="replace").splitlines() if line.startswith("slow")][:5]:
            print(f"  {line}", flush=True)
        process.terminate()
        process.wait(10)
    finally:
        tracer.stop()
        if process and process.poll() is None:
            process.kill()
            process.wait()
    return result


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--driver", type=Path)
    group.add_argument("--marrow", type=Path)
    parser.add_argument("--releases", default=",".join(TRACERS), help="node releases")
    parser.add_argument("--stall", type=int, default=60)
    args = parser.parse_args(argv)
    if args.marrow:
        args.marrow = args.marrow.resolve()
        with tempfile.TemporaryDirectory(prefix="tn.", dir="/tmp") as top:
            try:
                node_scenario(args, Path(top))
            except Failure as error:
                print(f"FAIL {os.environ.get('REFERENCE_NODE_RELEASE')}: {error}", flush=True)
                return 1
        return 0
    args.driver = args.driver.resolve()
    failures = []
    with tempfile.TemporaryDirectory(prefix="tf.", dir="/tmp") as top:
        top = Path(top)
        for release in args.releases.split(","):
            binary = tracer_binary(TRACERS[release])
            network = ("connect-net", "accept-net") if release.startswith("11.") else ()
            for mode in ("connect", "accept", *network):
                work = top / f"{release}-{mode}"
                work.mkdir()
                try:
                    result = scenario(args, release, binary, mode, work)
                    print(f"pass node {release}, tracer {TRACERS[release]}, {mode}: {', '.join(result)}", flush=True)
                except Failure as error:
                    failures.append(f"{release} {mode}: {error}")
                    print(f"FAIL {release} {mode}: {error}", flush=True)
                    for name in ("driver.out", "tracer/tracer.out"):
                        if (work / name).is_file():
                            print(f"--- {name}\n{(work / name).read_text(errors='replace')[-3000:]}", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
