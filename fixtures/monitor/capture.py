#!/usr/bin/env python3
"""Record the monitoring answers of the stock releases, inside a private reference network.

    capture.py --fetch                     # unpack the releases; needs the network
    reference.py --network NAME [--source DIR] -- capture.py --out DIR VARIANT...
    capture.py --image TAG --out DIR       # needs the network and curl

reference.py serves a stock peer on the loopback of a namespace with no route elsewhere.
Each VARIANT starts a second node that syncs from that peer with the monitoring settings of
a pinned configuration, waits until it stops at the peer's tip and records each request
with `curl -i`, as a launch probe sends it. VARIANT is one of

    10.1.4-legacy                on --network prime-testnet
    10.4.1-legacy, 10.5.3-tracing, dingo    on --network vector-testnet
    11.2.4-tracing               on --network cardano-preprod

--image records `GET /` of the EKG port of the published node image
ghcr.io/intersectmbo/cardano-node:TAG, whose EKG page the release tarball does not have.

The files keep the status line, headers and body. Times, counters and resource values
differ between runs; names, labels, units and statuses do not. Of Dingo's /metrics only the
families that Marrow also exports, and the cardano_node_metrics_* aliases, are kept.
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

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools/reference"))
import reference  # noqa: E402

# The monitoring block of the vector-mainnet configuration (node 10.5.3, new tracing).
TRACING = """\
TurnOnLogging: True
TurnOnLogMetrics: True
UseTraceDispatcher: True
TraceOptionMetricsPrefix: "cardano.node.metrics."
hasEKG: 14788
hasPrometheus:
  - "0.0.0.0"
  - 14789
TraceOptions:
  '':
    backends:
      - Stdout MachineFormat
      - EKGBackend
      - 'PrometheusSimple 0.0.0.0 14789'
    detail: DNormal
    severity: Notice
"""
MONITOR_KEYS = {"TurnOnLogging", "TurnOnLogMetrics", "UseTraceDispatcher",
                "TraceOptionMetricsPrefix", "hasEKG", "hasPrometheus", "TraceOptions",
                "minSeverity"}
# variant: (release, profile, replaces the monitoring block, (EKG port, Prometheus port))
VARIANTS = {
    "10.1.4-legacy": ("10.1.4", "prime-testnet", False, (12788, 12789)),
    "10.4.1-legacy": ("10.4.1", "vector-testnet", False, (12788, 12789)),
    "10.5.3-tracing": ("10.5.3", "vector-testnet", True, (14788, 14789)),
    "11.2.4-tracing": ("11.2.4", "cardano-preprod", False, (None, 12798)),
    "dingo": (None, "vector-testnet", False, (None, None)),
}
DINGO_FAMILIES = ("cardano_node_metrics_", "dingo_tip_gap_slots", "dingo_shelley_start_time",
                  "dingo_epoch_length_slots", "process_resident_memory_bytes",
                  "process_start_time_seconds")
IMAGE = "intersectmbo/cardano-node"
NODE_PORT = 3002
JSON = "Accept: application/json"


def root():
    return Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()


def manifest():
    return json.loads(reference.MANIFEST.read_bytes())


def node_binary(version):
    pin = reference.release(manifest(), version)
    folder = reference.unpacked(root(), f"cardano-node-{version}", pin["url"], pin["sha256"],
                                ["./bin/cardano-node"])
    return folder / "cardano-node"


def dingo_binary():
    return reference.unpacked(root(), "dingo-0.103.3", reference.DINGO_URL,
                              reference.DINGO_SHA256, ["dingo"]) / "dingo"


def fetch():
    (root() / "reference").mkdir(parents=True, exist_ok=True)
    for release, *_ in VARIANTS.values():
        if release:
            node_binary(release)
    dingo_binary()


def profile_config(profile_name, folder):
    """A copy of the pinned configuration and genesis files; returns the configuration."""
    profile = next(p for p in manifest()["profiles"] if p["name"] == profile_name)
    for relative, path in reference.profile_files(root(), profile):
        target = folder / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
    return profile, folder / profile["config"]["path"]


def monitoring_config(text, replace):
    if not replace:
        return text
    out, skip = [], False
    for line in text.splitlines():
        key = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)\s*:", line)
        if key:
            skip = key[1] in MONITOR_KEYS
        if not skip:
            out.append(line)
    return "\n".join(out) + "\n" + TRACING


def request(out, name, port, path, *options):
    """One request as curl sends it; the file holds the status line, headers and body."""
    got = subprocess.run(
        ["curl", "-sS", "-i", "--max-time", "10", *options,
         f"http://127.0.0.1:{port}{path}"], capture_output=True, timeout=30)
    data = got.stdout
    if got.returncode:
        data += f"[curl status {got.returncode}: {got.stderr.decode().strip()}]\n".encode()
    (out / f"{name}.http").write_bytes(data)
    return data


def get(port, path):
    got = subprocess.run(["curl", "-sS", "--max-time", "5", f"http://127.0.0.1:{port}{path}"],
                         capture_output=True, timeout=30)
    return got.stdout.decode(errors="replace") if got.returncode == 0 else ""


def ekg_requests(out, port, tracing):
    request(out, "ekg-root", port, "/")
    if tracing:  # the new tracing opens no EKG port
        return
    request(out, "ekg-json", port, "/", "-H", JSON)
    request(out, "ekg-one", port, "/cardano.node.metrics.blockNum.int", "-H", JSON)
    request(out, "ekg-missing", port, "/nonexistent", "-H", JSON)
    request(out, "ekg-post", port, "/", "-X", "POST")


def prometheus_requests(out, port):
    request(out, "prometheus-metrics", port, "/metrics")
    request(out, "prometheus-root", port, "/")
    request(out, "prometheus-missing", port, "/nonexistent")
    request(out, "prometheus-head", port, "/metrics", "-I")
    request(out, "prometheus-post", port, "/metrics", "-X", "POST")


class Node:
    def __init__(self, argv, run, log):
        self.log = run / log
        with open(self.log, "wb") as file:
            self.process = subprocess.Popen(argv, cwd=run, stdin=subprocess.DEVNULL,
                                            stdout=file, stderr=subprocess.STDOUT,
                                            env={"PATH": os.defpath, "HOME": str(run)})

    def check(self):
        if self.process.poll() is not None:
            tail = self.log.read_text(errors="replace").splitlines()[-30:]
            raise SystemExit("node stopped:\n" + "\n".join(tail))

    def stop(self):
        self.process.send_signal(signal.SIGINT)
        try:
            self.process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()

    def poll(self, check, what, timeout=600):
        deadline = time.monotonic() + timeout
        while True:
            self.check()
            value = check()
            if value:
                return value
            if time.monotonic() > deadline:
                raise SystemExit(f"no {what} after {timeout} s")
            time.sleep(0.5)


def settle(process, port):
    """Wait until the node's slot reaches the peer's tip or stops for 15 s: a follower of a
    closed prefix can stop before its last blocks, and the names need only some blocks."""
    tip = int(os.environ["REFERENCE_TIP_SLOT"])
    # Dingo adds labels and prints large values as 6.4796e+04.
    pattern = re.compile(
        r"^cardano_node_metrics_slotNum(?:_int)?(?:\{[^}]*\})? ([0-9.e+]+)$", re.M)
    seen, since = -1, time.monotonic()

    def check():
        nonlocal seen, since
        found = pattern.search(get(port, "/metrics"))
        slot = int(float(found[1])) if found else -1
        if slot != seen:
            seen, since = slot, time.monotonic()
        return slot == tip or slot > 0 and time.monotonic() - since > 15

    process.poll(check, "slot")
    time.sleep(5)
    print(f"slot {seen} of the peer's {tip}", flush=True)


def topology(profile):
    upstream = {"address": "127.0.0.1", "port": int(os.environ["REFERENCE_PORT"])}
    if profile["peers"] != "p2p":
        return {"Producers": [{"addr": upstream["address"], "port": upstream["port"],
                               "valency": 1}]}
    return {"localRoots": [{"accessPoints": [upstream], "advertise": False,
                            "trustable": True, "valency": 1}],
            "publicRoots": [], "useLedgerAfterSlot": -1, "bootstrapPeers": None}


def capture_node(out, variant, run):
    release, profile_name, replace, (ekg, prometheus) = VARIANTS[variant]
    profile, config = profile_config(profile_name, run / "config")
    text = config.read_text()
    if text.lstrip().startswith("{"):
        value = json.loads(text)
        # Genesis mode needs big ledger peers; the metrics do not depend on it.
        value["Configuration"].setdefault("Consensus", {})["ConsensusMode"] = "PraosMode"
        config.write_text(json.dumps(value, indent=1))
    else:
        config.write_text(monitoring_config(text, replace))
    (run / "topology.json").write_text(json.dumps(topology(profile)))
    (run / "db").mkdir()
    process = Node([node_binary(release), "run", "--config", config,
                    "--topology", run / "topology.json", "--database-path", run / "db",
                    "--socket-path", run / "s", "--host-addr", "127.0.0.1",
                    "--port", str(NODE_PORT)], run, "node.log")
    try:
        settle(process, prometheus)
        prometheus_requests(out, prometheus)
        if ekg:
            ekg_requests(out, ekg, replace)
    finally:
        process.stop()


def capture_dingo(out, run):
    """A Dingo follower. With a closed prefix its slot clock never ticks, so it stays not
    ready ("node_starting"); the ready answer is the same object with `ready` true."""
    profile, config = profile_config("vector-testnet", run / "config")
    # Dingo reads the P2P topology for every network.
    (run / "topology.json").write_text(json.dumps(topology(dict(profile, peers="p2p"))))
    api = "".join(f"    {name}: {{provider: builtin, config: {{port: 0}}}}\n"
                  for name in ("blockfrost", "mesh", "utxorpc"))
    (run / "dingo.yaml").write_text(
        f"healthPort: 12809\nmetricsPort: 12798\nplugins:\n  api:\n{api}")
    process = Node([dingo_binary(), "serve", "--config", run / "dingo.yaml",
                    "--network", "vector-testnet", "--cardano-config", config,
                    "--data-dir", run / "db", "--topology", run / "topology.json",
                    "--bind-addr", "127.0.0.1", "--port", str(NODE_PORT),
                    "--socket-path", run / "s", "--peer-sharing=false"], run, "dingo.log")
    try:
        settle(process, 12798)
        for name, path in (("health", "/health"), ("healthz", "/healthz"),
                           ("readyz", "/readyz")):
            request(out, name, 12809, path)
        request(out, "health-missing", 12809, "/nonexistent")
        request(out, "health-post", 12809, "/health", "-X", "POST")
        request(out, "health-head", 12809, "/readyz", "-I")
        request(out, "metrics-root", 12798, "/")
        metrics = request(out, "metrics", 12798, "/metrics")
        head, body = metrics.split(b"\r\n\r\n", 1)
        kept = [line for line in body.decode().splitlines()
                if line.removeprefix("# HELP ").removeprefix("# TYPE ").startswith(DINGO_FAMILIES)]
        (out / "metrics.http").write_bytes(head + b"\r\n\r\n" + "\n".join(kept).encode() + b"\n")
    finally:
        process.stop()


def registry(url, headers):
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=600)


def capture_image(tag, out):
    """Unpack the published image and record `GET /` on the EKG port of its node."""
    work = Path(tempfile.mkdtemp(prefix="img.", dir="/tmp"))
    unshared = ["unshare", "--user", "--map-root-user"]
    try:
        with registry(f"https://ghcr.io/token?scope=repository:{IMAGE}:pull", {}) as answer:
            auth = {"Authorization": f"Bearer {json.load(answer)['token']}"}
        accept = "application/vnd.docker.distribution.manifest.v2+json"
        with registry(f"https://ghcr.io/v2/{IMAGE}/manifests/{tag}",
                      dict(auth, Accept=accept)) as answer:
            layers = json.load(answer)["layers"]
        rootfs = work / "root"
        rootfs.mkdir()
        for index, layer in enumerate(layers):
            packed = work / f"{index}.tar.gz"
            with registry(f"https://ghcr.io/v2/{IMAGE}/blobs/{layer['digest']}", auth) as body:
                with open(packed, "wb") as file:
                    shutil.copyfileobj(body, file, 1 << 20)
            # The store directories are read-only: only a mapped root can fill them.
            subprocess.run([*unshared, "tar", "-xzf", packed, "-C", rootfs, "--no-same-owner"],
                           check=True)
        profile_config("vector-testnet", rootfs / "tmp/cfg")
        (rootfs / "tmp/cfg/topology.json").write_text('{"Producers": []}')
        subprocess.run(
            [*unshared, "--net", "--mount", "--fork", sys.executable, os.path.abspath(__file__),
             "--in-image", rootfs, "--out", out.resolve()], check=True)
    finally:
        subprocess.run([*unshared, "rm", "-rf", work], check=True)


def in_image(rootfs, out):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    process = Node([shutil.which("chroot"), rootfs, "/usr/local/bin/cardano-node", "run", "--config",
                    "/tmp/cfg/configuration.yaml", "--topology", "/tmp/cfg/topology.json",
                    "--database-path", "/tmp/db", "--socket-path", "/tmp/node.sock",
                    "--host-addr", "127.0.0.1", "--port", str(NODE_PORT)],
                   rootfs.parent, "node.log")
    try:
        def open_port():
            with socket.socket() as probe:
                return probe.connect_ex(("127.0.0.1", 12788)) == 0

        process.poll(open_port, "EKG port", 60)
        request(out, "ekg-root", 12788, "/")
    finally:
        process.stop()


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--image", metavar="TAG")
    parser.add_argument("--in-image", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--out", type=Path)
    parser.add_argument("variants", nargs="*", help=", ".join(VARIANTS))
    args = parser.parse_args(argv)
    if unknown := [v for v in args.variants if v not in VARIANTS]:
        parser.error(f"unknown variant {unknown[0]}")
    if args.fetch:
        fetch()
        return 0
    if args.in_image:
        in_image(args.in_image, args.out)
        return 0
    if args.image:
        out = args.out / f"{args.image}-image"
        out.mkdir(parents=True, exist_ok=True)
        capture_image(args.image, out)
        return 0
    for variant in args.variants:
        out = args.out.resolve() / variant
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        run = Path(tempfile.mkdtemp(prefix="m.", dir="/tmp"))
        started = time.monotonic()
        try:
            if variant == "dingo":
                capture_dingo(out, run)
            else:
                capture_node(out, variant, run)
        finally:
            shutil.rmtree(run, ignore_errors=True)
        print(f"{variant}: captured in {time.monotonic() - started:.0f} s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
