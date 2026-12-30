"""Each candidate's configuration and command line, its process in its own cgroup scope and
CPU set, and the resources it used."""

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import reference

KINDS = ("cardano-node", "dingo", "marrow")
# Dingo v0.103.3 replays from origin with full validation: the defaults, stated, and no
# Mithril. https://github.com/blinklabs-io/dingo/blob/v0.103.3/internal/config/config.go
# Praos selection on every network: Dingo starts in Genesis mode unless the node
# configuration names PraosMode, its Genesis mode stalls with one private peer, and its
# historicity check drops the idle peer of a frozen chain.
DINGO_STRICT = """\
validateHistorical: true
strictUtxoValidation: true
intersectTip: false
storageMode: core
mithril:
  enabled: false
genesisBootstrap:
  enabled: false
"""
DINGO_QUIET = "logging:\n  level: warn\n"
DINGO_NETWORKS = {"cardano-mainnet": "mainnet", "cardano-preprod": "preprod"}
# Runs in the scope before the node, then becomes it: die with the harness, pin the CPUs,
# tell the harness when the node starts.
LAUNCHER = """\
import ctypes, json, os, sys, time
pipe, parent, cpus, env = int(sys.argv[1]), int(sys.argv[2]), *map(json.loads, sys.argv[3:5])
ctypes.CDLL(None).prctl(1, 9)  # PR_SET_PDEATHSIG, SIGKILL
if os.getppid() != parent:
    sys.exit("the harness is gone")
os.sched_setaffinity(0, cpus)
os.write(pipe, str(time.monotonic_ns()).encode())
os.close(pipe)
os.execve(sys.argv[5], sys.argv[5:], env)
"""


def machine():
    """Distinguish reboots from two machines without storing either raw identifier."""
    def tag(domain, path):
        value = Path(path).read_bytes().strip()
        if not value:
            raise OSError(f"no identity in {path}")
        return hashlib.sha256(domain + value).hexdigest()

    return {"id": tag(b"marrow-host:", "/etc/machine-id"),
            "boot_id": tag(b"marrow-boot:", "/proc/sys/kernel/random/boot_id")}


def lone_peer(text):
    """The configuration with peer sharing off. In GenesisMode cardano-node trusts a single
    local root only then (no ledger or bootstrap peers either); else it stops k blocks in."""
    if text.lstrip().startswith("{"):  # the configuration envelope of node 11
        config = json.loads(text)
        config["Configuration"].setdefault("Network", {})["PeerSharing"] = False
        return json.dumps(config, indent=1) + "\n"
    return re.sub(r"(?m)^PeerSharing\s*:.*\n", "", text) + "\nPeerSharing: false\n"


def topology(peers, port):
    """One private upstream on `port` and nothing else; no upstream when `port` is None."""
    if peers == "legacy-producers":
        producers = [{"addr": "127.0.0.1", "port": port, "valency": 1}] if port else []
        return {"Producers": producers}
    root = {"accessPoints": [{"address": "127.0.0.1", "port": port}], "advertise": False,
            "trustable": True, "valency": 1, "hotValency": 1, "warmValency": 1}
    return {"localRoots": [root] if port else [], "publicRoots": [],
            "bootstrapPeers": None, "useLedgerAfterSlot": -1}


def write_config(run, plan):
    """The pinned configuration and genesis files; for --tracing quiet with the lab's
    tracing."""
    for relative, path in plan["files"]:
        target = run / "config" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
    config = run / "config" / plan["config"]
    text = config.read_text()
    if plan["tracing"] == "quiet":
        text = reference.lab_config(text)
    if plan["genesis_mode"]:
        text = lone_peer(text)
    config.write_text(text)


def configure(run, plan, node, upstream):
    """The run folder's topology and settings. Returns (argv, environment) of the node;
    `upstream` is the port of its only peer, None for a restart without one."""
    spec, quiet = plan["nodes"][node], plan["tracing"] == "quiet"
    peers = "p2p" if node == "dingo" else plan["peers"]  # Dingo reads P2P topologies
    topology_file = run / "topology.json"
    topology_file.write_text(json.dumps(topology(peers, upstream)) + "\n")
    config, port = run / "config" / plan["config"], str(plan["port"])
    env = {"PATH": os.defpath, "HOME": str(run), **spec["env"]}
    if node == "dingo":
        (run / "dingo.yaml").write_text(reference.DINGO_CONFIG + DINGO_STRICT
                                        + (DINGO_QUIET if quiet else ""))
        network = DINGO_NETWORKS.get(plan["network"], plan["network"])
        argv = [spec["binary"], "serve", "--config", run / "dingo.yaml",
                "--network", network, "--cardano-config", config, "--data-dir", run / "db",
                "--topology", topology_file, "--bind-addr", "127.0.0.1", "--port", port,
                "--socket-path", run / "node.socket", "--peer-sharing=false"]
        if quiet:  # monitoring off, as in the quiet node configuration
            argv += ["--metrics-port", "0", "--health-port", "0"]
    else:  # cardano-node and Marrow take the same command line
        argv = [spec["binary"], "run", "--config", config, "--topology", topology_file,
                "--database-path", run / "db", "--socket-path", run / "node.socket",
                "--host-addr", "127.0.0.1", "--port", port]
    return [str(part) for part in argv], env


def scopes_available():
    """Whether a user systemd scope can cap the memory of a candidate."""
    try:
        return subprocess.run(
            ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=1G", "--", "true"],
            capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def fields(path):
    """{first word: second word} of a "key value" file; {} if it is gone."""
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return {}
    return {words[0].rstrip(":"): words[1] for words in map(str.split, lines)
            if len(words) > 1}


def cpu_seconds(pid):
    """User and system CPU time of all threads of a process."""
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")


def busy_seconds(cpus):
    """Time that `cpus` spent on any work: everything but idle and I/O wait."""
    wanted, total = {f"cpu{cpu}" for cpu in cpus}, 0
    for line in Path("/proc/stat").read_text().splitlines():
        name, *ticks = line.split()
        if name in wanted:  # user nice system idle iowait irq softirq steal
            total += sum(int(ticks[i]) for i in (0, 1, 2, 5, 6, 7))
    return total / os.sysconf("SC_CLK_TCK")


def tree_bytes(folder):
    """Allocated bytes of a folder."""
    total = 0
    for root, _, files in os.walk(folder):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_blocks * 512
            except FileNotFoundError:
                pass  # a compaction removed it
    return total


class Process:
    """A node process, pinned to `cpus`, under `memory` bytes in the scope `unit`."""

    def __init__(self, argv, env, log, cpus, memory, unit):
        self.log, self.unit = log, unit
        read, write = os.pipe()
        command = [sys.executable, "-I", "-c", LAUNCHER, str(write), str(os.getpid()),
                   json.dumps(cpus), json.dumps(env), *argv]
        if unit:
            command = ["systemd-run", "--user", "--scope", "-q", "--collect", f"--unit={unit}",
                       "-p", f"MemoryMax={memory}", "-p", "MemorySwapMax=0",
                       "-p", "MemoryAccounting=yes", "-p", "CPUAccounting=yes",
                       "--", *command]
        with open(log, "ab") as out:
            self.child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out,
                                          stderr=subprocess.STDOUT, pass_fds=(write,),
                                          start_new_session=True)
        os.close(write)
        started = os.read(read, 64)
        os.close(read)
        if not started:
            self.child.wait()
            raise reference.Failure(f"the node did not start: {self.tail()}")
        self.t0 = int(started) / 1e9
        self.group = None
        if unit:
            path = Path(f"/proc/{self.child.pid}/cgroup").read_text().split("::", 1)[1]
            self.group = Path("/sys/fs/cgroup") / path.strip().lstrip("/")
        self.memory_events = {}

    def elapsed(self):
        return round(time.monotonic() - self.t0, 3)

    def tail(self, lines=30):
        with open(self.log, "rb") as file:
            file.seek(max(0, file.seek(0, os.SEEK_END) - 65536))
            return "\n".join(file.read().decode(errors="replace").splitlines()[-lines:])

    def check(self):
        """Fail when the node exited; remember the scope's OOM count while it runs."""
        if self.group:
            self.memory_events = fields(self.group / "memory.events") or self.memory_events
        status = self.child.poll()
        if status is not None:
            raise reference.Failure(
                f"the node exited with status {status}, cgroup oom_kill "
                f"{self.memory_events.get('oom_kill', 'unknown')}: {self.tail()}")

    def usage(self):
        """CPU, memory and I/O of the node so far."""
        status = fields(f"/proc/{self.child.pid}/status")
        io = fields(f"/proc/{self.child.pid}/io")
        out = {"cpu_s": cpu_seconds(self.child.pid),
               "rss_peak_bytes": int(status.get("VmHWM", 0)) * 1024,
               "read_bytes": int(io.get("read_bytes", 0)),
               "written_bytes": int(io.get("write_bytes", 0))
               - int(io.get("cancelled_write_bytes", 0)),
               "cpus_allowed": status.get("Cpus_allowed_list"),
               "threads": int(status.get("Threads", 0)),
               "memory_limit": bool(self.group)}
        if self.group:  # the scope counts the page cache of the node's files too
            cpu = fields(self.group / "cpu.stat")
            out["cpu_s"] = int(cpu.get("usage_usec", 0)) / 1e6
            out["memory_max_bytes"] = int((self.group / "memory.max").read_text())
            out["memory_peak_bytes"] = int((self.group / "memory.peak").read_text())
            out["oom_kills"] = int(fields(self.group / "memory.events").get("oom_kill", 0))
        return out

    def kill(self):
        if self.child.poll() is None:
            self.child.kill()
        self.child.wait()

    def stop(self):
        """A clean stop: (exit status, seconds); SIGKILL after 60 s."""
        started = time.monotonic()
        self.child.send_signal(signal.SIGINT)
        try:
            self.child.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.kill()
        return self.child.returncode, round(time.monotonic() - started, 3)
