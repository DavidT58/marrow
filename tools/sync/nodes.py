"""Each candidate's configuration and command line, its process in a cgroup of its own and on its
CPU set, and the resources it used."""

import contextlib
import hashlib
import json
import math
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
CGROUPS = Path("/sys/fs/cgroup")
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
# Runs in the candidate's cgroup, then becomes the node: die with the harness, pin the CPUs,
# tell the harness when the node starts.
LAUNCHER = """\
import ctypes, json, os, sys, time
pipe, parent, cpus, env = int(sys.argv[1]), int(sys.argv[2]), *map(json.loads, sys.argv[3:5])
group, argv = sys.argv[5], sys.argv[6:]
ctypes.CDLL(None).prctl(1, 9)  # PR_SET_PDEATHSIG, SIGKILL
if os.getppid() != parent:
    sys.exit("the harness is gone")
if group:  # a user scope holds this process already
    with open(group + "/cgroup.procs", "w") as procs:
        procs.write("0")
os.sched_setaffinity(0, cpus)
if os.sched_getaffinity(0) != set(cpus):
    sys.exit("the effective processor set differs from the requested one")
os.write(pipe, str(time.monotonic_ns()).encode())
os.close(pipe)
os.execve(argv[0], argv, env)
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


def cgroup_of(pid):
    """The folder of a process's cgroup (v2)."""
    path = Path(f"/proc/{pid}/cgroup").read_text().split("::", 1)[1]
    return CGROUPS / path.strip().lstrip("/")


def lab_unit(own):
    """The unit that holds this lab and nothing else: the service that is the harness's cgroup
    `own`, or the delegated unit of which it is a subgroup. None in a login session."""
    if own.name.endswith(".service"):
        return own
    if own.name.endswith((".scope", ".slice")) or not own.parent.name.endswith((".service", ".scope")):
        return None
    return own.parent


def delegated_unit(own, memory):
    """The unit cgroup in which each candidate gets `memory` bytes of its own, beside the
    harness's cgroup `own`, a subgroup of a delegated service. Failure if there is none."""
    unit = lab_unit(own)
    if unit in (None, own):
        raise reference.Failure(f"{own} is not a subgroup of a delegated service "
                                "(-p Delegate=yes -p DelegateSubgroup=harness)")
    check_parent_limits(unit, memory)
    try:
        (unit / "cgroup.subtree_control").write_text("+memory")
    except OSError as error:  # not delegated, or processes in the unit's own cgroup
        raise reference.Failure(f"cannot hand out memory under {unit}: {error}")
    if not (own / "memory.swap.max").is_file():
        raise reference.Failure(f"no swap limit under {unit}")
    return unit


def check_parent_limits(unit, memory):
    for group in (unit, *unit.parents):  # a cap on these is shared by all that is below
        for cap in (group / "memory.max", group / "memory.high"):
            if cap.is_file() and (value := cap.read_text().strip()) != "max" and int(value) <= memory:
                raise reference.Failure(f"{cap} is {value} bytes, a shared cap that is not above "
                                        f"the {memory} of one candidate")


def isolation(memory):
    """Where each candidate gets `memory` bytes and no swap of its own: the delegated unit of this
    lab, or None for a user systemd scope. Failure if neither."""
    own = cgroup_of("self")
    if lab_unit(own) in (None, own) and scopes_available():
        return None
    try:
        return delegated_unit(own, memory)
    except reference.Failure as error:
        raise reference.Failure(f"no candidate can have a memory limit of its own: {error}")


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


def other_cpu_seconds(unit):
    """CPU time that this host spent outside the lab's `unit` so far; NaN without a unit."""
    if unit is None:
        return math.nan
    return busy_seconds(range(os.cpu_count())) - int(fields(unit / "cpu.stat")["usage_usec"]) / 1e6


def disk_of(folder):
    """"major:minor" of the whole disk that holds `folder`; None for a file system without one."""
    device = os.stat(folder).st_dev
    block = Path(f"/sys/dev/block/{os.major(device)}:{os.minor(device)}").resolve()
    if (block / "partition").is_file():
        block = block.parent
    return (block / "dev").read_text().strip() if (block / "dev").is_file() else None


def source_disk():
    """The disposable copy lives in the reference database. Its overlay, if any,
    has a virtual device number, but both layers must be on the database volume."""
    return disk_of(Path(os.environ["REFERENCE_IMMUTABLE"]).parent)


def other_disk_bytes(unit, disk):
    """Bytes read and written on `disk` outside the lab's `unit` so far; NaN if unknown."""
    if unit is None or disk is None or not (unit / "io.stat").is_file():
        return math.nan
    total = own = 0
    for line in Path("/proc/diskstats").read_text().splitlines():
        major, minor, _, *counts = line.split()
        if f"{major}:{minor}" == disk:
            total = (int(counts[2]) + int(counts[6])) * 512  # sectors read, sectors written
            break
    else:
        return math.nan  # no reading is not an idle disk
    for line in (unit / "io.stat").read_text().splitlines():
        name, *pairs = line.split()
        if name == disk:
            counts = dict(pair.split("=") for pair in pairs)
            own = int(counts["rbytes"]) + int(counts["wbytes"])
    return total - own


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


def remove_cgroup(group):
    """Kill what is left in a cgroup that this harness made, and remove it."""
    try:
        (group / "cgroup.kill").write_text("1")
    except FileNotFoundError:
        return  # removed already
    deadline = time.monotonic() + 30
    while True:
        try:
            return group.rmdir()
        except OSError:  # the killed processes still exit
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)


class Process:
    """A node process, pinned to `cpus`, with `memory` bytes and no swap of its own in the cgroup
    `name`: a user systemd scope, or a child of the delegated unit cgroup `unit`."""

    def __init__(self, argv, env, log, cpus, memory, name, unit=None):
        self.log = log
        self.made = None if unit is None else unit / name  # a cgroup that kill() removes
        with contextlib.ExitStack() as cleanup:
            if self.made:
                self.made.mkdir()
                cleanup.callback(remove_cgroup, self.made)
                (self.made / "memory.max").write_text(str(memory))
                (self.made / "memory.swap.max").write_text("0")
            self.start(argv, env, log, cpus, memory, name, cleanup)
            self.group = cgroup_of(self.child.pid)
            if self.made and self.group != self.made or not self.made and self.group.name != f"{name}.scope":
                raise reference.Failure("the node is not in its own cgroup")
            if not self.made:
                check_parent_limits(self.group.parent, memory)
            if ((self.group / "memory.max").read_text().strip() != str(memory)
                    or (self.group / "memory.swap.max").read_text().strip() != "0"):
                raise reference.Failure("the node's memory or swap limit differs from the request")
            self.memory_events = {}
            cleanup.pop_all()  # kill() now owns the process and its group

    def start(self, argv, env, log, cpus, memory, name, cleanup):
        read, write = os.pipe()
        command = [sys.executable, "-I", "-c", LAUNCHER, str(write), str(os.getpid()),
                   json.dumps(cpus), json.dumps(env), str(self.made or ""), *argv]
        if not self.made:
            command = ["systemd-run", "--user", "--scope", "-q", "--collect", f"--unit={name}",
                       "-p", f"MemoryMax={memory}", "-p", "MemorySwapMax=0",
                       "-p", "MemoryAccounting=yes", "-p", "CPUAccounting=yes",
                       "--", *command]
        with os.fdopen(read, "rb") as ready:
            with os.fdopen(write, "wb"), open(log, "ab") as out:
                self.child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out,
                                              stderr=subprocess.STDOUT, pass_fds=(write,),
                                              start_new_session=True)
                cleanup.callback(self.kill_child)
            started = ready.read(64)
        if not started:
            self.child.wait()
            raise reference.Failure(f"the node did not start: {self.tail()}")
        self.t0 = int(started) / 1e9

    def elapsed(self):
        return round(time.monotonic() - self.t0, 3)

    def tail(self, lines=30):
        with open(self.log, "rb") as file:
            file.seek(max(0, file.seek(0, os.SEEK_END) - 65536))
            return "\n".join(file.read().decode(errors="replace").splitlines()[-lines:])

    def check(self):
        """Fail when the node exited; remember its cgroup's OOM count while it runs."""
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
        cpu = fields(self.group / "cpu.stat")  # the cgroup also counts the page cache of its files
        return {"cpu_s": int(cpu.get("usage_usec", 0)) / 1e6,
                "rss_peak_bytes": int(status.get("VmHWM", 0)) * 1024,
                "read_bytes": int(io.get("read_bytes", 0)),
                "written_bytes": int(io.get("write_bytes", 0))
                - int(io.get("cancelled_write_bytes", 0)),
                "cpus_allowed": status.get("Cpus_allowed_list"),
                "threads": int(status.get("Threads", 0)),
                "memory_limit": True,
                "memory_max_bytes": int((self.group / "memory.max").read_text()),
                "swap_max_bytes": int((self.group / "memory.swap.max").read_text()),
                "memory_peak_bytes": int((self.group / "memory.peak").read_text()),
                "oom_kills": int(fields(self.group / "memory.events").get("oom_kill", 0))}

    def kill_child(self):
        if self.child.poll() is None:
            self.child.kill()
        self.child.wait()

    def kill(self):
        self.kill_child()
        if self.made:
            remove_cgroup(self.made)
        elif fields(self.group / "cgroup.events").get("populated") == "1":
            # A subprocess can outlive the main PID. Stop only this run's scope.
            subprocess.run(["systemctl", "--user", "stop", self.group.name], timeout=30,
                           check=True, capture_output=True)

    def stop(self):
        """A clean stop: (exit status, seconds); SIGKILL after 60 s."""
        started = time.monotonic()
        self.child.send_signal(signal.SIGINT)
        try:
            self.child.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.kill()
        return self.child.returncode, round(time.monotonic() - started, 3)
