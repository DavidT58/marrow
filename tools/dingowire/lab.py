#!/usr/bin/env python3
"""Run the stock node, Dingo 0.103.3 and Marrow `serve` on one frozen chain prefix and
compare their node-to-client sockets.

    python3 tools/reference/reference.py --network NAME [--source DIR] [--chunks N] -- \\
        python3 tools/dingowire/lab.py --marrow BIN [--read-only] [--json FILE] [--no-clients]
    ... python3 tools/dingowire/lab.py --marrow BIN -- COMMAND [ARG]...

The results in fixtures/dingowire come from these references:
    --network vector-testnet --source DIR --chunks 3 --profile-release
    --network prime-testnet --source DIR --chunks 1
    --network cardano-preprod
Fetch the inputs first: `reference.py --fetch` and `tools/clients/check.py --fetch`. The "current"
matrix of mapping.json comes from `--read-only --json` results through current.py.

The stock cardano-node of the reference is the control. This starts Dingo (`dingo load` of the
same prefix) and Marrow (`marrow replay` of it, then `serve`) beside it, in the same private
network. BIN finds its libraries in BIN/../../lib and in LD_LIBRARY_PATH. With COMMAND, it runs
that instead of the probes, with DINGOWIRE_STOCK, DINGOWIRE_DINGO and DINGOWIRE_MARROW (the
sockets), DINGOWIRE_FACTS and DINGOWIRE_CLIS. Exit status: 0 all replies alike, 1 some differ,
2 the run failed.

--read-only sends only what a pinned client sends and nothing that a node must refuse
(compare.py). Without it, the run also submits transactions that are invalid on purpose (no key
of this chain exists here) and sends requests that must fail. Nothing leaves the private
network."""
import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import wire  # noqa: E402  (adds tools/state, tools/clients and tools/reference to sys.path)

sys.path.append(str(wire.ROOT / "tools/sync"))
import nodes  # noqa: E402
import reference  # noqa: E402

DINGO_PORT, MARROW_PORT = 3002, 3003
# Networks that Dingo serves, by their Dingo name.
NETWORKS = {name: name for name in (*reference.DINGO_NETWORKS, "prime-mainnet",
                                    "prime-testnet")} | nodes.DINGO_NETWORKS


def log(message):
    print(f"dingowire: {message}", file=sys.stderr, flush=True)


class Marrow:
    """`marrow serve` in Dingo mode on a ledger store that `marrow replay` built from the same
    prefix, as `dingo load` builds Dingo's. It has no peers: it validates the stored blocks
    itself. (`marrow load` leaves a download store that `serve` refuses.)"""

    def __init__(self, run, binary, profile, files):
        self.run, self.binary, self.process = run, Path(binary).resolve(), None
        for relative, path in files:
            target = run / "config" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
        self.socket = run / "node.socket"
        self.network = profile["name"]
        (run / "dingo.yaml").write_text(reference.DINGO_CONFIG)
        # Marrow reads the topology dialect of the profile: legacy `Producers` on the Vector
        # networks, where Dingo reads P2P.
        topology = nodes.topology(profile["peers"], None)
        (run / "topology.json").write_text(json.dumps(topology) + "\n")
        self.argv = [self.binary, "serve", "--config", run / "dingo.yaml",
                     "--network", NETWORKS[profile["name"]],
                     "--cardano-config", run / "config" / profile["config"]["path"],
                     "--data-dir", run / "db", "--topology", run / "topology.json",
                     "--bind-addr", "127.0.0.1", "--port", str(MARROW_PORT),
                     "--socket-path", self.socket, "--metrics-port", "0", "--health-port", "0",
                     "--peer-sharing=false"]
        libraries = [str(self.binary.parents[1] / "lib"), os.environ.get("LD_LIBRARY_PATH", "")]
        self.env = {"PATH": os.defpath, "HOME": str(run),
                    "LD_LIBRARY_PATH": ":".join(filter(None, libraries))}

    def start(self, immutable, timeout):
        with open(self.run / "replay.log", "wb") as out:
            subprocess.run(
                ["setpriv", "--pdeathsig", "KILL", "--", self.binary, "replay", immutable,
                 "--database-path", self.run / "db", "--network", self.network], cwd=self.run,
                env=self.env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                timeout=timeout, check=True)
        with open(self.run / "serve.log", "wb") as out:
            self.process = subprocess.Popen(
                ["setpriv", "--pdeathsig", "TERM", "--", *map(str, self.argv)], cwd=self.run,
                env=self.env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                start_new_session=True)

    def alive(self):
        if self.process.poll() is not None:
            raise reference.Failure(f"marrow stopped with status {self.process.returncode}")

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        if self.process:
            log(f"marrow stopped with status {self.process.returncode}")


def tip_of(path, magic):
    """(slot, hash) of the node-to-client tip at `path`, or None while it has none."""
    for version in (23, 20, 18):
        try:
            session = wire.connect(path, magic, version, 10)
        except OSError:
            return None
        if session is None:
            continue
        with session:
            session.message(wire.STATE_QUERY, [8])
            if session.receive(wire.STATE_QUERY).data != b"\x81\x01":
                return None
            session.message(wire.STATE_QUERY, [3, [3]])
            reply = session.receive(wire.STATE_QUERY)
            if reply.status != "ok":
                return None
            message = wire.n2c.decode(reply.data)
            point = message[1] if message[0] == 4 else None
            return tuple(point) if point else None
    return None


def wait_at_tip(name, alive, path, magic, tip, timeout):
    deadline, last = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        alive()
        last = tip_of(path, magic)
        if last == tip:
            return
        time.sleep(0.5)
    raise reference.Failure(f"{name} did not reach slot {tip[0]} in {timeout} s (at {last})")


def start(args, run, stoppers):
    """Start Dingo and Marrow, adding their stop functions to `stoppers`; returns
    (facts, sockets, a check that all of them still run)."""
    env = os.environ
    if "REFERENCE_SOCKET" not in env:
        raise reference.Failure("run it through tools/reference/reference.py")
    network = env["REFERENCE_PROFILE"]
    if network not in NETWORKS:
        raise reference.Failure(f"Dingo serves {sorted(NETWORKS)}, not {network}")
    root = Path(env.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(p for p in manifest["profiles"] if p["name"] == network)
    ready = json.loads(Path(env["REFERENCE_READY"]).read_text())
    tip = (int(env["REFERENCE_TIP_SLOT"]), bytes.fromhex(env["REFERENCE_TIP_HASH"]))
    immutable = Path(env["REFERENCE_IMMUTABLE"])
    magic = int(env["REFERENCE_MAGIC"])
    tools, files, _ = reference.inputs(root, manifest, "dingo", profile, immutable, ready["chunks"])
    facts = {"network": network, "magic": magic, "tip": ready["tip"], "chunks": ready["chunks"],
             "stock": ready["node"],
             "marrow_sha256": hashlib.sha256(Path(args.marrow).read_bytes()).hexdigest()}

    dingo_run = run / "dingo"
    dingo_run.mkdir()
    dingo_profile = dict(profile, name=NETWORKS[network])
    # reference.Dingo checks its tip with `stock_cli ping`, which only the 10.x CLI does.
    pin = reference.release(manifest, "10.5.3")
    ping = reference.unpacked(root, "cardano-cli-10.5.3", pin["url"], pin["sha256"],
                              ["./bin/cardano-cli"]) / "cardano-cli"
    dingo = reference.Dingo(root, dingo_run, dict(tools, stock_cli=ping), DINGO_PORT,
                            dingo_profile, files, ready["chunks"], tip)
    stoppers.append(dingo.stop)
    log("starting dingo")
    _, peer_version, how = dingo.start(immutable, args.timeout)
    facts["dingo"] = {"version": dingo.name, "peer_version": peer_version, **how}
    marrow_run = run / "marrow"
    marrow_run.mkdir()
    marrow = Marrow(marrow_run, args.marrow, profile, files)
    stoppers.append(marrow.stop)
    log("starting marrow")
    started = time.monotonic()
    marrow.start(immutable, args.timeout)
    wait_at_tip("marrow", marrow.alive, marrow.socket, magic, tip, args.timeout)
    facts["marrow_seconds"] = round(time.monotonic() - started, 1)
    log(f"marrow reached the tip in {facts['marrow_seconds']} s")
    sockets = {"stock": env["REFERENCE_SOCKET"], "dingo": str(dingo.socket),
               "marrow": str(marrow.socket)}
    # Clients of the Dingo consumers (the CLI of node 11.2.4) and of the stock release.
    clis = {"cli-11.2.4": str(tools["cli"]), "cli-10.5.3": str(ping)}

    def check():
        dingo.check_alive()
        marrow.alive()

    return facts, sockets, clis, check


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", required=True, help="the Marrow executable")
    parser.add_argument("--json", type=Path, help="write the normalized results there")
    parser.add_argument("--read-only", action="store_true",
                        help="only what a pinned client sends: no submissions, no refused requests")
    parser.add_argument("--no-clients", action="store_true",
                        help="only the wire probes, no cardano-cli or Ogmios")
    parser.add_argument("--timeout", type=float, default=300, help="seconds to start a node")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command

    def interrupted(signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    run = Path(tempfile.mkdtemp(prefix="dingowire."))
    stoppers = []
    try:
        facts, sockets, clis, check = start(args, run, stoppers)
        if command:
            env = dict(os.environ, **{f"DINGOWIRE_{n.upper()}": s for n, s in sockets.items()},
                       DINGOWIRE_FACTS=json.dumps(facts), DINGOWIRE_CLIS=json.dumps(clis))
            status = subprocess.run(command, env=env).returncode
        else:
            import compare
            status = compare.run(args, facts, sockets, clis, check)
        check()
        return status
    except (reference.Failure, OSError, subprocess.SubprocessError, wire.n2c.Bad) as error:
        log(f"failed: {error}")
        for name in ("dingo", "marrow"):
            reference.log_tails(run / name, ["load.log", "replay.log", "serve.log"])
        return 2
    finally:
        for stop in reversed(stoppers):
            stop()
        shutil.rmtree(run, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
