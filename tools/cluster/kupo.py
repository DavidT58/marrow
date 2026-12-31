#!/usr/bin/env python3
"""Unmodified Kupo 2.12.0 with Marrow as its only server, compared with Kupo on stock (M5).

    kupo.py --fetch
    kupo.py --binary PATH [--mode run|serve] [--reference-spend] [--kupo PATH] [--keep DIR]
    tools/reference/reference.py --network prime-testnet --source DIR --chunks N -- \\
        python3 tools/cluster/kupo.py --archive --binary PATH [--mode run|serve] [--keep DIR]

PATH is a marrow binary or a release prefix with bin/marrow and lib/. The network and its
transactions are those of tools/cluster/clients_flow.py, unchanged: private namespaces with
loopback only, disposable keys on a tmpfs, three stock block producers, Marrow and a stock
control node, transactions that the stock CLI builds and signs, a partition that forks the
chain and rolls both nodes back, a restart of the clients and a SIGKILL of both nodes. Kupo
(the pinned release, --match '*') indexes from four servers:

    node-control    --node-socket: the stock control node
    node-marrow     --node-socket: Marrow
    ogmios-control  --ogmios-host: the pinned external Ogmios 7.0.0 on the stock control node
    ogmios-marrow   --ogmios-host: Marrow's built-in Ogmios

At each quiet tip of the flow every Kupo must give the answers of its control (node-marrow as
node-control, ogmios-marrow as ogmios-control, ogmios-control also as node-control): all
matches and their filters, spent outputs with their spending input and redeemer, the
checkpoints and the checkpoint of each block, datums, scripts, the metadata of each block with
a transaction, health and the checkpoint headers, compared as JSON. node-control is also
checked against the chain of the stock control node and cardano-cli.

Restoration and reconnection, each on all four servers:
    live       connected through the fork and the SIGKILL of the nodes, never restarted
    resume     stopped on the branch that the fork then abandons, started again after the heal
               with its database: it finds the fork point by its own checkpoints
    tip        started with --since tip after the rollback
    fresh      a new database from origin, at the end
    point      a new database with --since SLOT.HASH of the first block with a transaction
    repattern  starts with one address, then PUT /patterns with rollback_to adds another

--reference-spend runs the datum and reference-script path of clients_flow instead of the
mint, partition and restarts (datum, script and redeemer answers).

--archive takes a closed prefix of an Apex chain instead: the stock node serves it, Marrow
syncs from it alone, and each of the four Kupo indexes it up to the middle block, Marrow is
killed and started again, and each Kupo resumes its database to the tip. Then the answers as
above (matches and large lists as equal bytes, metadata of up to 500 blocks, datums, scripts,
checkpoints) and node-control against the blocks of the stock ImmutableDB: its unspent outputs
and spends are exactly theirs.

Not covered: Byron addresses and blocks, --prune-utxo, a read-only replica; transaction
metadata only with --archive.

stdout: one JSON report. --keep DIR also gets the complete report and the logs, never keys.
Exit status: 0 all checks pass, 1 a check fails, 2 inconclusive (the stock chain did not take
the shape of the partition: run again), 125 the harness fails.
"""

import argparse
import collections
from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import clients_flow  # noqa: E402  first: it extends sys.path for the imports below
from chain import address_text  # noqa: E402
import cluster  # noqa: E402
import forkproof  # noqa: E402
import ogmios  # noqa: E402
import reference  # noqa: E402

ogmios7 = clients_flow.load("apilab_ogmios7", clients_flow.TOOLS / "apilab/ogmios7.py")

ARCHIVE = ("https://github.com/CardanoSolutions/kupo/releases/download/v2.12/"
           "kupo-v2.12.0-x86_64-linux.zip",
           "888b5c26c0fbada7af75ba6542820b76249d79e06ac6faf6497adad5023c6a3b")
EXECUTABLE_SHA256 = "ef01aa9c5bfab541a94dff08a9980ba8e9b7eab4bf2bc8a24fe3292ac4edab3c"  # bin/kupo
VERSION = "v2.12.0+491918"  # `kupo --version`
SOURCES = ("node-control", "node-marrow", "ogmios-control", "ogmios-marrow")
CONTROLS = (("node-marrow", "node-control"), ("ogmios-marrow", "ogmios-control"),
            ("ogmios-control", "node-control"))
REFERENCE = "node-control"
BUILTIN_PORT, EXTERNAL_PORT, KUPO_PORT = 1400, 1401, 1500
HEADERS = ("x-most-recent-checkpoint", "etag", "x-block-header-hash")
# The other members of /health depend on the time of the request.
HEALTH = ("connection_status", "most_recent_checkpoint", "most_recent_node_tip", "configuration",
          "version")
# One capability, no idle collections (the producers share the CPUs), a heap limit.
RTS = ("+RTS", "-N1", "-I0", "-M512m", "-RTS")


def executable(root, fetch, override):
    """The pinned Kupo executable, or `override` with the same bytes."""
    folder = root / "clients" / f"kupo-2.12.0-{ARCHIVE[1][:8]}"
    path = override or folder / "bin/kupo"
    if not path.is_file():
        if override or not fetch:
            raise cluster.Failure(f"no kupo executable at {path}: run kupo.py --fetch")
        archive = reference.pinned(*ARCHIVE, folder / "kupo.zip", folder / "kupo.zip")
        stage = folder / f"kupo.{os.getpid()}"
        with zipfile.ZipFile(archive) as bundle, bundle.open("bin/kupo") as source:
            with open(stage, "wb") as out:
                shutil.copyfileobj(source, out, 1 << 20)
        stage.chmod(0o755)
        path.parent.mkdir(exist_ok=True)
        stage.replace(path)
    digest = reference.sha256(path)
    if digest != EXECUTABLE_SHA256:
        raise cluster.Failure(f"{path}: SHA-256 {digest}, not {EXECUTABLE_SHA256}")
    version = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=30,
                             check=True).stdout.strip()
    if version != VERSION:
        raise cluster.Failure(f"{path}: version {version}, not {VERSION}")
    return path


def tags(value):
    """The "tag" of each constructor in a Kupo log message."""
    if isinstance(value, dict):
        if isinstance(value.get("tag"), str):
            yield value["tag"]
        for item in value.values():
            yield from tags(item)


class Kupo:
    """One unmodified Kupo process with a database of its own."""

    def __init__(self, binary, folder, group, source, server, port):
        self.binary, self.name, self.server, self.port = binary, f"{group}-{source}", server, port
        self.workdir, self.log = folder / self.name, folder / f"{self.name}.log"
        self.process, self.starts, self.peak_mb, self.cpu_s = None, 0, 0, 0.0

    def start(self, since=None, match=(), until=None):
        """Without arguments it resumes its database."""
        argv = ["setpriv", "--pdeathsig", "KILL", "--", str(self.binary), *self.server,
                "--workdir", str(self.workdir), "--host", "127.0.0.1", "--port", str(self.port),
                "--log-level", "Notice", *(("--since", since) if since else ()),
                *(("--until", str(until)) if until else ()),
                *(arg for pattern in match for arg in ("--match", pattern)),
                *RTS]
        with open(self.log, "ab") as out:
            self.process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out,
                                            stderr=subprocess.STDOUT)
        self.starts += 1

    def terminate(self):
        """Ends the process without a wait; stop() reaps it."""
        if self.process is None or self.process.poll() is not None:
            return
        proc = Path(f"/proc/{self.process.pid}")
        status = (proc / "status").read_text()
        self.peak_mb = max(self.peak_mb, int(status.split("VmHWM:")[1].split()[0]) // 1024)
        times = (proc / "stat").read_text().rsplit(")", 1)[1].split()[11:13]  # utime, stime
        self.cpu_s += sum(map(int, times)) / os.sysconf("SC_CLK_TCK")
        self.process.terminate()

    def stop(self):
        self.terminate()
        if self.process is None:
            return
        try:
            self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()

    def fetch(self, path, method="GET", body=None):
        """(status, checkpoint headers, body) of one request."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            connection.request(method, path, body,
                               {"Content-Type": "application/json"} if body else {})
            response = connection.getresponse()
            headers = {name: value for name in HEADERS
                       if (value := response.getheader(name)) is not None}
            return response.status, headers, response.read()
        finally:
            connection.close()

    def request(self, path, method="GET", body=None):
        """[status, checkpoint headers, JSON body], or ["failed", {}, why]."""
        try:
            status, headers, data = self.fetch(path, method, body)
            return [status, headers, json.loads(data) if data else None]
        except (OSError, http.client.HTTPException, ValueError) as error:
            return ["failed", {}, f"{type(error).__name__}: {error}"]

    def digest(self, path):
        """As request(), with the length and SHA-256 of a large body: equal Kupo processes write
        equal bytes for equal answers."""
        try:
            status, headers, data = self.fetch(path)
            return [status, headers, len(data), hashlib.sha256(data).hexdigest()]
        except (OSError, http.client.HTTPException) as error:
            return ["failed", {}, f"{type(error).__name__}: {error}"]

    def health(self):
        status, _, body = self.request("/health")
        return body if status != "failed" else {"failed": body}

    def ask(self, paths):
        answers = {}
        for path in paths:
            status, headers, body = self.request(path)
            if path == "/health" and isinstance(body, dict):  # the status depends on the time
                status, body = None, {key: body.get(key) for key in HEALTH}
            answers[path] = [status, headers, body]
        return answers

    def at(self, slot, block_hash):
        """Whether its index ends at this block."""
        health = self.health()
        if (health.get("connection_status") != "connected"
                or health.get("most_recent_checkpoint") != slot):
            return False
        checkpoints = self.request("/checkpoints")[2]
        return bool(checkpoints) and checkpoints[0] == {"slot_no": slot, "header_hash": block_hash}

    def events(self):
        """({constructor: count}, the warnings and errors) of its log."""
        counts, problems = collections.Counter(), {}
        for line in self.log.read_text(errors="replace").splitlines():
            try:
                entry = json.loads(line)
                severity, found = entry["severity"], list(tags(entry["message"]))
            except (ValueError, KeyError, TypeError):
                severity, found = "Error", []  # for example a Haskell exception on stderr
            counts.update(found)
            if severity not in ("Debug", "Info", "Notice"):
                key = " ".join(found) or line[:300]
                problems.setdefault(key, [0, line[:400]])[0] += 1
        return counts, list(problems.values())[:6]

    def rollbacks(self):
        """The points that its log says it rolled back to, as slots."""
        found = []
        for line in self.log.read_text(errors="replace").splitlines():
            if "ConsumerRollBackward" in line:
                found.append(json.loads(line)["message"]["Consumer"]["point"])
        return found


def output_ref(match):
    return f"{match['transaction_id']}#{match['output_index']}"


def rows(answer):
    """The matches of an answer; none when it is an error."""
    return answer[2] if answer[0] == 200 else []


def kupo_output(match):
    return (match["address"], match["value"]["coins"], match["value"]["assets"],
            match["datum_hash"], match["script_hash"] is not None)


def cli_output(entry):
    value = entry["value"]
    assets = {f"{policy}.{name}" if name else policy: quantity
              for policy, tokens in value.items() if policy != "lovelace"
              for name, quantity in tokens.items()}
    return (entry["address"], value["lovelace"], assets,
            entry.get("inlineDatumhash") or entry.get("datumhash"),
            bool(entry.get("referenceScript")))


def script_of_unmatched_output(path, ogmios_answer, node_answer):
    """Kupo from a node also stores the reference scripts of outputs that no pattern matches
    (witnessedScripts of Kupo.Data.Cardano takes them from every output); from Ogmios it does
    not. Stock servers show this too, so it is not a fault of the server."""
    return (path.startswith("/scripts/") and ogmios_answer[:2] == node_answer[:2]
            and ogmios_answer[2] is None and node_answer[2] is not None)


def connected(server):
    try:
        return server.health()[1].get("connectionStatus") == "connected"
    except (OSError, ValueError, http.client.HTTPException):
        return False


class KupoFlow(clients_flow.Flow):
    """clients_flow's network and steps, with Kupo on both nodes and on two Ogmios 7."""

    def __init__(self, args, run, stock, release, apex, ogmios6, kupo, external):
        super().__init__(args, run, stock, release, apex, ogmios6)
        self.kupo, self.external_binary, self.external = kupo, external, None
        self.groups = {}  # group: {source: Kupo}
        self.since = {}  # tip and point: the slot after which their index starts
        self.abandoned = []  # (slot, hash) of blocks of the branch that the fork abandons
        self.port = KUPO_PORT
        self.tip_after = "start" if args.reference_spend else "after the rollback"
        self.compared = {}  # label: what was compared
        self.source_differences = {}  # label: {group: paths} where Kupo's sources differ

    def run_argv(self, binary, name, port, config, topology):
        argv = super().run_argv(binary, name, port, config, topology)
        if binary == self.marrow_bin:
            argv += ["--ogmios-host", "127.0.0.1", "--ogmios-port", str(BUILTIN_PORT)]
        return argv

    def start_group(self, group, since="origin", match=("*",)):
        def node(name, config):
            return ["--node-socket", str(self.socket(name)), "--node-config",
                    str(self.config / f"{config}.json")]

        def external(port):
            return ["--ogmios-host", "127.0.0.1", "--ogmios-port", str(port)]

        servers = {"node-control": node("control", "control"),
                   "node-marrow": node("relay", "relay"),
                   "ogmios-control": external(EXTERNAL_PORT),
                   "ogmios-marrow": external(BUILTIN_PORT)}
        self.groups[group] = {}
        for source in SOURCES:
            self.port += 1
            kupo = Kupo(self.kupo, self.run / "kupo", group, source, servers[source], self.port)
            kupo.start(since, match)
            self.groups[group][source] = kupo

    def kupos(self):
        return [kupo for group in self.groups.values() for kupo in group.values()]

    def first_clients(self):
        (self.run / "kupo").mkdir()
        self.external = ogmios.Server(self.external_binary, self.socket("control"),
                                      self.config / "control.json", EXTERNAL_PORT,
                                      self.run / "ogmios7.log")
        self.require("kupo: the external Ogmios 7.0.0 of the control connects",
                     self.wait(lambda: connected(self.external), 60))
        self.start_group("live")
        if not self.args.reference_spend:
            self.start_group("resume")
        super().first_clients()

    def checkpoint(self, label, tip):
        found = super().checkpoint(label, tip)
        if label == "after the rollback":
            for kupo in self.groups["resume"].values():
                kupo.stop()  # reap the process that the partition ended
                kupo.start()
        self.compare(label, tip)
        if label == self.tip_after:
            self.start_tip(tip)
        return found

    def start_tip(self, tip):
        """Kupo asks for the tip when it gets to it, which can be seconds after its start: wait
        in the quiet window until every one has asked, so that they all start at `tip`."""
        self.since["tip"] = tip["slot"]
        self.start_group("tip", since="tip")
        group = self.groups["tip"].values()
        began = time.monotonic()
        self.check("kupo tip: each --since tip Kupo starts at the quiet tip", self.wait(
            lambda: all(kupo.health().get("most_recent_node_tip") == tip["slot"]
                        for kupo in group), 25),
            {kupo.name: kupo.health() for kupo in group})
        self.compared["tip started"] = {"tip": clients_flow.point(tip),
                                        "seconds": round(time.monotonic() - began, 1)}

    def take_shape(self, near, far, fork):
        """Both relays are now on the branch that the heal abandons: every Kupo must index it,
        then the resume group stops there."""
        super().take_shape(near, far, fork)
        blocks = [b for b in self.chain("control") if any(t["id"] in b["txs"] for t in near)]
        self.abandoned = sorted({(b["slot"], b["hash"]) for b in blocks})
        paths = [*(f"/matches/*@{t['id']}" for t in near),
                 *(f"/checkpoints/{slot}?strict" for slot, _ in self.abandoned)]
        seen = {}

        def on_the_branch():
            seen.update((kupo.name, kupo.ask(paths)) for kupo in self.kupos())
            return all(answers[path][0] == 200 and answers[path][2]
                       for answers in seen.values() for path in paths)
        self.check("kupo partition: every Kupo indexes the branch that will be abandoned",
                   self.wait(on_the_branch, 20), seen)
        for group, kupos in self.groups.items():
            for source, control in CONTROLS:
                mine = {path: seen[kupos[source].name][path][2] for path in paths}
                theirs = {path: seen[kupos[control].name][path][2] for path in paths}
                self.check(f"kupo partition: {group} {source} has that branch as {control}",
                           mine == theirs, clients_flow.check.difference(theirs, mine))
        # No wait here: the flow heals the partition against a running chain.
        for kupo in self.groups["resume"].values():
            kupo.terminate()

    def run_addresses(self):
        return list(dict.fromkeys((self.genesis_address, *self.addresses.values())))

    def paths(self, chain):
        """What is asked of every Kupo at the tip of `chain`."""
        policy, token = self.policy, clients_flow.TOKEN
        paths = ["/health", "/patterns", "/checkpoints", "/checkpoints/0",
                 f"/checkpoints/{chain[-1]['slot'] + 100}", "/matches", "/matches?unspent",
                 "/matches?spent", "/matches?order=oldest_first", "/matches?resolve_hashes",
                 "/matches/*/*", f"/matches/*/{self.stake_key}", f"/matches/{policy}.*",
                 f"/matches/{policy}.{token}", f"/matches?policy_id={policy}&asset_name={token}",
                 f"/scripts/{policy}"]  # witnessed by each mint, a reference script in the spend
        for address in self.run_addresses():
            paths += [f"/matches/{address}", f"/matches/{address}?unspent",
                      f"/matches/{address}?spent"]
        for entry in self.results.get("transactions", {}).values():
            paths += [f"/matches/*@{entry['id']}", f"/matches/0@{entry['id']}",
                      f"/matches?transaction_id={entry['id']}&output_index=1"]
        for block in chain:
            slot = block["slot"]
            paths.append(f"/checkpoints/{slot}?strict")
            if block["txs"]:
                paths += [f"/checkpoints/{slot - 1}", f"/metadata/{slot}",
                          f"/matches?created_after={slot}.{block['hash']}",
                          f"/matches?spent_after={slot}",
                          *(f"/metadata/{slot}?transaction_id={txid}" for txid in block["txs"])]
        for slot, block_hash in self.abandoned:
            paths += [f"/checkpoints/{slot}?strict",
                      f"/matches?created_after={slot}.{block_hash}"]
        return paths

    def compare(self, label, tip):
        """At the quiet tip `tip`, every Kupo gives the answers of its control."""
        began = time.monotonic()
        every = self.kupos()
        behind = []

        def reached():
            behind[:] = [kupo for kupo in every if not kupo.at(tip["slot"], tip["hash"])]
            return not behind
        self.check(f"kupo {label}: every Kupo reaches the tip", self.wait(reached, 30),
                   {kupo.name: kupo.health() for kupo in behind})
        chain = self.chain("control")
        everything = rows(self.groups["live"][REFERENCE].request("/matches"))
        paths = list(dict.fromkeys(self.paths(chain) + sorted(
            {f"/datums/{m['datum_hash']}" for m in everything if m["datum_hash"]}
            | {f"/scripts/{m['script_hash']}" for m in everything if m["script_hash"]})))
        with ThreadPoolExecutor(len(every)) as pool:
            answers = dict(zip((kupo.name for kupo in every),
                               pool.map(lambda kupo: kupo.ask(paths), every)))
        for group, kupos in self.groups.items():
            for source, control in CONTROLS:
                mine, theirs = answers[kupos[source].name], answers[kupos[control].name]
                different = [path for path in paths if mine[path] != theirs[path]]
                if source == "ogmios-control":
                    known = [path for path in different
                             if script_of_unmatched_output(path, mine[path], theirs[path])]
                    if known:
                        self.source_differences.setdefault(label, {})[group] = known
                        different = [path for path in different if path not in known]
                self.check(f"kupo {label}: {group} {source} answers as {control}", not different,
                           {"paths": len(different), "first": {
                               path: clients_flow.check.difference(theirs[path], mine[path])
                               for path in different[:3]}})
        live = answers[self.groups["live"][REFERENCE].name]
        counts = self.check_truth(label, chain, live)
        self.check_parts(label, live, answers)
        self.compared[label] = {
            "tip": clients_flow.point(tip), "blocks": len(chain), "kupos": len(every),
            "paths": len(paths), **counts, "seconds": round(time.monotonic() - began, 1)}

    def check_truth(self, label, chain, live):
        """The live Kupo of the stock control against its chain and cardano-cli."""
        missing = [b["slot"] for b in chain if live[f"/checkpoints/{b['slot']}?strict"][2]
                   != {"slot_no": b["slot"], "header_hash": b["hash"]}]
        self.check(f"kupo {label}: live node-control has a checkpoint at each block of the "
                   "stock chain", not missing, missing[:5])
        kept = [(slot, block_hash) for slot, block_hash in self.abandoned
                if live[f"/checkpoints/{slot}?strict"][2]
                == {"slot_no": slot, "header_hash": block_hash}]
        self.check(f"kupo {label}: no checkpoint of an abandoned block is left", not kept, kept)
        blocks = {txid: block for block in chain for txid in block["txs"]}
        addresses = self.run_addresses()
        listed = json.loads(self.cli(
            "conway", "query", "utxo", *[a for x in addresses for a in ("--address", x)],
            "--output-json", "--testnet-magic", self.args.magic, "--socket-path",
            self.socket("control")))
        # Kupo indexes blocks only, so not the genesis funds.
        stock = {ref: cli_output(entry) for ref, entry in listed.items()
                 if ref.split("#")[0] in blocks}
        found = {output_ref(m): kupo_output(m) for address in addresses
                 for m in rows(live[f"/matches/{address}?unspent"])}
        self.check(f"kupo {label}: the unspent matches at the run's addresses are what "
                   "cardano-cli lists", found == stock and bool(stock or not blocks),
                   clients_flow.check.difference(stock, found))
        everything = rows(live["/matches"])
        by_ref = {output_ref(m): m for m in everything}
        wrong, spends = {}, 0
        for name, entry in self.results.get("transactions", {}).items():
            txid, source = entry["id"], entry["spends"]
            made = [m for m in everything if m["transaction_id"] == txid]
            block = blocks.get(txid)
            if block is None:
                if made:
                    wrong[name] = "it has outputs but is not on the chain"
                continue
            at = {"slot_no": block["slot"], "header_hash": block["hash"]}
            if not made or any(m["created_at"] != at for m in made):
                wrong[name] = {"created_at": [m["created_at"] for m in made], "block": at}
            if source.split("#")[0] in blocks:  # not a genesis output
                spends += 1
                spent = by_ref.get(source, {}).get("spent_at") or {}
                if (spent.get("transaction_id"), spent.get("header_hash")) != (txid, block["hash"]):
                    wrong[name] = {"input": source, "spent_at": spent}
        self.check(f"kupo {label}: each transaction of the run has its outputs and spent input "
                   "as on the stock chain", not wrong, wrong)
        if any(entry["id"] in blocks for name, entry in self.results.get("transactions", {}).items()
               if name.startswith("mint")):
            script = live[f"/scripts/{self.policy}"][2]
            self.check(f"kupo {label}: node-control resolves the script that the mint witnessed",
                       script == {"language": "plutus:v2", "script": clients_flow.SCRIPT[2:]},
                       script)
        if label == "after the reference spend":
            self.check_reference_spend(label, live)
        return {"matches": len(everything), "spent": len(rows(live["/matches?spent"])),
                "spends_checked": spends}

    def check_reference_spend(self, label, live):
        """The inline datum, reference script and redeemer of --reference-spend."""
        lock = self.results["transactions"]["lock"]["id"]
        matches = {output_ref(m): m for m in rows(live["/matches?resolve_hashes"])}
        locked, holder = matches.get(f"{lock}#0", {}), matches.get(f"{lock}#1", {})
        found = {
            "datum_type": locked.get("datum_type"),
            "datum": live.get(f"/datums/{locked.get('datum_hash')}", [None] * 3)[2],
            "script_hash": holder.get("script_hash"),
            "script": live.get(f"/scripts/{self.policy}", [None] * 3)[2],
            "redeemer": (locked.get("spent_at") or {}).get("redeemer")}
        wanted = {"datum_type": "inline", "datum": {"datum": "182a"}, "script_hash": self.policy,
                  "script": {"language": "plutus:v2", "script": clients_flow.SCRIPT[2:]},
                  "redeemer": "01"}
        self.check(f"kupo {label}: the locked output has its inline datum, the script output its "
                   "script and the spend its redeemer", found == wanted, found)

    def check_parts(self, label, live, answers):
        """The groups that index a part of the chain or started anew, against the live one."""
        everything = rows(live["/matches"])
        restored = label == "restored"
        if "fresh" in self.groups:
            mine = answers[self.groups["fresh"][REFERENCE].name]
            different = [path for path in live if mine[path] != live[path]]
            self.check(f"kupo {label}: a new index from origin answers as the live one",
                       not different, different[:5])
        covers = {group: lambda m, since=since: m["created_at"]["slot_no"] > since
                  for group, since in self.since.items()}
        if "repattern" in self.groups:
            covers["repattern"] = lambda m: m["address"] in (
                self.addresses["receiver"], self.addresses["wallet"])
        for group, covered in covers.items():
            expected = [m for m in everything if covered(m)]
            got = rows(answers[self.groups[group][REFERENCE].name]["/matches"])
            self.check(f"kupo {label}: {group} holds the live matches that it covers, and no "
                       "other", got == expected and bool(expected or not restored),
                       {"expected": len(expected), "got": len(got),
                        "first": clients_flow.check.difference(expected, got)})

    def drive(self):
        super().drive()
        self.restoration()
        if not self.args.reference_spend:
            self.check_reconnections()

    def restoration(self):
        """New databases from origin and from a point, and a pattern added with a forced
        rollback, all while the producers forge; compared at the next quiet tip."""
        chain = self.chain("control")
        first = next(i for i, block in enumerate(chain) if block["txs"])
        parent, block = chain[first - 1], chain[first]
        wallet, receiver = self.addresses["wallet"], self.addresses["receiver"]
        self.start_group("fresh")
        self.since["point"] = block["slot"]
        self.start_group("point", since=f"{block['slot']}.{block['hash']}")
        self.start_group("repattern", match=(receiver,))
        repattern = self.groups["repattern"]
        self.require("kupo restored: each repattern Kupo follows the chain", self.wait(
            lambda: all((kupo.health().get("most_recent_checkpoint") or 0) >= chain[-1]["slot"]
                        for kupo in repattern.values()), 60),
            {kupo.name: kupo.health() for kupo in repattern.values()})
        body = json.dumps({"rollback_to": {"slot_no": parent["slot"]},
                           "limit": "within_safe_zone"})
        with ThreadPoolExecutor(len(SOURCES)) as pool:  # a node client waits for a block
            put = dict(zip(SOURCES, pool.map(
                lambda kupo: kupo.request(f"/patterns/{wallet}", "PUT", body),
                repattern.values())))
        both = sorted((wallet, receiver))
        self.check(
            "kupo restored: PUT /patterns rolls each repattern Kupo back and adds the pattern",
            all(status == 200 and sorted(address_text(bytes.fromhex(p)) for p in found) == both
                for status, _, found in put.values()), put)
        with self.quiet() as tip:
            self.compare("restored", tip)

    def check_reconnections(self):
        """The SIGKILL of the nodes cut every live connection; each Kupo resumed by itself."""
        lost, starts = {}, {}
        for kupo in (*self.groups["live"].values(), *self.groups["tip"].values()):
            lost[kupo.name] = kupo.events()[0]["KupoFailedToConnectOrConnectionLost"]
            starts[kupo.name] = kupo.starts
        self.check("kupo: each live and tip Kupo lost its connection when the nodes were killed "
                   "and resumed without a restart",
                   all(lost.values()) and set(starts.values()) == {1},
                   {"lost": lost, "starts": starts})

    def instances(self):
        report = {}
        for kupo in self.kupos():
            kupo.stop()
            counts, problems = kupo.events()
            report[kupo.name] = {"starts": kupo.starts, "peak_mb": kupo.peak_mb,
                                 "cpu_s": round(kupo.cpu_s, 2), "events": dict(counts),
                                 "problems": problems}
        return report

    def close(self):
        for kupo in self.kupos():
            kupo.stop()
        if self.external:
            self.external.stop()
        super().close()

    def keep(self, target, report):
        super().keep(target, report)
        for path in (*self.run.glob("kupo/*.log"), self.run / "ogmios7.log"):
            if path.is_file():
                shutil.copyfile(path, target / path.name)


def oracle_output(output):
    """An output of the stock chain model in the form of kupo_output."""
    datum = output.datum_hash
    if datum is None and output.datum is not None:
        datum = hashlib.blake2b(output.datum, digest_size=32).hexdigest()
    assets = {policy.hex() + (f".{name.hex()}" if name else ""): quantity
              for (policy, name), quantity in output.assets}
    return (address_text(output.address), output.coin, assets, datum, output.script is not None)


def sample(items, count):
    """About `count` items, evenly spaced, the first one included."""
    return items[::max(1, len(items) // count)]


def wait_for(ready, limit, alive):
    """Poll `ready` for at most `limit` seconds while `alive` holds."""
    deadline = time.monotonic() + limit
    while not (result := ready()) and time.monotonic() < deadline:
        alive()
        time.sleep(0.2)
    return result


def archive(args, root):
    """Under tools/reference/reference.py: the stock node serves a closed prefix of an Apex
    chain in a loopback-only network. Marrow syncs from it alone."""
    if "REFERENCE_READY" not in os.environ or {n for _, n in socket.if_nameindex()} != {"lo"}:
        raise cluster.Failure("--archive runs under tools/reference/reference.py")
    sys.path.insert(0, str(clients_flow.TOOLS.parent / "tests"))
    import builtin_api
    import relay
    info = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    config = Path(os.environ["REFERENCE_CONFIG"])
    name, magic = info["profile"], info["magic"]
    if not name.startswith(("prime-", "vector-")):
        raise cluster.Failure("--archive runs on the Apex networks")
    version = 18 if name.startswith("prime-") else 20  # node-to-client of the stock node
    pinned = next(p for p in json.loads(reference.MANIFEST.read_bytes())["profiles"]
                  if p["name"] == name)["genesis"]
    byron, shelley = (json.loads((config.parent / pinned[era]["path"]).read_bytes())
                      for era in ("byron", "shelley"))
    oracle = builtin_api.Chain(Path(os.environ["REFERENCE_IMMUTABLE"]), info["chunks"], byron,
                               shelley)
    blocks = oracle.blocks
    tip, middle = blocks[-1], blocks[len(blocks) // 2]
    made = {f"{txid}#{index}": oracle_output(output)
            for (txid, index), (output, place) in oracle.outputs.items() if place is not None}
    spent = {f"{txid}#{index}": (spender, blocks[at].slot)
             for (txid, index), (at, spender) in oracle.spent.items() if f"{txid}#{index}" in made}
    with_txs = [b for b in blocks if b.txs]
    with_metadata = [b for b in with_txs if any(t.metadata for t in b.txs)]
    facts = {"network": name, "chunks": info["chunks"], "blocks": len(blocks),
             "tip": {"slot": tip.slot, "id": tip.hash},
             "transactions": sum(len(b.txs) for b in blocks), "outputs": len(made),
             "spent": len(spent), "blocks_with_metadata": len(with_metadata)}
    checks = {}

    def check(label, ok, detail=None):
        checks[label] = bool(ok)
        cluster.log(f"[archive] {'pass' if ok else 'FAIL'}: {label}"
                    + (f": {json.dumps(detail, default=str)[:600]}" if detail and not ok else ""))

    binary = args.binary / "bin/marrow" if args.binary.is_dir() else args.binary
    env = dict(os.environ)
    if args.binary.is_dir():
        env["LD_LIBRARY_PATH"] = ":".join(filter(None, (str(args.binary / "lib"),
                                                         env.get("LD_LIBRARY_PATH"))))
    report = {"harness": {"kupo": VERSION, "kupo_sha256": EXECUTABLE_SHA256, "mode": args.mode,
                          "node": info["node"], "isolation": forkproof.isolation(),
                          "marrow_sha256": reference.sha256(binary)},
              "archive": facts}
    kupo_path, external_path = executable(root, False, args.kupo), ogmios7.binary(root)
    with tempfile.TemporaryDirectory(prefix="marrow-kupo-archive.") as directory:
        work = Path(directory)
        sock, upstream = work / "node.socket", work / "topology.json"
        upstream.write_text(json.dumps(relay.topology(name, info["port"])))
        apis = ["--ogmios-host", "127.0.0.1", "--ogmios-port", str(BUILTIN_PORT)]
        argv = ([binary, "run", "--config", config, "--topology", upstream, "--database-path",
                 work / "db", "--socket-path", sock, "--host-addr", "127.0.0.1", "--port",
                 str(relay.RELAY_PORT), *apis] if args.mode == "run" else
                [binary, "serve", "--cardano-config", config, "--topology", upstream,
                 "--data-dir", work / "db", "--socket-path", sock, "--bind-addr", "127.0.0.1",
                 "--port", str(relay.RELAY_PORT), "--peer-sharing=false", "--storage-mode",
                 "core", *apis])
        node = cluster.Node("marrow", work, argv, env)
        external, kupos = None, {}

        def alive():
            if node.process.poll() is not None:
                raise cluster.NodeExit("marrow", node.process.returncode)

        def marrow_reaches_the_tip():
            began = time.monotonic()
            relay.wait_tip(node.process, sock, magic, version,
                           [tip.slot, bytes.fromhex(tip.hash)], 1200)
            return round(time.monotonic() - began, 1)
        try:
            node.start()
            facts["marrow_sync_s"] = marrow_reaches_the_tip()
            external = ogmios.Server(external_path, info["socket"], config, EXTERNAL_PORT,
                                     work / "ogmios7.log")
            external.wait(tip.slot, 600)
            servers = {
                "node-control": ["--node-socket", info["socket"], "--node-config", str(config)],
                "node-marrow": ["--node-socket", str(sock), "--node-config", str(config)],
                "ogmios-control": ["--ogmios-host", "127.0.0.1", "--ogmios-port",
                                   str(EXTERNAL_PORT)],
                "ogmios-marrow": ["--ogmios-host", "127.0.0.1", "--ogmios-port",
                                  str(BUILTIN_PORT)]}
            for port, source in enumerate(SOURCES, KUPO_PORT):
                kupos[source] = Kupo(kupo_path, work, "archive", source, servers[source], port)
            # Each Kupo indexes up to the middle block, Marrow is killed and started again, and
            # each Kupo resumes its database from there to the tip.
            began = time.monotonic()
            for kupo in kupos.values():
                kupo.start("origin", ("*",), until=middle.slot)
            check("kupo archive: every Kupo indexes up to the middle block", wait_for(
                lambda: all(k.health().get("most_recent_checkpoint") == middle.slot
                            for k in kupos.values()), 900, alive),
                {k.name: k.health() for k in kupos.values()})
            facts["until_s"] = round(time.monotonic() - began, 1)
            for kupo in kupos.values():
                kupo.stop()
            node.process.kill()
            node.process.wait()
            node.log.rename(work / "node-before-restart.log")
            node.start()
            facts["marrow_restart_s"] = marrow_reaches_the_tip()
            began = time.monotonic()
            for kupo in kupos.values():
                kupo.start()
            check("kupo archive: every Kupo resumes and reaches the tip", wait_for(
                lambda: all(k.at(tip.slot, tip.hash) for k in kupos.values()), 900, alive),
                {k.name: k.health() for k in kupos.values()})
            facts["resumed_s"] = round(time.monotonic() - began, 1)
            resumed = {k.name: k.rollbacks()[-1:] for k in kupos.values()}
            check("kupo archive: every Kupo resumed at its checkpoint of the middle block",
                  all(points == [middle.slot] for points in resumed.values()), resumed)
            compare_archive(check, kupos, oracle, made, spent, with_txs, with_metadata, facts)
        except (cluster.Failure, ogmios.ClientError, RuntimeError, OSError) as error:
            report["error"] = f"{type(error).__name__}: {error}"
            check("kupo archive: the run completes", False, report["error"])
            for path in sorted(work.glob("*.log")):
                cluster.log(f"end of {path.name}:\n" + path.read_text(errors="replace")[-3000:])
        finally:
            instances = {}
            for kupo in kupos.values():
                if not kupo.starts:
                    continue
                kupo.stop()
                counts, problems = kupo.events()
                instances[kupo.name] = {"starts": kupo.starts, "peak_mb": kupo.peak_mb,
                                        "cpu_s": round(kupo.cpu_s, 2), "problems": problems}
            if external:
                external.stop()
            node.stop()
            if args.keep:
                args.keep.mkdir(parents=True, exist_ok=True)
                for path in work.glob("*.log"):
                    shutil.copyfile(path, args.keep / path.name)
    failed = [label for label, ok in checks.items() if not ok]
    report.update(instances=instances, checks={"passed": len(checks) - len(failed),
                                               "failed": failed}, **{"pass": not failed})
    if args.keep:
        (args.keep / "report.json").write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps(report, indent=1), flush=True)
    return 1 if failed else 0


def compare_archive(check, kupos, oracle, made, spent, with_txs, with_metadata, facts):
    """All four Kupo at the tip of the prefix, against each other and node-control against the
    blocks of the stock ImmutableDB."""
    tip = oracle.blocks[-1]
    large = ["/matches", "/matches?unspent", "/matches?spent", "/matches?resolve_hashes",
             "/matches?order=oldest_first"]
    everything = rows(kupos[REFERENCE].request("/matches"))
    by_address = collections.Counter(m["address"] for m in everything)
    addresses = [address for address, _ in by_address.most_common(20)]
    addresses += sample(sorted(by_address), 30)
    policies = sorted({asset.split(".")[0] for m in everything for asset in m["value"]["assets"]})
    paths = ["/health", "/patterns", "/checkpoints", "/checkpoints/0",
             f"/checkpoints/{tip.slot + 100}"]
    paths += [f"/checkpoints/{b.slot}?strict" for b in (*sample(oracle.blocks, 500),
                                                        *sample(with_txs, 500))]
    paths += [f"/checkpoints/{b.slot - 1}" for b in sample(with_txs, 100)]
    paths += [f"/metadata/{b.slot}" for b in sample(with_metadata, 500)]
    for address in dict.fromkeys(addresses):
        paths += [f"/matches/{address}", f"/matches/{address}?unspent"]
    paths += [f"/matches/{policy}.*" for policy in policies]
    # Each datum hash that an output names, and each script that the chain uses: reference
    # scripts, minting policies and the payment scripts of outputs.
    outputs = [output for output, place in oracle.outputs.values() if place is not None]
    datums = {m["datum_hash"] for m in everything if m["datum_hash"]}
    scripts = ({m["script_hash"] for m in everything if m["script_hash"]} | set(policies)
               | {o.address[1:29].hex() for o in outputs if o.address[0] >> 4 in (1, 3, 5, 7)})
    paths += sorted(f"/datums/{h}" for h in datums) + sorted(f"/scripts/{h}" for h in scripts)
    paths = list(dict.fromkeys(paths))

    def ask(kupo):
        return {**kupo.ask(paths), **{path: kupo.digest(path) for path in large}}
    with ThreadPoolExecutor(len(kupos)) as pool:
        answers = dict(zip(kupos, pool.map(ask, kupos.values())))
    for source, control in CONTROLS:
        different = [p for p in (*paths, *large) if answers[source][p] != answers[control][p]]
        check(f"kupo archive: {source} answers as {control}", not different, {
            "paths": len(different), "first": {
                p: clients_flow.check.difference(kupos[control].request(p)[2],
                                                 kupos[source].request(p)[2])
                for p in different[:3]}})
    check("kupo archive: every answer of node-control succeeds",
          all(answer[0] in (200, None) for answer in answers[REFERENCE].values()),
          {p: a for p, a in answers[REFERENCE].items() if a[0] not in (200, None)})
    unspent = {output_ref(m): kupo_output(m)
               for m in rows(kupos[REFERENCE].request("/matches?unspent"))}
    expected = {ref: output for ref, output in made.items() if ref not in spent}
    check("kupo archive: the unspent matches of node-control are the unspent outputs of the "
          "stock blocks", unspent == expected and bool(unspent),
          clients_flow.check.difference(expected, unspent))
    found = {output_ref(m): (m["spent_at"]["transaction_id"], m["spent_at"]["slot_no"])
             for m in rows(kupos[REFERENCE].request("/matches?spent"))}
    check("kupo archive: the spent matches of node-control are the spends of the stock blocks",
          found == spent and bool(found), clients_flow.check.difference(spent, found))
    metadata = {b.slot: (len(rows(answers[REFERENCE][f"/metadata/{b.slot}"])),
                         sum(t.metadata for t in b.txs)) for b in sample(with_metadata, 500)}
    check("kupo archive: node-control gives the metadata of each sampled block",
          all(got == wanted for got, wanted in metadata.values()) and bool(metadata),
          {slot: counts for slot, counts in metadata.items() if counts[0] != counts[1]})
    resolved = {kind: (sum(1 for p in paths if p.startswith(f"/{kind}/")),
                       sum(1 for p in paths if p.startswith(f"/{kind}/")
                           and answers[REFERENCE][p][2] is not None))
                for kind in ("datums", "scripts")}
    facts.update(unspent=len(unspent), spent_matches=len(found), paths=len(paths) + len(large),
                 metadata_blocks_compared=len(metadata), addresses=len(set(addresses)),
                 policies=len(policies),
                 **{f"{kind}_asked_and_found": counts for kind, counts in resolved.items()},
                 bytes={p: answers[REFERENCE][p][2] for p in large
                        if answers[REFERENCE][p][0] == 200})


def inside(args, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=4g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the nodes get no capabilities
    os.umask(0o077)
    root = clients_flow.cache()
    network = argparse.Namespace(
        name="kupo", producers=3, relay="marrow", marrow=args.binary, scenario="clients-flow",
        k=10, f=0.5, epoch=200, conway_epoch=0, magic=4242, delay=0.02, order="minority",
        depth="k", keep=args.keep, tx=False, ogmios="6.8.0",
        reference_spend=args.reference_spend, mode=args.mode)
    flow = KupoFlow(network, run, *KupoFlow.stock_inputs(run),
                    ogmios.binary(root, "6.8.0", False), executable(root, False, args.kupo),
                    ogmios7.binary(root))
    header = {
        "kupo": VERSION, "kupo_archive_sha256": ARCHIVE[1],
        "kupo_sha256": EXECUTABLE_SHA256, "mode": args.mode,
        "reference_spend": args.reference_spend, "node": f"cardano-node {flow.node_release}",
        "external_ogmios7_sha256": reference.sha256(flow.external_binary),
        "isolation": forkproof.isolation()}
    report, status = {}, 125
    try:
        flow.execute()
        status = 0 if all(flow.checks.values()) else 1
    except forkproof.Inconclusive as error:
        status = 2
        report["inconclusive"] = str(error)
    except forkproof.Stopped:
        status = 1
    except cluster.NodeExit as error:
        flow.log(str(error))
        flow.log_tails()
        if error.name == "relay":
            flow.checks["the node under test stays up"], status = False, 1
        report["error"] = str(error)
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except Exception as error:  # a harness failure still reports what it saw
        flow.log(f"failed: {traceback.format_exc()}")
        flow.log_tails()
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        instances = flow.instances()
        flow.close()
    failed = [name for name, ok in flow.checks.items() if not ok]
    if flow.marrow_bin:
        header["marrow_sha256"] = flow.results.get("marrow_sha256")
        report["marrow_warnings"] = flow.marrow_warnings()
    report = {"harness": header, "compared": flow.compared,
              "kupo_source_differences": flow.source_differences, "instances": instances, **report,
              "checks": {"passed": len(flow.checks) - len(failed), "failed": failed},
              "pass": status == 0}
    if args.keep and flow.config.is_dir():
        flow.keep(args.keep.resolve(), {**report, "flow": flow.results, "all_checks": flow.checks})
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", type=Path, help="marrow binary or release prefix under test")
    parser.add_argument("--fetch", action="store_true",
                        help="download the pinned releases first; needs the network")
    parser.add_argument("--kupo", type=Path,
                        help="a kupo executable with the bytes of the pinned release")
    parser.add_argument("--mode", choices=("run", "serve"), default="run",
                        help="the Marrow command under test (default: run)")
    parser.add_argument("--reference-spend", action="store_true")
    parser.add_argument("--archive", action="store_true",
                        help="on the prefix that tools/reference/reference.py serves")
    parser.add_argument("--keep", type=Path, help="copy configurations, logs and the complete "
                        "report to DIR (never keys or transaction files)")
    args = parser.parse_args(argv)
    if not args.binary and not args.fetch:
        parser.error("give --binary PATH, or --fetch")
    args.binary = args.binary and args.binary.resolve()
    args.kupo = args.kupo and args.kupo.resolve()
    return args


def main(argv):
    args = parse_args(argv)
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    root = clients_flow.cache()
    if args.archive:  # inside the namespaces of reference.py, without a network
        return archive(args, root)
    # Each input is fetched and verified once, while there is still a network.
    executable(root, args.fetch, args.kupo)
    cluster.pinned_inputs()
    ogmios.binary(root, "6.8.0", args.fetch)
    ogmios7.binary(root, args.fetch)
    if not args.binary:
        return 0
    mount = tempfile.mkdtemp(prefix="marrow-kupo-run.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            cluster.log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, cluster.MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
    except (cluster.Failure, reference.Failure, ogmios.ClientError, OSError) as error:
        cluster.log(f"failed: {error}")
        sys.exit(125)
