#!/usr/bin/env python3
"""cardano-db-sync on a real chain prefix: the stock node against Marrow, table by table.

    dbsync_history.py --network NAME --marrow PREFIX [--chunks N] [--source DIR] [--work DIR]
                      [--sides stock,marrow] [--sequential]

Two sides load the same prefix of a closed ImmutableDB. Each side runs in private namespaces
(its own loopback only) with its own PostgreSQL 16 and the official cardano-db-sync of the
network's Apex Compose file (13.6.0.4 on Prime, 13.5.0.2 on Vector), which runs with the
config/dbsync/config.json of the same commit:

    stock    db-sync reads the socket of the stock cardano-node of the Compose file (10.1.4
             Prime, 10.5.3 Vector mainnet, 10.4.1 Vector testnet) that holds the prefix.
    marrow   `marrow run` with the published node configuration syncs the prefix from such a
             node while db-sync reads Marrow's socket, as a new relay deployment does.

On each side db-sync restarts when its database holds a third of the blocks, and the node
under db-sync restarts when it holds two thirds. Neither may take db-sync back to genesis.
db-sync writes its first ledger snapshot at the first epoch boundary, so the first third of
the prefix must pass it: before it, a restart goes back to genesis with either node.
When both databases hold the tip, every table is exported with natural keys in place of the
serial ids, sorted by all columns and compared byte for byte.

The lab values in place of the published ones: NodeConfigFile (the pinned published node
configuration and genesis files), the socket, --state-dir and --schema-dir paths, PostgreSQL
16 on a Unix socket without passwords (published: postgres:14.10-alpine) with fsync off and
a larger max_wal_size. Each side has a loopback of its own, so PrometheusPort stays.

--sides names the sides to load now (default both; '' loads none). A side keeps its database
and result in --work (default $MARROW_CACHE/experiments/dbsync-history/NAME-CHUNKS), and the
run compares as soon as both sides there are complete, so the sides can also run as two
commands. stdout: the JSON report. Exit status: 0 all tables are equal and all checks pass,
1 a difference or a failed check, 125 the harness fails.
"""

import argparse
import collections
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

import dbsync  # first: it puts the other tools of the lab on the path
import cluster
import reference

sys.path.append(str(Path(__file__).resolve().parents[1] / "clients"))
import minicbor

# 13.5.0.2, which the Apex Vector deployments run: as 13.6.0.4, the release has no schema
# folder and no published digest. The pin is that of the download of 2026-12-31; the schema
# comes from the commit of the official tag, which --version must name.
dbsync.RELEASES["13.5.0.2"] = ("10.5.3", "cardano-db-sync-13.5.0.2-linux.tar.gz",
                               "b63e2f7bcc904c85914ee9a5f1aaf32d59d654094c403ebbeadd72540a681b05")
dbsync.TAG_COMMITS["13.5.0.2"] = "fe05fc5f1f72b0b72b19b0f19b3b7811feb91edc"

SAME_CONFIG = "5f0c5b49e654f9c38453de4f7c2c2633bf9d8fc81d89b2447bf0291c1f0827be"
# The db-sync of the network's Compose file and its stop signal there, the SHA-256 of its
# config/dbsync/config.json, the archive of the lab below $HOME and the default prefix.
NETWORKS = {
    "prime-testnet": ("13.6.0.4", signal.SIGINT, SAME_CONFIG, "prime-lab/testnet/src-db", 3821),
    "prime-mainnet": ("13.6.0.4", signal.SIGINT,
                      "1fea86e1e3a8de5eb9e91546ff587d53c08382bc80c248bd4ac6ec0902795b91",
                      "prime-lab/mainnet/src-db", 3794),
    "vector-mainnet": ("13.5.0.2", signal.SIGTERM, SAME_CONFIG, "ogmios-lab/src-db", 1200),
    "vector-testnet": ("13.5.0.2", signal.SIGTERM, SAME_CONFIG, "ogmios-lab-tn/src-db", 1100),
}
SIDES = ("stock", "marrow")
DATABASE = "cexplorer"  # as in the Compose files
UPSTREAM_PORT, MARROW_PORT = 3001, 3002

# Natural keys: a column that holds a serial id is replaced by the key of the row it names.
REFERENCES = {
    "tx_id": "tx", "tx_in_id": "tx", "tx_out_id": "tx", "consumed_by_tx_id": "tx",
    "registered_tx_id": "tx", "announced_tx_id": "tx", "block_id": "block",
    "previous_id": "block", "slot_leader_id": "slot_leader", "addr_id": "stake_address",
    "stake_address_id": "stake_address", "reward_addr_id": "stake_address",
    "return_address": "stake_address", "pool_hash_id": "pool_hash", "pool_id": "pool_hash",
    "pool_voter": "pool_hash", "hash_id": "pool_hash", "meta_id": "pool_metadata_ref",
    "pmr_id": "pool_metadata_ref", "pool_update_id": "pool_update",
    "update_id": "pool_update", "redeemer_id": "redeemer", "redeemer_data_id":
    "redeemer_data", "ident": "multi_asset", "inline_datum_id": "datum",
    "reference_script_id": "script", "cost_model_id": "cost_model",
    "param_proposal": "param_proposal", "drep_hash_id": "drep_hash",
    "drep_voter": "drep_hash", "cold_key_id": "committee_hash",
    "hot_key_id": "committee_hash", "committee_hash_id": "committee_hash",
    "committee_voter": "committee_hash", "committee_id": "committee",
    "voting_anchor_id": "voting_anchor", "gov_action_proposal_id": "gov_action_proposal",
    "prev_gov_action_proposal": "gov_action_proposal",
    "no_confidence_id": "gov_action_proposal", "constitution_id": "constitution",
    "invalid": "event_info", "off_chain_vote_data_id": "off_chain_vote_data",
    "address_id": "address",
}
OVERRIDES = {("ma_tx_out", "tx_out_id"): "tx_out", ("drep_distr", "hash_id"): "drep_hash"}
# The keys, as views over the tables that exist, in the order of their own references.
KEYS = [
    ("block", "SELECT id, encode(hash, 'hex') AS k FROM public.block"),
    ("tx", "SELECT id, encode(hash, 'hex') AS k FROM public.tx"),
    ("pool_hash", "SELECT id, view AS k FROM public.pool_hash"),
    ("slot_leader", "SELECT id, encode(hash, 'hex') AS k FROM public.slot_leader"),
    ("stake_address", "SELECT id, view AS k FROM public.stake_address"),
    ("address", "SELECT id, address AS k FROM public.address"),
    ("multi_asset", "SELECT id, encode(policy, 'hex') || '.' || encode(name, 'hex') AS k "
                    "FROM public.multi_asset"),
    ("datum", "SELECT id, encode(hash, 'hex') AS k FROM public.datum"),
    ("script", "SELECT id, encode(hash, 'hex') AS k FROM public.script"),
    ("redeemer_data", "SELECT id, encode(hash, 'hex') AS k FROM public.redeemer_data"),
    ("cost_model", "SELECT id, encode(hash, 'hex') AS k FROM public.cost_model"),
    ("drep_hash", "SELECT id, view || ':' || has_script AS k FROM public.drep_hash"),
    ("committee_hash", "SELECT id, encode(raw, 'hex') || ':' || has_script AS k "
                       "FROM public.committee_hash"),
    ("voting_anchor", "SELECT id, url || '|' || encode(data_hash, 'hex') || '|' || type AS k "
                      "FROM public.voting_anchor"),
    ("redeemer", "SELECT r.id, t.k || ':' || r.purpose || ':' || r.index AS k "
                 "FROM public.redeemer r JOIN lab.tx t ON t.id = r.tx_id"),
    ("tx_out", "SELECT o.id, t.k || '#' || o.index AS k "
               "FROM public.tx_out o JOIN lab.tx t ON t.id = o.tx_id"),
    ("pool_metadata_ref", "SELECT m.id, p.k || '|' || m.url || '|' || encode(m.hash, 'hex') "
                          "|| '|' || t.k AS k FROM public.pool_metadata_ref m "
                          "JOIN lab.pool_hash p ON p.id = m.pool_id "
                          "JOIN lab.tx t ON t.id = m.registered_tx_id"),
    ("pool_update", "SELECT u.id, t.k || ':' || u.cert_index AS k FROM public.pool_update u "
                    "JOIN lab.tx t ON t.id = u.registered_tx_id"),
    ("gov_action_proposal", "SELECT g.id, t.k || '#' || g.index AS k "
                            "FROM public.gov_action_proposal g JOIN lab.tx t ON t.id = g.tx_id"),
    ("param_proposal", "SELECT p.id, coalesce(t.k, '') || ':' || md5((to_jsonb(p) - 'id' - "
                       "'registered_tx_id' - 'cost_model_id')::text) || ':' || "
                       "coalesce(c.k, '') AS k FROM public.param_proposal p "
                       "LEFT JOIN lab.tx t ON t.id = p.registered_tx_id "
                       "LEFT JOIN lab.cost_model c ON c.id = p.cost_model_id"),
    ("committee", "SELECT c.id, coalesce(g.k, 'genesis') || ':' || c.quorum_numerator || '/' "
                  "|| c.quorum_denominator AS k FROM public.committee c "
                  "LEFT JOIN lab.gov_action_proposal g ON g.id = c.gov_action_proposal_id"),
    ("constitution", "SELECT c.id, coalesce(g.k, 'genesis') || ':' || coalesce(a.k, '') || ':' "
                     "|| coalesce(encode(c.script_hash, 'hex'), '') AS k "
                     "FROM public.constitution c "
                     "LEFT JOIN lab.gov_action_proposal g ON g.id = c.gov_action_proposal_id "
                     "LEFT JOIN lab.voting_anchor a ON a.id = c.voting_anchor_id"),
    ("event_info", "SELECT e.id, e.epoch || ':' || e.type || ':' || coalesce(t.k, '') || ':' "
                   "|| coalesce(e.explanation, '') AS k FROM public.event_info e "
                   "LEFT JOIN lab.tx t ON t.id = e.tx_id"),
    ("off_chain_vote_data", "SELECT d.id, a.k || '|' || encode(d.hash, 'hex') AS k "
                            "FROM public.off_chain_vote_data d "
                            "JOIN lab.voting_anchor a ON a.id = d.voting_anchor_id"),
]
# Wall-clock and serial-id contents that two runs cannot share.
SKIPPED = {"epoch_sync_time": "seconds that each side took per epoch"}
EXCLUDED = {"reverse_index": {"min_ids"},
            "off_chain_pool_fetch_error": {"fetch_time", "retry_count", "fetch_error"},
            "off_chain_vote_fetch_error": {"fetch_time", "retry_count", "fetch_error"}}
# Rows that depend on when db-sync's own timers run, so that two runs of one side differ too.
FETCH_TIMER = ("db-sync takes at most 100 off-chain references every 5 minutes, at random when "
               "more wait, and takes the latest reference of each pool or anchor at that moment "
               "(its OffChain.hs loadOffChainWorkQueue and tDelay, OffChain/Query.hs)")
TIMED = {"off_chain_pool_fetch_error": FETCH_TIMER, "off_chain_vote_fetch_error": FETCH_TIMER}


class Postgres(dbsync.Postgres):
    """dbsync.Postgres with its socket in `sockets`, a short path, and a lasting data folder."""

    def __init__(self, folder, sockets, root):
        super().__init__(folder, root)
        self.sockets = sockets

    def server(self):
        data = self.folder / "data"
        if not data.is_dir():
            self.folder.mkdir(parents=True, exist_ok=True)
            self.tool("initdb", "-D", data, "-U", dbsync.USER, "--auth=trust", "--no-locale",
                      "--encoding=UTF8")
        return cluster.Node("postgres", self.folder, [
            self.bin / "postgres", "-D", data, "-k", self.sockets, "-c", "listen_addresses=",
            "-c", "dynamic_shared_memory_type=mmap", "-c", "jit=off", "-c", "fsync=off",
            "-c", "max_wal_size=8GB", "-c", "maintenance_work_mem=1GB",
            "-c", "max_parallel_maintenance_workers=4"], self.env)

    def ready(self):
        return subprocess.run([self.bin / "pg_isready", "-h", self.sockets, "-U", dbsync.USER],
                              capture_output=True, env=self.env, timeout=10).returncode == 0

    def command(self, database, *argv):
        return [self.bin / "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", self.sockets,
                "-U", dbsync.USER, "-d", database, *argv]

    def values(self, query, database=DATABASE):
        out = self.tool("psql", *self.command(database, "-A", "-t", "-F", "|", "-c", query)[1:])
        return [line.split("|") for line in out.splitlines()]


def serve_postgres(pg):
    node = pg.server()
    node.start()
    deadline = time.monotonic() + 120
    while not pg.ready():
        if node.process.poll() is not None or time.monotonic() > deadline:
            raise cluster.Failure(f"PostgreSQL does not serve: {node.log.read_text()[-2000:]}")
        time.sleep(0.2)
    return node


def stop_process(process, signum, timeout):
    """Its exit status; SIGKILL after `timeout` seconds."""
    if process.poll() is None:
        process.send_signal(signum)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    return process.returncode


class Handshakes:
    """A pass-through Unix socket that records the node-to-client handshake of each
    connection; after it the bytes pass without a look."""

    def __init__(self, path, target):
        self.path, self.target, self.connections = path, str(target), []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(path))
        self.server.listen(16)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                upstream.connect(self.target)
            except OSError:  # the node restarts
                client.close()
                upstream.close()
                continue
            record = {}
            self.connections.append(record)
            for source, sink, key in ((client, upstream, "proposed"),
                                      (upstream, client, "answer")):
                threading.Thread(target=self.pump, args=(source, sink, record, key),
                                 daemon=True).start()

    @staticmethod
    def pump(source, sink, record, key):
        first, buffer = bytearray(), bytearray(1 << 18)
        view = memoryview(buffer)
        try:
            while size := source.recv_into(buffer):
                sink.sendall(view[:size])
                if key not in record:
                    first += view[:size]
                    if len(first) >= 8 and len(first) >= 8 + int.from_bytes(first[6:8]):
                        message = minicbor.value(bytes(first[8:8 + int.from_bytes(first[6:8])]))
                        record[key] = (
                            sorted(v & 0x7fff for v in message[1]) if message[0] == 0
                            else message[1] & 0x7fff if message[0] == 1
                            else f"refused: {message[1:]}")
        except OSError:
            pass
        finally:
            try:
                sink.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def summary(self):
        seen = collections.Counter(json.dumps(c, sort_keys=True) for c in self.connections if c)
        return [{**json.loads(text), "connections": count} for text, count in seen.items()]


class StockNode(reference.CardanoNode):
    """reference.py's stock node, which can restart on its own database."""

    def spawn(self, argv, name, **options):
        self.argv = argv
        super().spawn(argv, name, **options)

    def at_tip(self):
        try:
            found = self.query_tip()
        except subprocess.TimeoutExpired:
            return None
        return True if found and self.point(found) == self.tip else None

    def restart(self):
        self.stop()
        (self.run / "node.log").rename(self.run / "node-before-restart.log")
        reader, self.ipc = os.pipe()
        self.spawn([*self.argv[:-1], str(reader)], "node.log", pass_fds=(reader,))
        os.close(reader)
        self.poll(7200, self.at_tip)


def plain(text):
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def rollback_lines(text):
    return [re.sub(r"^\[[^\]]*\] \[[^\]]*\] ", "", line)[:300] for line in plain(text).splitlines()
            if re.search(r"rolling back to|Starting from Genesis|numbered equal to", line)]


def severe_lines(paths):
    """Each distinct warning, error and exception line of db-sync, with its count."""
    found = {}
    for path in paths:
        for line in plain(path.read_text(errors="replace")).splitlines():
            if not re.search(r"^\[[\w.-]+:(Warning|Error|Critical|Alert|Emergency):"
                             r"|Exception|^cardano-db-sync:|HasCallStack", line):
                continue
            key = re.sub(r"^\[([\w.-]+:\w+):\d+\] \[[^\]]*\] ", r"\1 ", line)
            key = re.sub(r"\d+", "N", re.sub(r"[0-9a-f]{8,}", "#", key))
            found.setdefault(key, [0, line[:400]])[0] += 1
    return [{"count": count, "line": line} for count, line in found.values()]


class Side:
    """One side inside its private namespaces."""

    def __init__(self, args, inputs):
        self.args, self.name, self.inputs = args, args.side, inputs
        self.dir = args.work / self.name
        shutil.rmtree(self.dir, ignore_errors=True)
        self.dir.mkdir(parents=True)
        self.sockets = Path(tempfile.mkdtemp(prefix="dbh.", dir="/tmp"))
        self.started = time.monotonic()
        self.upstream = self.marrow = self.postgres = self.dbsync = self.proxy = None
        self.result = {"side": self.name, "complete": False, "checks": {}, "restarts": [],
                       "db_sync_exits": []}

    def say(self, message):
        print(f"dbsync_history: {self.name} +{time.monotonic() - self.started:.0f}s {message}",
              file=sys.stderr, flush=True)

    def check(self, name, value, detail=None):
        self.result["checks"][name] = bool(value)
        if not value:
            self.say(f"FAIL {name}: {detail}")

    # The nodes

    def start_upstream(self):
        """The stock node of the network with the prefix, as reference.py runs it."""
        inputs, folder = self.inputs, self.dir / "upstream"
        folder.mkdir()
        self.upstream = StockNode(inputs["root"], folder, inputs["tools"], UPSTREAM_PORT,
                                  inputs["profile"], inputs["files"], self.args.chunks,
                                  inputs["tip"])
        self.upstream.socket = self.sockets / "upstream.socket"
        local, _, facts = self.upstream.start(inputs["immutable"], 7200)
        self.tip = local
        self.say(f"stock node at slot {local['slot']} block {local['block']} ({local['era']}), "
                 f"{facts['ledger']}")

    def config_folder(self):
        """The published node configuration and genesis files of the network."""
        folder = self.dir / "config"
        for relative, path in self.inputs["files"]:
            (folder / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, folder / relative)
        return folder

    def start_marrow(self):
        """`marrow run` on a fresh database, with the stock node as its one peer."""
        folder = self.dir / "marrow"
        folder.mkdir()
        profile = self.inputs["profile"]
        if profile["peers"] == "p2p":
            topology = {"localRoots": [{"accessPoints": [{"address": "127.0.0.1",
                                                          "port": UPSTREAM_PORT}],
                                        "advertise": False, "trustable": True,
                                        "hotValency": 1, "warmValency": 1}],
                        "publicRoots": [], "bootstrapPeers": None, "useLedgerAfterSlot": -1}
        else:
            topology = {"Producers": [{"addr": "127.0.0.1", "port": UPSTREAM_PORT,
                                       "valency": 1}]}
        (folder / "topology.json").write_text(json.dumps(topology))
        binary = self.args.marrow / "bin/marrow" if self.args.marrow.is_dir() else self.args.marrow
        self.socket = self.sockets / "marrow.socket"
        argv = [binary, "run", "--config",
                self.config / self.inputs["profile"]["config"]["path"],
                "--topology", folder / "topology.json", "--database-path", folder / "db",
                "--socket-path", self.socket, "--host-addr", "127.0.0.1",
                "--port", str(MARROW_PORT)]
        env = {"PATH": os.defpath, "HOME": str(folder),
               "LD_LIBRARY_PATH": str(binary.parent.parent / "lib")}
        self.marrow = cluster.Node("marrow", folder, argv, env)
        self.result["marrow_sha256"] = reference.sha256(binary)
        self.marrow.start()
        self.marrow_started = time.monotonic()
        self.wait_marrow()

    def marrow_tip(self):
        profile = self.inputs["profile"]
        network = (["--mainnet"] if profile["network_id"] == "Mainnet"
                   else ["--testnet-magic", str(profile["network_magic"])])
        try:
            out = subprocess.run(
                [self.inputs["tools"]["cli"], "query", "tip", *network, "--socket-path",
                 self.socket], capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            return None
        return json.loads(out.stdout) if out.returncode == 0 else None

    def check_marrow(self):
        if self.marrow.process.poll() is not None:
            raise cluster.Failure(f"marrow stopped with {self.marrow.process.returncode}: "
                                  f"{self.marrow.log.read_text(errors='replace')[-3000:]}")

    def wait_marrow(self):
        """Until Marrow answers node-to-client; it may still sync from the stock node."""
        started = time.monotonic()
        while not self.marrow_tip():
            self.check_marrow()
            if time.monotonic() - started > self.args.stall:
                raise cluster.Failure("marrow does not answer node-to-client")
            time.sleep(1)

    def restart_node(self):
        """The node under db-sync, stopped and started on its own database."""
        if self.name == "stock":
            self.upstream.restart()
            return
        status = stop_process(self.marrow.process, signal.SIGTERM, 180)
        self.check("the node under db-sync stops with status 0", status == 0, status)
        self.marrow.log.rename(self.marrow.folder / "node-before-restart.log")
        self.marrow.start()
        self.wait_marrow()

    # db-sync

    def start_dbsync(self):
        inputs, folder = self.inputs, self.dir / "dbsync"
        folder.mkdir(exist_ok=True)
        config, pgpass = folder / "config.json", folder / "pgpass"
        published = json.loads(inputs["dbsync_config"].read_bytes())
        published["NodeConfigFile"] = str(self.config / inputs["profile"]["config"]["path"])
        config.write_text(json.dumps(published))
        pgpass.write_text(f"{self.sockets}:5432:{DATABASE}:{dbsync.USER}:unused\n")
        pgpass.chmod(0o600)
        binary, schema = inputs["binary"], inputs["schema"]
        argv = [binary, "--schema-dir", schema, "--state-dir", folder / "ledger",
                "--config", config, "--socket-path", self.proxy.path]
        env = {**self.pg.env, "PATH": f"{self.pg.bin}:{os.defpath}", "HOME": str(folder),
               "PGPASSFILE": str(pgpass)}
        self.dbsync = dbsync.PrivateTmp(
            "dbsync", folder, argv, env,
            [self.dir, self.sockets, binary.parent, schema, inputs["postgres"]])
        self.dbsync.start()

    def state(self):
        """The newest block row of the database, or None before there is one."""
        try:
            rows = self.pg.values("SELECT block_no, epoch_no, slot_no, id, encode(hash, 'hex') "
                                  "FROM block ORDER BY id DESC LIMIT 1")
        except cluster.Failure:
            return None
        if not rows:
            return None
        block, epoch, slot, ident, header = rows[0]
        return {"block": int(block) if block else None, "epoch": int(epoch) if epoch else None,
                "slot": int(slot) if slot else None, "id": int(ident), "hash": header}

    def rows_up_to(self, ident):
        return int(self.pg.values(f"SELECT count(*) FROM block WHERE id <= {ident}")[0][0])

    def restart(self, what, state):
        before = {"restart": what, "at_block": state["block"], "at_epoch": state["epoch"],
                  "id": state["id"], "rows": self.rows_up_to(state["id"])}
        self.say(f"restart {what} at block {state['block']} epoch {state['epoch']}")
        started = time.monotonic()
        if what == "db-sync":
            before["stop_status"] = stop_process(self.dbsync.process, self.inputs["stop"], 180)
            self.dbsync.log.rename(self.dbsync.folder / "node-before-restart.log")
            self.start_dbsync()
            before["offset"] = 0
        else:
            before["offset"] = self.dbsync.log.stat().st_size
            self.restart_node()
        before["restart_seconds"] = round(time.monotonic() - started, 1)
        before["restarted"] = time.monotonic()
        return before

    def follow(self):
        """Watch db-sync up to the tip, with the two restarts on the way."""
        tip = self.tip
        marks = [("db-sync", tip["block"] // 3), ("node", 2 * tip["block"] // 3)]
        pending = state = done = None
        moved = printed = polled = time.monotonic()
        rate_mark = (time.monotonic(), 0)
        node_block = None
        while True:
            now = time.monotonic()
            if self.dbsync.process.poll() is not None:
                exits = self.result["db_sync_exits"]
                exits.append({"status": self.dbsync.process.returncode, "after": state})
                self.say(f"db-sync stopped with {self.dbsync.process.returncode}")
                if len(exits) > 3:
                    raise cluster.Failure("db-sync stopped 4 times: "
                                          + self.dbsync.log.read_text(errors="replace")[-3000:])
                self.dbsync.log.rename(self.dbsync.folder / f"node-exit{len(exits)}.log")
                self.start_dbsync()  # the Compose files restart it on failure
            latest = self.state()
            if latest != state:
                state, moved = latest, now
            if latest and latest["block"] is not None:
                if pending:
                    lines = rollback_lines(
                        self.dbsync.log.read_text(errors="replace")[pending["offset"]:])
                    if lines and (latest["block"] > pending["at_block"]
                                  or latest["hash"] == tip["hash"]):
                        self.resumed(pending, lines, now)
                        pending, done = None, None
                elif marks and latest["block"] >= marks[0][1]:
                    pending = self.restart(marks.pop(0)[0], latest)
                    moved = time.monotonic()
                elif latest["hash"] == tip["hash"]:
                    done = done or now
                    if now - done >= 30:
                        break
            if now - moved > self.args.stall:
                raise cluster.Failure(f"db-sync makes no progress for {self.args.stall:.0f} s at "
                                      f"{state}: {self.dbsync.log.read_text()[-3000:]}")
            if self.marrow and "marrow_sync_seconds" not in self.result and now - polled >= 10:
                polled, node_block = now, self.watch_marrow(node_block)
            if now - printed >= 60:
                blocks = (state or {}).get("block") or 0
                self.say(f"db-sync at block {blocks} of {tip['block']} "
                         f"({(blocks - rate_mark[1]) / (now - rate_mark[0]):.0f}/s)"
                         + (f", marrow at {node_block}" if self.marrow else ""))
                printed, rate_mark = now, (now, blocks)
            time.sleep(2)
        self.check("db-sync restarts and the node restarts both happen", not marks, marks)
        if self.marrow and "marrow_sync_seconds" not in self.result:
            self.watch_marrow(node_block)

    def watch_marrow(self, block):
        """The newest block of the syncing Marrow; the sync time once it holds the tip."""
        self.check_marrow()
        found = self.marrow_tip()
        if not found:
            return block
        if found["hash"] == self.tip["hash"]:
            self.result["marrow_sync_seconds"] = round(time.monotonic() - self.marrow_started, 1)
            self.say(f"marrow holds the tip after {self.result['marrow_sync_seconds']} s")
        return found.get("block")

    def resumed(self, before, lines, now):
        kept = self.rows_up_to(before["id"])
        genesis = any("genesis" in line.lower() or re.search(r"rolling back to \(slot 0,", line)
                      for line in lines)
        record = {key: before[key] for key in
                  ("restart", "at_block", "at_epoch", "restart_seconds") if key in before}
        record.update(resume_seconds=round(now - before["restarted"], 1), rows_before=before["rows"],
                      rows_kept=kept, log=lines[:4])
        if "stop_status" in before:
            record["stop_status"] = before["stop_status"]
        self.result["restarts"].append(record)
        self.check(f"after a {before['restart']} restart db-sync resumes without a rollback to "
                   "genesis", not genesis and kept == before["rows"], record)

    def execute(self):
        reference.activate_loopback()
        os.umask(0o077)
        inputs = self.inputs
        self.start_upstream()
        self.config = self.config_folder()
        node_socket = self.upstream.socket
        if self.name == "marrow":
            self.start_marrow()
            node_socket = self.socket
        self.pg = Postgres(self.dir / "postgres", self.sockets, inputs["postgres"])
        self.postgres = serve_postgres(self.pg)
        self.pg.tool("createdb", "-h", self.sockets, "-U", dbsync.USER, DATABASE)
        self.proxy = Handshakes(self.sockets / "node.socket", node_socket)
        synced = time.monotonic()
        self.start_dbsync()
        self.follow()
        self.result["db_sync_seconds"] = round(time.monotonic() - synced, 1)
        self.result["tip"] = {key: self.tip[key] for key in ("slot", "hash", "block", "era", "epoch")
                              if key in self.tip}
        status = stop_process(self.dbsync.process, inputs["stop"], 300)
        self.check("db-sync stops at its stop signal", status in (0, -inputs["stop"]), status)
        self.result["database_bytes"] = int(
            self.pg.values(f"SELECT pg_database_size('{DATABASE}')")[0][0])
        self.result["complete"] = True

    def close(self):
        logs = []
        if self.dbsync:
            stop_process(self.dbsync.process, signal.SIGKILL, 30)
            logs = sorted(self.dbsync.folder.glob("node*.log"))
        self.result["db_sync_errors"] = severe_lines(logs)
        self.result["db_sync_restart_lines"] = [
            line for path in logs for line in rollback_lines(path.read_text(errors="replace"))][:20]
        if self.proxy:
            self.result["node_to_client"] = self.proxy.summary()
            self.proxy.server.close()
        if self.marrow:
            stop_process(self.marrow.process, signal.SIGTERM, 180)
            self.result["marrow_warnings"] = dict(collections.Counter(
                re.sub(r"\d+", "N", message)[:300]
                for path in self.marrow.folder.glob("node*.log")
                for line in path.read_text(errors="replace").splitlines()
                # After the time of the line.
                if (message := line.partition(" ")[2]).startswith(("marrow warn", "marrow error"))).most_common(30))
        if self.upstream:
            self.upstream.stop()
        if self.postgres:
            stop_process(self.postgres.process, signal.SIGINT, 600)
        # The node databases are copies that the next run makes again.
        shutil.rmtree(self.dir / "upstream" / "db", ignore_errors=True)
        shutil.rmtree(self.dir / "marrow" / "db", ignore_errors=True)
        shutil.rmtree(self.sockets, ignore_errors=True)
        result = self.dir / "result.json"  # renamed into place: another run reads it
        result.with_suffix(".tmp").write_text(json.dumps(self.result, indent=1, default=str))
        result.with_suffix(".tmp").replace(result)


def lab_inputs(args):
    """The pinned node, CLI, configuration, db-sync, schema, PostgreSQL and archive prefix."""
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(p for p in manifest["profiles"] if p["name"] == args.network)
    version, stop, digest, _, _ = NETWORKS[args.network]
    tools, files, _ = reference.inputs(root, manifest, "cardano-node", profile, args.source,
                                       args.chunks, profile_release=True)
    args.tools.mkdir(parents=True, exist_ok=True)
    binary, schema, postgres, reported = dbsync.tools(args.tools, version)
    source = profile["source"]
    url = (f"https://raw.githubusercontent.com/"
           f"{source['repository'].removeprefix('https://github.com/')}/{source['commit']}/"
           f"{source['directory'].rsplit('/', 1)[0]}/dbsync/config.json")
    cached = args.tools / "config" / f"{args.network}-{source['commit'][:8]}.json"
    immutable = reference.check_source(args.source, args.chunks, profile, files)
    return {"root": root, "profile": profile, "tools": tools, "files": files,
            "binary": binary, "schema": schema, "postgres": postgres,
            "dbsync_config": reference.pinned(url, digest, cached, cached), "stop": stop,
            "immutable": immutable, "tip": reference.expected_tip(immutable, args.chunks),
            "header": {"network": args.network, "chunks": args.chunks,
                       "node": f"cardano-node {tools['node_version']}", "db_sync": reported,
                       "db_sync_archive_sha256": dbsync.RELEASES[version][2],
                       "db_sync_sha256": reference.sha256(binary),
                       "postgresql": dbsync.POSTGRESQL, "dbsync_config": url,
                       "lab_changes": [
                           "NodeConfigFile /config/configuration.yaml: the pinned published node "
                           "configuration and genesis files in the work folder",
                           "--socket-path /node-ipc/node.socket: a lab socket",
                           "--state-dir /var/lib/cexplorer: the work folder",
                           "--schema-dir: the schema of the release tag",
                           f"PostgreSQL {dbsync.POSTGRESQL} (published 14.10-alpine) on a Unix "
                           "socket with trust authentication: the published -c flags, plus "
                           "fsync=off, max_wal_size=8GB, jit=off and mmap shared memory",
                           f"node-to-node ports: stock node {UPSTREAM_PORT}, Marrow {MARROW_PORT} "
                           "(published 5521 Prime, 5520 Vector), each with a lab topology that "
                           "names the other or nothing",
                           "the stock node's tracing keys (reference.py); Marrow reads the "
                           "published node configuration unchanged"]}}


def export_query(table, columns):
    """All columns of a table but its serial id, with natural keys for references."""
    selects, joins = [], []
    for column in columns:
        if column == "id" or column in EXCLUDED.get(table, ()):
            continue
        target = OVERRIDES.get((table, column), REFERENCES.get(column))
        if target:
            alias = f"k{len(joins)}"
            joins.append(f'LEFT JOIN lab.{target} {alias} ON {alias}.id = t."{column}"')
            selects.append(f'{alias}.k AS "{column}"')
        elif column.endswith("_id"):
            raise cluster.Failure(f"no natural key for {table}.{column}")
        else:
            selects.append(f't."{column}"')
    distinct = "DISTINCT " if table.endswith("_fetch_error") else ""
    order = ", ".join(map(str, range(1, len(selects) + 1)))
    return (f"SELECT {distinct}{', '.join(selects)} FROM public.\"{table}\" t "
            f"{' '.join(joins)} ORDER BY {order}")


def digest_of(path):
    count, digest = 0, hashlib.sha256()
    with open(path, "rb") as file:
        for line in file:
            digest.update(line)
            count += 1
    return count, digest.hexdigest()


def differences(paths):
    """The first differing line of two sorted exports, and the rows only one of them has."""
    stock, marrow = paths["stock"], paths["marrow"]
    with open(stock, "rb") as a, open(marrow, "rb") as b:
        first = next(({"line": n, "stock": x and x.decode(errors="replace")[:600],
                       "marrow": y and y.decode(errors="replace")[:600]}
                      for n, (x, y) in enumerate(itertools.zip_longest(a, b), 1) if x != y), None)
    sorted_paths = {}
    for side, path in paths.items():
        sorted_paths[side] = path.with_suffix(".sorted")
        subprocess.run(["sort", "-S", "1G", "-o", sorted_paths[side], path], check=True,
                       env={"LC_ALL": "C", "PATH": os.defpath})
    only = {}
    for side, flag in (("stock", "-23"), ("marrow", "-13")):
        with subprocess.Popen(["comm", flag, sorted_paths["stock"], sorted_paths["marrow"]],
                              stdout=subprocess.PIPE, env={"LC_ALL": "C", "PATH": os.defpath}) as run:
            examples, count = [], 0
            for line in run.stdout:
                if count < 3:
                    examples.append(line.decode(errors="replace")[:600])
                count += 1
        only[side] = {"rows": count, "examples": examples}
    for path in sorted_paths.values():
        path.unlink()
    return {"first": first, "only_in": only}


def compare(args, inputs):
    """Export every table of both databases by natural keys and compare the files."""
    sockets, servers, pgs, tables = {}, [], {}, {}
    out = args.work / "compare"
    shutil.rmtree(out, ignore_errors=True)
    try:
        for side in SIDES:
            sockets[side] = Path(tempfile.mkdtemp(prefix="dbh.", dir="/tmp"))
            pgs[side] = Postgres(args.work / side / "postgres", sockets[side], inputs["postgres"])
            servers.append(serve_postgres(pgs[side]))
            (out / side).mkdir(parents=True)
        schemas = {}
        for side, pg in pgs.items():
            columns = collections.defaultdict(list)
            for table, column in pg.values(
                    "SELECT c.table_name, c.column_name FROM information_schema.columns c "
                    "JOIN information_schema.tables t USING (table_schema, table_name) "
                    "WHERE t.table_schema = 'public' AND t.table_type = 'BASE TABLE' "
                    "ORDER BY c.table_name, c.ordinal_position"):
                columns[table].append(column)
            schemas[side] = dict(columns)
            views = [f"CREATE VIEW lab.{name} AS {query}" for name, query in KEYS
                     if name in columns]
            pg.tool("psql", *pg.command(DATABASE, "-c", "DROP SCHEMA IF EXISTS lab CASCADE; "
                                        f"CREATE SCHEMA lab; {'; '.join(views)}")[1:])
        if schemas["stock"] != schemas["marrow"]:
            raise cluster.Failure("the two databases have different schemas")
        for table, columns in sorted(schemas["stock"].items()):
            if table in SKIPPED:
                rows = {side: int(pg.values(f'SELECT count(*) FROM "{table}"')[0][0])
                        for side, pg in pgs.items()}
                tables[table] = {"rows": rows, "not_compared": SKIPPED[table]}
                continue
            query = f"COPY ({export_query(table, columns)}) TO STDOUT"
            paths, found = {}, {}
            for side, pg in pgs.items():
                paths[side] = out / side / f"{table}.tsv"
                with open(paths[side], "wb") as file:
                    subprocess.run(pg.command(DATABASE, "-c", query), stdout=file, check=True,
                                   env={**pg.env, "PGOPTIONS": "-c work_mem=512MB"})
                found[side] = digest_of(paths[side])
            entry = {"rows": {side: found[side][0] for side in SIDES},
                     "sha256": {side: found[side][1] for side in SIDES},
                     "equal": found["stock"] == found["marrow"]}
            if EXCLUDED.get(table):
                entry["columns_not_compared"] = sorted(EXCLUDED[table])
            if entry["equal"]:
                for path in paths.values():
                    path.unlink()
            else:
                entry["columns"] = [c for c in columns
                                    if c != "id" and c not in EXCLUDED.get(table, ())]
                entry.update(differences(paths))
                if table in TIMED:
                    entry["note"] = TIMED[table]
            tables[table] = entry
            print(f"dbsync_history: compare {table}: {entry['rows']} "
                  f"{'equal' if entry['equal'] else 'DIFFERENT'}", file=sys.stderr, flush=True)
    finally:
        for server in servers:
            stop_process(server.process, signal.SIGINT, 600)
        for folder in sockets.values():
            shutil.rmtree(folder, ignore_errors=True)
    return tables


def completed(work, side):
    path = work / side / "result.json"
    return path.is_file() and json.loads(path.read_bytes()).get("complete", False)


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--network", choices=sorted(NETWORKS), required=True)
    parser.add_argument("--marrow", type=Path, required=True, help="marrow binary or prefix")
    parser.add_argument("--chunks", type=int, help="prefix chunks (default: per network)")
    parser.add_argument("--source", type=Path, help="closed ImmutableDB (default: the lab's)")
    parser.add_argument("--work", type=Path, help="folder of the databases, logs and report")
    parser.add_argument("--tools", type=Path, default=dbsync.clients_flow.cache() / "dbsync-tools",
                        help="private folder of the pinned db-sync and PostgreSQL")
    parser.add_argument("--sides", default=",".join(SIDES),
                        help="sides to load now ('' only compares)")
    parser.add_argument("--sequential", action="store_true", help="one side after the other")
    parser.add_argument("--stall", type=float, default=900, help="seconds without progress")
    parser.add_argument("--side", choices=SIDES, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    _, _, _, source, chunks = NETWORKS[args.network]
    args.chunks = args.chunks or chunks
    args.source = (args.source or Path.home() / source).resolve()
    args.marrow, args.tools = args.marrow.resolve(), args.tools.resolve()
    cache = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
    args.work = (args.work or cache / "experiments/dbsync-history"
                 / f"{args.network}-{args.chunks}").resolve()
    args.sides = [side for side in args.sides.split(",") if side]
    if not set(args.sides) <= set(SIDES):
        parser.error(f"--sides names {SIDES}")
    return args


def run_side(args):
    """Inside the namespaces of one side."""
    side = Side(args, lab_inputs(args))
    status = 125
    try:
        side.execute()
        status = 0 if all(side.result["checks"].values()) else 1
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except Exception as error:  # a failed side still reports what it saw
        side.say(f"failed: {traceback.format_exc()}")
        side.result["error"] = f"{type(error).__name__}: {error}"
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        side.close()
    return status


def main(argv):
    args = parse_args(argv)
    if args.side:
        return run_side(args)
    args.work.mkdir(parents=True, exist_ok=True, mode=0o700)
    inputs = lab_inputs(args)  # fetched while there is still a network
    if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
        cluster.log("cannot make private user, network, mount and pid namespaces")
        return 125
    runs = []
    for side in args.sides:
        run = subprocess.Popen([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv,
                                "--side", side], env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        runs.append(run)
        if args.sequential:
            run.wait()
    for run in runs:
        run.wait()
    report = {**inputs["header"], "tip_hash": inputs["tip"][1].hex(), "sides": {
        side: json.loads(path.read_bytes()) for side in SIDES
        if (path := args.work / side / "result.json").is_file()}}
    status = 125
    ran = args.sides or SIDES
    if all(completed(args.work, side) for side in ran):
        status = 0 if all(all(report["sides"][side]["checks"].values()) for side in ran) else 1
    if all(completed(args.work, side) for side in SIDES):
        report["tables"] = compare(args, inputs)
        sides = report["sides"].values()
        versions = {json.dumps(sorted({c.get("answer") for c in s["node_to_client"]}))
                    for s in sides}
        report["checks"] = {
            "db-sync negotiates the same node-to-client version with both nodes":
                len(versions) == 1,
            "every table has the same rows on both sides":
                all(t.get("equal", True) for t in report["tables"].values())}
        status = 0 if status == 0 and all(report["checks"].values()) and all(
            all(s["checks"].values()) for s in sides) else 1
        width = max(map(len, report["tables"]))
        for table, entry in report["tables"].items():
            verdict = ("not compared" if "not_compared" in entry
                       else "equal" if entry["equal"] else "DIFFERENT")
            digests = entry.get("sha256", {})
            print(f"dbsync_history: {table:{width}} {entry['rows']['stock']:>10} "
                  f"{entry['rows']['marrow']:>10} {verdict:12} "
                  f"{digests.get('stock', '')[:16]} {digests.get('marrow', '')[:16]} "
                  f"{entry.get('note', '')}", file=sys.stderr, flush=True)
    text = json.dumps(report, indent=1, default=str)
    (args.work / "report.json").write_text(text + "\n")
    print(text, flush=True)
    return status


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
