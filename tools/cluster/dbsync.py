#!/usr/bin/env python3
"""A real cardano-db-sync as a third-party client of Marrow (private compatibility check).

    dbsync.py --marrow PATH [--mode run|serve] [--dbsync VERSION] [--tools DIR] [--keep DIR]

The private network of clients_flow: loopback only, disposable keys on a tmpfs, the pinned
cardano-node of the run (10.5.3 with db-sync 13.6, 11.2.4 with 13.9), Conway from genesis at
protocol 10 and three stock block producers. Marrow and a stock control each follow every
producer through proxies of their own. The official cardano-db-sync release runs twice, on the
node socket of Marrow and on the node socket of the control, each through a proxy that names
the node-to-client messages (tools/clients/n2c.py) and into its own database of one PostgreSQL
server (Unix socket only). The stock CLI builds and signs every transaction. Marrow runs as
`marrow run`, or with --mode serve as `marrow serve` (Dingo's launch dialect, as clients_flow
starts it) with storage mode core. All steps are the same in both modes.

1. A payment goes to Marrow's socket, then both db-syncs start on an empty database and sync
   from genesis. db-sync 13.6 stalls for good when the first block of an empty database is
   younger than two minutes, with the stock node too (upstream issue 2195, fixed in 13.9.0.1),
   so 13.6 starts on a chain of 150 seconds.
2. Marrow's db-sync stops, a second payment is made, and it starts again.
3. Marrow restarts under its running db-sync.
4. A real fork, as in api_switch.py: each side gets a transaction that spends the same output,
   and the longer branch of the other producers wins after the heal. Both databases hold the
   first branch before the heal.

After each step, with no producer forging: each database holds exactly the control's chain
(hash, slot, number, parent and transaction ids of each block from block 0) and the whole
UTxO set of the control (address and lovelace), and both databases have the same TABLES rows.
Over the whole run db-sync must negotiate one node-to-client version, the same with Marrow as
with the stock node.

The db-sync release and the Ubuntu 24.04 packages of PostgreSQL 16 are pinned by SHA-256,
fetched once into --tools (default $MARROW_CACHE/dbsync-tools) and unpacked there. Nothing is
installed. No process gets a PG* variable or a password file of the user. db-sync writes its
migration logs into /tmp whatever TMPDIR says, so each db-sync runs with a /tmp of its own, a
folder of the run: the harness writes no such log into the shared /tmp and removes none there.

stdout: one JSON report, without log lines, keys or transaction bytes. Exit status: 0 all checks
pass, 1 a check fails, 2 inconclusive (the stock nodes did not take the shape of the fork: run
again), 125 the harness fails.
"""

import argparse
import collections
import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback

import api_switch  # first: it puts the other tools of the lab on the path
import clients_flow
import cluster
import forkproof
import reference

# The official Linux releases: the stock node of the run, the asset and the digest that GitHub
# publishes for it.
RELEASES = {
    "13.6.0.4": ("10.5.3", "cardano-db-sync-13.6.0.4-linux.tar.gz",
                 "2e0d35ed94074ccdb229356bf39b0142497fe7bc809ae17417af4dcbd77da5f0"),
    "13.6.0.5": ("10.5.3", "cardano-db-sync-13.6.0.5-linux.tar.gz",
                 "ad559e154603ec287db175428f0a4b203ebd6bcae3201a01401bfe91977aa2d0"),
    "13.6.0.7": ("10.5.3", "cardano-db-sync-13.6.0.7-linux.tar.gz",
                 "b44f6012e15f411b124a976b9c8f11da41628ea73af506f06832cacfeb0ff818"),
    "13.9.0.1": ("11.2.4", "cardano-db-sync-13.9.0.1-linux-amd64.tar.gz",
                 "34eaaee67add9d19f2fb8b80b8fe3c7e7abb22fddf8bd742977cd1d91c05b215"),
}
REPOSITORY = "https://github.com/IntersectMBO/cardano-db-sync"
RELEASE_URL = REPOSITORY + "/releases/download/{}/{}"
# 13.6.0.4, which the Apex deployments run, has no schema folder and no published digest: its
# asset pin is that of the download of 2026-12-30, its --version must name the commit of the
# official tag, and the schema comes from that commit.
TAG_COMMITS = {"13.6.0.4": "0b7c281a4b469ebb2231c12a2b459f43beb321f3"}
# Ubuntu 24.04 packages, with the digests of the signed archive index. Launchpad keeps them.
POSTGRESQL = "16.15-0ubuntu0.24.04.1"
PACKAGES = {
    f"postgresql-16_{POSTGRESQL}_amd64.deb":
        "d60ae76fb862cd4cca7bfdcdcdcc271c5e1d75f6b7915305ce2d962735a4b666",
    f"postgresql-client-16_{POSTGRESQL}_amd64.deb":
        "4796f72e1a7270ad8c17b1ecb025cd453f692b42c10aaf89f6b476da61761eac",
    f"libpq5_{POSTGRESQL}_amd64.deb":
        "3f96dd36bcd7841172c1ead4965da20a193bb9ccf9a93a3f5a3ac7f56369dbb1",
    "libxml2_2.9.14+dfsg-1.3ubuntu3.10_amd64.deb":
        "c5a065f85c1e6f605741e365e40cad71c3ceb0e85e2791400bd35b8896e12ad1",
}
PACKAGE_URL = "https://launchpad.net/ubuntu/+archive/primary/+files/"
USER = "marrow"
TARGETS = clients_flow.RELAYS  # the database names: Marrow ("relay") and the stock control
PAYMENT = 7_000_000
FIRST_START = 150  # seconds of chain before db-sync 13.6 starts (issue 2195)
CLONE_NEWNS, MS_BIND, MS_REC = 0x20000, 0x1000, 0x4000  # linux/sched.h and linux/mount.h
# The full default insert options of db-sync.
CONFIG = {
    "NetworkName": "private", "RequiresNetworkMagic": "RequiresMagic",
    "EnableLogging": True, "EnableLogMetrics": False, "minSeverity": "Info",
    "defaultBackends": ["KatipBK"], "setupBackends": ["KatipBK"],
    "defaultScribes": [["StdoutSK", "stdout"]],
    "setupScribes": [{"scKind": "StdoutSK", "scName": "stdout", "scFormat": "ScText",
                      "scRotation": None}],
    "rotation": {"rpKeepFilesNum": 1, "rpLogLimitBytes": 5_000_000, "rpMaxAgeHours": 24},
    "options": {"mapBackends": {}, "mapSubtrace": {}},
}
CHAIN = """SELECT encode(b.hash, 'hex') AS hash, b.slot_no AS slot, b.block_no AS block,
  encode(p.hash, 'hex') AS parent, b.id,
  ARRAY(SELECT encode(t.hash, 'hex') FROM tx t WHERE t.block_id = b.id
        ORDER BY t.block_index) AS txs
  FROM block b LEFT JOIN block p ON p.id = b.previous_id
  WHERE b.block_no IS NOT NULL ORDER BY b.block_no"""
UTXO = """SELECT encode(t.hash, 'hex') || '#' || o.index AS ref, o.address, o.value
  FROM tx_out o JOIN tx t ON t.id = o.tx_id
  WHERE NOT EXISTS (SELECT 1 FROM tx_in i
                    WHERE i.tx_out_id = o.tx_id AND i.tx_out_index = o.index)"""
PAID = """SELECT encode(b.hash, 'hex') AS block, t.fee, t.valid_contract,
  (SELECT json_agg(json_build_array(o.index, o.address, o.value) ORDER BY o.index)
   FROM tx_out o WHERE o.tx_id = t.id) AS outputs
  FROM tx t JOIN block b ON b.id = t.block_id WHERE t.hash = decode('{}', 'hex')"""
# Rows by natural keys, so that the surrogate ids of the two databases do not matter.
TABLES = {
    "block": """SELECT encode(b.hash, 'hex') AS hash, b.epoch_no, b.slot_no, b.epoch_slot_no,
        b.block_no, b.size, b.time, b.tx_count, b.proto_major, b.proto_minor, b.op_cert_counter,
        encode(l.hash, 'hex') AS leader
      FROM block b JOIN slot_leader l ON l.id = b.slot_leader_id
      ORDER BY b.block_no NULLS FIRST, hash""",
    "tx": """SELECT encode(t.hash, 'hex') AS tx, encode(b.hash, 'hex') AS block, t.block_index,
        t.out_sum, t.fee, t.deposit, t.size, t.valid_contract
      FROM tx t JOIN block b ON b.id = t.block_id ORDER BY block, t.block_index, tx""",
    "tx_out": """SELECT encode(t.hash, 'hex') AS tx, o.index, o.address, o.value
      FROM tx_out o JOIN tx t ON t.id = o.tx_id ORDER BY tx, o.index""",
    "tx_in": """SELECT encode(s.hash, 'hex') AS spender, encode(t.hash, 'hex') AS source,
        i.tx_out_index
      FROM tx_in i JOIN tx s ON s.id = i.tx_in_id JOIN tx t ON t.id = i.tx_out_id
      ORDER BY spender, source, i.tx_out_index""",
    "pool_update": """SELECT encode(t.hash, 'hex') AS tx, u.cert_index, p.view, u.pledge,
        u.fixed_cost, u.margin, u.active_epoch_no
      FROM pool_update u JOIN pool_hash p ON p.id = u.hash_id
        JOIN tx t ON t.id = u.registered_tx_id ORDER BY tx, u.cert_index""",
    "stake_registration": """SELECT encode(t.hash, 'hex') AS tx, r.cert_index, a.view, r.deposit
      FROM stake_registration r JOIN stake_address a ON a.id = r.addr_id
        JOIN tx t ON t.id = r.tx_id ORDER BY tx, r.cert_index""",
    "delegation": """SELECT encode(t.hash, 'hex') AS tx, d.cert_index, a.view, p.view AS pool,
        d.active_epoch_no, d.slot_no
      FROM delegation d JOIN stake_address a ON a.id = d.addr_id
        JOIN pool_hash p ON p.id = d.pool_hash_id
        JOIN tx t ON t.id = d.tx_id ORDER BY tx, d.cert_index""",
    "drep_registration": """SELECT encode(t.hash, 'hex') AS tx, r.cert_index, h.view, r.deposit
      FROM drep_registration r JOIN drep_hash h ON h.id = r.drep_hash_id
        JOIN tx t ON t.id = r.tx_id ORDER BY tx, r.cert_index""",
    "delegation_vote": """SELECT encode(t.hash, 'hex') AS tx, v.cert_index, a.view,
        h.view AS drep
      FROM delegation_vote v JOIN stake_address a ON a.id = v.addr_id
        JOIN drep_hash h ON h.id = v.drep_hash_id
        JOIN tx t ON t.id = v.tx_id ORDER BY tx, v.cert_index""",
    "gov_action_proposal": """SELECT encode(t.hash, 'hex') AS tx, g.index, g.type, g.deposit,
        g.expiration, g.ratified_epoch, g.enacted_epoch, g.expired_epoch, g.dropped_epoch
      FROM gov_action_proposal g JOIN tx t ON t.id = g.tx_id ORDER BY tx, g.index""",
    "epoch_param": """SELECT epoch_no, protocol_major, protocol_minor,
        encode(nonce, 'hex') AS nonce, key_deposit, pool_deposit
      FROM epoch_param ORDER BY epoch_no""",
    "epoch_stake": """SELECT s.epoch_no, a.view, p.view AS pool, s.amount
      FROM epoch_stake s JOIN stake_address a ON a.id = s.addr_id
        JOIN pool_hash p ON p.id = s.pool_id ORDER BY s.epoch_no, a.view, pool""",
    "ada_pots": """SELECT epoch_no, slot_no, treasury, reserves, rewards, utxo, deposits_stake,
        deposits_drep, deposits_proposal, fees FROM ada_pots ORDER BY epoch_no""",
    "reward": """SELECT a.view, r.type, r.amount, r.earned_epoch, r.spendable_epoch,
        p.view AS pool
      FROM reward r JOIN stake_address a ON a.id = r.addr_id
        LEFT JOIN pool_hash p ON p.id = r.pool_id
      ORDER BY a.view, r.type, r.earned_epoch, pool""",
}
NAMES = {"relay": "Marrow", "control": "stock control"}
NOT_COVERED = [
    "cardano-db-sync 13.7, 13.8 and the other releases not named by --dbsync",
    "protocol version 11, Byron blocks, era and version changes (a Conway chain at 10)",
    "multi-asset, script, redeemer, metadata, withdrawal and pool retirement rows",
    "reward rows: the run ends before the first rewards",
    "tx_out consumed, prune and bootstrap options, ledger disabled, off-chain data",
    "a rollback deeper than k or across an epoch boundary",
    "SIGKILL or power loss of db-sync, PostgreSQL or Marrow",
    "a public Apex or Cardano network: a private synthetic network only",
    "marrow serve with storage mode api; each run covers only the --mode that it names",
]


def tools(folder, version):
    """The pinned db-sync release and PostgreSQL, verified and unpacked: the db-sync binary,
    its schema folder, the root of PostgreSQL and what db-sync says about itself."""
    def fetch(name, url, digest):
        path = folder / "downloads" / name
        return reference.pinned(url, digest, path, path)

    def unpack(target, fill):
        if not target.is_dir():
            stage = Path(tempfile.mkdtemp(prefix="unpack.", dir=folder))
            fill(stage)
            stage.rename(target)
        return target

    _, asset, digest = RELEASES[version]
    archive = fetch(asset, RELEASE_URL.format(version, asset), digest)
    debs = [fetch(name, PACKAGE_URL + name, digest) for name, digest in PACKAGES.items()]
    dbsync = unpack(folder / f"cardano-db-sync-{version}-{digest[:8]}",
                    lambda out: shutil.unpack_archive(archive, out, filter="data"))
    postgres = unpack(folder / f"postgresql-{POSTGRESQL}", lambda out: [
        subprocess.run(["dpkg-deb", "-x", deb, out], check=True) for deb in debs])
    binary, schema = dbsync / "bin/cardano-db-sync", dbsync / "schema"
    if commit := TAG_COMMITS.get(version):
        def clone(out):
            git = {"PATH": os.defpath, "HOME": str(out), "GIT_TERMINAL_PROMPT": "0"}
            subprocess.run(["git", "clone", "--quiet", "--depth", "1", "--branch", version,
                            REPOSITORY, out], check=True, env=git, timeout=300)
            head = subprocess.run(["git", "-C", out, "rev-parse", "HEAD"], check=True,
                                  capture_output=True, text=True, env=git, timeout=60)
            if head.stdout.strip() != commit:
                raise cluster.Failure(f"tag {version} is {head.stdout.strip()}, not {commit}")

        binary = dbsync / "cardano-db-sync"
        schema = unpack(folder / f"source-{version}-{commit[:8]}", clone) / "schema"
    reported = subprocess.run([binary, "--version"], check=True, capture_output=True, text=True,
                              env={}, timeout=60).stdout
    if not reported.startswith(f"cardano-db-sync {version} ") or (commit or "") not in reported:
        raise cluster.Failure(f"the release reports {reported.strip()!r}, not {version}")
    return binary, schema, postgres, reported.strip().splitlines()


class Postgres:
    """A throwaway server on a Unix socket in `folder`, from the unpacked packages."""

    def __init__(self, folder, root):
        self.folder, self.bin = folder, root / "usr/lib/postgresql/16/bin"
        self.env = {"PATH": os.defpath, "HOME": str(folder), "TZ": "UTC",
                    "LD_LIBRARY_PATH": str(root / "usr/lib/x86_64-linux-gnu")}

    def tool(self, name, *argv):
        result = subprocess.run([self.bin / name, *argv], capture_output=True, text=True,
                                env=self.env, timeout=60)
        if result.returncode:
            raise cluster.Failure(f"{name}: {result.stderr.strip()[-1000:]}")
        return result.stdout

    def initialize(self, data):
        # Both labs run disposable PostgreSQL servers with fsync off. Do not
        # wait for unrelated disk traffic to drain during initialization.
        self.tool("initdb", "-D", data, "-U", USER, "--auth=trust", "--no-locale",
                  "--encoding=UTF8", "--no-sync")

    def server(self):
        """A new database cluster and the server process, not started."""
        self.folder.mkdir()
        data = self.folder / "data"
        self.initialize(data)
        return cluster.Node("postgres", self.folder, [
            self.bin / "postgres", "-D", data, "-k", self.folder, "-c", "listen_addresses=",
            # Keep dynamic segments on the lab tmpfs. A host logout can unlink
            # the user's POSIX segments while db-sync still needs to connect.
            "-c", "dynamic_shared_memory_type=mmap",
            "-c", "jit=off", "-c", "fsync=off"], self.env)

    def ready(self):
        result = subprocess.run([self.bin / "pg_isready", "-h", self.folder, "-U", USER],
                                capture_output=True, env=self.env, timeout=10)
        return result.returncode == 0

    def rows(self, database, query):
        return json.loads(self.tool(
            "psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-h", self.folder, "-U",
            USER, "-d", database, "-c", f"SELECT coalesce(json_agg(q), '[]') FROM ({query}) q"))


class PrivateTmp(cluster.Node):
    """A process with a /tmp of its own: the folder tmp of its run folder, bound over /tmp in a
    mount namespace of the process, with the `visible` folders below /tmp bound back at their
    places."""

    def __init__(self, name, folder, argv, env, visible):
        super().__init__(name, folder, argv, env)
        self.visible = visible

    def start(self):
        private = self.folder / "tmp"
        private.mkdir(exist_ok=True)
        mounts = []
        for path in self.visible:
            if path.is_relative_to("/tmp"):
                target = private / path.relative_to("/tmp")
                target.mkdir(parents=True, exist_ok=True)
                mounts.append((os.fsencode(path), os.fsencode(target)))
        mounts.append((os.fsencode(private), b"/tmp"))
        libc = ctypes.CDLL(None, use_errno=True)

        def enter():  # in the child, which has the capabilities of the namespace until exec
            if libc.unshare(CLONE_NEWNS) or any(
                    libc.mount(source, target, None, MS_BIND | MS_REC, None)
                    for source, target in mounts):
                raise OSError(ctypes.get_errno(), "no private /tmp")

        with open(self.log, "wb") as out:
            self.process = subprocess.Popen(self.argv, cwd=self.folder, env=self.env,
                                            stdin=subprocess.DEVNULL, stdout=out,
                                            stderr=subprocess.STDOUT, preexec_fn=enter)


class DbSync(api_switch.Switch):
    """api_switch's partitionable network, with db-sync on Marrow and on the control."""

    run_argv = clients_flow.Flow.run_argv  # no built-in API on Marrow
    first_start = FIRST_START

    def __init__(self, args, run, stock, release, apex, binary, schema, postgres):
        super().__init__(args, run, stock, release, apex, None)
        self.binary, self.schema = binary, schema
        self.pg = Postgres(run / "postgres", postgres)
        self.receivers, self.proxies = {}, {}
        self.visible = [run, binary.parent, schema, postgres]  # what db-sync needs

    def drive(self):
        self.prepare()
        self.warm_up()  # into epoch 1, then the proposer's registration
        self.pay("payment", ["relay"])
        self.wait(lambda: time.time() - self.start >= self.first_start, self.first_start)
        for target in TARGETS:
            self.start_dbsync(target)
        self.match("from genesis")
        self.check_payment("payment")
        self.restart_dbsync()
        self.restart_marrow()
        self.rollback()
        self.check_alive()
        self.check_versions()

    def prepare(self):
        self.prepare_wallets()  # disposable keys and the certificates of the transactions
        self.nodes["postgres"] = server = self.pg.server()
        server.start()
        self.require("PostgreSQL serves its Unix socket", self.wait(self.pg.ready, 30))
        for target in TARGETS:
            self.pg.tool("createdb", "-h", self.pg.folder, "-U", USER, target)
            self.proxies[target] = clients_flow.tracing.Proxy(
                self.run / f"{target}.ntc", self.socket(target))

    def start_dbsync(self, target):
        name = f"dbsync-{target}"
        folder = self.run / name
        folder.mkdir(exist_ok=True)
        config, pgpass = folder / "config.json", folder / "pgpass"
        config.write_text(json.dumps({
            **CONFIG, "NodeConfigFile": str(self.config / f"{target}.json"),
            "PrometheusPort": 8180 + TARGETS.index(target)}))
        pgpass.write_text(f"{self.pg.folder}:5432:{target}:{USER}:unused\n")
        argv = [self.binary, "--config", config, "--socket-path", self.proxies[target].path,
                "--state-dir", folder / "ledger", "--schema-dir", self.schema]
        # db-sync runs its schema migrations with psql.
        env = {**self.pg.env, "PATH": f"{self.pg.bin}:{os.defpath}", "HOME": str(folder),
               "PGPASSFILE": str(pgpass)}
        self.nodes[name] = node = PrivateTmp(name, folder, argv, env, self.visible)
        node.start()

    def log_facts(self, name, offset=0):
        """The rollbacks that db-sync reports: the slots that it rolls back to and the blocks
        that it deletes (count, first block number). Never its log lines."""
        text = self.nodes[name].log.read_bytes()[offset:].decode(errors="replace")
        text = re.sub(r"\x1b\[[0-9;]*m", "", text)
        slots = re.findall(r"rolling back to \(slot (\d+)", text)
        deleted = re.findall(
            r"Deleting (\d+) numbered equal to or greater than BlockNo (\d+)", text)
        return {"rollback_slots": [int(slot) for slot in slots],
                "deleted": [[int(count), int(first)] for count, first in deleted]}

    # The node-to-client protocol

    def node_to_client(self, target):
        """What db-sync and its node said on all connections: the handshakes and the names of
        the messages, with counts, never their content."""
        seen = collections.Counter()
        connections = list(self.proxies[target].connections)
        for connection in connections:
            with connection.lock:
                seen.update(connection.events)
        handshakes = {e: seen.pop(e) for e in list(seen) if e.startswith("handshake ")}
        return {"connections": len(connections), "handshakes": handshakes,
                "messages": dict(sorted(seen.items()))}

    def check_versions(self):
        accepted = {t: sorted(e.removeprefix("handshake accept ") for e in
                              self.node_to_client(t)["handshakes"]
                              if not e.startswith("handshake propose")) for t in TARGETS}
        self.check("db-sync negotiates one node-to-client version, the same with Marrow as with "
                   "the stock node", len(accepted["relay"]) == 1
                   and accepted["relay"] == accepted["control"], accepted)
        errors = [error for proxy in self.proxies.values() for error in proxy.errors
                  if "decode" in error]
        self.check("the proxies read every node-to-client message", not errors, errors[:3])

    # The databases

    def blocks(self, target):
        """The chain blocks of a database, or [] while db-sync has not made its tables."""
        try:
            return self.pg.rows(target, CHAIN)
        except cluster.Failure:
            return []

    def hashes_in(self, target):
        return [row["hash"] for row in self.blocks(target)]

    def stock_utxo(self):
        found = json.loads(self.cli(
            "conway", "query", "utxo", "--whole-utxo", "--output-json", "--testnet-magic",
            self.args.magic, "--socket-path", self.socket("control")))
        return {ref: [row["address"], row["value"]["lovelace"]] for ref, row in found.items()}

    def same_rows(self, label):
        """Compare TABLES of the two databases; the row counts of Marrow's."""
        counts, different = {}, {}
        for table, query in TABLES.items():
            marrow, control = (self.pg.rows(target, query) for target in TARGETS)
            counts[table] = len(marrow)
            if marrow != control:
                different[table] = {
                    "rows": [len(marrow), len(control)],
                    "first": next((p for p in zip(marrow, control) if p[0] != p[1]), None)}
        self.check(f"{label}: Marrow's database has the same rows as the control's",
                   not different, different)
        return counts

    def match(self, label):
        """With no producer forging, each database against the control, and against each other."""
        with self.quiet():
            want = [(b["hash"], b["slot"], b["block"], b["txs"]) for b in self.chain("control")]

            def identity(rows):
                return [(r["hash"], r["slot"], r["block"], r["txs"]) for r in rows]

            for target in TARGETS:
                self.wait(lambda: identity(self.blocks(target)) == want, 120)
                rows = self.blocks(target)
                self.require(
                    f"{label}: the {NAMES[target]} database holds the control's chain from "
                    "block 0 with its transactions",
                    identity(rows) == want
                    and all(b["parent"] == a["hash"] for a, b in zip(rows, rows[1:])),
                    {"database": identity(rows)[-3:], "control": want[-3:], "blocks": len(rows)})
            stock = self.stock_utxo()
            for target in TARGETS:
                found = {r["ref"]: [r["address"], r["value"]]
                         for r in self.pg.rows(target, UTXO)}
                self.check(f"{label}: the {NAMES[target]} database has the control's UTxO set",
                           found == stock, {"only in the database": sorted(set(found) - set(stock)),
                                            "only in the node": sorted(set(stock) - set(found))})
            counts = self.same_rows(label)
            self.results.setdefault("steps", []).append(
                {"step": label, "blocks": len(want), "tip": want[-1][0],
                 "tip_slot": want[-1][1], "utxo": len(stock), "rows": counts})
        return counts

    # Transactions

    def pay(self, label, submit_to):
        """A payment to a new address, then in a block of every node."""
        stem = self.run / "fork" / f"{label}-receiver"
        self.key_pair(stem, "address")
        self.receivers[label] = self.cli(
            "conway", "address", "build", "--payment-verification-key-file", f"{stem}.vkey",
            "--testnet-magic", self.args.magic).strip()
        path, self.txids[label] = self.build(label, [f"{self.receivers[label]}+{PAYMENT}"], [], [])
        self.submit(path, submit_to)
        self.require(f"{label}: every node takes a block with the payment", self.wait(
            lambda: all(self.holds_tx(name, label) for name in (*self.producers, *TARGETS)), 90))

    def check_payment(self, label):
        txid = self.txids[label]
        block = api_switch.holder(self.chain("control"), txid)
        for target in TARGETS:
            rows = self.pg.rows(target, PAID.format(txid))
            self.check(
                f"{label}: the {NAMES[target]} database has the payment in its block, "
                "with its output",
                [(r["block"], r["valid_contract"], r["outputs"][0]) for r in rows]
                == [(block["hash"], True, [0, self.receivers[label], PAYMENT])],
                rows)
        self.results.setdefault("payments", {})[label] = {
            "tx": txid, "block": block["hash"], "slot": block["slot"],
            "fee": rows[0]["fee"] if rows else None}

    # Restarts and the fork

    def restart_dbsync(self):
        before = self.blocks("relay")
        node = self.nodes.pop("dbsync-relay")
        node.stop()
        node.log.rename(node.folder / "node-before-restart.log")
        self.pay("offline", ["relay"])  # blocks and a transaction while db-sync is down
        self.start_dbsync("relay")
        self.match("after a db-sync restart")
        self.check_payment("offline")
        after = {r["hash"]: r["id"] for r in self.blocks("relay")}
        self.results["db_sync_restart"] = {
            "blocks_before": len(before),
            "rows_kept": sum(after.get(r["hash"]) == r["id"] for r in before),
            "db_sync": self.log_facts("dbsync-relay")}

    def restart_marrow(self):
        node = self.nodes["relay"]
        offset = self.nodes["dbsync-relay"].log.stat().st_size
        node.stop()
        node.log.rename(node.folder / "node-before-restart.log")
        time.sleep(3)  # db-sync sees its connection end
        node.start()
        self.listening("relay", cluster.RELAY_PORT)
        # A producer asks a new peer for transactions only after about 60 s.
        self.pay("restarted", self.producers)
        self.match("after a Marrow restart")
        self.check_payment("restarted")
        self.results["marrow_restart"] = {"db_sync": self.log_facts("dbsync-relay", offset)}

    def rollback(self):
        _, near, far = self.take_fork()
        first, replacement = [b["hash"] for b in near], [b["hash"] for b in far]
        self.require("both databases hold the first branch before the heal", self.wait(
            lambda: all(self.hashes_in(target) == first for target in TARGETS), 30),
            {target: self.hashes_in(target)[-3:] for target in TARGETS})
        before = self.same_rows("on the first branch")
        offsets = {t: self.nodes[f"dbsync-{t}"].log.stat().st_size for t in TARGETS}
        for name in self.far:
            for link in self.links[name]:
                link.deliver()
        self.require("Marrow and the control switch to the replacement", self.wait(
            lambda: all(self.hashes(t) == replacement for t in TARGETS), 30),
            {t: self.tip(t) for t in TARGETS})
        self.forging(self.producers, True)
        after = self.match("after a rollback")
        for target in TARGETS:
            txs = {tx for row in self.blocks(target) for tx in row["txs"]}
            self.check(f"after a rollback: the {NAMES[target]} database has the transaction of "
                       "the replacement and not the one of the first branch",
                       self.txids["far"] in txs and self.txids["near"] not in txs)
        # The first branch has an info action, the replacement a DRep and a vote delegation.
        rows = [[counts[table] for table in ("gov_action_proposal", "drep_registration",
                                             "delegation_vote")] for counts in (before, after)]
        self.check("after a rollback: the governance rows are those of the replacement",
                   rows == [[1, 0, 0], [0, 1, 1]], rows)
        self.results["fork"].update(rows_on_first_branch=before, db_sync={
            t: self.log_facts(f"dbsync-{t}", offsets[t]) for t in TARGETS})

    def close(self):
        for name in [n for n in self.nodes if n.startswith("dbsync-")]:
            self.nodes[name].stop()  # before PostgreSQL
        for proxy in self.proxies.values():
            proxy.close()
        super().close()

    def keep(self, target, report):
        super().keep(target, report)
        for path in self.run.glob("*/node-before-restart.log"):
            shutil.copyfile(path, target / f"{path.parent.name}-before-restart.log")
        for path in self.run.glob("dbsync-*/tmp/migrate-*.log"):
            shutil.copyfile(path, target / f"{path.parts[-3]}-{path.name}")


class DbSync11(DbSync):
    """DbSync on cardano-node 11.2.4, as clients_flow's Flow11: the node of db-sync 13.9."""

    node_release = clients_flow.genesis11.NODE_RELEASE
    stock_inputs = staticmethod(clients_flow.Flow11.stock_inputs)
    observe = clients_flow.Flow11.observe  # node-to-client 23 only
    first_start = 0

    def manifest(self):
        document = super().manifest()
        document["profiles"][0]["reference"]["node"] = self.node_release
        return document


KINDS = {kind.node_release: kind for kind in (DbSync, DbSync11)}


def inside(args, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the nodes get no capabilities
    os.umask(0o077)
    network = argparse.Namespace(
        name="dbsync", producers=3, relay="marrow", marrow=args.marrow, mode=args.mode,
        scenario="dbsync", k=args.k, f=args.f, epoch=args.epoch, conway_epoch=0,
        magic=args.magic, delay=0.02, order="minority", depth="k", keep=args.keep, tx=False,
        load=None, ogmios=None, reference_spend=False)
    binary, schema, postgres, version = tools(args.tools, args.dbsync)
    kind = KINDS[RELEASES[args.dbsync][0]]
    lab = kind(network, run, *kind.stock_inputs(run), binary, schema, postgres)
    header = {
        "marrow_mode": args.mode, "db_sync": version,
        "db_sync_archive_sha256": RELEASES[args.dbsync][2],
        "db_sync_sha256": reference.sha256(binary),
        "postgresql": POSTGRESQL, "node": f"cardano-node {kind.node_release}",
        "k": args.k, "f": args.f, "epoch_slots": args.epoch, "magic": args.magic,
        "isolation": forkproof.isolation()}
    report, status = {}, 125
    try:
        lab.execute()
        status = 0 if all(lab.checks.values()) else 1
    except forkproof.Inconclusive as error:
        status, report["inconclusive"] = 2, str(error)
    except forkproof.Stopped:
        status = 1
    except cluster.NodeExit as error:
        lab.log(str(error))
        lab.log_tails()
        if error.name == "relay":
            lab.checks["the node under test stays up"], status = False, 1
        report["error"] = str(error)
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except Exception as error:  # a harness failure still reports what it saw
        lab.log(f"failed: {traceback.format_exc()}")
        lab.log_tails()
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        lab.close()
    if lab.marrow_bin:
        report["marrow_warnings"] = lab.marrow_warnings()
    report["node_to_client"] = {target: lab.node_to_client(target) for target in lab.proxies}
    report = {"harness": header, **lab.results, "checks": lab.checks, **report,
              "not_covered": NOT_COVERED, "pass": status == 0}
    if args.keep and lab.config.is_dir():
        lab.keep(args.keep.resolve(), report)
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, required=True, help="marrow binary or prefix")
    parser.add_argument("--mode", choices=("run", "serve"), default="run",
                        help="Marrow's launch dialect: cardano-node run or Dingo serve")
    parser.add_argument("--dbsync", choices=tuple(RELEASES), default="13.6.0.4")
    parser.add_argument("--tools", type=Path, default=clients_flow.cache() / "dbsync-tools",
                        help="private folder of the pinned db-sync and PostgreSQL")
    parser.add_argument("--k", type=int, default=10, help="security parameter")
    parser.add_argument("--f", type=float, default=0.5, help="active slots coefficient")
    parser.add_argument("--epoch", type=int, default=80, help="epoch length in slots")
    parser.add_argument("--magic", type=int, default=4242)
    parser.add_argument("--keep", type=Path, help="copy configurations, logs and the report "
                        "to DIR (never keys or transaction files)")
    args = parser.parse_args(argv)
    if args.magic in cluster.PUBLIC_MAGICS:
        parser.error("use a private network magic")
    args.marrow, args.tools = args.marrow.resolve(), args.tools.resolve()
    return args


def main(argv):
    args = parse_args(argv)
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    # Fetch the inputs once, while there is still a network.
    KINDS[RELEASES[args.dbsync][0]].stock_inputs(Path())
    args.tools.mkdir(parents=True, exist_ok=True)
    tools(args.tools, args.dbsync)
    mount = tempfile.mkdtemp(prefix="marrow-dbsync.")
    environment = {key: os.environ[key] for key in
                   ("PATH", "HOME", "MARROW_CACHE", "LD_LIBRARY_PATH") if key in os.environ}
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            cluster.log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**environment, "PYTHONDONTWRITEBYTECODE": "1",
                                   cluster.MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
