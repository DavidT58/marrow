#!/usr/bin/env python3
"""Unmodified cardano-wallet as a local client of Marrow and a stock node.

    cardano_wallet.py [--marrow PATH] [--mode run|serve] [--node 11.1.3|11.2.4|10.5.3]...
                      [--binary PATH] [--cli-genesis] [--keep DIR]

Each run makes a new private chain with that release's cardano-cli (`conway genesis
create-testnet-data`, epochs of 200 slots of 0.2 s, k = 10, Conway from genesis) inside private
user, network, mount and pid namespaces with only loopback, on a tmpfs: all keys are
disposable and gone with the run, and no wallet is created. A stock producer forges with the
three genesis pools; a stock reference node follows it through a proxy, and the target follows
the reference only: Marrow in the selected mode, or a second stock node (the control). One
`cardano-wallet serve` per node reads that node's socket.

One transaction registers the genesis pools again (the wallet lists a pool only from a
certificate on the chain), a fourth pool, a retirement and two vote delegations. The two
wallets are then compared:
  moving: while the chain grows, their tips and latest headers are blocks of the reference
      chain, they advance in order and neither trails by more than LAG slots;
  steady: with the announcements of new blocks held at the proxy, at one tip,
      /v2/network/information (without the wall-clock network tip), /v2/network/parameters,
      /v2/blocks/latest/header, /v2/dreps and /v2/stake-pools?stake=... are equal, and each
      wallet's answers match the chain (tip, blocks of each pool) and the certificates;
  again after a restart of the reference and the target, and after a restart of both wallets
  on their databases; last, past the forecast horizon of the held tip, both wallets answer
  alike.
The wallet reads the DRep list when it starts and keeps it for 15 minutes, so only the
restarted wallets must show the voting power of the delegations. cardano-wallet v2026-10-07
offers node-to-client 16 to 22; where it ends on a stake pool query that the negotiated version
does not have, the pool routes are reported as unsupported by stock and the rest is compared.
On busy CPUs a wallet (on the stock node too) can fall behind on reading its node's era
history: it then answers HTTP 500 to conversions of newer slots, and its stake pool monitor
can end. A held tip's request is repeated for up to 20 s, such a wallet is restarted, both
nodes' era histories are compared directly, and the report counts each case (wallet_lags).

--node selects the stock nodes and CLI. 11.1.3 (default) comes with the stable wallet
v2026-10-07. tools/reference pins 11.2.4 and 10.5.3. Marrow uses its 11.2.4 rules for both
node 11 releases (it has none for 11.1.3) and its 10.5.3 rules otherwise.

Without --binary, fetch the stable release once into $MARROW_CACHE/clients. --binary takes
that release's cardano-wallet (with its node and CLI next to it for --node 11.1.3), or the
v2026-12-29 nightly with --node 11.2.4. The latter has a client for local version 23. Use
the archived executable, not a moving nightly tag. Each run checks the executable digests.

stdout: one JSON report. Exit status: 0 all checks pass, 1 a check of the target fails,
125 the stock pair or the harness cannot exercise all of it (see unsupported_by_stock).

The default 10.5.3 chain takes Vector's pinned protocol parameters, Alonzo and Conway
genesis, as cluster.py does. --cli-genesis uses the files of cardano-cli 10.11 instead,
including the newer execution price and unit names.
"""

import argparse
import ctypes
import fcntl
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from hashlib import blake2b
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / part) for part in ("cluster", "reference", "state", "clients")]
import cluster  # noqa: E402  nodes, configurations and manifests of a private network
import epoch  # noqa: E402  bech32_encode
import genesis11  # noqa: E402  the launch files of a CLI-made genesis
import n2c  # noqa: E402  each node's own tip over LocalStateQuery
import peers  # noqa: E402  the chain follower and the proxy
import reference  # noqa: E402  the pinned stock releases

VERSION = "v2026-10-07"
ARCHIVE = ("https://github.com/cardano-foundation/cardano-wallet/releases/download/"
           f"{VERSION}/cardano-wallet-{VERSION}-linux64.tar.gz")
ARCHIVE_SHA256 = "21c3147a78497a3cc9db96ff0d67fee5bdca2a998599d1c2d9d2f7ecf8de804a"
SHA256 = {  # the executables of that archive
    "cardano-wallet": "c3ba0ad4e74fe67c41b332d25928f8b9be6eb0f474d84f3f600aeca75ec29377",
    "cardano-node": "ee396604345cc07c7169391ef3f5364886d4b7fe0d539aff6919b470e7a336c3",
    "cardano-cli": "0ac45e874599fac4ee6ca4fd9602c0ddb9854a62be5f365dfa425eff9f4bd0ed",
}
# cardano-wallet-v2026-12-29-linux64.tar.gz, revision 520e67ffb9a20665911231e6e4689eefeb2bf253.
# Archive SHA256 4a125190000d94084717a7305351edf49eee4e6e6bb71d2d5d0bb79900c8d889.
WALLET_V23 = "d0b274705696113166cb99ea8417e04525eec4d15dc22b1ec5846babd7b554fc"
# stock release: (Marrow's rules for its chain, a node-to-client version both nodes offer)
RELEASES = {"11.1.3": ("11.2.4", 23), "11.2.4": ("11.2.4", 23), "10.5.3": ("10.5.3", 20)}
SCALE = {"epochLength": 200, "securityParam": 10, "activeSlotsCoeff": 0.5, "slotLength": 0.2}
MOUNT_MARK = "MARROW_WALLET_RUN"
MAGIC = genesis11.MAGIC
NODES = ("reference", "relay")  # "relay" is the target: cluster.py's manifest pins its files
PORTS = {"reference": 8090, "relay": 8091}  # of the wallets
LINK_PORT = 4001  # of the proxy between the producer and the reference, one per release
STAKES = (10**6, 10**10, 10**12)  # lovelace: 1, 10,000 and 1,000,000 ada
INFORMATION = "/v2/network/information"
PARAMETERS = "/v2/network/parameters"
HEADER = "/v2/blocks/latest/header"
DREPS = "/v2/dreps"
POOLS = tuple(f"/v2/stake-pools?stake={stake}" for stake in STAKES)
ROUTES = (INFORMATION, PARAMETERS, HEADER, DREPS, *POOLS)
MOVING = 15  # seconds of samples while the chain grows
LAG = 15  # slots (3 s) by which one wallet's tip may trail the other's
ADA = 10**6


def log(message):
    print(f"cardano-wallet: {message}", file=sys.stderr, flush=True)


def cache():
    return Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()


def wallet_binary(binary, node):
    """Check the selected wallet and, for 11.1.3, the bundled node and CLI."""
    if binary is None:
        own = cache() / "clients" / f"cardano-wallet-{VERSION}-{ARCHIVE_SHA256[:8]}"
        (own / "reference").mkdir(parents=True, exist_ok=True)
        with open(own / "lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            members = [f"cardano-wallet-{VERSION}-linux64/{name}" for name in SHA256]
            binary = reference.unpacked(own, f"cardano-wallet-{VERSION}", ARCHIVE,
                                        ARCHIVE_SHA256, members) / "cardano-wallet"
    binary = binary.resolve()
    for name in SHA256 if node == "11.1.3" else ("cardano-wallet",):
        path = binary if name == "cardano-wallet" else binary.parent / name
        digest = reference.sha256(path)
        if digest != SHA256[name] and not (node == "11.2.4" and digest == WALLET_V23):
            raise cluster.Failure(f"unexpected {name} digest for {node}: {digest}")
    return binary


def stock_folder(node, wallet):
    """The folder of cardano-node and cardano-cli of release `node`."""
    if node == "11.1.3":
        return wallet.parent
    pin = reference.release(json.loads(reference.MANIFEST.read_bytes()), node)
    (cache() / "reference").mkdir(parents=True, exist_ok=True)
    with open(cache() / "reference/lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return reference.unpacked(cache(), f"cardano-node-{node}", pin["url"], pin["sha256"],
                                  ["./bin/cardano-node", "./bin/cardano-cli"])


def version_of(executable):
    out = subprocess.run([executable, "version"], capture_output=True, text=True, timeout=60)
    return out.stdout.split("\n", 1)[0].strip()


def failures(text):
    """The first lines of a log that tell of an error."""
    return [line[:300] for line in text.splitlines()
            if "Error" in line or "xception" in line][:5]


class WalletProcess(cluster.Node):
    """`cardano-wallet serve`, whose log keeps its earlier runs."""

    def start(self):
        self.offset = self.log.stat().st_size if self.log.is_file() else 0
        with open(self.log, "ab") as out:
            self.process = subprocess.Popen(self.argv, cwd=self.folder, env=self.env,
                                            stdin=subprocess.DEVNULL, stdout=out,
                                            stderr=subprocess.STDOUT)

    def session(self):
        """What the current run has logged."""
        return self.log.read_bytes()[self.offset:].decode(errors="replace")


def normalized(route, body):
    """An answer without what two correct wallets may give differently."""
    if route == INFORMATION:  # the network tip is the wall clock
        return {key: value for key, value in body.items() if key != "network_tip"}
    if route in POOLS:  # the wallet shuffles pools of equal rank
        return sorted(body, key=lambda pool: pool["id"])
    if route == DREPS:
        return sorted(body, key=lambda drep: json.dumps(drep, sort_keys=True))
    return body


def error_code(body):
    """The `code` of a wallet's error answer."""
    try:
        return json.loads(body)["code"]
    except (ValueError, KeyError, TypeError):
        return body


class Lab(genesis11.Lab):
    """One stock release: the chain, the nodes, the two wallets and the checks."""

    lead_seconds = 10

    def __init__(self, run, stock, marrow, node, link_port, vector, mode):
        rules, self.local_version = RELEASES[node]
        manifest = json.loads(reference.MANIFEST.read_bytes())
        release = next(r for r in manifest["releases"] if r["node"] == rules)
        super().__init__(argparse.Namespace(marrow=marrow, magic=MAGIC, producers=genesis11.POOLS,
                                            conway_epoch=0, k=None, epoch=None, mode=mode),
                         run, stock, release, None)
        self.rules, self.link_port, self.link, self.vector = rules, link_port, None, vector
        self.checks, self.stock_checks = {}, set()
        self.observed, self.differences = {}, {}
        self.routes, self.unsupported = ROUTES, {}  # compared; refused by the stock pair
        self.repeated = Counter()  # requests to each wallet after its HTTP 500

    def wallet_lags(self):
        """Per wallet: requests repeated after HTTP 500, and how often its log tells of a time
        past the forecast horizon and of its stake pool monitor's exit."""
        found = {}
        for node in NODES:
            log_file = self.run / f"wallet-{node}/node.log"
            if log_file.is_file():
                text = log_file.read_text(errors="replace")
                found[node] = {"repeated after HTTP 500": self.repeated[node],
                               "past the horizon": text.count("queried past the horizon"),
                               "stake pool monitor exits": text.count("Stake pool monitor exit")}
        return found

    def check(self, name, ok, stock=False):
        """Record a check; `stock` marks one that the stock pair must pass to say anything."""
        self.checks[name] = bool(ok)
        if stock:
            self.stock_checks.add(name)
        log(f"{'pass' if ok else 'FAIL'}: {name}")
        return ok

    def manifest(self):
        document = cluster.Cluster.manifest(self)
        document["profiles"][0]["reference"]["node"] = self.rules
        return document

    def generate(self, *args):
        """The launch files of genesis11; with `vector`, Vector's protocol parameters, Alonzo
        and Conway genesis in place of the CLI's."""
        super().generate(*args)
        if not self.vector:
            return
        pinned = cluster.pinned_inputs()[2]
        shelley = json.loads((self.config / "shelley-genesis.json").read_bytes())
        params = json.loads(pinned["shelley"].read_bytes())["protocolParams"]
        shelley["protocolParams"] = {**params, "protocolVersion": {"major": 10, "minor": 0}}
        for era, content in (("shelley", json.dumps(shelley).encode()),
                             ("alonzo", pinned["alonzo"].read_bytes()),
                             ("conway", pinned["conway"].read_bytes())):
            path = self.config / f"{era}-genesis.json"
            path.write_bytes(content)
            self.genesis[era] = path, self.cli("hash", "genesis-file", "--genesis", path).strip()

    def plan(self):
        """The producer, the reference behind the proxy and the target behind the reference."""
        self.link = peers.MessageLink(self.link_port, genesis11.PRODUCER_PORT, 0.01,
                                      gate=lambda _, message: message, from_target=True)
        self.stock_node("producer", genesis11.PRODUCER_PORT, [],
                        ["--bulk-credentials-file", self.bulk])
        self.stock_node("reference", genesis11.REFERENCE_PORT, [self.link_port])
        if self.args.marrow:
            config, topology = self.write_node("relay", [genesis11.REFERENCE_PORT])
            if self.args.mode == "serve":
                argv = [self.marrow_bin, "serve", "--cardano-config", config, "--topology", topology,
                        "--data-dir", self.run / "relay/db", "--socket-path", self.socket("relay"),
                        "--bind-addr", "127.0.0.1", "--port", str(genesis11.TARGET_PORT),
                        "--peer-sharing=false", "--storage-mode", "core"]
            else:
                argv = self.run_argv(self.marrow_bin, "relay", genesis11.TARGET_PORT, config, topology)
            self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv, self.marrow_env)
        else:
            self.stock_node("relay", genesis11.TARGET_PORT, [genesis11.REFERENCE_PORT])

    def plan_wallets(self, wallet):
        for node in NODES:
            folder = self.run / f"wallet-{node}"
            folder.mkdir()
            argv = [wallet, "serve", "--node-socket", self.socket(node),
                    "--testnet", self.config / "byron-genesis.json", "--database", folder / "db",
                    "--listen-address", "127.0.0.1", "--port", str(PORTS[node]),
                    "--log-level", "Info"]
            self.nodes[folder.name] = WalletProcess(folder.name, folder, argv,
                                                    {"PATH": os.defpath, "HOME": str(folder)})

    def halt(self, name):
        process = self.nodes.pop(name)
        process.stop()
        return process

    def resume(self, process):
        process.start()
        self.nodes[process.name] = process

    def get(self, node, route):
        """(HTTP status or None, answer) of the wallet on `node`."""
        url = f"http://127.0.0.1:{PORTS[node]}{route}"
        try:
            with urllib.request.urlopen(url, timeout=60) as reply:
                return reply.status, json.load(reply)
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode(errors="replace")[:600]
        except (OSError, ValueError) as error:
            return None, f"{type(error).__name__}: {error}"[:300]

    def answer(self, node, route):
        """get, repeated for up to 20 s while the wallet answers HTTP 500: a wallet that falls
        behind on reading its node's era history cannot convert the newest slots until it has
        read it again."""
        deadline = time.monotonic() + 20
        status, body = self.get(node, route)
        while status == 500 and time.monotonic() < deadline:
            self.repeated[node] += 1
            time.sleep(0.5)
            status, body = self.get(node, route)
        return status, body

    def wait(self, ready, limit):
        """cluster.Cluster.wait with fewer polls: the wallets share these CPUs."""
        deadline = time.monotonic() + limit
        while True:
            self.check_alive()
            if (result := ready()) or time.monotonic() >= deadline:
                return result
            time.sleep(0.25)

    def era_history(self, node):
        """The node's answer to the query by which the wallet converts slots and times."""
        with n2c.Client(self.socket(node), MAGIC, timeout=10, version=self.local_version) as client:
            return client.query([0, [2, [0]]])

    def following(self, node, slot=0):
        """The wallet on `node` is in step with it, in Conway, at `slot` or later."""
        status, info = self.get(node, INFORMATION)
        return (status == 200 and info["sync_progress"]["status"] == "ready"
                and info["node_era"] == "conway"
                and info["node_tip"]["absolute_slot_number"] >= slot)

    def brief(self, node):
        status, info = self.get(node, INFORMATION)
        if status != 200:
            return {"status": status, "answer": str(info)[:200]}
        return {"sync_progress": info["sync_progress"]["status"],
                "tip_slot": info["node_tip"]["absolute_slot_number"]}

    def tip(self, name):
        """(slot, hash, block number) of the node's tip over node-to-client, or None."""
        try:
            with n2c.Client(self.socket(name), MAGIC, timeout=10,
                            version=self.local_version) as client:
                point, number = n2c.decode(client.query([3])), n2c.decode(client.query([2]))
        except (OSError, n2c.Bad):
            return None
        return (point[0], point[1].hex(), number[1]) if point and len(number) > 1 else None

    def chain(self):
        """The reference's chain, followed over node-to-node from origin."""
        return self.observers["chain"].snapshot()

    def accepted_versions(self, name):
        """The node-to-client versions from 16 to 23 that the node on `name` accepts."""
        accepted = []
        for version in range(16, 24):
            try:
                with n2c.Client(self.socket(name), MAGIC, timeout=10, version=version):
                    accepted.append(version)
            except (OSError, n2c.Bad):
                pass
        return accepted

    def start_wallets(self, wallet):
        """Both wallets, until each follows its node or gives up; True: both follow."""
        self.plan_wallets(wallet)
        for node in NODES:
            self.nodes[f"wallet-{node}"].start()
        followed, deadline = {}, time.monotonic() + 90
        while len(followed) < len(NODES) and time.monotonic() < deadline:
            for node in NODES:
                process = self.nodes[f"wallet-{node}"].process
                if node not in followed and process.poll() is not None:
                    followed[node] = False
                elif node not in followed and self.following(node):
                    followed[node] = True
            time.sleep(0.2)
        for node in NODES:
            if not self.check(f"the {node} wallet follows its node", followed.get(node),
                              stock=node == "reference"):
                self.differences[f"{node} wallet"] = failures(
                    self.nodes[f"wallet-{node}"].session())
        return all(followed.get(node) for node in NODES)

    def register(self):
        """One transaction: the genesis pools again, a fourth pool, the retirement of the third
        one and two vote delegations. Returns (expected pools, DRep key hashes, epoch)."""
        out, testnet = self.run / "setup", self.run / "testnet"
        out.mkdir()
        net = ("--testnet-magic", MAGIC)
        query = (*net, "--socket-path", self.socket("producer"))
        params = json.loads(self.cli("conway", "query", "protocol-parameters", *query))
        submitted = json.loads(self.cli("conway", "query", "tip", *query))["epoch"]
        fourth = out / "pool4"
        fourth.mkdir()
        self.cli("conway", "node", "key-gen", "--cold-verification-key-file", fourth / "cold.vkey",
                 "--cold-signing-key-file", fourth / "cold.skey",
                 "--operational-certificate-issue-counter-file", fourth / "counter")
        self.cli("conway", "node", "key-gen-VRF", "--verification-key-file", fourth / "vrf.vkey",
                 "--signing-key-file", fourth / "vrf.skey")
        self.cli("conway", "stake-address", "key-gen", "--verification-key-file",
                 fourth / "staking-reward.vkey", "--signing-key-file",
                 fourth / "staking-reward.skey")
        pools, certificates, signers = {}, [], []
        retirement = submitted + params["poolRetireMaxEpoch"]
        folders = [testnet / f"pools-keys/pool{i}" for i in range(1, genesis11.POOLS + 1)]
        for number, keys in enumerate([*folders, fourth], 1):
            cold = bytes.fromhex(json.loads((keys / "cold.vkey").read_bytes())["cborHex"])[2:]
            pool = epoch.bech32_encode("pool", blake2b(cold, digest_size=28).digest())
            pools[pool] = {"margin": number, "cost": params["minPoolCost"] + number * ADA,
                           "pledge": 0, "retirement": retirement if number == 3 else None}
            certificate = out / f"pool{number}.cert"
            self.cli("conway", "stake-pool", "registration-certificate",
                     "--cold-verification-key-file", keys / "cold.vkey",
                     "--vrf-verification-key-file", keys / "vrf.vkey", "--pool-pledge", 0,
                     "--pool-cost", pools[pool]["cost"], "--pool-margin", f"0.0{number}",
                     "--pool-reward-account-verification-key-file", keys / "staking-reward.vkey",
                     "--pool-owner-stake-verification-key-file", keys / "staking-reward.vkey",
                     *net, "--out-file", certificate)
            certificates.append(certificate)
            signers += [keys / "cold.skey", keys / "staking-reward.skey"]
        certificate = out / "retire.cert"  # after pool3's registration, which would cancel it
        self.cli("conway", "stake-pool", "deregistration-certificate",
                 "--cold-verification-key-file", folders[2] / "cold.vkey", "--epoch", retirement,
                 "--out-file", certificate)
        certificates.append(certificate)
        registered = json.loads(self.cli("conway", "query", "drep-state", "--all-dreps", *query))
        dreps = set()
        for number in (1, 2):
            drep = testnet / f"drep-keys/drep{number}/drep.vkey"
            delegator = testnet / f"stake-delegators/delegator{number}"
            key = bytes.fromhex(json.loads(drep.read_bytes())["cborHex"])[2:]
            dreps.add(blake2b(key, digest_size=28).hexdigest())
            if not registered:  # not from the genesis
                certificate = out / f"drep{number}.cert"
                self.cli("conway", "governance", "drep", "registration-certificate",
                         "--drep-verification-key-file", drep,
                         "--key-reg-deposit-amt", params["dRepDeposit"], "--out-file", certificate)
                certificates.append(certificate)
                signers.append(drep.with_suffix(".skey"))
            certificate = out / f"vote{number}.cert"
            self.cli("conway", "stake-address", "vote-delegation-certificate",
                     "--stake-verification-key-file", delegator / "staking.vkey",
                     "--drep-verification-key-file", drep, "--out-file", certificate)
            certificates.append(certificate)
            signers.append(delegator / "staking.skey")
        utxo = testnet / "utxo-keys/utxo1"
        funder = self.cli("conway", "address", "build", "--payment-verification-key-file",
                          utxo / "utxo.vkey", *net).strip()
        funds = json.loads(self.cli("conway", "query", "utxo", "--address", funder,
                                    "--output-json", *query))
        source = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        body, signed = out / "tx.body", out / "tx.signed"
        self.cli("conway", "transaction", "build", *query, "--tx-in", source,
                 "--change-address", funder, "--witness-override", len(signers) + 1,
                 *(arg for path in certificates for arg in ("--certificate-file", path)),
                 "--out-file", body)
        self.cli("conway", "transaction", "sign", "--tx-body-file", body,
                 *(arg for path in (utxo / "utxo.skey", *signers)
                   for arg in ("--signing-key-file", path)), *net, "--out-file", signed)
        txid = self.cli("conway", "transaction", "txid", "--tx-file", signed).strip()
        txid = json.loads(txid)["txhash"] if txid.startswith("{") else txid
        self.cli("conway", "transaction", "submit", "--tx-file", signed, *query)

        def held(node):
            try:
                return json.loads(self.cli("conway", "query", "utxo", "--tx-in", f"{txid}#0",
                                           "--output-json", *net, "--socket-path",
                                           self.socket(node)))
            except cluster.Failure:
                return None

        for node in NODES:
            self.check(f"the {node} node has the certificates",
                       self.wait(lambda: held(node), 60), stock=node == "reference")
        return pools, dreps, submitted

    def moving(self, label):
        """Both wallets while the chain grows."""
        rounds, end = [], time.monotonic() + MOVING
        while time.monotonic() < end:
            self.check_alive()
            rounds.append({node: (self.get(node, INFORMATION), self.get(node, HEADER))
                           for node in NODES})
            time.sleep(0.5)
        heavy = {node: {route: self.answer(node, route) for route in (POOLS[-1], DREPS)
                        if route in self.routes} for node in NODES}
        newest = max((header["slot_no"]["quantity"] for sample in rounds
                      for _, (status, header) in sample.values() if status == 200), default=0)
        self.wait(lambda: any(block["slot"] >= newest for block in self.chain()[-1:]), 30)
        with self.observers["chain"].lock:
            blocks = dict(self.observers["chain"].blocks)
        heights = {block["slot"]: block["block"] for block in blocks.values()}
        slots, wrong = {node: [] for node in NODES}, {node: [] for node in NODES}
        behind = Counter()  # network informations that failed with HTTP 500
        for sample in rounds:
            for node, ((info_status, info), (status, header)) in sample.items():
                if info_status == 500 and status == 200:
                    behind[node] += 1
                    continue
                if info_status != 200 or status != 200:
                    wrong[node].append(f"HTTP {info_status} and {status}: "
                                       f"{str(info if info_status != 200 else header)[:300]}")
                    continue
                tip = info["node_tip"]
                slots[node].append(tip["absolute_slot_number"])
                block = blocks.get(header["header_hash"], {})
                if info["sync_progress"]["status"] != "ready":
                    wrong[node].append(f"sync {info['sync_progress']}")
                if heights.get(tip["absolute_slot_number"]) != tip["height"]["quantity"]:
                    wrong[node].append(f"tip {tip} is not on the reference chain")
                if (block.get("slot"), block.get("block")) != (header["slot_no"]["quantity"],
                                                               header["block_height"]["quantity"]):
                    wrong[node].append(f"header {header} is not on the reference chain")
        lags = [abs(sample["relay"][0][1]["node_tip"]["absolute_slot_number"]
                    - sample["reference"][0][1]["node_tip"]["absolute_slot_number"])
                for sample in rounds if all(sample[node][0][0] == 200 for node in NODES)]
        for node in NODES:
            seen = slots[node]
            if not (seen and seen == sorted(seen) and seen[-1] - seen[0] >= 25):
                wrong[node].append(f"the tip did not advance in order: {seen[:3]}..{seen[-3:]}")
            if behind[node] > len(rounds) // 2:
                wrong[node].append(f"{behind[node]} of {len(rounds)} network informations failed")
            self.check(f"{label}: the {node} wallet follows the growing chain", not wrong[node],
                       stock=node == "reference")
            refused = [f"{route}: HTTP {status}: {str(body)[:300]}"
                       for route, (status, body) in heavy[node].items() if status != 200]
            self.check(f"{label}: the {node} wallet answers {', '.join(heavy[node])} while the "
                       "chain grows", not refused, stock=node == "reference")
            if wrong[node] or refused:
                self.differences[f"{label}: {node} wallet, moving"] = wrong[node][:5] + refused
        self.check(f"{label}: the wallets' tips stay within {LAG} slots",
                   lags and max(lags) <= LAG)
        self.observed[f"{label}: moving"] = {
            "samples": len(rounds), "max_lag_slots": max(lags, default=None),
            "slots": {node: [min(seen), max(seen)] for node, seen in slots.items() if seen},
            "network informations that failed with HTTP 500": dict(behind)}

    def freeze(self):
        """Hold the announcements of new blocks early in an epoch: the forecast from that tip
        reaches the epoch's end, so the wallets convert times for about 35 s more. Both nodes and
        wallets then hold one tip, with the blocks of the whole chain counted. The producer
        forges on. Returns (tip or None, what did not settle)."""
        epoch_slots = self.args.epoch
        if not self.wait(lambda: (tip := self.tip("producer"))
                         and tip[0] % epoch_slots < epoch_slots // 8,
                         2 * epoch_slots * SCALE["slotLength"]):
            return None, "no producer tip early in an epoch"
        # Let one more roll forward through and wait for that exact block. Earlier
        # announcements can still be in flight, or belong to a discarded branch.
        final = []

        def through_one(protocol, message):
            if protocol == peers.REMOTE_CHAIN_SYNC and message[:2] in peers.ANNOUNCEMENTS:
                if final:
                    return peers.HOLD
                kind, content, _ = peers.decode(message)[0]
                if kind == 2:
                    final.append(peers.header_info(content[1][2])["hash"])
            return message

        self.link.gate = through_one
        last = [None]

        def settled():
            tips = [self.tip(node) for node in NODES]
            if None in tips or tips[0] != tips[1]:
                last[0] = f"node tips {tips}"
                return None
            _, block_hash, number = tips[0]
            chain = self.chain()
            if len(chain) != number + 1 or chain[-1]["hash"] != block_hash:
                last[0] = f"followed {len(chain)} blocks, node tips {tips[0]}"
                return None
            if not final or final[0] != block_hash:
                last[0] = f"followed {block_hash}, waiting for final announcement {final}"
                return None
            for node in NODES:
                status, header = self.get(node, HEADER)
                if status != 200 or header["header_hash"] != block_hash:
                    last[0] = f"{node} header {status} {header}"
                    return None
                if POOLS[0] not in self.routes:
                    continue
                status, listed = self.get(node, POOLS[0])
                counted = status == 200 and sum(pool["metrics"]["produced_blocks"]["quantity"]
                                                for pool in listed)
                if counted != number + 1:
                    last[0] = f"{node} pools {status}, {counted} of {number + 1} blocks: {listed}"
                    wallet = self.nodes[f"wallet-{node}"]
                    if "Stake pool monitor exit" in wallet.session():  # it counts no more
                        self.resume(self.halt(wallet.name))
                        self.observed.setdefault("wallets restarted after their stake pool "
                                                 "monitor exited", []).append(node)
                    return None
            return tips[0]

        tip = self.wait(settled, 30)
        return tip, None if tip else str(last[0])[:600]

    def unfreeze(self):
        self.link.gate = lambda _, message: message
        self.link.release()

    def steady(self, label, pools, dreps, restarted=False):
        """Compare the wallets at one held tip and with the chain; returns the tip or None. The
        announcements stay held until the caller delivers them. `restarted`: the wallets read
        their DRep lists after the vote delegations."""
        tip, unsettled = self.freeze()
        if not self.check(f"{label}: both nodes and wallets settle on one tip", tip):
            self.differences[f"{label}: settle"] = unsettled
        if tip:
            histories = [self.era_history(node) for node in NODES]
            self.check(f"{label}: both nodes give one era history, beyond the tip",
                       histories[0] == histories[1]
                       and n2c.decode(histories[0])[-1][1][1] > tip[0])
        for _ in range(5):  # both network informations from one wall-clock epoch
            answers = {node: {INFORMATION: self.answer(node, INFORMATION)} for node in NODES}
            if len({body.get("network_tip", {}).get("epoch_number") for status, body in
                    (answers[node][INFORMATION] for node in NODES) if status == 200}) <= 1:
                break
            time.sleep(1)
        for node in NODES:
            answers[node] |= {route: self.answer(node, route) for route in self.routes[1:]}
        if tip:
            self.check(f"{label}: both nodes stayed at the held tip",
                       all(self.tip(node) == tip for node in NODES))
        for route in self.routes:
            (stock_status, stock), (status, target) = (answers[node][route] for node in NODES)
            if stock_status != 200 or status != 200:
                found = "HTTP", [stock_status, stock], [status, target]
            else:
                found = genesis11.difference(normalized(route, stock), normalized(route, target))
            self.check(f"{label}: {route} agrees", not found)
            if found:
                self.differences[f"{label}: {route}"] = [genesis11.short(part) for part in found]
        for node in NODES:
            wrong = (self.truth(answers[node], tip, pools, dreps, restarted) if tip
                     else ["no common tip"])
            self.check(f"{label}: the {node} wallet matches the chain and the certificates",
                       not wrong, stock=node == "reference")
            if wrong:
                self.differences[f"{label}: {node} wallet"] = wrong[:8]
        listed = answers["relay"].get(POOLS[-1], (None, []))
        voting = answers["relay"][DREPS]
        if tip and listed[0] in (200, None) and voting[0] == 200:
            self.observed[f"{label}: steady"] = {
                "tip": {"slot": tip[0], "hash": tip[1], "block": tip[2]},
                "pools": [{"id": p["id"], "blocks": p["metrics"]["produced_blocks"]["quantity"],
                           "rewards": p["metrics"]["non_myopic_member_rewards"]["quantity"],
                           "saturation": p["metrics"]["saturation"],
                           "retirement": (p.get("retirement") or {}).get("epoch_number")}
                          for p in listed[1]],
                "drep_voting_power": [int(d["voting_power"]["quantity"]) for d in voting[1]]}
        if restarted:  # from their stored checkpoints, a few blocks; from origin, the chain
            self.observed[f"{label}: blocks the restarted wallets applied"] = {
                node: sum(map(int, re.findall(r"Applied (\d+) blocks",
                                              self.nodes[f"wallet-{node}"].session())))
                for node in NODES}
        return tip

    def truth(self, answers, tip, pools, dreps, restarted):
        """What one wallet's steady answers get wrong about the chain and the certificates."""
        if wrong := [f"{route}: HTTP {status}" for route, (status, _) in answers.items()
                     if status != 200]:
            return wrong
        slot, block_hash, number = tip
        info, params, header = (answers[r][1] for r in (INFORMATION, PARAMETERS, HEADER))
        node_tip = info["node_tip"]
        if (node_tip["absolute_slot_number"], node_tip["height"]["quantity"],
                node_tip["epoch_number"], node_tip["slot_number"]) != (
                    slot, number, slot // self.args.epoch, slot % self.args.epoch):
            wrong.append(f"node tip {node_tip}")
        if (header["header_hash"], header["slot_no"]["quantity"],
                header["block_height"]["quantity"]) != (block_hash, slot, number):
            wrong.append(f"latest header {header}")
        if (params["epoch_length"]["quantity"], params["slot_length"]["quantity"],
                params["security_parameter"]["quantity"]) != (
                    self.args.epoch, SCALE["slotLength"], self.args.k):
            wrong.append(f"epoch, slot length or security parameter: {params}")
        made = Counter(epoch.bech32_encode("pool", bytes.fromhex(block["issuer"]))
                       for block in self.chain())
        for route in (route for route in POOLS if route in self.routes):
            listed = {pool["id"]: pool for pool in answers[route][1]}
            if listed.keys() != pools.keys():
                wrong.append(f"{route}: pools {sorted(listed)}")
                continue
            for pool, want in pools.items():
                entry = listed[pool]
                got = (entry["margin"]["quantity"], entry["cost"]["quantity"],
                       entry["pledge"]["quantity"],
                       (entry.get("retirement") or {}).get("epoch_number"),
                       entry["metrics"]["produced_blocks"]["quantity"])
                if got != (*want.values(), made[pool]):
                    wrong.append(f"{route}: {pool} has {got}, not {(*want.values(), made[pool])}")
        if POOLS[-1] in self.routes and not any(
                pool["metrics"]["non_myopic_member_rewards"]["quantity"] > 0
                for pool in answers[POOLS[-1]][1]):
            wrong.append("no pool has a non-myopic reward")
        power = {drep["credential"]["hash"]: int(drep["voting_power"]["quantity"])
                 for drep in answers[DREPS][1] if "credential" in drep}
        # A wallet keeps the DRep list that it read at its start.
        if (power.keys() != dreps or not all(power.values())) if restarted \
                else not power.keys() <= dreps:
            wrong.append(f"DReps {power}")
        return wrong

    def beyond(self, tip):
        """Past the forecast from the held tip, the end of the epoch that its safe zone of
        3k/f slots reaches, neither wallet converts the wall clock: both must answer alike."""
        safe = round(3 * self.args.k / SCALE["activeSlotsCoeff"])
        end = ((tip[0] + safe) // self.args.epoch + 1) * self.args.epoch
        self.pause(max(0, self.start + (end + 10) * SCALE["slotLength"] - time.time()))
        second = POOLS[0] if POOLS[0] in self.routes else DREPS
        answers = {node: {route: self.answer(node, route) for route in (INFORMATION, second)}
                   for node in NODES}
        status, info = answers["reference"][INFORMATION]
        self.check("past the forecast horizon: the stock wallet has no network tip",
                   status == 200 and "network_tip" not in info
                   and (second != POOLS[0] or answers["reference"][second][0] != 200), stock=True)
        stock, target = ({route: [status, normalized(route, body) if status == 200
                                  else error_code(body)]
                          for route, (status, body) in answers[node].items()} for node in NODES)
        found = genesis11.difference(stock, target)
        self.check("past the forecast horizon: both wallets answer alike", not found)
        if found:
            self.differences["past the forecast horizon"] = [genesis11.short(p) for p in found]
        self.observed["past the forecast horizon"] = stock

    def probe_pools(self):
        """Ask each wallet once for the stake pools. Where the query does not exist at the
        negotiated version, cardano-wallet ends: then the pool routes are not compared, and the
        wallet starts again on its database."""
        outcomes = {}
        for node in NODES:
            status, body = self.get(node, POOLS[0])
            if status == 200:
                outcomes[node] = "listed"
                continue
            wallet = self.nodes[f"wallet-{node}"]
            try:
                wallet.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                outcomes[node] = f"HTTP {status}: {body}"[:300]
                continue
            errors = [line for line in failures(wallet.session())
                      if line.startswith("ExceptionInLinkedThread")]
            outcomes[node] = re.sub(r"ThreadId \d+", "ThreadId", errors[0]) if errors else "ended"
            self.resume(self.halt(wallet.name))
        stock, target = outcomes["reference"], outcomes["relay"]
        if not self.check("the target wallet lists stake pools as the stock one does",
                          stock == target):
            self.differences["stake pool support"] = [stock, target]
        if stock != "listed":
            self.unsupported["/v2/stake-pools"] = stock
        if (stock, target) != ("listed", "listed"):
            self.routes = tuple(route for route in self.routes if route not in POOLS)
            for node in NODES:
                self.check(f"the {node} wallet follows its node again after the pool probe",
                           self.wait(lambda: self.following(node), 90), stock=node == "reference")

    def exercise(self, wallet):
        for name in ("producer", "reference", "relay"):
            self.nodes[name].start()
        for name in ("producer", "reference", "relay"):
            argv = self.nodes[name].argv
            self.listening(name, int(argv[argv.index("--port") + 1]))
        self.observed["node-to-client versions accepted"] = {
            name: self.accepted_versions(name) for name in NODES}
        self.observers["chain"] = peers.Observer("chain", ("127.0.0.1", genesis11.REFERENCE_PORT),
                                                 MAGIC)
        self.observers["chain"].start()
        if not self.start_wallets(wallet):
            return
        self.probe_pools()
        pools, dreps, submitted = self.register()
        # The re-registrations take effect, the vote delegations get voting power and the
        # reward pot fills only after two epoch boundaries.
        self.check("the chain passes three more epochs", self.wait(
            lambda: (tip := self.tip("reference")) and tip[0] >= (submitted + 3) * self.args.epoch,
            5 * self.args.epoch * SCALE["slotLength"]), stock=True)
        self.moving("start")
        self.steady("start", pools, dreps)
        self.unfreeze()

        stopped = [self.halt(node) for node in NODES]
        self.pause(3)  # the producer forges on without them
        self.observed["answers while the nodes are down"] = {n: self.brief(n) for n in NODES}
        for process in stopped:
            self.resume(process)
        for node in NODES:
            self.check(f"after node restart: the {node} wallet catches up with the producer",
                       self.wait(lambda: self.following(node, self.tip("producer")[0] - LAG // 2),
                                 120), stock=node == "reference")
        self.moving("after node restart")
        self.steady("after node restart", pools, dreps)
        self.unfreeze()

        stopped = [self.halt(f"wallet-{node}") for node in NODES]
        epoch_slots, before = self.args.epoch, self.tip("producer")[0] + 30
        # Early in an epoch: both wallets then read their DRep lists in the same epoch.
        self.check("the chain grows while the wallets are down", self.wait(
            lambda: (tip := self.tip("reference")) and tip[0] >= before
            and tip[0] % epoch_slots < epoch_slots // 4,
            2 * epoch_slots * SCALE["slotLength"]), stock=True)
        for process in stopped:
            self.resume(process)
        for node in NODES:
            self.check(f"after wallet restart: the {node} wallet resumes",
                       self.wait(lambda: self.following(node, before), 120),
                       stock=node == "reference")
        if tip := self.steady("after wallet restart", pools, dreps, restarted=True):
            self.beyond(tip)


def run_release(args, run, node):
    wallet = wallet_binary(args.binary, node)
    stock = stock_folder(node, wallet)
    vector = node == "10.5.3" and not args.cli_genesis
    lab = Lab(run, stock, args.marrow, node, LINK_PORT + args.node.index(node), vector, args.mode)
    lab.run.mkdir()
    receipt = {"node": version_of(stock / "cardano-node"), "cli": version_of(stock / "cardano-cli"),
               "target": f"marrow {args.mode} with its {lab.rules} rules" if args.marrow else
               "stock (control)", "genesis": "cardano-cli, with Vector's pinned protocol "
               "parameters, Alonzo and Conway" if vector else "cardano-cli",
               "local_version_of_tip_queries": lab.local_version}
    status = 125
    try:
        lab.generate("cli", SCALE, None)
        if args.marrow:
            lab.prepare_marrow()
        lab.plan()
        if args.marrow:
            lab.write_manifest()
            checked = lab.check_config()
            lab.check("marrow check-config accepts the launch files", checked["pass"])
            if "error" in checked:
                receipt["check-config"] = checked["error"].split("\n", 1)[0]
        lab.exercise(wallet)
        if not all(lab.checks[name] for name in lab.stock_checks):
            status = 125
        elif not all(lab.checks.values()):
            status = 1
        else:
            status = 125 if lab.unsupported else 0
    except cluster.NodeExit as error:
        receipt["error"] = str(error)
        stopped = lab.nodes[error.name]
        receipt["error_log"] = failures(stopped.session() if isinstance(stopped, WalletProcess)
                                        else stopped.log.read_text(errors="replace"))
        status = 1 if args.marrow and error.name in ("relay", "wallet-relay") else 125
        lab.log_tails()
    except (cluster.Failure, n2c.Bad, OSError, subprocess.SubprocessError, ValueError, KeyError,
            TypeError, IndexError) as error:
        receipt["error"] = f"{type(error).__name__}: {error}"
        lab.log_tails()
    finally:
        lab.close()
        receipt.update(checks=lab.checks, unsupported_by_stock=lab.unsupported,
                       differences=lab.differences, observed=lab.observed,
                       wallet_lags=lab.wallet_lags(), status=status)
        if args.keep:
            lab.keep(args.keep.resolve() / node, receipt)
    if error := receipt.get("error"):
        log(f"{node}: {error}")
    return receipt


def inside(args, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=4g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # no ambient capabilities for the nodes, the CLI and the wallets
    os.umask(0o077)  # the node refuses keys that others can read
    wallet = wallet_binary(args.binary, "11.2.4")
    report = {"wallet": version_of(wallet), "wallet_sha256": reference.sha256(wallet)}
    if args.marrow:
        binary = args.marrow / "bin/marrow" if args.marrow.is_dir() else args.marrow
        report["marrow_sha256"] = reference.sha256(binary)
    report["releases"] = {}
    for node in args.node:
        log(f"node {node}")
        report["releases"][node] = run_release(args, run / node, node)
    statuses = [receipt["status"] for receipt in report["releases"].values()]
    status = 1 if 1 in statuses else max(statuses)  # a mismatch outranks a refusal
    report["pass"] = status == 0
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, help="the target: a marrow binary or release "
                        "prefix (default: a second stock node, the control)")
    parser.add_argument("--mode", choices=("run", "serve"), default="run",
                        help="Marrow entrypoint (default run)")
    parser.add_argument("--node", action="append", choices=RELEASES,
                        help="stock release, repeatable (default 11.1.3)")
    parser.add_argument("--binary", type=Path, help="pinned cardano-wallet executable: "
                        "v2026-10-07 or v2026-12-29 (the latter needs --node 11.2.4)")
    parser.add_argument("--cli-genesis", action="store_true", help="10.5.3: keep the CLI's "
                        "protocol parameters, Alonzo and Conway genesis")
    parser.add_argument("--keep", type=Path, help="copy configurations, genesis, manifest, logs "
                        "and report of each release to DIR (never keys)")
    args = parser.parse_args(argv)
    args.node = list(dict.fromkeys(args.node or ["11.1.3"]))
    if args.mode != "run" and not args.marrow:
        parser.error("--mode serve needs --marrow")
    if args.marrow:
        args.marrow = args.marrow.resolve()
    return args


def main(argv):
    args = parse_args(argv)
    if MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(MOUNT_MARK)))
    for node in args.node:  # fetch every input once, while there is still a network
        stock_folder(node, wallet_binary(args.binary, node))
        if node == "10.5.3" and not args.cli_genesis:
            cluster.pinned_inputs()
    mount = tempfile.mkdtemp(prefix="marrow-wallet.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
    except (cluster.Failure, reference.Failure, OSError) as error:
        log(f"failed: {error}")
        sys.exit(125)
