#!/usr/bin/env python3
"""Unmodified cardano-cli 11.2.4 genesis files on the stock node 11.2.4 and on Marrow.

    genesis11.py [--marrow PATH] [--case NAME]... [--blocks N] [--operator] [--keep DIR]

Each case runs `cardano-cli conway genesis create-testnet-data` with --committee-keys and
--drep-keys inside private user, network, mount and pid namespaces (loopback only) on a
tmpfs: every key is new, disposable and gone with the run. The launch files are the bytes that
the CLI wrote. Nothing reaches a public network.

A stock producer with all pool keys forges, a stock reference node follows it, and the target
follows the reference only: Marrow (--marrow, a binary or a release prefix) or a second stock
node, the control. Phase "chain": the producer forges at least --blocks blocks, in the epoch
cases until the chain is in epoch 2 (after the first reward update), then stops, and both nodes
hold its tip. Phase "origin": new databases, no producer. In each phase both nodes get the same
cardano-cli queries (balances, protocol parameters, deposits and stake, governance, epoch), the
whole ledger state is read as raw bytes, and tools/clients/matrix.py asks every era query.
All answers must be equal. At origin the reference's answers are also checked against the
genesis files.

--operator adds, at the end of the chain phase of each epoch case, the two client queries that
need a pool's private files: `query kes-period-info` with each pool's operational certificate
and `query leadership-schedule --current` with its VRF key. Both are new and disposable, on the
tmpfs. Both nodes must give the same answers, and the reference's must fit the certificates,
the genesis and its chain: each block of the current epoch at an eligible slot of its pool. The
receipt has counts, never a slot of a schedule. A schedule costs a VRF proof per slot of the
epoch, so the cases with the default 432000-slot epoch leave the mode out.

Cases (default: cli and cli-epoch):
  cli           the CLI's files (default specs)
  cli-epoch     the CLI's files from a Shelley spec that changes only the time scale
  pinned        the CLI's Byron and Shelley; Alonzo and Conway from the pinned cardano-preprod
                profile (node 11.2.4), for a target that does not read the CLI's Alonzo and
                Conway extraConfig yet
  pinned-epoch  the same with the time-scale spec

stdout: one JSON receipt. Exit status: 0 all checks pass, 1 a check fails, 125 the lab fails.
"""
import argparse
import ctypes
import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from decimal import Decimal
from hashlib import blake2b, sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / part) for part in ("cluster", "reference", "state", "clients")]
import cluster  # noqa: E402  nodes, configurations and manifests of a private network
import matrix  # noqa: E402  all era queries, compared byte for byte
import n2c  # noqa: E402  tools/state/n2c.py
import peers  # noqa: E402  chain followers
import reference  # noqa: E402  the pinned stock releases

NODE_RELEASE = "11.2.4"
MOUNT_MARK = "MARROW_GENESIS11_RUN"  # inside the namespaces: the folder for the run's tmpfs
MAGIC = 42
TARGET_PORT, REFERENCE_PORT, PRODUCER_PORT = cluster.RELAY_PORT, cluster.REFERENCE_PORT, 3001
POOLS = 3
CREATE = ("--pools", POOLS, "--stake-delegators", 3, "--utxo-keys", 2, "--committee-keys", 3,
          "--drep-keys", 2, "--total-supply", 30_000_000_000_000,
          "--delegated-supply", 20_000_000_000_000)
# The only fields of the CLI's default Shelley genesis that the epoch cases change. Epochs of
# 20 s: k = 5, f = 0.5, 10 k / f slots per epoch.
SCALE = {"epochLength": 100, "securityParam": 5, "activeSlotsCoeff": 0.5, "slotLength": 0.2}
CASES = {"cli": ("cli", None), "cli-epoch": ("cli", SCALE),
         "pinned": ("pinned", None), "pinned-epoch": ("pinned", SCALE)}
# Allow time for the CLI, public genesis hashes and process startup on shared hosts.
# On short slots a producer that starts six seconds after slot 0 can miss the chain.
LEAD = 30
EPOCH = 2  # an epoch case stops in this epoch

# (category, name, cardano-cli conway query arguments)
QUERIES = (
    ("balances", "utxo", ("utxo", "--whole-utxo", "--output-json")),
    ("balances", "treasury", ("treasury",)),
    ("parameters", "protocol-parameters", ("protocol-parameters", "--output-json")),
    ("parameters", "future-pparams", ("future-pparams", "--output-json")),
    ("stake", "stake-pools", ("stake-pools", "--output-json")),
    ("stake", "pool-state", ("pool-state", "--all-stake-pools", "--output-json")),
    ("stake", "stake-snapshot", ("stake-snapshot", "--all-stake-pools", "--output-json")),
    ("stake", "stake-distribution", ("stake-distribution", "--output-json")),
    ("stake", "spo-stake-distribution", ("spo-stake-distribution", "--all-spos", "--output-json")),
    ("governance", "gov-state", ("gov-state", "--output-json")),
    ("governance", "drep-state", ("drep-state", "--all-dreps", "--include-stake",
                                  "--output-json")),
    ("governance", "drep-stake-distribution", ("drep-stake-distribution", "--all-dreps",
                                               "--output-json")),
    ("governance", "committee-state", ("committee-state", "--output-json")),
    ("governance", "constitution", ("constitution", "--output-json")),
    ("governance", "ratify-state", ("ratify-state", "--output-json")),
    ("governance", "proposals", ("proposals", "--all-proposals", "--output-json")),
    ("epoch", "tip", ("tip", "--output-json")),
    ("epoch", "era-history", ("era-history",)),
    ("epoch", "protocol-state", ("protocol-state", "--output-json")),
)
# (category, name, Conway era query): the state itself, compared as bytes.
STATE = (("balances", "account-state", [29]),  # [treasury, reserves]
         ("epoch", "new-epoch-state", [12]),  # DebugNewEpochState
         ("epoch", "chain-dep-state", [13]))  # DebugChainDepState


def log(message):
    print(f"genesis11: {message}", file=sys.stderr, flush=True)


def base58(text):
    number = 0
    for char in text:
        number = number * 58 + \
            "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".index(char)
    return b"\0" * (len(text) - len(text.lstrip("1"))) + \
        number.to_bytes((number.bit_length() + 7) // 8, "big")


def exact_json(text):
    """JSON with exact numbers: a committee term of 2^64-1 is written with an exponent."""
    return json.loads(text, parse_float=Decimal)


def difference(left, right, path="$"):
    """(path, left, right) of the first place where two JSON values differ, or None."""
    if type(left) is not type(right):
        return path, left, right
    if isinstance(left, dict):
        for key in sorted(set(left) | set(right)):
            if key not in left or key not in right:
                return f"{path}.{key}", left.get(key, "absent"), right.get(key, "absent")
            if found := difference(left[key], right[key], f"{path}.{key}"):
                return found
        return None
    if isinstance(left, list):
        if len(left) != len(right):
            return f"{path} (length)", len(left), len(right)
        for index, (a, b) in enumerate(zip(left, right)):
            if found := difference(a, b, f"{path}[{index}]"):
                return found
        return None
    return None if left == right else (path, left, right)


def short(value):
    text = json.dumps(value, default=str, sort_keys=True)
    return value if len(text) <= 600 else text[:600] + "..."


def compare_answers(reference_answer, target_answer):
    """The receipt of one cardano-cli query: (status, parsed output) of each node."""
    if reference_answer[0] != "ok" or target_answer[0] != "ok":
        return {"match": False, "reference": short(reference_answer),
                "target": short(target_answer)}
    if found := difference(reference_answer[1], target_answer[1]):
        return {"match": False, "differs_at": found[0], "reference": short(found[1]),
                "target": short(found[2])}
    value = reference_answer[1]
    text = json.dumps(value, default=str, sort_keys=True)
    receipt = {"match": True, "sha256": sha256(text.encode()).hexdigest()}
    return {**receipt, "value": value} if len(text) <= 600 else receipt


def compare_schedules(reference_answer, target_answer):
    """The receipt of one leadership-schedule, with counts only: never a slot."""
    answers = {"reference": reference_answer, "target": target_answer}
    if any(status != "ok" for status, _ in answers.values()):
        return {"match": False, **{side: "ok" if status == "ok" else value
                                   for side, (status, value) in answers.items()}}
    mine, theirs = reference_answer[1], target_answer[1]  # {slot: time}
    return {"match": mine == theirs, "eligible_slots": [len(mine), len(theirs)],
            "only_reference": len(mine.keys() - theirs.keys()),
            "only_target": len(theirs.keys() - mine.keys()),
            "other_times": sum(mine[slot] != theirs[slot] for slot in mine.keys() & theirs.keys())}


def compare_bytes(stock, target):
    if isinstance(stock, str) or isinstance(target, str):  # an error
        return {"match": False, "reference": short(stock if isinstance(stock, str) else "ok"),
                "target": short(target if isinstance(target, str) else "ok")}
    if stock == target:
        return {"match": True, "bytes": len(stock), "sha256": sha256(stock).hexdigest()}
    at = next((i for i, pair in enumerate(zip(stock, target)) if pair[0] != pair[1]),
              min(len(stock), len(target)))
    return {"match": False, "bytes": [len(stock), len(target)], "offset": at,
            "path": matrix.locate(stock, at), "reference_at": stock[max(at - 8, 0):at + 24].hex(),
            "target_at": target[max(at - 8, 0):at + 24].hex()}


def pinned_inputs():
    """(folder of the pinned cardano-node and cardano-cli, manifest release entry, the Alonzo
    and Conway genesis of the preprod profile, which node 11.2.4 runs)."""
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    entry = next(r for r in manifest["releases"] if r["node"] == NODE_RELEASE)
    pin = entry["linux_x86_64"]
    (root / "reference").mkdir(parents=True, exist_ok=True)
    with open(root / "reference/lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        folder = reference.unpacked(root, f"cardano-node-{NODE_RELEASE}", pin["url"],
                                    pin["sha256"], ["./bin/cardano-node", "./bin/cardano-cli",
                                                    "./bin/db-analyser"])
        profile = next(p for p in manifest["profiles"] if p["name"] == "cardano-preprod")
        files = dict(reference.profile_files(root, profile))
    return folder, entry, {era: files[profile["genesis"][era]["path"]]
                           for era in ("alonzo", "conway")}


class Lab(cluster.Cluster):
    """One case: its genesis and the nodes of its phases. The target takes the position and
    the name of cluster.py's relay."""

    def manifest(self):
        document = super().manifest()
        document["profiles"][0]["reference"]["node"] = NODE_RELEASE
        return document

    def prepare_marrow(self):
        super().prepare_marrow()
        if (lib := self.run / "marrow/lib").is_dir():
            self.marrow_env["LD_LIBRARY_PATH"] = f"{lib}:{self.marrow_env['LD_LIBRARY_PATH']}"

    def create(self, out, start, *extra):
        self.cli("conway", "genesis", "create-testnet-data", *CREATE, "--testnet-magic", MAGIC,
                 "--start-time", start, "--out-dir", out, *extra)

    def generate(self, scripts, scale, pinned):
        """The CLI's files in testnet/, and the launch files of the case in config/."""
        out, spec = self.run / "testnet", ()
        if scale:
            default = self.run / "default"
            self.create(default, "2026-01-01T00:00:00Z")
            shelley = json.loads((default / "shelley-genesis.json").read_bytes())
            shutil.rmtree(default)
            shelley.pop("extraConfig", None)  # the CLI writes these itself
            shelley.update(scale, genDelegs={}, initialFunds={},
                           staking={"pools": {}, "stake": {}})
            (self.run / "spec-shelley.json").write_text(json.dumps(shelley))
            spec = ("--spec-shelley", self.run / "spec-shelley.json")
        self.start = int(time.time()) + LEAD
        self.create(out, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.start)), *spec)
        self.config.mkdir()
        self.genesis = {}
        for era in ("byron", "shelley", "alonzo", "conway"):
            path = self.config / f"{era}-genesis.json"
            path.write_bytes((pinned[era] if scripts == "pinned" and era in pinned
                              else out / f"{era}-genesis.json").read_bytes())
            digest = (self.cli("byron", "genesis", "print-genesis-hash", "--genesis-json", path)
                      if era == "byron" else
                      self.cli("hash", "genesis-file", "--genesis", path)).strip()
            self.genesis[era] = (path, digest)
        shelley = json.loads(self.genesis["shelley"][0].read_bytes())
        self.args.k, self.args.epoch = shelley["securityParam"], shelley["epochLength"]
        keys = out / "pools-keys"
        self.bulk = out / "bulk.json"  # signing keys: on the tmpfs, outside config/
        self.bulk.write_text(json.dumps(
            [[json.loads((keys / f"pool{i}" / name).read_bytes())
              for name in ("opcert.cert", "vrf.skey", "kes.skey")] for i in range(1, POOLS + 1)]))
        owners = [(p, p.parent.name) for p in sorted(out.glob("stake-delegators/*/staking.vkey"))]
        owners += [(p, f"{p.parent.name}-reward")
                   for p in sorted(keys.glob("pool*/staking-reward.vkey"))]
        self.accounts = {}  # name: (stake address, key hash)
        for path, name in owners:
            address = self.cli("conway", "stake-address", "build",
                               "--stake-verification-key-file", path, "--testnet-magic", MAGIC)
            key = bytes.fromhex(json.loads(path.read_bytes())["cborHex"])[2:]  # after 58 20
            self.accounts[name] = address.strip(), blake2b(key, digest_size=28).hexdigest()

    def queries(self):
        yield from QUERIES
        for name, (address, _) in self.accounts.items():
            yield "stake", f"stake-address-info {name}", ("stake-address-info", "--address",
                                                          address, "--output-json")

    def plan(self, phase):
        """The nodes of one phase, with empty databases."""
        self.nodes = {}
        for node in ("producer", "reference", "relay"):
            if (self.run / node).is_dir():  # keep the earlier phase's log and database
                (self.run / node).rename(self.run / f"chain-{node}")
        if phase == "chain":
            self.stock_node("producer", PRODUCER_PORT, [],
                            ["--bulk-credentials-file", self.bulk])
        self.stock_node("reference", REFERENCE_PORT, [PRODUCER_PORT])
        if self.args.marrow:
            config, topology = self.write_node("relay", [REFERENCE_PORT])
            argv = self.run_argv(self.marrow_bin, "relay", TARGET_PORT, config, topology)
            self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv,
                                               self.marrow_env)
        else:
            self.stock_node("relay", TARGET_PORT, [REFERENCE_PORT])

    def tip(self, name):
        """((slot, hash) or None at origin, blocks on the chain), or None without an answer."""
        try:
            with n2c.Client(self.socket(name), MAGIC, timeout=10) as client:
                point, number = n2c.decode(client.query([3])), n2c.decode(client.query([2]))
        except (OSError, n2c.Bad):
            return None
        return tuple(point) or None, number[1] + 1 if len(number) > 1 else 0  # the first is 0

    def forge(self, scale):
        """Let the producer forge, stop it, and wait until both nodes hold one tip."""
        until = EPOCH * self.args.epoch + 10 if scale else 0

        def forged():
            tip = self.tip("reference")
            return tip and tip[0] and tip[1] >= self.args.blocks and tip[0][0] >= until

        if not self.wait(forged, 300):
            raise cluster.Failure(f"the producer did not forge: tip {self.tip('reference')}")
        self.nodes.pop("producer").stop()
        seen = []

        def settled():
            time.sleep(0.3)
            seen.append((self.tip("reference"), self.tip("relay")))
            return len(seen) >= 3 and seen[-1][0] and seen[-3:] == [(seen[-1][0],) * 2] * 3

        if not self.wait(settled, 90):
            raise cluster.Failure(f"the target did not reach the reference tip: reference and "
                                  f"target at {seen[-1]}")
        return seen[-1][0]

    def ask(self, name):
        """({query name: (status, parsed output)}, {state name: bytes or error})."""
        answers = {}
        for _, label, argv in self.queries():
            try:
                text = self.cli("conway", "query", *argv, "--testnet-magic", MAGIC,
                                "--socket-path", self.socket(name))
            except (cluster.Failure, subprocess.TimeoutExpired) as error:
                answers[label] = "refused", str(error)[-400:]
                continue
            try:
                value = exact_json(text)
            except json.JSONDecodeError:
                value = text.strip()
            if label == "tip" and isinstance(value, dict):
                value.pop("syncProgress", None)  # the wall clock
            answers[label] = "ok", value
        state = {}
        for _, label, query in STATE:
            try:
                with n2c.Client(self.socket(name), MAGIC, timeout=60) as client:
                    state[label] = client.current_cbor("Conway", query)
            except (OSError, n2c.Bad) as error:
                state[label] = f"refused: {error}"[:400]
        return answers, state

    def sweep(self, point):
        """tools/clients/matrix.py on both sockets at `point`: every era query, byte for byte."""
        out = self.run / "matrix.json"
        out.unlink(missing_ok=True)
        where = "origin" if point is None else f"{point[0]}:{point[1].hex()}"
        result = subprocess.run(
            [sys.executable, HERE.parent / "clients/matrix.py",
             "--reference", self.socket("reference"), "--socket", self.socket("relay"),
             "--magic", str(MAGIC), "--release", NODE_RELEASE, "--group", "top,hfc,ledger",
             "--point", where, "--wait", "60", "--timeout", "60", "--json", out],
            capture_output=True, text=True, timeout=600)
        document = json.loads(out.read_bytes()) if out.is_file() else {"results": []}
        found = document["results"]
        differing = [f"{e['version']}/{e['group']}/{e['name']}: {e['verdict']} "
                     f"{e.get('path', '')}".strip() for e in found
                     if e["verdict"] not in matrix.GOOD]
        return {"match": result.returncode == 0, "status": result.returncode,
                "verdicts": Counter(e["verdict"] for e in found), "not_matching": differing[:60],
                **({"error": result.stderr.strip()[-600:]} if result.returncode == 2 else {})}

    def expectations(self, phase, scale, answers, state):
        """The reference's answers against the launch files themselves: at origin the whole
        genesis, after an epoch case's chain that the first reward update happened."""
        value = lambda label: answers[label][1]  # noqa: E731

        def delegators():
            return {key: value(f"stake-address-info {name}")[0]
                    for name, (_, key) in self.accounts.items() if name.startswith("delegator")}

        if phase == "chain":
            return {} if not scale else {
                "epoch: the chain is in epoch 2": lambda: value("tip")["epoch"] == EPOCH,
                "epoch: the first reward update paid the treasury and the delegators": lambda: (
                    n2c.decode(state["account-state"])[0] > 0 and sum(
                        info["rewardAccountBalance"] for info in delegators().values()) > 0),
            }
        byron, shelley, alonzo, conway = (exact_json(self.genesis[era][0].read_bytes())
                                          for era in ("byron", "shelley", "alonzo", "conway"))
        extra, staking = shelley.get("extraConfig") or {}, shelley.get("staking") or {}
        funds = (extra.get("initialFunds") or {}).get("data") or shelley["initialFunds"]
        pools = (extra.get("stakePools") or {}).get("data") or staking.get("pools", {})
        delegated = (extra.get("stakeCredentials") or {}).get("data") or staking.get("stake", {})
        outputs = {blake2b(bytes.fromhex(a), digest_size=32).hexdigest() + "#0": v
                   for a, v in funds.items()}
        outputs |= {blake2b(base58(a), digest_size=32).hexdigest() + "#0": int(v)
                    for a, v in byron["nonAvvmBalances"].items()}
        stake = dict.fromkeys(pools, 0)
        for address, amount in funds.items():
            raw = bytes.fromhex(address)
            if raw[0] >> 4 <= 3 and (pool := delegated.get(raw[29:57].hex())):
                stake[pool] += amount
        params, shelley_params = value("protocol-parameters"), shelley["protocolParams"]
        costs = {**alonzo.get("costModels", {}),
                 **(alonzo.get("extraConfig") or {}).get("costModels", {}),
                 "PlutusV3": conway["plutusV3CostModel"]}
        dreps = (conway.get("extraConfig", {}).get("initialDReps") or {}).get("data", {})
        votes = (conway.get("extraConfig", {}).get("delegs") or {}).get("data", {})
        return {
            "balances: initial outputs": lambda: outputs == {
                k: v["value"]["lovelace"] for k, v in value("utxo").items()},
            "balances: treasury 0, reserves the rest of the supply": lambda: n2c.decode(
                state["account-state"]) == [0, shelley["maxLovelaceSupply"] - sum(outputs.values())],
            "parameters: Shelley genesis": lambda: (
                params["protocolVersion"], params["stakeAddressDeposit"],
                params["stakePoolDeposit"]) == (
                    shelley_params["protocolVersion"], shelley_params["keyDeposit"],
                    shelley_params["poolDeposit"]),
            "parameters: Conway genesis": lambda: all(
                params[key] == conway[key] for key in (
                    "dRepDeposit", "dRepActivity", "govActionDeposit", "govActionLifetime",
                    "committeeMinSize", "committeeMaxTermLength")),
            "parameters: cost models": lambda: all(
                params["costModels"].get(key) == model for key, model in costs.items()
                if isinstance(model, list)),
            "stake: genesis pools": lambda: sorted(value("pool-state")) == sorted(pools),
            "stake: genesis delegations hold the funds": lambda: {
                pool: snapshot["stakeMark"]
                for pool, snapshot in value("stake-snapshot")["pools"].items()} == stake,
            "stake: genesis delegations": lambda: {
                key: info["stakeDelegation"]["stakePoolHex"]
                for key, info in delegators().items()} == delegated,
            "stake: registration deposits": lambda: (
                {info["stakeRegistrationDeposit"] for info in delegators().values()},
                {pool["poolParams"]["spsDeposit"] for pool in value("pool-state").values()}) == (
                    {shelley_params["keyDeposit"]}, {shelley_params["poolDeposit"]}),
            "governance: initial DReps": lambda: {
                f"keyHash-{next(iter(key.values()))}": (entry["deposit"], entry["expiry"])
                for key, entry in value("drep-state")} == {
                    key: (entry["deposit"], entry["expiry"]) for key, entry in dreps.items()},
            "governance: initial vote delegations": lambda: {
                f"keyHash-{key}": f"drep-keyHash-{info['voteDelegation']['keyHash']}"
                for key, info in delegators().items() if info.get("voteDelegation")} == {
                    key: entry["dRep"] for key, entry in votes.items()},
            "governance: committee": lambda: (
                {key: member["expiration"]
                 for key, member in value("committee-state")["committee"].items()},
                value("committee-state")["threshold"]) == (
                    conway["committee"]["members"], conway["committee"]["threshold"]),
            "governance: constitution": lambda: value("constitution") == conway["constitution"],
            "epoch: Conway in epoch 0": lambda: (value("tip")["era"], value("tip")["epoch"]) == (
                "Conway", 0),
        }

    def chain_to(self, point):
        """The blocks of the reference's chain up to `point`, over node-to-node (node 11.2.4
        offers no node-to-client version that peers.Observer speaks)."""
        follower = peers.Observer("operator", ("127.0.0.1", REFERENCE_PORT), MAGIC)
        follower.start()
        try:
            if not self.wait(lambda: any(block["hash"] == point[1].hex()
                                         for block in follower.snapshot()[-1:]), 30):
                raise cluster.Failure("the reference does not serve its chain to the point: "
                                      f"{follower.failures[-1:]}")
        finally:
            follower.stop()
            follower.join()
        return follower.snapshot()

    def pool_answers(self, node, keys, pool):
        """The answers of `pool` on `node` to kes-period-info and to the current
        leadership-schedule, each ("ok", answer) or ("refused", error). The certificate and the
        VRF key are in `keys`. A schedule, {slot: time}, serves counts and checks only."""
        out = self.run / "kes-period-info.json"
        out.unlink(missing_ok=True)
        answers = []
        for argv in (("kes-period-info", "--op-cert-file", keys / "opcert.cert", "--out-file", out),
                     ("leadership-schedule", "--genesis", self.genesis["shelley"][0],
                      "--stake-pool-id", pool, "--vrf-signing-key-file", keys / "vrf.skey",
                      "--current")):
            try:
                text = self.cli("conway", "query", *argv, "--testnet-magic", MAGIC,
                                "--socket-path", self.socket(node))
            except (cluster.Failure, subprocess.TimeoutExpired) as error:
                answers.append(("refused", str(error)[-400:]))
                continue
            if argv[0] == "kes-period-info":  # stdout: the CLI's verdicts, a ✓ or ✗ a line
                verdicts = [line.startswith("✓") for line in text.splitlines()
                            if line.startswith(("✓", "✗"))]
                answers.append(("ok", {**exact_json(out.read_bytes()), "verdicts": verdicts}))
            else:
                answers.append(("ok", {entry["slotNumber"]: entry["slotTime"]
                                       for entry in json.loads(text)}))
        return answers

    def operator(self, point):
        """(comparisons, checks) of the two operator queries of every pool on both nodes at
        `point`. The checks are of the reference's answers against the certificate, the genesis
        and the blocks of its chain. Neither holds a slot of a schedule."""
        shelley = exact_json(self.genesis["shelley"][0].read_bytes())
        per_period, evolutions = shelley["slotsPerKESPeriod"], shelley["maxKESEvolutions"]
        chain = self.chain_to(point)
        issuers = {block["issuer"] for block in chain}
        made = {(block["issuer"], block["slot"]) for block in chain
                if block["slot"] // self.args.epoch == point[0] // self.args.epoch}
        compared, pools = {}, {}  # pool id: its certificate's counter and KES period, answers
        for index in range(1, POOLS + 1):
            keys = self.run / f"testnet/pools-keys/pool{index}"
            certificate = json.loads((keys / "opcert.cert").read_bytes())["cborHex"]
            # [[hot key, counter, KES period, signature], cold key]
            (_, counter, first, _), cold = peers.decode(bytes.fromhex(certificate))[0]
            pool = blake2b(cold, digest_size=28).hexdigest()
            stock, target = (self.pool_answers(node, keys, pool) for node in ("reference", "relay"))
            pools[pool] = counter, first, stock
            blocks = {slot for issuer, slot in made if issuer == pool}
            eligible = stock[1][1] if stock[1][0] == "ok" else {}
            compared[f"kes-period-info pool{index}"] = compare_answers(stock[0], target[0])
            compared[f"leadership-schedule pool{index}"] = {
                **compare_schedules(stock[1], target[1]), "blocks_in_epoch": len(blocks),
                "of_these_eligible": len(blocks & set(eligible))}
        return compared, {
            "operator: kes-period-info has the tip's period in the certificate's interval": lambda:
                all(info["qKesCurrentKesPeriod"] == point[0] // per_period
                    and info["qKesSlotsPerKesPeriod"] == per_period
                    and info["qKesMaxKESEvolutions"] == evolutions
                    and info["qKesStartKesInterval"] == first <= info["qKesCurrentKesPeriod"]
                    < info["qKesEndKesInterval"] == first + evolutions
                    for _, first, ((_, info), _) in pools.values()),
            "operator: kes-period-info has the certificate's counter, on the chain once a pool "
            "made a block": lambda: all(
                (info["qKesOnDiskOperationalCertificateNumber"],
                 info["qKesNodeStateOperationalCertificateNumber"]) == (
                     counter, counter if pool in issuers else None)
                for pool, (counter, _, ((_, info), _)) in pools.items()),
            "operator: every block of the epoch is at an eligible slot of its pool": lambda:
                bool(made) and all(slot in pools[issuer][2][1][1] for issuer, slot in made),
        }

    def phase(self, name, scale, keep, operator=False):
        """Start the nodes of `name`, reach its point, compare the two nodes. `operator`
        adds the operator queries to the chain phase of an epoch case."""
        for node in self.nodes.values():
            node.start()
        try:
            for node in self.nodes:
                argv = self.nodes[node].argv
                self.listening(node, int(argv[argv.index("--port") + 1]))
            if name == "chain":
                point, blocks = self.forge(scale)
                receipt = {"point": {"slot": point[0], "hash": point[1].hex()}, "blocks": blocks}
            else:
                if not self.wait(lambda: self.tip("reference") and self.tip("relay"), 60):
                    raise cluster.Failure("a node-to-client socket does not answer")
                point, receipt = None, {"point": "origin"}
                if {self.tip("reference"), self.tip("relay")} != {(None, 0)}:
                    raise cluster.Failure("a node is not at origin")
            answered = {node: self.ask(node) for node in ("reference", "relay")}
            (stock, stock_state), (target, target_state) = answered["reference"], answered["relay"]
            categories = {}
            for category, label, _ in self.queries():
                categories.setdefault(category, {})[label] = compare_answers(stock[label],
                                                                             target[label])
            for category, label, _ in STATE:
                categories.setdefault(category, {})[label] = compare_bytes(stock_state[label],
                                                                           target_state[label])
            expected = self.expectations(name, scale, stock, stock_state)
            if operator and scale and name == "chain":
                categories["operator"], checked = self.operator(point)
                expected |= checked
            receipt["compared"] = categories
            receipt["every_era_query"] = self.sweep(point)
            checks = {}
            for check, run_check in expected.items():
                try:
                    checks[check] = bool(run_check())
                except (KeyError, IndexError, TypeError, ValueError, AttributeError,
                        n2c.Bad) as error:
                    checks[check] = f"{type(error).__name__}: {error}"
            receipt["genesis_checks" if name == "origin" else "chain_checks"] = checks
            receipt["pass"] = (
                all(entry["match"] for group in categories.values() for entry in group.values())
                and receipt["every_era_query"]["match"]
                and all(value is True for value in checks.values()))
            if keep:
                for node, (answers, state) in answered.items():
                    folder = keep / name / ("reference" if node == "reference" else "target")
                    folder.mkdir(parents=True, exist_ok=True)
                    (folder / "queries.json").write_text(json.dumps(answers, indent=1,
                                                                    default=str) + "\n")
                    for label, data in state.items():
                        (folder / f"{label}.cbor").write_bytes(
                            data if isinstance(data, bytes) else data.encode())
        finally:
            self.close()
        return receipt


def node_tail(lab):
    path = lab.run / "relay/node.log"
    return path.read_text(errors="replace").splitlines()[-20:] if path.is_file() else []


def run_case(args, run, name, stock, release, pinned):
    scripts, scale = CASES[name]
    lab = Lab(argparse.Namespace(marrow=args.marrow, blocks=args.blocks, magic=MAGIC,
                                 producers=POOLS, conway_epoch=0, k=None, epoch=None),
              run / name, stock, release, None)
    lab.run.mkdir()
    keep = args.keep.resolve() / name if args.keep else None
    receipt = {"alonzo_and_conway": "cardano-cli" if scripts == "cli" else
               "pinned cardano-preprod profile", "shelley_spec_changes": scale or "none"}
    try:
        lab.generate(scripts, scale, pinned)
        receipt["genesis_sha256"] = {era: sha256(path.read_bytes()).hexdigest()
                                     for era, (path, _) in lab.genesis.items()}
        if args.marrow:
            lab.prepare_marrow()
        lab.plan("chain")
        if args.marrow:
            lab.write_manifest()
            checked = lab.check_config()
            if error := checked.get("error"):
                checked["error"] = error.split("\n", 1)[0]  # the usage text follows
            receipt["check-config"] = checked
            if not checked["pass"]:
                log(f"{name}: the target refuses the launch: {checked.get('error')}")
                return {**receipt, "pass": False}
        for phase in ("chain", "origin"):
            log(f"{name}: {phase}")
            if phase == "origin":
                lab.plan(phase)
            try:
                receipt[phase] = lab.phase(phase, scale, keep, args.operator)
            except (cluster.Failure, n2c.Bad, OSError, subprocess.SubprocessError, ValueError,
                    KeyError) as error:
                log(f"{name}: {phase} failed: {error}")
                receipt[phase] = {"pass": False, "error": f"{type(error).__name__}: {error}",
                                  "target_log": node_tail(lab)}
            log(f"{name}: {phase} {'passes' if receipt[phase]['pass'] else 'FAILS'}")
    finally:
        lab.close()
        if keep:
            lab.keep(keep, receipt)
    receipt["pass"] = all(receipt[phase]["pass"] for phase in ("chain", "origin"))
    return receipt


def inside(args, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # no ambient capabilities for the nodes and the CLI
    os.umask(0o077)  # the node refuses keys that others can read
    stock, release, pinned = pinned_inputs()
    receipt = {"node": f"cardano-node {NODE_RELEASE}", "target": "marrow" if args.marrow else
               "stock (control)", "genesis_command": "cardano-cli conway genesis "
               f"create-testnet-data {' '.join(map(str, CREATE))} --testnet-magic {MAGIC}",
               "cases": {}}
    if args.marrow:
        binary = args.marrow / "bin/marrow" if args.marrow.is_dir() else args.marrow
        receipt["marrow_sha256"] = reference.sha256(binary)
    status = 125
    try:
        for name in args.case or ("cli", "cli-epoch"):
            receipt["cases"][name] = run_case(args, run, name, stock, release, pinned)
        status = 0 if all(case["pass"] for case in receipt["cases"].values()) else 1
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except (cluster.Failure, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        receipt["error"] = f"{type(error).__name__}: {error}"
        log(f"failed: {receipt['error']}")
    receipt["pass"] = status == 0
    print(json.dumps(receipt, indent=1, default=str), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, help="the target: a marrow binary or release "
                        "prefix (default: a second stock node, the control)")
    parser.add_argument("--case", action="append", choices=CASES, help="repeatable")
    parser.add_argument("--blocks", type=int, default=2, help="least blocks of the chain phase")
    parser.add_argument("--operator", action="store_true", help="in the epoch cases, also compare "
                        "kes-period-info and the current leadership-schedule of each pool, with "
                        "its disposable certificate and VRF key")
    parser.add_argument("--keep", type=Path, help="copy launch files, logs and answers of each "
                        "case to DIR (never keys)")
    args = parser.parse_args(argv)
    if args.operator and args.case and not any(CASES[name][1] for name in args.case):
        parser.error("--operator needs an epoch case: cli-epoch or pinned-epoch")
    if args.marrow:
        args.marrow = args.marrow.resolve()
    return args


def main(argv):
    args = parse_args(argv)
    if MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(MOUNT_MARK)))
    pinned_inputs()  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-genesis11.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__),
                               *argv], env={**os.environ, MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
