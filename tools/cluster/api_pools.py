#!/usr/bin/env python3
"""A stake pool from registration to retirement in Marrow's APIs, against the stock ledger and
chain, on a private network.

    api_pools.py --marrow PATH [--cancel-retirement] [--mode run|serve] [--slot SECONDS] [--keep DIR]

api_epoch.py's network: vote_cycle.py's genesis, keys and transactions on cardano-node 11.2.4,
with epochs of 150 slots and a pool deposit of 500 ADA; Marrow follows the reference node, and
the pinned stock Ogmios 7.0.0 serves the reference. The new pool, pool4, has a cold and a VRF
key only: without a KES key and an operational certificate no node forges with it. The stock CLI
builds, signs and submits its certificates and those of its delegators.

Epochs:
  0  the stake keys of the owner, the reward account and two delegators, and their funds
  1  pool4 registers; its owner and alice delegate to it, bob to pool1
  2  pool4 changes pledge, cost, margin, owners (alice joins), relays and metadata; bob moves
     to pool4
  3  the change is in effect; pool4 announces its retirement in epoch 5; alice moves to pool2
  4  the retirement is ahead
  5  the boundary removes pool4 and its delegations and returns the deposit
  6  the histories of the epochs around the retirement

--cancel-retirement gives pool4 another life from epoch 4 on:
  4  pool4 registers again, which cancels the retirement; the certificate takes effect in epoch 5
  5  the boundary keeps pool4, its delegations and its deposit
  6  pool4 announces its retirement again, in epoch 7
  7  the boundary removes pool4 and its delegations and returns the deposit, once
  8  the histories
It also compares the certificate routes of pool4's transactions, with the effective epochs that
db-sync gives them.

At one point of each epoch, where the chain rests:
- vote_cycle.py compares the ledger state, rewards and deposits of both nodes byte for byte, and
  cardano-cli's ledger-state, pool-state, stake-snapshot and stake-distribution give the same
  JSON on both;
- Marrow's Ogmios pool queries, acquired at the point, are the stock Ogmios's; at the end so are
  the certificates that both serve by chain synchronization;
- Marrow's pool, delegation, account and epoch-stake routes of Blockfrost give what the
  reference's ledger, its stake snapshots and the certificates in its blocks imply. Where openapi
  leaves a choice open, they follow the queries of blockfrost-backend-ryo (97ed2674) over
  db-sync: a pool shows its latest registration certificate at once, an announced retirement is
  in /pools/retiring until its epoch and in /pools/retired from it on, and a delegation to a
  retired pool is gone. The saturation uses the maximum supply of this chain, not backend-ryo's
  mainnet constant of 45e15. Every answer also fits the pinned openapi schema.

The effective epochs of the certificates are checks of the stock side alone, but for those
certificate routes.

stdout: one short JSON report. It names pools, accounts and transactions, so two runs of one
release give the same report, but for the chain's slots, hashes and times. Exit status: 0 all
checks pass; 1 an answer of Marrow differs; 2 the stock chain did not take the planned shape
(also a refused argument); 3 an answer was unavailable, so part was not compared; 125 the lab
fails. 1 wins over 3, and 3 over 2.
"""

import argparse
import ctypes
from fractions import Fraction
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import traceback

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import api_epoch  # noqa: E402  the network and the stock side; it sets sys.path
import api_switch  # noqa: E402  Blockfrost GET and the built-in Ogmios endpoint
import chain  # noqa: E402  bech32
import clients_flow  # noqa: E402  the stock Ogmios follower
import cluster  # noqa: E402
import contracts  # noqa: E402  the pinned openapi document
import forkproof  # noqa: E402  the isolation report
import genesis11  # noqa: E402
import gov_compare  # noqa: E402
import ogmios7  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402  only its hashes
import utxo  # noqa: E402
import vote_cycle  # noqa: E402
import epoch as state_epoch  # noqa: E402  tools/state/epoch.py

MOUNT_MARK = "MARROW_API_POOLS_RUN"  # inside the namespaces: the folder for the run's tmpfs
MAGIC, EPOCH_SLOTS, ADA = vote_cycle.MAGIC, vote_cycle.EPOCH_SLOTS, clients_flow.ADA
POOL, GENESIS = "pool4", ("pool1", "pool2", "pool3")
GENESIS_STAKING = b"Shelley Genesis Staking Tx Hash ".hex()
DEPOSIT = 500 * ADA  # of a pool; the CLI's genesis takes none
RETIRES = 5  # the epoch from which the retirement announced in epoch 3 counts
RETIRES_AGAIN = 7  # --cancel-retirement: that of the retirement announced in epoch 6
FUNDS = {"owner": 400_000 * ADA, "alice": 300_000 * ADA, "bob": 200_000 * ADA}
ACCOUNTS = (*FUNDS, "payout")  # payout: pool4's reward account, never delegated
# pool4 at each stage: the certificates that the ledger holds as current and future, the retiring
# epoch, the delegators, and the active stake: an amount; or the accounts of the set snapshot, as
# their rewards are part of the stake; or None, not checked.
LIFE = {
    "setup": (None, None, None, set(), 0),
    "registered": ("register", None, None, {"owner", "alice"}, 0),
    "updated": ("register", "update", None, {"owner", "alice", "bob"}, 0),
    "retiring": ("update", None, RETIRES, {"owner", "bob"}, FUNDS["owner"] + FUNDS["alice"]),
    "retiring-next": ("update", None, RETIRES, {"owner", "bob"}, sum(FUNDS.values())),
    "retired": (None, None, None, set(), FUNDS["owner"] + FUNDS["bob"]),
    "after": (None, None, None, set(), None),
}
STAGES = tuple(LIFE)
# pool4's registration certificates: the CLI's flags, the path of its metadata URL on the
# loopback anchor server (the CLI fetches it to check the hash), and the relays that they give,
# as (ipv4, ipv6, dns, dns_srv, port) of Blockfrost; an SRV name has port 0 there.
CERTIFICATES = {
    "register": {
        "pledge": 100_000 * ADA, "cost": 340 * ADA, "margin": "0.03", "owners": ("owner",),
        "metadata": "pool4-a.json",
        "flags": ("--pool-relay-ipv4", "192.0.2.10", "--pool-relay-ipv6", "2001:db8::10",
                  "--pool-relay-port", 3001, "--single-host-pool-relay", "relay-a.invalid",
                  "--pool-relay-port", 6000),
        "relays": [("192.0.2.10", "2001:db8::10", None, None, 3001),
                   (None, None, "relay-a.invalid", None, 6000)]},
    "update": {
        "pledge": 250_000 * ADA, "cost": 400 * ADA, "margin": "0.055",
        "owners": ("owner", "alice"), "metadata": "pool4-b.json",
        "flags": ("--multi-host-pool-relay", "_relays._tcp.pool4.invalid",
                  "--pool-relay-ipv4", "192.0.2.20", "--pool-relay-port", 3002),
        "relays": [(None, None, None, "_relays._tcp.pool4.invalid", 0),
                   ("192.0.2.20", None, None, None, 3002)]},
    "renew": {  # of --cancel-retirement
        "pledge": 150_000 * ADA, "cost": 450 * ADA, "margin": "0.04", "owners": ("owner",),
        "metadata": "pool4-c.json",
        "flags": ("--single-host-pool-relay", "relay-c.invalid", "--pool-relay-port", 3003),
        "relays": [(None, None, "relay-c.invalid", None, 3003)]},
}
RELAY_FIELDS = ("ipv4", "ipv6", "dns", "dns_srv", "port")
RATIOS = ("live_size", "live_saturation", "active_size", "margin_cost")  # floats
# The cardano-cli queries of both nodes that are compared, by epoch.py's name of the answer.
QUERIES = {"ledger": "ledger-state", "pools": "pool-state", "snapshot": "stake-snapshot",
           "distribution": "stake-distribution"}
NOT_COVERED = [
    "blocks, rewards and fees of pool4: no node forges with it; the reward and fee figures of the "
    "genesis pools' histories",
    "a re-registration that cancels a retirement, a change of the VRF key or the reward account",
    "pool metadata content: no node fetches it", "pool votes (api_epoch.py)",
    "queryLedgerState/rewardsProvenance: the stock Ogmios 7.0.0 cannot decode node 11.2.4's "
    "NewEpochState", "rollbacks and restarts (api_switch.py)"]


def ratio(value):
    """A float to 12 significant digits, as the ratios of two implementations compare."""
    return float(f"{value:.12g}")


def share(part, whole):
    return ratio(part / whole if whole else 0.0)


def address6(text):
    return None if text is None else str(ipaddress.IPv6Address(text))


def relay(entry):
    """A relay of an Ogmios certificate as Blockfrost gives it: a name without a port is SRV."""
    if entry["type"] == "ipAddress":
        found = (entry.get("ipv4"), address6(entry.get("ipv6")), None, None, entry.get("port", 0))
    elif "port" in entry:
        found = (None, None, entry["hostname"], None, entry["port"])
    else:
        found = (None, None, None, entry["hostname"], 0)
    return dict(zip(RELAY_FIELDS, found))


def planned_relays(stage):
    return [dict(zip(RELAY_FIELDS, (ipv4, address6(ipv6), dns, srv, port)))
            for ipv4, ipv6, dns, srv, port in CERTIFICATES[stage]["relays"]]


def stake_address(key):
    """The testnet stake address of a key hash."""
    return chain.bech32("stake_test", bytes([0xe0]) + bytes.fromhex(key))


def certificates(blocks):
    """Every certificate of the stock blocks in chain order, with its place."""
    found = []
    for block in blocks:
        for tx in block.get("transactions", []):
            outputs = sum(output["value"]["ada"]["lovelace"] for output in tx.get("outputs", []))
            for index, certificate in enumerate(tx.get("certificates", [])):
                found.append({"slot": block["slot"], "epoch": block["slot"] // EPOCH_SLOTS,
                              "height": block["height"], "tx": tx["id"], "index": index,
                              "outputs": outputs, "certificate": certificate})
    return found


def snapshot_rows(document, name):
    """{key hash: (stake, pool hash)} of a stake snapshot of epoch.py's document."""
    found = {}
    for line in document["rows"][name]:
        credential, coin, pool = line.split()
        found[credential.split(":")[1]] = int(coin), pool
    return found


def first_difference(want, got, path="$"):
    """(path, stock value, Marrow value) of the first place where two answers differ, or None.
    Equal numbers of two types are equal."""
    if want == got:
        return None
    if isinstance(want, dict) and isinstance(got, dict):
        for key in sorted(want.keys() | got.keys(), key=str):
            if key not in want or key not in got:
                return f"{path}.{key}", want.get(key, "absent"), got.get(key, "absent")
            if found := first_difference(want[key], got[key], f"{path}.{key}"):
                return found
    if isinstance(want, (list, tuple)) and isinstance(got, (list, tuple)):
        if len(want) != len(got):
            return f"{path} (length)", len(want), len(got)
        for index, pair in enumerate(zip(want, got)):
            if found := first_difference(*pair, f"{path}[{index}]"):
                return found
    return path, want, got


class Pools(api_epoch.ApiEpoch):
    """api_epoch.py's network and APIs, with the life of pool4 instead of governance."""

    life = LIFE
    certificate_epochs = {1: "register", 2: "update"}  # the epoch of a registration: its name
    retirement_epochs = {3: RETIRES}  # the epoch of a retirement certificate: the epoch it names
    refunded_from = RETIRES  # the epoch from which the deposit is in the reward account
    not_covered = NOT_COVERED

    def __init__(self, options, run, stock, release, executable, contract):
        super().__init__(options, run, stock, release, executable, contract)
        self.document = None  # the reference's epoch document at the last point
        self.sets = {}  # epoch: the `set` snapshot's stakers at its point
        self.marks = {}  # epoch: the `mark` snapshot's stakers, those of the next epoch
        self.stages, self.differences = [], []
        self.compared = {"node_to_client": {}, "ogmios": {}, "blockfrost": {}}  # request: stages

    def log(self, message):
        print(f"api_pools: [{max(0, (time.time() - self.start) / self.slot):.0f}] {message}",
              file=sys.stderr, flush=True)

    # The network

    def make_chain(self):
        super().make_chain()
        self.edit_genesis("shelley",
                          lambda genesis: genesis["protocolParams"].update(poolDeposit=DEPOSIT))
        self.supply = json.loads(self.genesis["shelley"][0].read_bytes())["maxLovelaceSupply"]

    def make_keys(self):
        """The CLI's genesis keys, pool4's cold and VRF keys and the accounts of the scenario."""
        testnet = self.run / "testnet"
        for folder in ("keys", "files", "tx", "points"):
            (self.run / folder).mkdir()
        self.stem = {"utxo": testnet / "utxo-keys/utxo1/utxo"}
        for name in GENESIS:
            self.stem[name] = testnet / f"pools-keys/{name}/cold"
        self.new_key(POOL, "node", "key-gen", "--operational-certificate-issue-counter-file",
                     self.run / "keys" / f"{POOL}.counter",
                     flags=("--cold-verification-key-file", "--cold-signing-key-file"))
        self.new_key(f"{POOL}-vrf", "node", "key-gen-VRF")
        for name in ACCOUNTS:
            self.new_key(name, "stake-address", "key-gen")
            self.accounts[name] = self.cli(
                "conway", "stake-address", "build", "--stake-verification-key-file",
                self.vkey(name), "--testnet-magic", MAGIC).strip(), self.hash(name)
        for name in FUNDS:
            self.new_key(f"{name}-pay", "address", "key-gen")

    def pool_id(self, name):
        return chain.bech32("pool", bytes.fromhex(self.hash(name)))

    def vrf_hash(self):
        """The hash of pool4's VRF verification key, as its certificate holds it."""
        key = json.loads(Path(self.vkey(f"{POOL}-vrf")).read_bytes())["cborHex"]
        return peers.blake2b(bytes.fromhex(key)[2:], 32).hex()  # after 58 20

    # The scenario

    def stake_delegation(self, name, pool):
        return self.certificate(f"{name}-to-{pool}", "stake-address",
                                "stake-delegation-certificate", "--stake-verification-key-file",
                                self.vkey(name), "--cold-verification-key-file", self.vkey(pool))

    def metadata(self, stage):
        """The metadata URL and hash of a certificate; the anchor server gives one content."""
        return f"{vote_cycle.ANCHOR_URL}/{CERTIFICATES[stage]['metadata']}", self.anchor

    def pool_certificate(self, stage):
        params = CERTIFICATES[stage]
        url, digest = self.metadata(stage)
        return self.certificate(
            f"{POOL}-{stage}", "stake-pool", "registration-certificate",
            "--cold-verification-key-file", self.vkey(POOL),
            "--vrf-verification-key-file", self.vkey(f"{POOL}-vrf"),
            "--pool-pledge", params["pledge"], "--pool-cost", params["cost"],
            "--pool-margin", params["margin"],
            "--pool-reward-account-verification-key-file", self.vkey("payout"),
            *vote_cycle.flagged("--pool-owner-stake-verification-key-file",
                                map(self.vkey, params["owners"])),
            *params["flags"], "--metadata-url", url, "--metadata-hash", digest,
            "--testnet-magic", MAGIC)

    def setup(self):
        self.transact("setup", outputs=[f"{self.address(f'{name}-pay', name)}+{amount}"
                                        for name, amount in FUNDS.items()],
                      certificates=[self.registration(name) for name in ACCOUNTS],
                      signers=list(ACCOUNTS))

    def register(self):
        # bob's delegation first: pool4's certificate is not at index 0.
        self.transact("register", certificates=[
            self.stake_delegation("bob", "pool1"), self.pool_certificate("register"),
            self.stake_delegation("owner", POOL), self.stake_delegation("alice", POOL)],
            signers=[POOL, "owner", "alice", "bob"])

    def update(self):
        self.transact("update", certificates=[
            self.pool_certificate("update"), self.stake_delegation("bob", POOL)],
            signers=[POOL, "owner", "alice", "bob"])

    def retirement_certificate(self, epoch):
        return self.certificate(
            f"{POOL}-retire-{epoch}", "stake-pool", "deregistration-certificate",
            "--cold-verification-key-file", self.vkey(POOL), "--epoch", epoch)

    def retire(self):
        self.transact("retire", certificates=[self.stake_delegation("alice", "pool2"),
                                              self.retirement_certificate(RETIRES)],
                      signers=[POOL, "alice"])

    def actions(self):
        """The transaction of each stage; a stage without one only waits."""
        return {"setup": self.setup, "registered": self.register, "updated": self.update,
                "retiring": self.retire}

    def drive(self):
        actions = self.actions()
        for epoch, stage in enumerate(self.life):
            self.enter(epoch)
            if stage in actions:
                actions[stage]()
            self.done_in(epoch)
            self.at_rest(stage, epoch)

    # One point

    def at_rest(self, stage, epoch):
        """Compare everything where the chain rests in `epoch`."""
        with self.quiet() as rest:
            (slot, block), _ = rest
            self.expect(f"{stage}: the point is in epoch {epoch}", slot // EPOCH_SLOTS == epoch,
                        slot)
            entry = {"stage": stage, "epoch": epoch, "slot": slot}
            self.stages.append(entry)
            if not self.wait(lambda: self.tip("relay") == rest, 60):
                theirs = self.tip("relay")
                if theirs and theirs[0] and theirs[0][0] >= slot:
                    self.check(f"{stage}: the target holds the reference's blocks", False,
                               [theirs[0][0], theirs[0][1].hex()])
                else:
                    self.missing(stage, f"Marrow did not reach slot {slot}")
                return
            self.compare_nodes(stage, [slot, block])
            dump, state = self.held("reference", [slot, block])
            view = self.view(stage, slot, block, gov_compare.decode(dump), state)
            if not view:
                return
            self.sets[epoch] = snapshot_rows(self.document, "set")
            self.marks[epoch] = snapshot_rows(self.document, "mark")
            self.planned(stage, view)
            self.compare_ogmios(stage, {"slot": slot, "id": block.hex()})
            self.compare_blockfrost(stage, view)
            if stage == next(reversed(self.life)):
                self.compare_chain_sync(stage, block.hex())

    def planned(self, stage, view):
        """That the stock chain holds this stage as planned: the ledger's pool state and
        delegations, the certificates' contents and their effective epochs."""
        pool = self.hash(POOL)
        entry = self.document["pools"].get(pool)
        held = {name for name, (_, key) in self.accounts.items()
                if view["delegations"].get(key) == pool}
        current, future, retiring, delegators, active = self.life[stage]
        if current is None:
            self.expect(f"{stage}: the ledger has no pool4", entry is None, entry)
        else:
            state = entry and {
                "current": {key: entry[key] for key in self.ledger_params(current)},
                "future": entry["future"], "retiring": entry["retiring"],
                "deposit": entry["deposit"]}
            want = {"current": self.ledger_params(current),
                    "future": future and self.ledger_params(future),
                    "retiring": retiring, "deposit": DEPOSIT}
            self.expect(f"{stage}: the ledger's pool4", state == want, first_difference(want, state))
        self.expect(f"{stage}: the delegators of pool4", held == delegators, sorted(held))
        if isinstance(active, set):
            stakers = {name for name, (_, key) in self.accounts.items()
                       if snapshot_rows(self.document, "set").get(key, (0, None))[1] == pool}
            self.expect(f"{stage}: the stakers of pool4 in the set snapshot", stakers == active,
                        sorted(stakers))
        elif active is not None:
            stake = self.document["snapshots"]["set"]["pools"].get(pool, {}).get("stake", 0)
            self.expect(f"{stage}: the active stake of pool4", stake == active, stake)
        refund = view["rewards"][self.accounts["payout"][1]]
        self.expect(f"{stage}: the deposit is in the reward account from epoch "
                    f"{self.refunded_from}",
                    refund == (DEPOSIT if view["epoch"] >= self.refunded_from else 0), refund)
        if stage == "setup":
            return
        stage_of = [name for at, name in self.certificate_epochs.items() if at <= view["epoch"]][-1]
        found = self.own_certificates(certificates(view["blocks"]))
        latest = [c for c in found if c["certificate"]["type"] == "stakePoolRegistration"][-1]
        params, want = latest["certificate"]["stakePool"], CERTIFICATES[stage_of]
        stake = {key: address for address, key in self.accounts.values()}
        got = {"vrf": params["vrfVerificationKeyHash"], "pledge": params["pledge"]["ada"]["lovelace"],
               "cost": params["cost"]["ada"]["lovelace"], "margin": Fraction(params["margin"]),
               "reward": params["rewardAccount"], "owners": sorted(params["owners"]),
               "relays": [relay(r) for r in params["relays"]],
               "metadata": (params["metadata"]["url"], params["metadata"]["hash"])}
        planned = {"vrf": self.vrf_hash(), "pledge": want["pledge"], "cost": want["cost"],
                   "margin": Fraction(want["margin"]), "reward": stake[self.hash("payout")],
                   "owners": sorted(self.hash(name) for name in want["owners"]),
                   "relays": planned_relays(stage_of), "metadata": self.metadata(stage_of)}
        self.expect(f"{stage}: the latest registration certificate of pool4", got == planned,
                    first_difference(planned, got))
        ends = [c["certificate"]["stakePool"]["retirementEpoch"] for c in found
                if c["certificate"]["type"] == "stakePoolRetirement"]
        sent = [named for at, named in self.retirement_epochs.items() if at <= view["epoch"]]
        self.expect(f"{stage}: the retirement certificate of pool4", ends == sent, ends)

    def ledger_params(self, stage):
        """pool4's parameters of a certificate as epoch.py's document writes them."""
        params = CERTIFICATES[stage]
        margin = Fraction(params["margin"])
        return {"vrf": self.vrf_hash(), "pledge": params["pledge"], "cost": params["cost"],
                "margin": f"{margin.numerator}/{margin.denominator}",
                "rewardAccount": f"testnet:key:{self.hash('payout')}",
                "owners": sorted(self.hash(name) for name in params["owners"])}

    def own_certificates(self, found):
        """pool4's registration and retirement certificates, in chain order."""
        mine = self.pool_id(POOL)
        return [c for c in found
                if c["certificate"]["type"] in ("stakePoolRegistration", "stakePoolRetirement")
                and c["certificate"]["stakePool"]["id"] == mine]

    # The comparisons

    def differing(self, stage, api, request, want, got):
        field, stock, marrow = first_difference(want, got)
        found = self.symbolic({"stage": stage, "api": api, "request": request, "field": field,
                               "stock": genesis11.short(stock), "marrow": genesis11.short(marrow)})
        self.differences.append(found)
        return found

    def symbolic(self, value):
        """`value` with the pool ids, accounts and transactions of the run by name, so that the
        reports of two runs compare."""
        names = {}
        for name in (*GENESIS, POOL):
            names[self.pool_id(name)] = f"{{{name}}}"
            names[self.hash(name)] = f"{{{name}.hex}}"
        for name, (address, key) in self.accounts.items():
            names[address], names[key] = f"{{{name}}}", f"{{{name}.key}}"
        for entry in self.transactions:
            names[entry["id"]] = f"{{tx:{entry['label']}}}"
        text = json.dumps(value, default=str)
        for raw, name in names.items():
            text = text.replace(raw, name)
        return json.loads(text)

    def compare_nodes(self, stage, at):
        """The node-to-client answers of both nodes, and the reference's epoch document."""
        before = set(self.checks)
        self.compare(stage, at)
        compared = self.compared["node_to_client"]
        compared.setdefault("ledger state, rewards, deposits (bytes)", []).append(stage)
        for name in sorted(set(self.checks) - before):
            if not self.checks[name]:
                self.differences.append({"stage": stage, "api": "node-to-client",
                                         "request": name.removeprefix(f"{stage}: ")})
        stock = self.queries("reference")  # a failure here is the lab's
        if self.kept:
            (self.run / f"points/{stage}-queries.json").write_text(json.dumps(stock, default=str))
        check = f"{stage}: cardano-cli's ledger, pool and stake queries answer as the stock node"
        try:
            target = self.queries("relay")
        except utxo.Bad as error:
            self.check(check, False, str(error))
            self.differences.append({"stage": stage, "api": "node-to-client",
                                     "request": "cardano-cli query", "error": str(error)[-300:]})
        else:
            differ = [self.differing(stage, "node-to-client", request, stock[key], target[key])
                      for key, request in QUERIES.items() if stock[key] != target[key]]
            self.check(check, not differ, differ)
            for request in QUERIES.values():
                compared.setdefault(request, []).append(stage)
        self.document = state_epoch.project(stock, detail=True)[0]

    def queries(self, name):
        """The answers of tools/state/epoch.py's cardano-cli queries of `name` at its tip."""
        query = state_epoch.direct(utxo.node_query(argparse.Namespace(
            cli=str(self.cli_bin), socket=str(self.socket(name)), magic=MAGIC, timeout=120)),
            str(self.socket(name)), MAGIC, state_epoch.NETWORK_IDS["Testnet"])
        genesis = state_epoch.lab_genesis(self.config / "reference.json")
        return state_epoch.ask(query) | {
            "tip": utxo.lab_tip(query), "network": "private",
            "mainnet": state_epoch.NETWORK_IDS["Testnet"], "supply": self.supply,
            "window": 4 * state_epoch.amount(genesis["securityParam"])
                      / Fraction(genesis["activeSlotsCoeff"])}

    def compare_ogmios(self, stage, point):
        """Marrow's Ogmios pool queries at the point against the stock Ogmios's, both acquired."""
        keys = sorted(key for _, key in self.accounts.values())
        only = {"stakePools": [{"id": self.pool_id(POOL)}], "includeStake": True}
        asked = [(name, f"queryLedgerState/{method}", params) for name, method, params in (
            ("stakePools", "stakePools", None),
            ("stakePools includeStake", "stakePools", {"includeStake": True}),
            ("stakePools [pool4] includeStake", "stakePools", only),
            ("rewardAccountSummaries", "rewardAccountSummaries", {"keys": keys}),
            ("liveStakeDistribution", "liveStakeDistribution", None),
            ("stakePoolsPerformances", "stakePoolsPerformances", None),
            ("projectedRewards", "projectedRewards", {"keys": keys}))]
        stock = self.acquired(self.stock_ogmios, point, asked)
        target = self.acquired(api_switch.BuiltIn(), point, asked)
        if stock is None or target is None:
            self.missing(stage, f"{'the stock' if stock is None else 'Marrow'} Ogmios cannot "
                                "answer at the point")
            return
        differ = []
        for name, want in stock.items():
            got = target[name]
            if isinstance(want, dict) and "error" in want:
                self.missing(stage, f"the stock Ogmios: {name}: {want['error']}")
            elif isinstance(got, dict) and got.get("error", {}).get("code") == -32000:
                self.missing(stage, f"Marrow's Ogmios: {name}: {got['error']}")
            else:
                self.compared["ogmios"].setdefault(name, []).append(stage)
                if got != want:
                    differ.append(self.differing(stage, "ogmios", name, want, got))
        self.check(f"{stage}: Marrow's Ogmios pool queries answer as the stock Ogmios "
                   f"{ogmios7.VERSION}", not differ, differ[:3])

    def compare_chain_sync(self, stage, tip):
        """The certificates of the chain as both Ogmios serve it from origin."""
        def certified(blocks):
            return [[block["id"], tx["id"], tx["certificates"]] for block in blocks
                    for tx in block.get("transactions", []) if tx.get("certificates")]

        follower = clients_flow.Follower(api_switch.BuiltIn(), ["origin"])
        try:
            reached = self.wait(lambda: follower.position() == tip, 60)
            served = follower.blocks()
        finally:
            follower.stop()
        if not reached:
            self.missing(stage, f"Marrow's Ogmios chain sync: {follower.ended}")
            return
        want, got = certified(self.follower.blocks()), certified(served)
        self.compared["ogmios"].setdefault("nextBlock certificates", []).append(stage)
        differ = [] if want == got else [
            self.differing(stage, "ogmios", "nextBlock certificates", want, got)]
        self.check(f"{stage}: Marrow's Ogmios chain sync gives the stock certificates",
                   not differ, differ)

    def compare_blockfrost(self, stage, view):
        def serving():
            status, body = api_switch.get("/blocks/latest")
            return status == 200 and body.get("hash") == view["hash"]

        if not self.wait(serving, 60):
            self.missing(stage, "Blockfrost does not serve the point: "
                                f"{genesis11.short(api_switch.get('/blocks/latest'))}")
            return
        differ, misfits = [], []
        if not self.complete(view["epoch"]):
            self.missing(stage, "histories are not compared: an earlier epoch has no snapshot")
        for question in self.expected_routes(view):
            status, body = api_switch.get(question.path)
            if status in (None, 503):
                self.missing(stage, f"{question.path}: {status} {genesis11.short(body)}")
                continue
            request = self.symbolic(f"GET {question.path}")
            self.compared["blockfrost"].setdefault(request, []).append(stage)
            got = api_switch.seen(question, status, body)
            if got != question.truth:
                differ.append(self.differing(stage, "blockfrost", request, question.truth, got))
            if found := self.misfits(question.path, status, body):
                misfits.append(self.symbolic({"request": request, "problems": found[:3]}))
                self.differences.append({"stage": stage, "api": "blockfrost", "request": request,
                                         "field": "openapi schema", "problems": found[:3]})
        self.check(f"{stage}: Marrow's Blockfrost answers as the stock ledger and chain",
                   not differ, differ[:3])
        self.check(f"{stage}: every Blockfrost answer fits the openapi schema", not misfits,
                   misfits[:3])

    def complete(self, epoch):
        """Whether every epoch up to `epoch` had its point, as the histories need."""
        return all(number in self.sets for number in range(epoch + 1))

    def expected_routes(self, view):
        """A GET of each route with what the stock ledger and chain answer at the point."""
        epoch, live, delegations = view["epoch"], view["live"], view["delegations"]
        complete = self.complete(epoch)
        document = self.document
        pool4, mine = self.hash(POOL), self.pool_id(POOL)
        address = {key: stake for stake, key in self.accounts.values()}
        found = certificates(view["blocks"])
        own = self.own_certificates(found)
        registrations = [c for c in own if c["certificate"]["type"] == "stakePoolRegistration"]
        retirements = [c for c in own if c["certificate"]["type"] == "stakePoolRetirement"]
        # A later registration cancels a retirement that is ahead.
        last = own[-1]["certificate"] if own else None
        ends = (last["stakePool"]["retirementEpoch"]
                if last and last["type"] == "stakePoolRetirement" else None)
        retired = ends is not None and ends <= epoch
        active = [self.pool_id(name) for name in GENESIS] + (
            [mine] if registrations and not retired else [])
        minted = {}
        for block in view["blocks"]:
            made = api_epoch.issuer(block)
            minted.setdefault(made, []).append(block["slot"] // EPOCH_SLOTS)
        total = sum(live[key] for key in delegations)
        circulation = self.supply - document["pots"]["reserves"]
        desired = self.records[epoch]["parameters"]["n_opt"]
        snapshot = document["snapshots"]["set"]
        latest = {}  # account key: its latest delegation certificate
        for item in found:
            if item["certificate"]["type"] == "stakeDelegation" and "stakePool" in item["certificate"]:
                latest[item["certificate"]["credential"]] = item
        order = list(latest)  # of the latest delegations, by their place on the chain
        order.sort(key=lambda key: (latest[key]["height"], latest[key]["tx"], latest[key]["index"]))

        def stake_of(pool):
            return sum(live[key] for key, to in delegations.items() if to == pool)

        def parameters(name):
            """The registration certificate of pool4, or the ledger's params of a genesis pool."""
            if name == POOL:
                params = registrations[-1]["certificate"]["stakePool"]
                return {"vrf": params["vrfVerificationKeyHash"],
                        "pledge": params["pledge"]["ada"]["lovelace"],
                        "cost": params["cost"]["ada"]["lovelace"],
                        "margin": Fraction(params["margin"]), "reward": params["rewardAccount"],
                        "owners": params["owners"],
                        "metadata": params["metadata"]}
            params = document["pools"][self.hash(name)]
            network, kind, key = params["rewardAccount"].split(":")
            header = {"key": 0xe0, "script": 0xf0}[kind] | (network == "mainnet")
            return {"vrf": params["vrf"], "pledge": params["pledge"], "cost": params["cost"],
                    "margin": Fraction(params["margin"]),
                    "reward": chain.bech32("stake" if network == "mainnet" else "stake_test",
                                           bytes([header]) + bytes.fromhex(key)),
                    "owners": params["owners"], "metadata": None}

        def detail(name):
            pool, params = self.hash(name), parameters(name)
            held = [key for key, to in delegations.items() if to == pool]
            # db-sync writes active stake during the preceding epoch, not at genesis.
            staked = snapshot["pools"].get(pool, {}).get("stake", 0) if epoch else 0
            epochs = minted.get(pool, [])
            return {
                "pool_id": self.pool_id(name), "hex": pool, "vrf_key": params["vrf"],
                "blocks_minted": len(epochs), "blocks_epoch": epochs.count(epoch),
                "live_stake": str(stake_of(pool)), "live_size": share(stake_of(pool), total),
                "live_saturation": share(stake_of(pool) * desired, circulation),
                "live_delegators": len(held), "active_stake": str(staked),
                "active_size": share(staked, snapshot["stake"]),
                "declared_pledge": str(params["pledge"]),
                "live_pledge": str(sum(live[key] for key in params["owners"]
                                       if delegations.get(key) == pool)),
                "margin_cost": ratio(params["margin"]), "fixed_cost": str(params["cost"]),
                "reward_account": params["reward"],
                "owners": sorted(map(stake_address, params["owners"]))}

        def read_detail(body):
            return {**body, "owners": sorted(body["owners"]),
                    **{key: ratio(body[key]) for key in RATIOS}}

        def extended(name):
            whole = detail(name)
            metadata = parameters(name)["metadata"]
            return {**{key: whole[key] for key in (
                "hex", "active_stake", "live_stake", "live_saturation", "blocks_minted",
                "declared_pledge", "margin_cost", "fixed_cost")},
                "metadata": metadata and {"url": metadata["url"], "hash": metadata["hash"]}}

        def read_extended(body):
            rows = {row["pool_id"]: {
                **{key: row[key] for key in (
                    "hex", "active_stake", "live_stake", "blocks_minted", "declared_pledge",
                    "fixed_cost")},
                "live_saturation": ratio(row["live_saturation"]),
                "margin_cost": ratio(row["margin_cost"]),
                "metadata": row["metadata"] and {
                    "url": row["metadata"]["url"], "hash": row["metadata"]["hash"]}}
                for row in body}
            return len(body), rows, bool(body) and body[-1]["pool_id"] == mine

        asked = []

        def route(path, truth, read=lambda body: body):
            asked.append(api_switch.Question(path, truth, read))

        # The lists. The genesis pools' order is the reference's choice; a new pool is last.
        route("/pools?count=100", (len(active), sorted(active), mine in active),
              lambda body: (len(body), sorted(body), bool(body) and body[-1] == mine))
        names = [*GENESIS, *([POOL] if mine in active else [])]
        route("/pools/extended?count=100",
              (len(names), {self.pool_id(name): extended(name) for name in names},
               mine in active), read_extended)
        route("/pools/retiring?count=100",
              [{"pool_id": mine, "epoch": ends}] if ends is not None and not retired else [])
        route("/pools/retired?count=100", [{"pool_id": mine, "epoch": ends}] if retired else [])

        # The delegators of the pools that the scenario moves accounts between.
        run = [address[self.accounts[name][1]] for name in ACCOUNTS]

        def delegators(pool):
            rows = [(address[key], str(live[key])) for key in order if delegations.get(key) == pool]
            genesis = [(address[key], str(live[key])) for key, to in delegations.items()
                       if to == pool and key not in latest]
            return (sorted(genesis + rows), [row for row in rows if row[0] in run])

        def read_delegators(body):
            rows = [(row["address"], row["live_stake"]) for row in body]
            return sorted(rows), [row for row in rows if row[0] in run]

        initial = sorted(GENESIS, key=self.hash)
        for name in ("pool1", "pool2"):
            route(f"/pools/{self.pool_id(name)}", detail(name) | {
                "registration": [GENESIS_STAKING], "retirement": [], "calidus_key": None}, read_detail)
            route(f"/pools/{self.pool_id(name)}/updates", [
                {"tx_hash": GENESIS_STAKING, "cert_index": initial.index(name), "action": "registered"}])
            route(f"/pools/{self.pool_id(name)}/delegators?count=100",
                  delegators(self.hash(name)), read_delegators)

        # The history rows of the past epochs with stakers, from the snapshot of each epoch.
        def history(pool, first):
            rows = []
            for number in sorted(self.sets):
                if not first <= number < epoch:
                    continue
                stakers = [coin for coin, to in self.sets[number].values() if to == pool]
                if stakers:
                    rows.append({"epoch": number, "blocks": minted.get(pool, []).count(number),
                                 "active_stake": str(sum(stakers)),
                                 "active_size": share(sum(stakers), sum(
                                     coin for coin, _ in self.sets[number].values())),
                                 "delegators_count": len(stakers)})
            return rows

        def read_history(first):
            return lambda body: [{
                **{key: row[key] for key in ("epoch", "blocks", "active_stake",
                                             "delegators_count")},
                "active_size": ratio(row["active_size"])} for row in body
                if row["epoch"] >= first]

        if complete:  # pool1 from epoch 2, where its epochs are certain; no rewards and fees
            route(f"/pools/{self.pool_id('pool1')}/history?count=100",
                  history(self.hash("pool1"), 2), read_history(2))

        # pool4
        if not registrations:
            for below in ("", "/history", "/metadata", "/relays", "/delegators", "/blocks",
                          "/updates"):
                route(f"/pools/{mine}{below}", api_switch.ABSENT)
        else:
            whole = detail(POOL) | {
                "registration": [c["tx"] for c in registrations],
                "retirement": [c["tx"] for c in retirements], "calidus_key": None}
            route(f"/pools/{mine}", whole, read_detail)
            route(f"/pools/{pool4}", whole, read_detail)
            rows = [row | {"rewards": "0", "fees": "0"} for row in history(pool4, 0)]

            def read_rows(body):
                return [{**row, "active_size": ratio(row["active_size"])} for row in body]

            if complete:
                route(f"/pools/{mine}/history?count=100", rows, read_rows)
                route(f"/pools/{mine}/history?order=desc&count=100", rows[::-1], read_rows)
            metadata = registrations[-1]["certificate"]["stakePool"]["metadata"]
            route(f"/pools/{mine}/metadata",
                  {"pool_id": mine, "hex": pool4, "url": metadata["url"],
                   "hash": metadata["hash"]},
                  lambda body: {key: body[key] for key in ("pool_id", "hex", "url", "hash")})
            route(f"/pools/{mine}/relays",
                  [relay(r) for r in registrations[-1]["certificate"]["stakePool"]["relays"]],
                  lambda body: [{**row, "ipv6": address6(row["ipv6"])} for row in body])
            route(f"/pools/{mine}/delegators?count=100", delegators(pool4), read_delegators)
            route(f"/pools/{mine}/blocks?count=100", [])
            route(f"/pools/{mine}/updates?count=100", [
                {"tx_hash": c["tx"], "cert_index": c["index"],
                 "action": "registered" if c["certificate"]["type"] == "stakePoolRegistration"
                 else "deregistered"} for c in own])

        # The active stake of the epochs: pool4's stakers, and all of them now.
        if registrations:
            for number in [n for n in sorted(self.sets) if 1 <= n <= epoch]:
                route(f"/epochs/{number}/stakes/{mine}?count=100", sorted(
                    (address[key], str(coin)) for key, (coin, to) in self.sets[number].items()
                    if to == pool4),
                    lambda body: sorted((row["stake_address"], row["amount"]) for row in body))
            route(f"/epochs/{epoch}/blocks/{mine}?count=100", [])
        if epoch >= 2:
            route(f"/epochs/{epoch}/stakes?count=100", sorted(
                (address[key], chain.bech32("pool", bytes.fromhex(to)), str(coin))
                for key, (coin, to) in self.sets[epoch].items()),
                lambda body: sorted((row["stake_address"], row["pool_id"], row["amount"])
                                    for row in body))

        # The accounts: their delegation and reward history.
        for name in ACCOUNTS:
            stake, key = self.accounts[name]
            pool = delegations.get(key)
            route(f"/accounts/{stake}", {
                "stake_address": stake, "active": pool is not None, "registered": True,
                "controlled_amount": str(live[key]),
                "withdrawable_amount": str(view["rewards"][key]),
                "rewards_sum": str(view["rewards"][key]), "withdrawals_sum": "0",
                "pool_id": pool and chain.bech32("pool", bytes.fromhex(pool))},
                lambda body: {field: body[field] for field in (
                    "stake_address", "active", "registered", "controlled_amount",
                    "withdrawable_amount", "rewards_sum", "withdrawals_sum", "pool_id")})
            route(f"/accounts/{stake}/delegations?count=100", [
                {"active_epoch": item["epoch"] + 2, "tx_hash": item["tx"],
                 "amount": str(item["outputs"]),
                 "pool_id": item["certificate"]["stakePool"]["id"], "tx_slot": item["slot"],
                 "block_time": self.block_time(item["slot"]), "block_height": item["height"]}
                for item in found if item["certificate"]["type"] == "stakeDelegation"
                and item["certificate"]["credential"] == key])
            rows = [(number, self.sets[number][key]) for number in sorted(self.sets)
                    if key in self.sets[number]]
            if key in self.marks[epoch]:
                rows.append((epoch + 1, self.marks[epoch][key]))
            if complete:
                route(f"/accounts/{stake}/history?count=100", [
                    {"active_epoch": number, "amount": str(coin),
                     "pool_id": chain.bech32("pool", bytes.fromhex(to))}
                    for number, (coin, to) in rows])
        payout = self.accounts["payout"][0]
        route(f"/accounts/{payout}/rewards?count=100", [
            {"epoch": ends, "amount": str(DEPOSIT), "pool_id": mine,
             "type": "pool_deposit_refund"}] if retired else [])
        return asked


class CancelRetirement(Pools):
    """pool4 registers again before its retirement, which cancels it, and retires later."""

    life = {
        **{stage: LIFE[stage] for stage in STAGES[:4]},
        "canceled": ("update", "renew", None, {"owner", "bob"}, sum(FUNDS.values())),
        "kept": ("renew", None, None, {"owner", "bob"}, FUNDS["owner"] + FUNDS["bob"]),
        "retiring-again": ("renew", None, RETIRES_AGAIN, {"owner", "bob"}, {"owner", "bob"}),
        "retired": (None, None, None, set(), {"owner", "bob"}),
        "after": (None, None, None, set(), None),
    }
    certificate_epochs = {**Pools.certificate_epochs, 4: "renew"}
    retirement_epochs = {**Pools.retirement_epochs, 6: RETIRES_AGAIN}
    refunded_from = RETIRES_AGAIN
    not_covered = [line.replace("a re-registration that cancels a retirement, ", "")
                   for line in NOT_COVERED]

    def renew(self):
        self.transact("renew", certificates=[self.pool_certificate("renew")],
                      signers=[POOL, "owner"])

    def retire_again(self):
        self.transact("retire-again", certificates=[self.retirement_certificate(RETIRES_AGAIN)],
                      signers=[POOL])

    def actions(self):
        return {**super().actions(), "canceled": self.renew, "retiring-again": self.retire_again}

    def expected_routes(self, view):
        """Also the certificate routes of pool4's transactions: the history of its parameters,
        metadata anchors, relays and retirements."""
        asked = super().expected_routes(view)
        mine, registered = self.pool_id(POOL), False
        fields = ("cert_index", "pool_id", "vrf_key", "pledge", "fixed_cost", "reward_account",
                  "active_epoch")

        def read_updates(body):
            return [{**{key: row[key] for key in fields},
                     "margin_cost": ratio(row["margin_cost"]), "owners": sorted(row["owners"]),
                     "metadata": {key: row["metadata"][key] for key in ("url", "hash")},
                     "relays": [{**entry, "ipv6": address6(entry["ipv6"])}
                                for entry in row["relays"]]} for row in body]

        for item in self.own_certificates(certificates(view["blocks"])):
            certificate = item["certificate"]
            params = certificate["stakePool"]
            if certificate["type"] == "stakePoolRetirement":
                asked.append(api_switch.Question(f"/txs/{item['tx']}/pool_retires", [
                    {"cert_index": item["index"], "pool_id": mine,
                     "retiring_epoch": params["retirementEpoch"]}], lambda body: body))
                continue
            # As db-sync: a new pool takes effect two epochs later, one that the ledger holds
            # three.
            active, registered = item["epoch"] + (3 if registered else 2), True
            asked.append(api_switch.Question(f"/txs/{item['tx']}/pool_updates", [{
                "cert_index": item["index"], "pool_id": mine,
                "vrf_key": params["vrfVerificationKeyHash"],
                "pledge": str(params["pledge"]["ada"]["lovelace"]),
                "fixed_cost": str(params["cost"]["ada"]["lovelace"]),
                "reward_account": params["rewardAccount"], "active_epoch": active,
                "margin_cost": ratio(Fraction(params["margin"])),
                "owners": sorted(map(stake_address, params["owners"])),
                "metadata": {key: params["metadata"][key] for key in ("url", "hash")},
                "relays": [relay(entry) for entry in params["relays"]]}], read_updates))
        return asked


def summary(lab, status, header, extra):
    """The report: what each stage compared, and where the first field differed."""
    stages = []
    for entry in lab.stages:
        stage = entry["stage"]
        stages.append({
            **entry,
            **{api: sum(stage in at for at in requests.values())
               for api, requests in lab.compared.items()},
            "differences": sum(d["stage"] == stage for d in lab.differences)})
    compared = {api: {request: " ".join(at) for request, at in requests.items()}
                for api, requests in lab.compared.items()}
    return {
        "harness": header, "status": status, "pass": status == 0,
        "first_difference": lab.differences[0] if lab.differences else None,
        "differences": lab.differences[:60], "stages": stages, "compared": compared,
        "checks_failed": [name for name, ok in lab.checks.items() if not ok],
        "scenario": {"checks": len(lab.expected),
                     "failed": [name for name, ok in lab.expected.items() if not ok]},
        "unavailable": lab.unavailable, "target_warnings": lab.warnings(), **extra,
        "not_covered": lab.not_covered}


def inside(options, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # no ambient capabilities for the nodes and the CLI
    os.umask(0o077)  # the node refuses keys that others can read
    stock, release, _ = genesis11.pinned_inputs()
    scenario = CancelRetirement if options.cancel_retirement else Pools
    lab = scenario(options, run, stock, release, *api_epoch.stock_inputs(fetch=False))
    binary = options.marrow / "bin/marrow" if options.marrow.is_dir() else options.marrow
    header = {"node": f"cardano-node {vote_cycle.RELEASE}", "ogmios": ogmios7.VERSION,
              "blockfrost_openapi": contracts.load_pins()["sources"]["blockfrost"]["version"],
              "marrow_sha256": reference.sha256(binary), "mode": options.mode,
              "magic": MAGIC, "epoch_slots": EPOCH_SLOTS, "slot_seconds": options.slot,
              "isolation": forkproof.isolation(),
              **({"cancel_retirement": True} if options.cancel_retirement else {})}
    extra, status = {}, 125
    try:
        lab.execute()
        status = lab.verdict(0)
    except vote_cycle.Stopped as error:
        status, extra["stopped"] = lab.verdict(125), str(error)
    except cluster.NodeExit as error:
        extra["error"] = str(error)
        lab.log_tails()
        if error.name == "relay":
            lab.check("the target stays up", False, str(error))
        status = lab.verdict(125)
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except Exception as error:  # a harness failure still reports what it saw
        lab.log(traceback.format_exc())
        lab.log_tails()
        extra["error"] = f"{type(error).__name__}: {error}"
        status = lab.verdict(125)
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        lab.close()
    report = summary(lab, status, header, extra)
    if options.keep and lab.config.is_dir():
        lab.keep(options.keep.resolve(), report)
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, required=True,
                        help="marrow binary or release prefix")
    parser.add_argument("--mode", choices=("run", "serve"), default="run")
    parser.add_argument("--slot", type=float, default=0.2,
                        help="slot length in seconds (default 0.2: epochs of 30 s)")
    parser.add_argument("--keep", type=Path, help="copy launch files, logs, dumps and the report "
                        "to DIR (never keys)")
    parser.add_argument("--cancel-retirement", action="store_true",
                        help="a re-registration cancels pool4's retirement; it retires later")
    options = parser.parse_args(argv)
    options.marrow = options.marrow.resolve()
    return options


def main(argv):
    options = parse_args(argv)
    if MOUNT_MARK in os.environ:
        return inside(options, Path(os.environ.pop(MOUNT_MARK)))
    genesis11.pinned_inputs()  # fetches the inputs once, while there is still a network
    api_epoch.stock_inputs(fetch=True)
    mount = tempfile.mkdtemp(prefix="marrow-api-pools.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            cluster.log("cannot make private user, network, mount and pid namespaces")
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
    except Exception:  # never the status of a mismatch
        traceback.print_exc()
        sys.exit(125)
