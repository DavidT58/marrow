#!/usr/bin/env python3
"""Stake rewards from delegation to withdrawal and deregistration in Marrow's APIs, against the
stock ledger and chain, on a private network.

    api_withdrawals.py --marrow PATH [--mode run|serve] [--slot SECONDS] [--keep DIR]

api_pools.py's comparisons on api_epoch.py's network, where the three genesis pools make the
blocks. pool1 takes a cost and a margin, so that its reward account, which the run registers,
earns leader rewards; the genesis delegators and two new accounts earn member rewards. The stock
CLI builds, signs and submits the transactions.

Epochs:
  0  alice, bob and pool1's reward account register; alice delegates to pool1, bob to pool2;
     alice and the reward account delegate their votes, as a withdrawal needs in Conway
  1  the first rewards of the genesis delegators and of pool1's reward account are pending: the
     ledger has the genesis stake in its mark and set snapshots from the start
  2  they are paid; the delegations of alice and bob take effect
  3  the first rewards of alice and bob are pending
  4  the boundary pays them; alice and the reward account withdraw their whole balances in one
     transaction, alice's back to her base address
  5  alice withdraws her next reward and deregisters in one transaction
  6  the reward that alice earned while registered is not paid to her; the others are paid

The chain rests once late in each epoch, where its reward update is complete, and once more
right after the payment of epoch 4:
- both nodes answer alike: ledger state, rewards and deposits byte for byte, and cardano-cli's
  ledger state (with the pending reward update), pool state and stake queries as JSON;
- Marrow's Ogmios rewardAccountSummaries, acquired at the point, are the stock Ogmios 7.0.0's,
  except for the rewards of an account that delegates to a DRep only: the stock Ogmios gives 0
  there, Marrow the stock ledger's balance (pkg/ogstake/accounts.blood), which the run checks
  and reports as ogmios_7_0_0_difference;
- at the end both Ogmios give the same withdrawals and certificates by chain synchronization
  from origin;
- Marrow's /accounts routes (summary, rewards, withdrawals, history, registrations) and the /txs
  routes of the run's transactions give what the stock ledger and blocks imply. The rewards of
  an account are the rows of the stock reward updates: the update of epoch p is paid into epoch
  p + 1 to the accounts registered then, as earned in epoch p - 1. As in db-sync, its rows show
  once the ledger has calculated it, and the boundary removes those of the accounts that left. As
  db-sync takes the stake of an epoch from the mark snapshot of the boundary before, a history
  starts at epoch 1; the report gives the genesis stake that the ledger holds for epoch 0.

stdout: one short JSON report, with the pools, accounts and transactions by name. Exit status:
0 all checks pass; 1 an answer of Marrow differs; 2 the stock chain did not take the planned
shape (also a refused argument); 3 an answer was unavailable, so part was not compared; 125 the
lab fails. 1 wins over 3, and 3 over 2.
"""

import argparse
import ctypes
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
import api_pools  # noqa: E402  the comparisons where the chain rests
import api_switch  # noqa: E402  the built-in Ogmios endpoint
import chain  # noqa: E402  bech32
import clients_flow  # noqa: E402  the stock Ogmios follower
import cluster  # noqa: E402
import contracts  # noqa: E402  the pinned openapi document
import forkproof  # noqa: E402  the isolation report
import genesis11  # noqa: E402
import ogmios7  # noqa: E402
import reference  # noqa: E402  only its hashes
import vote_cycle  # noqa: E402
import epoch as state_epoch  # noqa: E402  tools/state/epoch.py

MOUNT_MARK = "MARROW_API_WITHDRAWALS_RUN"  # inside the namespaces: the folder for the run's tmpfs
MAGIC, EPOCH_SLOTS, ADA = vote_cycle.MAGIC, vote_cycle.EPOCH_SLOTS, clients_flow.ADA
POOLS = api_pools.GENESIS  # the genesis pools, which make the blocks
COST, MARGIN = 100 * ADA, 0.1  # of pool1; the genesis pools of the CLI take none
FUNDS = {"alice": 1_000_000 * ADA, "bob": 500_000 * ADA}  # at base addresses of their keys
LEADER = "pool1-reward"  # pool1's reward account
# pool2-reward is pool2's reward account: the genesis names it and nobody registers it.
ACCOUNTS = (*FUNDS, LEADER, "delegator1", "delegator2", "delegator3", "pool2-reward")
LATE = EPOCH_SLOTS - 50  # the slot of an epoch from which its reward update is complete
LAST = api_pools.STAGES[-1]  # the stage where api_pools also compares chain synchronization
REGISTRATIONS = {"stakeCredentialRegistration": "registered",
                 "stakeCredentialDeregistration": "deregistered"}
NOT_COVERED = [
    "the reward formula itself: the rewards are the stock ledger's own reward updates, which "
    "Marrow's ledger state matches",
    "a rollback across a payment or a withdrawal (api_switch.py covers switches)",
    "a restart of Marrow during the run",
    "script stake credentials, MIR certificates, pool deposit refunds (api_pools.py)",
    "delegations made after genesis (api_pools.py)",
    "history rows of epoch 0 (the genesis stake): none are expected, as db-sync takes the stake "
    "of an epoch from the mark snapshot of the boundary before (not checked against db-sync)"]


def chain_transactions(blocks):
    """Every transaction of the stock blocks in chain order, with its place, its certificates and
    its withdrawals as {stake address: lovelace}."""
    return [{"id": tx["id"], "slot": block["slot"], "height": block["height"],
             "withdrawals": {address: value["ada"]["lovelace"]
                             for address, value in tx.get("withdrawals", {}).items()},
             "certificates": tx.get("certificates", [])}
            for block in blocks for tx in block.get("transactions", [])]


class Withdrawals(api_pools.Pools):
    """api_pools.py's comparisons, with rewards, withdrawals and a deregistration."""

    def __init__(self, *args):
        super().__init__(*args)
        self.funds = {}  # the stock UTxO lovelace by "key:HASH" at the last point
        self.pending = {}  # epoch: [(key, kind, pool, lovelace)] that its boundary pays
        self.calculated = {}  # the same of its whole reward update
        self.totals = {}  # account name: its rewards and withdrawals at the last point
        self.unpaid = None  # whether the update of epoch 5 has a reward of alice
        self.balances = {}  # the stock ledger's reward balances by key hash at the point
        self.ogmios_difference = []  # where the stock Ogmios 7.0.0 gives a DRep-only account 0
        self.epoch0 = None  # account name: the genesis stake that the set of epoch 0 holds

    def log(self, message):
        slot = max(0, (time.time() - self.start) / self.slot)
        print(f"api_withdrawals: [{slot:.0f}] {message}", file=sys.stderr, flush=True)

    # The network

    def make_chain(self):
        super().make_chain()
        pool1 = vote_cycle.key_hash(self.run / "testnet/pools-keys/pool1/cold.vkey")
        self.edit_genesis("shelley", lambda genesis: genesis["extraConfig"]["stakePools"]["data"]
                          [pool1].update(cost=COST, margin=MARGIN))
        genesis = json.loads(self.genesis["shelley"][0].read_bytes())
        self.initial_stakes = genesis["extraConfig"]["stakeCredentials"]["data"]

    def make_keys(self):
        testnet = self.run / "testnet"
        for folder in ("keys", "files", "tx", "points"):
            (self.run / folder).mkdir()
        self.stem = {"utxo": testnet / "utxo-keys/utxo1/utxo"}
        for name in POOLS:
            self.stem[name] = testnet / f"pools-keys/{name}/cold"
            self.stem[f"{name}-reward"] = testnet / f"pools-keys/{name}/staking-reward"
        for name in FUNDS:
            self.new_key(name, "stake-address", "key-gen")
            self.accounts[name] = self.cli(
                "conway", "stake-address", "build", "--stake-verification-key-file",
                self.vkey(name), "--testnet-magic", MAGIC).strip(), self.hash(name)
            self.new_key(f"{name}-pay", "address", "key-gen")

    # The scenario

    def setup(self):
        certificates = [self.registration(name) for name in (*FUNDS, LEADER)]
        certificates += [self.stake_delegation("alice", "pool1"),
                         self.stake_delegation("bob", "pool2")]
        certificates += [self.delegation(name, "--always-abstain") for name in ("alice", LEADER)]
        self.transact("setup", outputs=[f"{self.address(f'{name}-pay', name)}+{amount}"
                                        for name, amount in FUNDS.items()],
                      certificates=certificates, signers=[*FUNDS, LEADER])

    def balance(self, name):
        """The reward balance of the account `name` on the reference."""
        found = json.loads(self.cli(
            "conway", "query", "stake-address-info", "--address", self.accounts[name][0],
            "--output-json", "--testnet-magic", MAGIC, "--socket-path",
            self.socket("reference")))
        return found[0]["rewardAccountBalance"]

    def withdraw(self, label, names, certificates=()):
        """A transaction that withdraws the whole reward balances of `names`, which sign it, and
        pays alice's back to her base address; built and submitted as vote_cycle.transact does."""
        amounts = {name: self.balance(name) for name in names}
        net = ["--testnet-magic", MAGIC]
        query = ["--socket-path", self.socket("reference"), *net]
        funder = self.address("utxo")
        funds = json.loads(self.cli("conway", "query", "utxo", "--address", funder,
                                    "--output-json", *query))
        source = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        signers = ["utxo", *names]
        body, signed = self.run / f"tx/{label}.body", self.run / f"tx/{label}.signed"
        self.cli("conway", "transaction", "build", *query, "--tx-in", source,
                 "--tx-out", f"{self.address('alice-pay', 'alice')}+{amounts['alice']}",
                 *vote_cycle.flagged("--withdrawal", (f"{self.accounts[name][0]}+{amount}"
                                                      for name, amount in amounts.items())),
                 *vote_cycle.flagged("--certificate-file", certificates),
                 "--change-address", funder, "--witness-override", len(signers),
                 "--out-file", body)
        self.cli("conway", "transaction", "sign", "--tx-body-file", body,
                 *vote_cycle.flagged("--signing-key-file", map(self.skey, signers)), *net,
                 "--out-file", signed)
        txid = self.cli("conway", "transaction", "txid", "--tx-file", signed,
                        "--output-text").strip()
        txid = json.loads(txid)["txhash"] if txid.startswith("{") else txid
        self.submit(label, signed, txid, "producer")

    def late(self, stage, epoch):
        """Compare late in `epoch`, where its reward update is complete."""
        self.reach(epoch * EPOCH_SLOTS + LATE)
        self.at_rest(stage, epoch)

    def drive(self):
        self.enter(0)
        self.setup()
        self.done_in(0)
        self.late("setup", 0)
        for epoch, stage in ((1, "delegated"), (2, "genesis-paid"), (3, "first-pending")):
            self.enter(epoch)
            self.late(stage, epoch)
        self.enter(4)
        self.at_rest("credited", 4)  # paid, nothing withdrawn yet
        self.withdraw("withdraw", ["alice", LEADER])
        self.done_in(4)
        self.late("withdrawn", 4)
        self.enter(5)
        self.withdraw("deregister", ["alice"], [self.certificate(
            "alice-deregistration", "stake-address", "deregistration-certificate",
            "--stake-verification-key-file", self.vkey("alice"), "--key-reg-deposit-amt",
            self.deposits["stake"])])
        self.done_in(5)
        self.late("deregistered", 5)
        self.enter(6)
        self.late(LAST, 6)

    # One point

    def queries(self, name):
        answers = super().queries(name)
        if name == "reference":  # for the controlled amounts of the accounts
            self.funds = state_epoch.output_balances(answers["utxo"])[1][0]
        return answers

    def paid_known(self, epoch):
        """Whether the reward update of every epoch before `epoch` was seen."""
        return all(number in self.pending for number in range(epoch))

    def credits(self, key, epoch):
        """[(earned epoch, kind, pool, lovelace)] paid to `key` before `epoch`, in the order of
        the API: by epoch, the leader reward first."""
        return sorted(((number - 1, kind, pool, amount) for number in range(epoch)
                       for holder, kind, pool, amount in self.pending[number] if holder == key),
                      key=lambda row: (row[0], row[1] != "Leader"))

    def earned(self, key, epoch):
        """The credits of `key`, and its rows of the update of `epoch` once that is complete."""
        rows = [(epoch - 1, kind, pool, amount)
                for holder, kind, pool, amount in self.calculated.get(epoch, ()) if holder == key]
        return self.credits(key, epoch) + sorted(rows, key=lambda row: row[1] != "Leader")

    def planned(self, stage, view):
        """That the stock chain holds this stage as planned, and that each reward balance is the
        reward updates that its boundaries paid, less the withdrawals."""
        epoch, rewards = view["epoch"], view["rewards"]
        self.balances = rewards
        keys = {name: self.accounts[name][1] for name in ACCOUNTS}
        gone = stage in ("deregistered", LAST)
        registered = {name for name in ACCOUNTS if keys[name] in rewards}
        self.expect(f"{stage}: the registered accounts", registered == set(ACCOUNTS)
                    - {"pool2-reward"} - ({"alice"} if gone else set()), sorted(registered))
        delegated = {name: view["delegations"].get(keys[name]) for name in (*FUNDS, LEADER)}
        self.expect(f"{stage}: the delegations", delegated == {
            "alice": None if gone else self.hash("pool1"), "bob": self.hash("pool2"),
            LEADER: None}, delegated)
        if stage == "setup":
            account = self.document["pools"][self.hash("pool1")]["rewardAccount"]
            self.expect("setup: pool1 pays its leader reward to the registered account",
                        account == f"testnet:key:{keys[LEADER]}", account)
            self.epoch0 = {name: self.sets[0][key][0]
                           for name, key in keys.items() if key in self.sets[0]}
        if stage != "credited":  # late in the epoch: its boundary pays this update
            update = self.document["rewardUpdate"]
            self.expect(f"{stage}: the reward update is complete", isinstance(update, dict),
                        update)
            if isinstance(update, dict):
                rows = [(name.split(":")[1], kind, pool, int(amount)) for name, kind, pool, amount
                        in (line.split() for line in self.document["rows"]["rewards"])]
                if stage == "deregistered":
                    self.unpaid = any(row[0] == keys["alice"] for row in rows)
                self.calculated[epoch] = rows
                self.pending[epoch] = [row for row in rows if row[0] in rewards]
        if not self.paid_known(epoch):
            return
        found = chain_transactions(view["blocks"])
        for name, key in keys.items():
            address = self.accounts[name][0]
            paid = self.credits(key, epoch)
            withdrawn = [tx["withdrawals"][address] for tx in found
                         if address in tx["withdrawals"]]
            balance = rewards.get(key, 0)
            self.expect(f"{stage}: the reward balance of {name}",
                        balance == sum(row[3] for row in paid) - sum(withdrawn),
                        [balance, paid, withdrawn])
            self.totals[name] = {
                "rewards": [[earned, kind.lower(), chain.bech32("pool", bytes.fromhex(pool)), coin]
                            for earned, kind, pool, coin in paid],
                "withdrawals": withdrawn, "balance": balance, "registered": name in registered}
        if stage == "genesis-paid":
            paid = {name for name in registered if self.credits(keys[name], epoch)}
            self.expect("genesis-paid: the genesis delegators and pool1's reward account only",
                        paid == registered - set(FUNDS), sorted(paid))
        elif stage == "credited":
            first = {name: {row[1] for row in self.credits(keys[name], epoch)}
                     for name in registered}
            self.expect("credited: every account has a reward, alice as member, pool1's as leader",
                        all(first.values()) and first["alice"] == {"Member"}
                        and first[LEADER] == {"Leader"}, {k: sorted(v) for k, v in first.items()})
        elif stage == "withdrawn":
            self.expect("withdrawn: the withdrawn balances are zero",
                        rewards.get(keys["alice"]) == 0 == rewards.get(keys[LEADER]),
                        [rewards.get(keys["alice"]), rewards.get(keys[LEADER])])
        elif stage == LAST:
            newest = {name: max((row[0] for row in self.credits(keys[name], epoch)),
                                default=None) for name in ("alice", "bob")}
            self.expect("after: the last boundary paid bob and not alice",
                        newest == {"alice": epoch - 3, "bob": epoch - 2}, newest)

    # The comparisons

    def symbolic(self, value):
        """`value` with the pools, accounts and transactions of the run by name."""
        names = {}
        for name in POOLS:
            names[self.pool_id(name)] = f"{{{name}}}"
            names[self.hash(name)] = f"{{{name}.hex}}"
        for name, (address, key) in self.accounts.items():
            names[address], names[key] = f"{{{name}}}", f"{{{name}.key}}"
        names.update({entry["id"]: f"{{tx:{entry['label']}}}" for entry in self.transactions})
        text = json.dumps(value, default=str)
        for raw, name in names.items():
            text = text.replace(raw, name)
        return json.loads(text)

    def compare_ogmios(self, stage, point):
        """Marrow's reward account summaries at the point against the stock Ogmios's, but for
        the rewards of an account that delegates to a DRep only: there the stock ledger's."""
        name = "rewardAccountSummaries"
        keys = sorted(self.accounts[account][1] for account in ACCOUNTS)
        asked = [(name, f"queryLedgerState/{name}", {"keys": keys})]
        stock = self.acquired(self.stock_ogmios, point, asked)
        target = self.acquired(api_switch.BuiltIn(), point, asked)
        if stock is None or target is None:
            self.missing(stage, f"{'the stock' if stock is None else 'Marrow'} Ogmios cannot "
                                "answer at the point")
            return
        want, got = stock[name], target[name]
        if isinstance(want, dict) and "error" in want:
            self.missing(stage, f"the stock Ogmios: {name}: {want['error']}")
            return
        if isinstance(got, dict):
            if got.get("error", {}).get("code") == -32000:
                self.missing(stage, f"Marrow's Ogmios: {name}: {got['error']}")
                return
            got = [got]  # another error: it differs
        if self.kept:
            (self.run / f"points/{stage}-ogmios.json").write_text(
                json.dumps({"stock": want, "marrow": got}))
        self.compared["ogmios"].setdefault(name, []).append(stage)
        names = {key: account for account, (_, key) in self.accounts.items()}
        served = {entry.get("credential"): entry for entry in got}
        expected = []
        for entry in want:
            key, balance = entry["credential"], self.balances.get(entry["credential"])
            if ("stakePool" not in entry and "delegateRepresentative" in entry and balance
                    and entry["rewards"]["ada"]["lovelace"] == 0):
                self.ogmios_difference.append({
                    "stage": stage, "account": names[key], "stock_ogmios": 0,
                    "stock_ledger": balance, "marrow": served.get(key, {}).get("rewards", {})
                    .get("ada", {}).get("lovelace")})
                entry = entry | {"rewards": {"ada": {"lovelace": balance}}}
            expected.append(entry)

        def by_credential(entries):
            return sorted(entries, key=lambda entry: entry.get("credential", ""))

        expected, got = by_credential(expected), by_credential(got)
        differ = [] if expected == got else [self.differing(stage, "ogmios", name, expected, got)]
        self.check(f"{stage}: Marrow's {name} give the stock ledger's balances, else the stock "
                   f"Ogmios {ogmios7.VERSION}'s", not differ, differ)

    def compare_chain_sync(self, stage, tip):
        """The withdrawals and certificates of the chain as both Ogmios serve it from origin."""
        def moved(blocks):
            return [[block["id"], tx["id"], tx.get("withdrawals"), tx.get("certificates")]
                    for block in blocks for tx in block.get("transactions", [])]

        follower = clients_flow.Follower(api_switch.BuiltIn(), ["origin"])
        try:
            reached = self.wait(lambda: follower.position() == tip, 60)
            served = follower.blocks()
        finally:
            follower.stop()
        if not reached:
            self.missing(stage, f"Marrow's Ogmios chain sync: {follower.ended}")
            return
        name = "nextBlock withdrawals and certificates"
        want, got = moved(self.follower.blocks()), moved(served)
        self.compared["ogmios"].setdefault(name, []).append(stage)
        differ = [] if want == got else [self.differing(stage, "ogmios", name, want, got)]
        self.check(f"{stage}: Marrow's Ogmios chain sync gives the stock withdrawals and "
                   "certificates", not differ, differ)

    def expected_routes(self, view):
        """A GET of each route with what the stock ledger and chain answer at the point."""
        epoch, found = view["epoch"], chain_transactions(view["blocks"])
        deposit = self.deposits["stake"]
        asked = []

        def route(path, truth, read=lambda body: body):
            asked.append(api_switch.Question(path, truth, read))

        def place(tx):
            return {"tx_slot": tx["slot"], "block_time": self.block_time(tx["slot"]),
                    "block_height": tx["height"]}

        route("/network", self.network(view))
        paid = self.paid_known(epoch)
        if not paid:
            self.missing(f"epoch {epoch}", "rewards are not compared: an earlier epoch has no "
                                           "complete reward update")
        for name in ACCOUNTS:
            stake, key = self.accounts[name]
            balance, pool = view["rewards"].get(key), view["delegations"].get(key)
            drep = view["gov"]["delegatees"].get(f"key:{key}")
            withdrawals = [{"tx_hash": tx["id"], "amount": str(tx["withdrawals"][stake]),
                            **place(tx)} for tx in found if stake in tx["withdrawals"]]
            withdrawn = sum(int(row["amount"]) for row in withdrawals)
            registrations = []
            for tx in found:
                for certificate in tx["certificates"]:
                    action = REGISTRATIONS.get(certificate["type"])
                    if action and certificate["credential"] == key:
                        registrations.append({
                            "tx_hash": tx["id"], "action": action,
                            "deposit": str(deposit) if action == "registered" else None,
                            **place(tx)})
            route(f"/accounts/{stake}", {
                "stake_address": stake, "active": pool is not None,
                "registered": balance is not None,
                "active_epoch": registrations[-1]["tx_slot"] // EPOCH_SLOTS
                if registrations else None,
                "controlled_amount": str(self.funds.get(f"key:{key}", 0) + (balance or 0)),
                "rewards_sum": str(withdrawn + (balance or 0)),
                "withdrawals_sum": str(withdrawn), "reserves_sum": "0", "treasury_sum": "0",
                "withdrawable_amount": str(balance or 0),
                "pool_id": pool and chain.bech32("pool", bytes.fromhex(pool)),
                "drep_id": drep and (api_epoch.PREDEFINED.get(drep)
                                     or api_epoch.identifier("drep", drep.removeprefix("key:")))})
            route(f"/accounts/{stake}/withdrawals?count=100", withdrawals)
            route(f"/accounts/{stake}/withdrawals?order=desc&count=100", withdrawals[::-1])
            if key in self.initial_stakes:
                # The initial registration has no deposit or last-action epoch.
                initial = {"tx_hash": api_pools.GENESIS_STAKING, "tx_slot": 0, "block_height": 0,
                           "block_time": self.block_time(0)}
                registrations.insert(0, {**initial, "action": "registered", "deposit": None})
                route(f"/accounts/{stake}/delegations?count=1", [{
                    **initial, "active_epoch": 2, "amount": "0",
                    "pool_id": chain.bech32("pool", bytes.fromhex(self.initial_stakes[key]))}])
            route(f"/accounts/{stake}/registrations?count=100", registrations)
            if paid:
                rows = [{"epoch": earned, "amount": str(coin),
                         "pool_id": chain.bech32("pool", bytes.fromhex(to)), "type": kind.lower()}
                        for earned, kind, to, coin in self.earned(key, epoch)]
                route(f"/accounts/{stake}/rewards?count=100", rows)
                route(f"/accounts/{stake}/rewards?order=desc&count=100",
                      sorted(rows, key=lambda row: (-row["epoch"], row["type"] != "leader")))
                if name == "bob":
                    route(f"/accounts/{stake}/rewards?count=1&page=2", rows[1:2])
            if self.complete(epoch):
                # As db-sync: an epoch's stake is the mark snapshot of the boundary before it.
                history = [(number, self.sets[number][key]) for number in sorted(self.sets)
                           if number and key in self.sets[number]]
                if key in self.marks[epoch]:
                    history.append((epoch + 1, self.marks[epoch][key]))
                route(f"/accounts/{stake}/history?count=100", [
                    {"active_epoch": number, "amount": str(coin),
                     "pool_id": chain.bech32("pool", bytes.fromhex(to))}
                    for number, (coin, to) in history])

        address = {key: stake for stake, key in self.accounts.values()}
        credential = {stake: key for key, stake in address.items()}
        for entry in self.transactions:
            tx = next(tx for tx in found if tx["id"] == entry["id"])
            route(f"/txs/{tx['id']}/withdrawals", [
                {"address": to, "amount": str(coin)} for to, coin in
                sorted(tx["withdrawals"].items(), key=lambda item: credential[item[0]])])
            stakes, held = [], 0
            for index, certificate in enumerate(tx["certificates"]):
                if action := REGISTRATIONS.get(certificate["type"]):
                    registers = action == "registered"
                    stakes.append({"cert_index": index, "address": address[certificate["credential"]],
                                   "registration": registers})
                    held += deposit if registers else -deposit
            route(f"/txs/{tx['id']}/stakes", stakes)
            route(f"/txs/{tx['id']}", {
                "slot": tx["slot"], "block_height": tx["height"],
                "block_time": self.block_time(tx["slot"]),
                "withdrawal_count": len(tx["withdrawals"]), "stake_cert_count": len(stakes),
                "delegation_count": sum(c["type"] == "stakeDelegation" and "stakePool" in c
                                        for c in tx["certificates"]),
                "deposit": str(held)},
                lambda body: {field: body[field] for field in (
                    "slot", "block_height", "block_time", "withdrawal_count", "stake_cert_count",
                    "delegation_count", "deposit")})
        return asked


def inside(options, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # no ambient capabilities for the nodes and the CLI
    os.umask(0o077)  # the node refuses keys that others can read
    stock, release, _ = genesis11.pinned_inputs()
    lab = Withdrawals(options, run, stock, release, *api_epoch.stock_inputs(fetch=False))
    binary = options.marrow / "bin/marrow" if options.marrow.is_dir() else options.marrow
    header = {"node": f"cardano-node {vote_cycle.RELEASE}", "ogmios": ogmios7.VERSION,
              "blockfrost_openapi": contracts.load_pins()["sources"]["blockfrost"]["version"],
              "marrow_sha256": reference.sha256(binary), "mode": options.mode,
              "magic": MAGIC, "epoch_slots": EPOCH_SLOTS, "slot_seconds": options.slot,
              "isolation": forkproof.isolation()}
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
    report = api_pools.summary(lab, status, header, extra)
    report["accounts"] = lab.symbolic(lab.totals) if lab.totals else {}
    report["alice_in_the_update_of_epoch_5"] = lab.unpaid
    report["ogmios_7_0_0_difference"] = {
        "request": "queryLedgerState/rewardAccountSummaries",
        "same_as_stock_ogmios": not lab.ogmios_difference,
        "what": "the stock Ogmios 7.0.0 gives 0 rewards to an account that delegates to a DRep "
                "only; Marrow gives the stock ledger's balance",
        "seen": lab.ogmios_difference}
    report["genesis_stake_of_epoch_0_without_history_row"] = lab.epoch0
    report["transactions"] = [{"label": t["label"], "epoch": t["epoch"]} for t in lab.transactions]
    report["not_covered"] = NOT_COVERED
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
    options = parser.parse_args(argv)
    options.marrow = options.marrow.resolve()
    return options


def main(argv):
    options = parse_args(argv)
    if MOUNT_MARK in os.environ:
        return inside(options, Path(os.environ.pop(MOUNT_MARK)))
    genesis11.pinned_inputs()  # fetches the inputs once, while there is still a network
    api_epoch.stock_inputs(fetch=True)
    mount = tempfile.mkdtemp(prefix="marrow-api-withdrawals.")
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
