#!/usr/bin/env python3
"""Governance fork and API recovery on enact_rollback.py's private stock network.

    python3 tools/cluster/api_enact.py --marrow PATH [--slot SECONDS] [--keep DIR]

The same epoch boundary pays a withdrawal on one branch and refunds two deposits on the
other. One branch ratifies the committee, the other the constitution. First run the relay in
`run` mode. Keep an Ogmios acquisition across the switch. Compare the API views with stock
Ogmios 7 and the stock ledger before and after. Kill the relay and restart it from those
same databases in `serve` mode with no peer; the answers must still be those of the winner.
Nothing goes outside the private cluster. The exit statuses are those of enact_rollback.py.
"""
import contextlib
import os
import signal
import sys

import api_epoch
import api_switch
import clients_flow
import cluster
import enact_rollback as fork
import ogmios7
import vote_cycle

METHODS = api_epoch.OGMIOS_QUERIES + ("queryLedgerState/stakePools",)


def answers(session):
    return {method: clients_flow.answer(session, method) for method in METHODS}


class ApiRollback(fork.Rollback):
    def run_argv(self, binary, name, port, config, topology):
        argv = super().run_argv(binary, name, port, config, topology)
        if name != "relay":
            return argv
        api = ["--ogmios-port", str(api_switch.OGMIOS_PORT),
               "--blockfrost-port", str(api_switch.BLOCKFROST_PORT)]
        self.recovery = [binary, "serve", "--cardano-config", config, "--topology", topology,
                         "--data-dir", self.run / name / "db", "--socket-path", self.socket(name),
                         "--bind-addr", "127.0.0.1", "--port", str(port), "--storage-mode", "api",
                         "--peer-sharing=false", *api]
        return [*argv, *api]

    def drive(self):
        executable = ogmios7.binary(clients_flow.cache())
        with contextlib.ExitStack() as self.clients:
            self.ogmios = self.clients.enter_context(contextlib.closing(clients_flow.Endpoint(
                self.run, "reference", self.socket("reference"), self.config / "reference.json",
                executable, api_epoch.STOCK_OGMIOS_PORT)))
            if not self.wait(self.ogmios.connected, 60):
                raise cluster.Failure("stock Ogmios did not connect")
            super().drive()

    def restart(self, label, peerless=False):
        self.nodes["relay"].argv = self.recovery
        super().restart(label, peerless)
        for port in (api_switch.OGMIOS_PORT, api_switch.BLOCKFROST_PORT):
            self.listening("relay", port)

    def compare(self, label, point=None):
        # vote_cycle already fetched and compared all the stock replies at this point.
        self.stock_state, self.balances = super().compare(label, point)
        return self.stock_state, self.balances

    def past_boundary(self, label, side, tip):
        super().past_boundary(label, side, tip)
        point = {"slot": tip[0][0], "id": tip[0][1].hex()}
        self.log(f"{label}: compare API answers of {side} at slot {point['slot']}")
        with self.ogmios.session() as stock:
            acquired = stock.call("acquireLedgerState", {"point": point})
            self.require(f"{label}: stock Ogmios acquires the point",
                         acquired.get("result", {}).get("point") == point)
            expected = answers(stock)
            self.require(f"{label}: stock Ogmios has every answer",
                         not clients_flow.refused(expected), clients_flow.refused(expected))
        if label == "before":
            self.previous, self.old = expected, point
            self.held_view = self.clients.enter_context(api_switch.BuiltIn().session())
            held = self.held_view.call("acquireLedgerState", {"point": point})
            self.check("the client acquires the losing tip", held.get("result", {}).get("point") == point)
            self.check("the initial held answers match stock Ogmios", answers(self.held_view) == expected)
        elif label == "after":
            self.require("the branches have different treasury answers",
                         self.previous["queryLedgerState/treasuryAndReserves"] !=
                         expected["queryLedgerState/treasuryAndReserves"])
            self.check("the held client keeps the losing view across enactment",
                       answers(self.held_view) == self.previous)
            self.check("release the losing point", self.held_view.call("releaseLedgerState").get(
                "result") == {"released": "ledgerState"})
            self.check("release puts that client on the winning view", answers(self.held_view) == expected)
        with api_switch.BuiltIn().session() as fresh:
            now = answers(fresh)
            wrong = [name for name in METHODS if now[name] != expected[name]]
            self.check(f"{label}: a fresh Ogmios client sees the stock branch", not wrong, wrong)
            if side == "far":
                old = fresh.call("acquireLedgerState", {"point": self.old})
                self.check(f"{label}: a client cannot acquire the abandoned branch",
                           old.get("error", {}).get("code") == 2000)
        history = self.blockfrost(label, side, point)
        self.points[label]["apis"] = {"ogmios": len(expected), "blockfrost": len(history),
                                      "mode": self.nodes["relay"].argv[1]}
        if label == "after":
            self.winner = now, history
        elif label == "recovered":
            self.check("a peerless restart in serve mode keeps both complete sets of answers",
                       self.winner == (now, history))

    def blockfrost(self, label, side, point):
        def ready():
            status, data = api_switch.get("/blocks/latest")
            return status == 200 and data.get("hash") == point["id"]

        if not self.wait(ready, 60):
            raise vote_cycle.Stopped(f"{label}: history did not reach the held block")
        results = {}

        def get(path, wanted=200):
            status, body = api_switch.get(path)
            if not self.check(f"{label}: {path} gives {wanted}", status == wanted, status):
                raise vote_cycle.Stopped(f"{label}: unexpected status for {path}")
            results[path] = body
            return body

        pots = self.stock_state["accountState"]
        supply = get("/network")["supply"]
        self.check(f"{label}: the treasury and reserves are the ledger's",
                   all(supply[key] == str(pots[key]) for key in ("treasury", "reserves")))
        params = get("/epochs/latest/parameters")
        self.check(f"{label}: the parameter change reached the history",
                   params["max_tx_size"] == self.stock_state["govState"]["currentPParams"]["maxTxSize"])
        pending = self.stock_state["ratifyState"]["enacted"]["actions"]
        for branch, (name, ballots) in fork.BRANCHES.items():
            txid = self.branch_txs[branch][1]
            get(f"/txs/{txid}", 200 if side == branch else 404)
            account = get(f"/accounts/{self.accounts[name][0]}")
            reward = self.balances[name]
            self.check(f"{label}: {name} has its ledger registration and reward balance",
                       (account["registered"], account["withdrawable_amount"]) ==
                       (reward is not None, str(reward or 0)))
            action = self.ids[ballots[0][0]]
            path = f"/governance/proposals/{api_epoch.gov_action_id(action)}"
            self.check(f"{label}: ratification of {branch}'s action follows the ledger",
                       get(path)["ratified_epoch"] == (4 if action in pending else None))
            rows = get(path + "/votes")
            self.check(f"{label}: votes for {branch}'s action come only from its branch",
                       [v["tx_hash"] for v in rows] == ([txid] * len(ballots) if branch == side else []))
        return results


def main(argv):
    if "--help" in argv or "-h" in argv:
        print(__doc__)
        return 0
    if not vote_cycle.parse_args(argv).marrow:
        raise SystemExit("--marrow is required")
    if vote_cycle.MOUNT_MARK not in os.environ:
        ogmios7.binary(clients_flow.cache(), fetch=True)
    return vote_cycle.main(argv, ApiRollback, __file__)


if __name__ == "__main__":
    for sig in cluster.SIGNALS:
        signal.signal(sig, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stopped:
        sys.exit(128 + stopped.signum)
