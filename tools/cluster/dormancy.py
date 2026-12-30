#!/usr/bin/env python3
"""Conway governance over time on a private network, compared at named points (M3).

    dormancy.py [--marrow PATH] [--slot SECONDS] [--keep DIR]

A second scenario for vote_cycle.py's network, keys, transactions and comparisons. Its genesis
also has DRep activity 2 epochs, committee minimum size 2 and maximum term 8 epochs; the action
lifetime is 4 epochs. drep3 and drep4 get the vote delegations of the genesis delegators.

Epochs:
  0      drep3 and drep4 register
  1-2    no proposal: dormant epochs. drep5 registers, drep3 updates; SIGKILL and restart
  3      drep4's expiry is past, but dormancy keeps it active. A committee update: new terms for
         cc1 and cc3, new cc4 and cc6, cc2 removed, threshold 3/4
  4-6    drep4 blocks the update until it expires; members to be authorize hot keys
  7-8    expired members vote, but their votes leave the ratio
  8-9    a withdrawal that the committee cannot ratify below its minimum size
  9-11   no confidence, with drep4's vote and a default SPO vote, removes the committee
  11-13  a new committee, first delayed by a term over the maximum; a DRep retires and registers
         again; SIGKILL and restart with the update pending
  14-16  a member resigns, one changes its hot key; a parameter change passes after its lifetime
  17     dormant again: an update revives drep4, drep6 registers; SIGKILL and restart
  18     a proposal ends the dormancy; vote_cycle.py's final comparisons and peerless restart

At each point both nodes answer the queries of tools/state/gov_compare.py and give their whole
ledger state, rewards and deposits. "boundaries" (in "points") lists each time boundary: where the
stock node showed it and where the target differed there, or "not observed". The output and the
exit status are vote_cycle.py's.
"""
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vote_cycle  # noqa: E402  the network, keys, transactions, comparisons and report
import cluster  # noqa: E402
import ledgerstate  # noqa: E402
import n2c  # noqa: E402

EPOCH_SLOTS = vote_cycle.EPOCH_SLOTS
NEW_TERMS = {"cc1": 7, "cc3": 6, "cc4": 8, "cc6": 14}  # cc1 and cc3 change, cc4 and cc6 are new
BACK_TERMS = {"cc1": 18, "cc2": 20, "cc5": 21}  # 21 is over the maximum until epoch 13


class Dormancy(vote_cycle.Lifecycle):
    def __init__(self, args, run, stock, release):
        super().__init__(args, run, stock, release)
        self.seen = {}  # boundary: the labels of the points and transactions that showed it
        self.raw = b""  # the reference's DebugNewEpochState at the last compared point
        self.names = {}  # a credential as gov_compare names it: the name of its key

    # Genesis, keys and proposals

    def make_chain(self):
        super().make_chain()
        self.edit_genesis("conway", lambda genesis: genesis.update(
            dRepActivity=2, committeeMinSize=2, committeeMaxTermLength=8))

    def make_keys(self):
        super().make_keys()
        for name in ("delegator1", "delegator2", "delegator3"):
            self.stem[name] = self.run / f"testnet/stake-delegators/{name}/staking"
        for name in ("drep5", "drep6"):
            self.new_key(name, "governance", "drep", "key-gen")
        self.stem["drep4"] = self.stem["sleeper"]  # vote_cycle registers it; votes need a drep name
        for name in ("cc5", "cc6"):
            self.new_key(name, "governance", "committee", "key-gen-cold",
                         flags=("--cold-verification-key-file", "--cold-signing-key-file"))
        for name in ("cc5-hot", "cc5-hot2", "cc6-hot"):
            self.new_key(name, "governance", "committee", "key-gen-hot")
        self.names = {f"key:{self.hash(name)}": name for name in self.stem
                      if name.startswith(("drep", "cc"))}

    def setup(self):
        super().setup()
        delegators = ["delegator1", "delegator2", "delegator3"]
        self.transact("delegate-0", signers=delegators, certificates=[
            self.delegation(name, drep)
            for name, drep in zip(delegators, ("drep3", "drep4", "drep1"))])

    def action_file(self, name):
        """The proposal `name`; as in vote_cycle.py, its anchor URL names it."""
        def added(terms):
            return [part for member, term in terms.items() for part in (
                "--add-cc-cold-verification-key-file", self.vkey(member), "--epoch", term)]

        command, previous, *flags = {
            "c1": ("update-committee", None, "--remove-cc-cold-verification-key-file",
                   self.vkey("cc2"), *added(NEW_TERMS), "--threshold", "0.75"),
            "pc1": ("create-protocol-parameters-update", None, "--max-collateral-inputs", 4),
            "tw": ("create-treasury-withdrawal", None, "--funds-receiving-stake-verification-key-file",
                   self.vkey("payee"), "--transfer", vote_cycle.WITHDRAWAL),
            "nc": ("create-no-confidence", "c1"),
            "r": ("update-committee", "nc", *added(BACK_TERMS), "--threshold", "0.75"),
            "pc2": ("create-protocol-parameters-update", "pc1", "--max-collateral-inputs", 5),
            "x": ("create-info", None),
            "y": ("create-info", None),
        }[name]
        if previous:
            tx, index = self.ids[previous].split("#")
            flags = ["--prev-governance-action-tx-id", tx, "--prev-governance-action-index",
                     index, *flags]
        out = self.run / "files" / f"{name}.action"
        self.cli("conway", "governance", "action", command, "--testnet",
                 "--governance-action-deposit", self.deposits["action"],
                 "--deposit-return-stake-verification-key-file", self.vkey("proposer"),
                 "--anchor-url", f"{vote_cycle.ANCHOR_URL}/{name}",
                 "--anchor-data-hash", self.anchor, *flags, "--out-file", out)
        return out

    # What the stock node shows

    def held(self, name, point):
        dump, state = super().held(name, point)
        if name == "reference":
            self.raw = state["new-epoch-state"]
        return dump, state

    def voting(self):
        """(dormant epochs, {DRep key: stored expiry}) of the reference's VState at the point."""
        state = ledgerstate.record(n2c.decode(self.raw), 7, "NewEpochState")[3]
        ledger = ledgerstate.record(state, 4, "EpochState")[1]
        certificates = ledgerstate.record(ledger, 2, "LedgerState")[0]
        voting = ledgerstate.record(certificates, 3, "CertState")[0]
        dreps, _, dormant = ledgerstate.record(voting, 3, "VState")
        return dormant, {f"key:{key[1].hex()}": entry[0] for key, entry in dreps.items()}

    def expiries(self, state):
        """{DRep: (stored expiry, expiry that the DRep state query answers)}"""
        stored = self.voting()[1]
        return {self.names.get(key, key): (stored.get(key), entry["expiry"])
                for key, entry in state["drepState"].items()}

    def seats(self, state):
        """{committee member: (status, next epoch change, term, hot key or "resigned")}"""
        found = {}
        for key, member in state["committeeState"]["members"].items():
            hot = member["hot"]
            hot = "resigned" if isinstance(hot, dict) else hot and self.names.get(hot, hot)
            found[self.names.get(key, key)] = (member["status"], member["nextEpochChange"],
                                               member["expiry"], hot)
        return found

    def observed(self, state):
        actions = {ident: name for name, ident in self.ids.items()}
        ratify = state["ratifyState"]
        return {
            "dormant": self.voting()[0],
            "drep_expiry_stored_answered": self.expiries(state),
            "committee": self.seats(state),
            "votes": {actions.get(ident, ident): {
                self.names.get(voter, voter): vote
                for voter, vote in (entry["committeeVotes"] | entry["drepVotes"]).items()}
                for ident, entry in state["govState"]["proposals"]["actions"].items()},
            "next": {"enacted": [actions.get(i, i) for i in ratify["enacted"]["order"]],
                     "expired": [actions.get(i, i) for i in ratify["expired"]],
                     "delayed": ratify["delayed"]}}

    def look(self, label, boundaries=lambda state: {}, **expected):
        """vote_cycle.py's point, with the time boundaries that the stock node shows there."""
        def more(state):
            self.points[label]["observed"] = self.observed(state)
            shown = boundaries(state)
            for name, holds in shown.items():
                labels = self.seen.setdefault(name, [])
                if holds:
                    labels.append(label)
            return shown

        self.point(label, more=more, **expected)

    def via_target(self, boundary):
        """The last transaction shows `boundary` if the target got it first."""
        entry = self.transactions[-1]
        labels = self.seen.setdefault(boundary, [])
        if entry["through"] == "relay":
            labels.append(entry["label"])

    def relay_ready(self, epoch):
        """Wait until the reference asks the target for transactions, but not past `epoch`."""
        def ready():
            if time.monotonic() - self.proxy.opened[-1] >= vote_cycle.RELAY_AGE:
                return True
            tip = self.tip("reference")
            return tip and tip[0] and tip[0][0] >= epoch * EPOCH_SLOTS + 100

        self.wait(ready, vote_cycle.RELAY_AGE)

    # The scenario

    def drive(self):
        expiry = lambda s, *names: [self.expiries(s).get(n) for n in names]  # noqa: E731
        seat = lambda s, name: self.seats(s).get(name, (None,) * 4)  # noqa: E731
        dormant = lambda count: self.voting()[0] == count  # noqa: E731
        unratified = lambda s: not s["ratifyState"]["enacted"]["order"]  # noqa: E731
        epoch = lambda s: s["committeeState"]["epoch"]  # noqa: E731
        key_deposit = ("--key-reg-deposit-amt", self.deposits["drep"])

        self.enter(0)
        self.setup()
        self.look("setup", lambda s: {
            "a DRep registers for its activity": expiry(s, "drep3", "drep4") == [(2, 2)] * 2})
        self.done_in(0)

        # Dormant epochs: no proposal until epoch 3.
        self.enter(1)
        self.look("dormant-1", lambda s: {
            "the DRep state query adds the dormant epochs":
                dormant(1) and expiry(s, "drep4") == [(2, 3)]})
        self.transact("certificates-1", signers=["drep5", "drep3"], certificates=[
            self.drep_certificate("drep5", "registration", *key_deposit),
            self.drep_certificate("drep3", "update")])
        self.look("registered-1", lambda s: {
            "a registration and an update in dormancy subtract the dormant epochs":
                expiry(s, "drep3", "drep5") == [(2, 3)] * 2})
        self.done_in(1)

        self.enter(2)
        self.look("dormant-2", lambda s: {
            "dormant epochs add up": dormant(2) and expiry(s, "drep5") == [(2, 4)]})
        self.restart("restart-dormant")
        self.look("dormant-restarted", lambda s: {"a restart keeps the dormant epochs": dormant(2)})
        self.done_in(2)

        self.enter(3)
        self.look("dormant-3", lambda s: {
            "dormancy keeps a DRep active past its stored expiry":
                expiry(s, "drep4") == [(2, 5)]})
        self.propose("propose-c1", ["c1"])
        self.transact("authorize-3", signers=["cc4", "cc6"],
                      certificates=[self.hot_key("cc4"), self.hot_key("cc6")])
        self.vote("votes-c1", [("c1", "drep3", "yes"), ("c1", "pool1", "yes"),
                               ("c1", "pool2", "yes"), ("c1", "pool3", "no")])
        self.look("woken", live=["c1"], boundaries=lambda s: {
            "a proposal ends dormancy and adds it to each unexpired DRep":
                dormant(0) and expiry(s, "drep3", "drep4", "drep5") == [(5, 5)] * 3,
            "a member to be authorizes a hot key":
                seat(s, "cc4") == ("Unrecognized", "ToBeRemoved", None, "cc4-hot")})
        self.done_in(3)

        # drep4 blocks the update while it is active.
        self.enter(4)
        self.look("c1-blocked", live=["c1"], boundaries=lambda s: {
            "an unexpired DRep that does not vote counts as no":
                unratified(s) and expiry(s, "drep4") == [(5, 5)],
            "the boundary drops the hot key of a member to be": "cc4" not in self.seats(s)})
        self.vote("votes-c1-4", [("c1", "drep3", "yes")], through="relay")
        self.done_in(4)

        self.enter(5)
        self.look("c1-expiry-epoch", live=["c1"], boundaries=lambda s: {
            "a DRep counts in its expiry epoch":
                unratified(s) and epoch(s) == 5 and expiry(s, "drep4") == [(5, 5)]})
        self.vote("votes-c1-5", [("c1", "drep3", "yes")], through="relay")
        self.done_in(5)

        self.enter(6)
        ratified = {"live": ["c1"], "pending": ["c1"], "delayed": True}
        self.look("c1-ratified", **ratified, boundaries=lambda s: {
            "an expired DRep leaves the ratio": epoch(s) == 6 and expiry(s, "drep4") == [(5, 5)],
            "a new term reads TermAdjusted": seat(s, "cc1")[1] == {"TermAdjusted": 7},
            "a term changed to the current epoch reads ToBeExpired":
                seat(s, "cc3")[1] == "ToBeExpired",
            "a removed member reads ToBeRemoved": seat(s, "cc2")[1] == "ToBeRemoved",
            "a new member reads ToBeEnacted":
                seat(s, "cc6")[:2] == ("Unrecognized", "ToBeEnacted")})
        self.transact("authorize-6", signers=["cc4", "cc6"], through="relay",
                      certificates=[self.hot_key("cc4"), self.hot_key("cc6")])
        self.via_target("the target admits hot keys of members to be")
        self.look("c1-authorized", **ratified, boundaries=lambda s: {
            "a member to be with a hot key reads ToBeEnacted":
                seat(s, "cc4") == ("Unrecognized", "ToBeEnacted", None, "cc4-hot")})
        self.done_in(6)

        # Terms end: cc3 after epoch 6, cc1 after 7, cc4 after 8.
        self.enter(7)
        self.look("c1-enacted", returned=1, boundaries=lambda s: {
            "an enactment that leaves no proposal starts a dormant epoch": dormant(1),
            "a member in its last epoch reads ToBeExpired":
                seat(s, "cc1") == ("Active", "ToBeExpired", 7, "cc1-hot"),
            "a member past its term reads Expired":
                seat(s, "cc3") == ("Expired", "NoChangeExpected", 6, "cc3-hot"),
            "a new member keeps the hot key that it gave before taking office":
                seat(s, "cc4") == ("Active", "NoChangeExpected", 8, "cc4-hot")
                and "cc2" not in self.seats(s),
            "dormancy does not revive an expired DRep":
                expiry(s, "drep3", "drep4") == [(7, 8), (5, 5)]})
        self.propose("propose-pc1", ["pc1"])
        self.vote("votes-pc1", [("pc1", "cc1", "no"), ("pc1", "cc3", "no"), ("pc1", "cc4", "yes"),
                                ("pc1", "cc6", "yes"), ("pc1", "drep3", "yes")], through="relay")
        self.via_target("the target admits the vote of an expired member")
        self.look("pc1-voted", live=["pc1"], returned=1, boundaries=lambda s: {
            "the vote of an expired member is recorded": len(
                s["govState"]["proposals"]["actions"][self.ids["pc1"]]["committeeVotes"]) == 4})
        self.done_in(7)

        self.enter(8)
        self.look("pc1-ratified", live=["pc1"], pending=["pc1"], returned=1, boundaries=lambda s: {
            "expired members leave the committee ratio":
                seat(s, "cc1")[0] == seat(s, "cc3")[0] == "Expired"})
        self.propose("propose-tw", ["tw"])
        self.vote("votes-tw", [("tw", "cc4", "yes"), ("tw", "cc6", "yes"),
                               ("tw", "drep3", "yes")], through="relay")
        self.done_in(8)

        self.enter(9)
        self.look("tw-committee-too-small", live=["tw"], returned=2, boundaries=lambda s: {
            "a committee below its minimum size after an expiry ratifies nothing":
                unratified(s) and seat(s, "cc4")[0] == "Expired" and seat(s, "cc6")[0] == "Active",
            "the ratified parameter change applies":
                s["govState"]["currentPParams"]["maxCollateralInputs"] == 4})
        self.propose("propose-nc", ["nc"])
        self.vote("votes-nc", [("nc", "drep3", "yes"), ("nc", "drep4", "yes"),
                               ("nc", "pool1", "yes"), ("nc", "pool3", "no")], through="relay")
        self.via_target("the target admits the vote of an expired DRep")
        self.look("nc-voted", live=["tw", "nc"], returned=2, boundaries=lambda s: {
            "a vote revives an expired DRep": expiry(s, "drep4") == [(11, 11)]})
        self.done_in(9)

        self.enter(10)
        self.look("nc-ratified", live=["tw", "nc"], pending=["nc"], delayed=True, returned=2,
                  boundaries=lambda s: {
                      "no confidence passes with a default SPO vote":
                          s.get(f"defaultVote/{self.hash('pool2')}") == "noConfidence",
                      "every member reads ToBeRemoved":
                          [v[1] for v in self.seats(s).values()] == ["ToBeRemoved"] * 4})
        self.done_in(10)

        # No committee. The new one has a term over the maximum until epoch 13.
        self.enter(11)
        self.look("nc-enacted", live=["tw"], returned=3, boundaries=lambda s: {
            "no confidence removes the committee and its hot keys":
                s["govState"]["committee"] is None and not self.seats(s)})
        self.propose("propose-r", ["r", "pc2", "x"])
        back = ["cc1", "cc2", "cc5"]
        ballots = [("r", "drep3", "yes"), ("r", "pool1", "yes"), ("r", "pool3", "yes"),
                   ("r", "pool2", "no"), ("pc2", "drep3", "yes"), ("pc2", "drep5", "yes")]
        self.transact("votes-11", certificates=[self.hot_key(name) for name in back],
                      votes=[self.vote_file(*ballot) for ballot in ballots],
                      signers=[*back, "drep3", "drep5", "pool1", "pool2", "pool3"], through="relay")
        self.via_target("the target admits hot keys of members to be with no committee")
        waiting = ["tw", "r", "pc2", "x"]
        self.look("r-proposed", live=waiting, returned=3, boundaries=lambda s: {
            "members to be show their hot keys with no committee":
                seat(s, "cc5") == ("Unrecognized", "ToBeRemoved", None, "cc5-hot")})
        self.done_in(11)

        self.enter(12)
        self.look("r-term-too-long", live=waiting, returned=3, boundaries=lambda s: {
            "a term over the maximum delays the update": unratified(s) and epoch(s) == 12,
            "the boundary drops the hot keys of members to be": not self.seats(s)})
        self.vote("votes-r-12", [("r", "drep3", "yes")], through="relay")
        self.transact("retire-register-12", signers=["drep5"], through="relay", certificates=[
            self.drep_certificate("drep5", "retirement", "--deposit-amt", self.deposits["drep"]),
            self.drep_certificate("drep5", "registration", *key_deposit)])
        self.via_target("the target admits a DRep that retires and registers again at once")
        self.look("registered-again", live=waiting, returned=3, boundaries=lambda s: {
            "a DRep that retires and registers again": expiry(s, "drep5") == [(14, 14)]})
        self.done_in(12)

        self.enter(13)
        pending = {"live": waiting, "pending": ["r"], "expiring": ["tw"], "delayed": True,
                   "returned": 3}
        self.look("r-ratified", **pending, boundaries=lambda s: {
            "the update passes when its terms fit": epoch(s) == 13,
            "members to be read ToBeEnacted with no committee":
                {n: v[:2] for n, v in self.seats(s).items()}
                == dict.fromkeys(back, ("Unrecognized", "ToBeEnacted"))})
        self.transact("authorize-13", signers=back, through="relay",
                      certificates=[self.hot_key(name) for name in back])
        self.via_target("the target admits hot keys of members to be")
        self.restart("restart-pending")
        self.look("pending-restarted", **pending, boundaries=lambda s: {
            "a restart keeps a pending committee and the keys of its members to be":
                seat(s, "cc5") == ("Unrecognized", "ToBeEnacted", None, "cc5-hot")})
        self.done_in(13)

        # pc2 gets committee votes in its last two epochs.
        self.enter(14)
        office = {"live": ["pc2", "x"], "returned": 5}
        self.look("reinstated", **office, boundaries=lambda s: {
            "the new committee takes office with its keys":
                s["committeeState"]["threshold"] == "3/4"
                and {n: (v[0], v[3]) for n, v in self.seats(s).items()}
                == {n: ("Active", f"{n}-hot") for n in back}})
        self.vote("votes-pc2-14", [("pc2", "cc1", "yes"), ("pc2", "cc2", "no"),
                                   ("pc2", "cc5", "yes"), ("pc2", "drep3", "yes")])
        self.transact("resign-rotate-14", signers=["cc2", "cc5"], certificates=[
            self.committee_certificate("cc2", "cold-key-resignation"),
            self.committee_certificate("cc5", "hot-key-authorization",
                                       "--hot-verification-key-file", self.vkey("cc5-hot2"))])
        self.stem["cc5-hot"] = self.stem["cc5-hot2"]  # cc5 signs with its new key from here
        self.look("rotated", **office, boundaries=lambda s: {
            "a resignation and a new hot key":
                seat(s, "cc2")[3] == "resigned" and seat(s, "cc5")[3] == "cc5-hot2"})
        self.done_in(14)

        self.enter(15)
        self.look("old-key-ignored", **office, boundaries=lambda s: {
            "the vote of a replaced hot key does not count": unratified(s) and epoch(s) == 15})
        self.relay_ready(15)
        self.vote("votes-pc2-15", [("pc2", "cc5", "yes")], through="relay")
        self.via_target("the target admits a vote in the last voting epoch")
        self.done_in(15)

        self.enter(16)
        self.look("passed-late", live=["pc2", "x"], pending=["pc2"], expiring=["x"], returned=5,
                  boundaries=lambda s: {
                      "a resigned member leaves the ratio and an action passes after its lifetime":
                          epoch(s) == 16 and seat(s, "cc2")[3] == "resigned",
                      "proposals past their lifetime leave the epoch dormant": dormant(1)})
        self.done_in(16)

        self.enter(17)
        self.look("all-gone", returned=7, boundaries=lambda s: {
            "a second dormancy does not revive expired DReps":
                expiry(s, "drep3", "drep4", "drep5") == [(16, 18), (11, 11), (14, 14)],
            "the late parameter change applies":
                s["govState"]["currentPParams"]["maxCollateralInputs"] == 5})
        self.transact("certificates-17", signers=["drep4", "drep6"], through="relay",
                      certificates=[self.drep_certificate("drep4", "update"),
                                    self.drep_certificate("drep6", "registration", *key_deposit)])
        self.via_target("the target admits DRep certificates in dormancy")
        revived = lambda s: expiry(s, "drep4", "drep6") == [(17, 19)] * 2  # noqa: E731
        self.look("revived", returned=7, boundaries=lambda s: {
            "an update revives an expired DRep in dormancy": revived(s)})
        self.restart("restart-revived")
        self.look("revived-restarted", returned=7, boundaries=lambda s: {
            "a restart keeps certificates made in dormancy": revived(s) and dormant(2)})
        self.done_in(17)

        self.enter(18)
        self.propose("propose-y", ["y"])
        woken = {"live": ["y"], "returned": 7}
        self.look("woken-again", **woken, boundaries=lambda s: {
            "the next proposal ends the dormancy again": dormant(0)
            and expiry(s, "drep3", "drep4", "drep5", "drep6")
            == [(19, 19), (20, 20), (14, 14), (20, 20)]})
        self.finish(woken)

    def execute(self):
        try:
            super().execute()
        finally:  # also a stopped run names what it showed
            def differs(label):
                return not all(ok for name, ok in self.checks.items()
                               if name.startswith(f"{label}: "))

            self.points["boundaries"] = {
                name: {"at": labels, "target_differs_at": list(filter(differs, labels))}
                if labels else "not observed" for name, labels in self.seen.items()}


def main(argv):
    vote_cycle.__doc__ = __doc__  # parse_args describes this scenario
    return vote_cycle.main(argv, Dormancy, __file__)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
