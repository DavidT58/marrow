#!/usr/bin/env python3
"""A real rollback across the enactment of governance actions, on a private node 11 network (M4).

    enact_rollback.py [--marrow PATH] [--slot SECONDS] [--keep DIR]

The chain, keys, funds and namespaces are those of vote_cycle.py: new, disposable, loopback only.
Two stock producers, "near" with pool 1 and "far" with pools 2 and 3, know each other only through
the two relays: a stock node, the control, and the target (Marrow with --marrow, else a second
stock node), each on its own proxies. Epochs of 150 slots, k = 5, f = 0.5; nothing in the ledger
or a snapshot is forced.

  epoch 2  a parameter change, a treasury withdrawal, a committee update and a constitution are
           proposed; DReps, pools and committee vote for the first two
  epoch 3  both are ratified: compare. The producers are cut apart before the boundary, at a slot
           from the stock leader schedule, and each side gets one transaction on the same output:
             near: the proposer deregisters, the committee update gets its votes
             far:  the payee deregisters, the constitution gets its votes
  epoch 4  the near branch crosses the boundary: the withdrawal is paid, the deposits of the two
           enacted actions stay in the treasury, the committee update is ratified next. The relays
           stop hearing of it at most k blocks past the fork point: compare, and hold a state query
           session and chain readers at its tip. Then they hear of the longer far branch, which
           crossed the boundary too, and switch: the withdrawal stays in the treasury, the
           deposits return, the constitution is ratified next. Compare, SIGKILL the target,
           restart it with no peer, compare again
  epoch 5  the far branch enacts the constitution: compare once more

A comparison is vote_cycle.py's: gov_compare.py's answers, the whole ledger state, the rewards
and the deposits of both relays at one point. Also compared: the blocks past the fork point, the
held session, the readers' events, point acquisitions and the mempools.

stdout: one JSON report. Exit status: 0 all checks pass, 1 the target fails a check, 2
inconclusive, the stock chain did not take the planned shape (run again), 125 the lab fails.
"""
import http.server
import json
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vote_cycle as votes  # noqa: E402  the lifecycle and its comparisons; sets sys.path
import cluster  # noqa: E402
import forkproof  # noqa: E402  partitioned links and the anchor server
import genesis11  # noqa: E402
import gov_compare  # noqa: E402
import n2c  # noqa: E402
import peers  # noqa: E402
import probes  # noqa: E402  held sessions, chain readers, block ranges

probes.VERSION = votes.VERSION  # node 11.2.4 offers only NodeToClientV_23
MAGIC = genesis11.MAGIC
BOUNDARY = 4 * votes.EPOCH_SLOTS  # the parameter change and the withdrawal are enacted here
POOLS = {"near": (1,), "far": (2, 3)}  # the pools of each producer
RELAYS = votes.NODES  # the stock control, "reference", and the target, "relay"
PORTS = {"near": genesis11.PRODUCER_PORT, "far": genesis11.PRODUCER_PORT + 1,
         "reference": genesis11.REFERENCE_PORT, "relay": genesis11.TARGET_PORT}
ENACTED = ("param-a", "treasury")
ACTIONS = (*ENACTED, "committee", "constitution")
FIRST_VOTES = [b for b in votes.VOTES_2
               if b[0] in ENACTED and b != ("treasury", "drep2", "no")]
FIRST_VOTES.append(("treasury", "drep2", "yes"))
# Per side: the reward account that it deregisters, and its votes, in one transaction.
BRANCHES = {"near": ("proposer", [b for b in votes.VOTES_3 if b[0] == "committee"]),
            "far": ("payee", [b for b in votes.VOTES_3 if b[0] == "constitution"])}
# Per side, past the boundary: ratified for the next one, deposits returned, withdrawal paid.
OUTCOMES = {"near": ("committee", 0, votes.WITHDRAWAL), "far": ("constitution", 2, 0)}
READERS = ("idle at the old tip", "awaiting at the old tip", "at the fork point")
LABELS = {"reference": "the control", "relay": "the target"}


class Uplinks:
    """Every connection between the target and the producers, as the one peer that
    Lifecycle.restart takes away."""

    def __init__(self, links):
        self.links = links

    @property
    def live(self):
        return [client for link in self.links for client in link.live]

    def down(self):
        for link in self.links:
            link.down()

    def up(self):
        for link in self.links:
            link.up()


class Rollback(votes.Lifecycle):
    # The network: vote_cycle.py's genesis, its "producer" split in two.

    def make_chain(self):
        super().make_chain()
        rows = json.loads(self.bulk.read_bytes())  # the credentials of one pool each
        self.bulks = {side: self.bulk.with_name(f"bulk-{side}.json") for side in POOLS}
        for side, pools in POOLS.items():
            self.bulks[side].write_text(json.dumps([rows[i - 1] for i in pools]))

    def plan(self):
        self.nodes, self.branch_txs, self.treasury = {}, {}, {}
        for n, side in enumerate(POOLS):
            # Target to producer and back, control to producer and back.
            ends = (PORTS[side], PORTS["relay"], PORTS[side], PORTS["reference"])
            self.links[side] = [forkproof.PartitionLink(4000 + 100 * i + n, to, 0.005)
                                for i, to in enumerate(ends)]
            self.stock_node(side, PORTS[side], [4100 + n, 4300 + n],
                            ["--bulk-credentials-file", self.bulks[side]])
        self.proxy = Uplinks([link for links in self.links.values() for link in links[:2]])
        self.stock_node("reference", PORTS["reference"], [4200, 4201])
        if not self.args.marrow:
            self.stock_node("relay", PORTS["relay"], [4000, 4001])
            return
        config, topology = self.write_node("relay", [4000, 4001])
        argv = self.run_argv(self.marrow_bin, "relay", PORTS["relay"], config, topology)
        self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv, self.marrow_env)

    def execute(self):
        self.make_chain()
        if self.args.marrow:
            self.prepare_marrow()
        self.plan()
        self.make_keys()
        if self.args.marrow:
            self.write_manifest()
            checked = self.check_config()
            if not self.check("marrow check-config accepts the launch", checked["pass"], checked):
                raise votes.Stopped("check-config")
        server = http.server.ThreadingHTTPServer(("127.0.0.1", forkproof.ANCHOR_PORT),
                                                 forkproof.Anchor)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.anchor = self.cli("hash", "anchor-data", "--text", forkproof.ANCHOR.decode()).strip()
        for node in self.nodes.values():
            node.start()
        for name in self.nodes:
            self.listening(name, PORTS[name])
        self.drive()

    def send(self, signed, name):
        """The "producer" of vote_cycle.py is both halves here: one of them is enough."""
        if name != "producer":
            return super().send(signed, name)
        refused = [votes.Lifecycle.send(self, signed, side) for side in POOLS if side in self.nodes]
        return None if None in refused else refused[0]

    def submit(self, label, signed, txid, through):
        if through == "hold":  # the transaction of a branch: for after the cut
            self.branch_txs[label] = signed, txid
        else:
            super().submit(label, signed, txid, through)

    def require(self, name, ok, detail=None):
        """A shape of the stock chain without which the rest proves nothing."""
        self.expect(name, ok, detail)
        if not ok:
            raise cluster.Failure(f"inconclusive: {name}")

    def height(self, name):
        """(blocks, tip slot) of the node, zeros while it gives no answer."""
        tip = self.tip(name)
        return (tip[1], tip[0][0]) if tip and tip[0] else (0, 0)

    def tips(self):
        return {name: str(self.tip(name)) for name in self.nodes}

    # The fork

    def leader_slots(self, pool):
        keys = self.run / f"testnet/pools-keys/pool{pool}"
        ident = self.cli("conway", "stake-pool", "id", "--cold-verification-key-file",
                         keys / "cold.vkey", "--output-hex").strip()
        found = self.cli("conway", "query", "leadership-schedule", "--genesis",
                         self.genesis["shelley"][0], "--stake-pool-id", ident,
                         "--vrf-signing-key-file", keys / "vrf.skey", "--current",
                         "--output-json", "--socket-path", self.socket("reference"),
                         "--testnet-magic", MAGIC)
        return [entry["slotNumber"] for entry in json.loads(found)]

    def cut_slot(self):
        """The latest slot after which, by the stock leader schedule, both sides lead a block
        before the boundary, late enough for their transaction, and the near side at most three:
        that branch then crosses the boundary at most four blocks past the fork point."""
        near, far = ({slot for pool in pools for slot in self.leader_slots(pool)}
                     for pools in POOLS.values())
        first = int((time.time() - self.start) / self.slot) + 10
        for cut in range(BOUNDARY - 5, first, -1):
            ahead = [slot for slot in near if cut < slot < BOUNDARY]
            if (1 <= len(ahead) <= 3 and max(ahead) >= cut + 3
                    and any(cut + 3 <= slot < BOUNDARY for slot in far)):
                return cut
        self.log(f"no cut: near leads {sorted(s for s in near if first < s < BOUNDARY)}, far "
                 f"{sorted(s for s in far if first < s < BOUNDARY)}")
        return None

    def split(self):
        """Cut the producers apart and give each side its transaction; the tip at the cut."""
        cut = self.cut_slot()
        self.require("the leader schedule has a cut for both branches", cut)
        cut_at = self.start + (cut + 0.5) * self.slot
        boundary = self.start + BOUNDARY * self.slot

        def one_tip():
            if cut_at <= time.time() < boundary:
                tips = {self.tip(name) for name in self.nodes}
                return len(tips) == 1 and tips.pop()
            return None

        # A 150-slot epoch can last longer than 90 seconds. The branches
        # must split before enactment, not within a fixed time of ratification.
        fork = self.wait(one_tip, max(0, boundary - time.time()))
        self.require("every node holds one chain at the cut", fork, self.tips())
        for link in self.links["far"]:
            link.rule = forkproof.partitioned
        self.log(f"cut the far producer off after the block of slot {fork[0][0]}")
        near, far = (self.branch_txs[side][0] for side in ("near", "far"))
        refused = self.send(near, "relay")  # first: nothing else brought it there
        self.check("the target admits the transaction of the near side", not refused, refused)
        for name in ("reference", "near"):
            self.send(near, name)  # refused where the target's copy got there first
        refused = self.send(far, "far")
        self.require("the far producer admits its transaction", not refused, refused)
        return fork

    def freeze(self, side):
        """Stop the relays hearing of new blocks of `side` once they hold one chain: its tip."""
        for _ in range(5):
            for link in self.links[side]:
                link.rule = forkproof.announcements
            self.pause(1.5)  # what was announced arrives
            if (tip := self.tip("relay")) and tip == self.tip("reference"):
                return tip
            for link in self.links[side]:
                link.deliver()
            self.pause(0.5)
        self.check("the target holds the control's chain", False, self.tips())
        raise votes.Stopped("the target does not hold the control's chain")

    def branch(self, name, fork, tip):
        """The bytes of the blocks that the node serves past the fork point up to `tip`."""
        return probes.chain_bytes(PORTS[name], MAGIC, list(fork[0]), list(tip[0]))[1:]

    # The views of clients that span the switch

    def hold(self, fork, old):
        """On both relays a state query session at the old tip, with its answers to every
        governance, ledger state and account query, and chain readers."""
        accounts = n2c.account_queries([(0, bytes.fromhex(key))
                                        for _, key in self.accounts.values()])
        asked = [*gov_compare.QUERIES.items(), ("new epoch state", n2c.NEW_EPOCH_STATE),
                 *zip(("rewards", "deposits"), accounts)]
        held, readers = {}, {}
        for name in RELAYS:
            session = probes.session(self.socket(name), MAGIC, list(old[0]))
            held[name] = session, probes.answers(session, asked)
            for label in READERS:
                reader = readers[name, label] = probes.ChainReader(self.socket(name), MAGIC)
                reader.seek(list((fork if label == "at the fork point" else old)[0]))
                if label.startswith("awaiting"):
                    judge = self.check if name == "relay" else self.expect
                    judge(f"the awaiting reader of {LABELS[name]} is at its tip",
                          reader.step(5) == ("await",))
        differ = probes.different(held["reference"][1], held["relay"][1])
        self.check("before: the held session of the target answers as the control's", not differ,
                   differ)
        return asked, held, readers

    def check_views(self, asked, held, readers, fork, far):
        """After the switch: the held sessions answer as before, and each reader is led from its
        position to the far branch."""
        after = {name: probes.answers(session, asked) for name, (session, _) in held.items()}
        for name, (session, before) in held.items():
            changed = probes.different(before, after[name])
            judge = self.check if name == "relay" else self.expect
            judge(f"held session: {LABELS[name]} answers as before the switch", not changed,
                  changed)
            session.socket.close()
        differ = probes.different(after["reference"], after["relay"])
        self.check("held session: the target answers as the control after the switch", not differ,
                   differ)
        with ThreadPoolExecutor(len(readers)) as pool:
            events = dict(zip(readers, pool.map(lambda reader: reader.drain(quiet=1.5),
                                                readers.values())))
        forward = [("forward", block["slot"], block["hash"]) for block in far]
        back = ("back", fork[0][0], fork[0][1].hex())
        for label in READERS:
            stock, target = events["reference", label], events["relay", label]
            self.expect(f"reader {label}: the control leads it to the far branch",
                        stock == (forward if label == "at the fork point" else [back, *forward]),
                        stock)
            self.check(f"reader {label}: the target sends the control's events", target == stock,
                       {"control": stock, "target": target})
        for reader in readers.values():
            reader.close()

    def acquisitions(self, label, old, fork, tip):
        points = [("old tip", list(old[0])), ("fork point", list(fork[0])),
                  ("new tip", list(tip[0]))]
        found = {name: probes.acquisitions(self.socket(name), MAGIC, points) for name in RELAYS}
        differ = probes.different(found["reference"], found["relay"])
        self.check(f"{label}: the target acquires points as the control", not differ,
                   {name: [found[relay][name] for relay in RELAYS] for name in differ})

    def past_boundary(self, label, side, tip):
        """Compare at a tip of epoch 4, with what the stock ledger holds on `side`."""
        ratified, returned, paid = OUTCOMES[side]

        def more(state):
            self.treasury[label] = state["accountState"]["treasury"]
            members = state["committeeState"]["members"].values()
            # A ratified committee update lists its new member before the next boundary.
            added = sum(member["nextEpochChange"] == "ToBeEnacted" for member in members)
            return {
                "the enacted parameter change":
                    state["govState"]["currentPParams"]["maxTxSize"] == 16385,
                "the old committee and constitution, a member pending on the near side only":
                    (len(members) - added, added, state["committeeState"]["threshold"])
                    == (3, int(side == "near"), "2/3")
                    and state["constitution"]["anchor"]["url"]
                    != f"{votes.ANCHOR_URL}/constitution-text"}

        self.point(label, live=("committee", "constitution"), pending=(ratified,), delayed=True,
                   returned=returned, paid=paid, more=more, at=list(tip[0]))

    # The scenario

    def drive(self):
        self.enter(0)
        self.setup()
        self.enter(2)
        self.propose("propose", ACTIONS)
        self.vote("votes", FIRST_VOTES)
        self.done_in(2)
        self.enter(3)
        self.point("ratified", live=ACTIONS, pending=ENACTED, more=lambda s: {
            "the parameter of before": s["govState"]["currentPParams"]["maxTxSize"] == 16384})
        for side, (account, ballots) in BRANCHES.items():
            dereg = self.certificate(
                f"{account}-deregistration", "stake-address", "deregistration-certificate",
                "--stake-verification-key-file", self.vkey(account),
                "--key-reg-deposit-amt", self.deposits["stake"])
            signers = {f"{v}-hot" if v.startswith("cc") else v for _, v, _ in ballots}
            self.transact(side, certificates=[dereg],
                          votes=[self.vote_file(*ballot) for ballot in ballots],
                          signers=sorted(signers | {account}), through="hold")
        fork = self.split()
        self.require("the near branch reaches epoch 4",
                     self.wait(lambda: self.height("reference")[1] >= BOUNDARY, 60), self.tips())
        old = self.freeze("near")
        self.nodes.pop("near").stop()
        self.switch(fork, old)

    def switch(self, fork, old):
        served = self.branch("reference", fork, old)
        near = [peers.block_info(block) for block in served]
        tx = self.branch_txs["near"][1]
        self.require("the near branch is at most k blocks, with its transaction before the "
                     "boundary", len(near) <= self.args.k and any(
                         tx in b["txs"] and b["slot"] < BOUNDARY for b in near),
                     [(b["slot"], tx in b["txs"]) for b in near])
        self.check("before: the target serves the control's blocks of the near branch",
                   self.branch("relay", fork, old) == served)
        self.past_boundary("before", "near", old)
        asked, held, readers = self.hold(fork, old)
        self.require("the far branch grows longer and reaches epoch 4", self.wait(
            lambda: self.height("far")[0] > old[1] and self.height("far")[1] >= BOUNDARY, 60),
            self.tips())
        for link in self.links["far"]:
            link.deliver()
        self.wait(lambda: min(self.height(n)[0] for n in RELAYS) > old[1], 30)
        self.require("the control switches to the longer branch",
                     self.height("reference")[0] > old[1], self.tips())
        if not self.check("the target switches to the longer branch",
                          self.height("relay")[0] > old[1], self.tips()):
            raise votes.Stopped("the target does not switch")
        tip = self.freeze("far")
        served = self.branch("reference", fork, tip)
        far = [peers.block_info(block) for block in served]
        tx = self.branch_txs["far"][1]
        self.require("the far branch holds its transaction before the boundary and no block of "
                     "the near one", any(tx in b["txs"] and b["slot"] < BOUNDARY for b in far)
                     and not {b["hash"] for b in far} & {b["hash"] for b in near},
                     [(b["slot"], tx in b["txs"]) for b in far])
        self.check("after: the target serves the control's blocks of the far branch",
                   self.branch("relay", fork, tip) == served)
        self.check_views(asked, held, readers, fork, far)
        self.acquisitions("after", old, fork, tip)
        self.past_boundary("after", "far", tip)
        counts = {name: json.loads(self.cli(
            "conway", "query", "tx-mempool", "info", "--socket-path", self.socket(name),
            "--testnet-magic", MAGIC))["numberOfTxs"] for name in RELAYS}
        self.check("after: both mempools are empty", not any(counts.values()), counts)
        for label, blocks in (("before", near), ("after", far)):
            self.points[label] |= {"fork_slot": fork[0][0], "branch": [
                [b["slot"], b["hash"][:16], b["txs"] != []] for b in blocks]}
        # The stock ledger lost the near branch's payment and its two unclaimed deposits.
        self.expect("the branches differ in the treasury as planned",
                    self.treasury["before"] - self.treasury["after"]
                    == 2 * self.deposits["action"] - votes.WITHDRAWAL, self.treasury)

        self.restart("restart", peerless=True)
        self.check("recovered: the target serves the control's blocks of the far branch",
                   self.branch("relay", fork, tip) == served)
        self.acquisitions("recovered", old, fork, tip)
        self.past_boundary("recovered", "far", tip)

        self.proxy.up()
        for link in self.links["far"]:
            link.deliver()
        self.enter(5)
        self.point("next", live=("committee",), returned=3, more=lambda s: {
            "the far branch's constitution is enacted": s["constitution"]["anchor"]["url"]
            == f"{votes.ANCHOR_URL}/constitution-text",
            "the committee of before": (len(s["committeeState"]["members"]),
                                        s["committeeState"]["threshold"]) == (3, "2/3")})


def main(argv):
    if "-h" in argv or "--help" in argv:
        print(__doc__)
        return 0
    return votes.main(argv, Rollback, __file__)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
