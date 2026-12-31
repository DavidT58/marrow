#!/usr/bin/env python3
"""Marrow's governance answers against the stock ledger across real epochs, on a private
network (ROADMAP A1 and A2).

    api_epoch.py --marrow PATH [--documents] [--mode run|serve] [--slot SECONDS] [--keep DIR]
                 [--samples DIR]
    api_epoch.py --marrow PATH --large-registry [--mode run|serve]

vote_cycle.py's genesis, keys and transactions on cardano-node 11.2.4, with a governance
action lifetime of one epoch (epochs of 150 slots). Marrow follows the reference node and
serves Ogmios 7 and Blockfrost v0 (`run`, or `serve --storage-mode api`). The pinned stock
Ogmios 7.0.0 serves the reference.

Epochs:
  0  stake keys, DReps, vote delegations and committee hot keys
  1  parameter changes A and C (C a sibling of A), a treasury withdrawal and an info action,
     votes, one changed; a voter redelegates to a DRep and delegates to a pool
  2  A and the withdrawal are ratified; then a vote on A changes, a DRep updates its anchor,
     another retires and a committee member resigns
  3  A and the withdrawal are enacted, C is dropped, the info action expires
  4  the info action is dropped and every deposit returned

At one point of each epoch the reference gets no new block, so it and Marrow rest at one tip:
- vote_cycle.py compares the governance queries and the ledger state of both nodes byte for
  byte, and checks the planned shape on the stock node;
- Marrow's Ogmios answers, acquired at the point, are the stock Ogmios's;
- Marrow's governance, epoch, parameter, pool and account routes give what the reference's
  ledger (node-to-client and CLI) and its blocks from origin (stock chain sync) imply. Epochs
  of proposals follow db-sync: ratified and expired at the boundary that decides, enacted or
  dropped at the boundary that removes the action, expiration one after the last epoch of
  votes. Every answer also fits the pinned openapi schema.

--samples DIR saves Marrow's answers of those points (the compared Blockfrost routes and the
Ogmios governance queries, as sent) as a capture that tools/apilab/contracts.py checks.
--documents anchors a CIP-100 style JSON document (non-ASCII text, escapes, uneven spacing and
a final newline) in place of the short text, and gives Marrow those bytes with
--governance-documents. The proposal param-c and the DRep drep2 anchor a second document that
Marrow does not get. Both proposal metadata routes, the DRep metadata route and the DRep lists
must hold the parsed document and its bytea text. Without a document they hold null, and the
{tx_hash}/{cert_index} proposal route answers 404.
--large-registry instead adds 16,384 DReps without keys to the genesis registry.
Compare the full list with stock Ogmios. Check Blockfrost pages and simultaneous readers.

stdout: one JSON report. Exit status: 0 all checks pass; 1 an answer of Marrow differs;
2 the stock chain did not take the planned shape (also a refused argument); 3 an answer of
Marrow or of the stock side was unavailable, so part was not compared; 125 the lab fails.
1 wins over 3, and 3 over 2.
"""
import argparse
import collections
import contextlib
import ctypes
import functools
import http.server
import json
import math
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "apilab")]

import vote_cycle  # noqa: E402  the network, keys, transactions and comparisons; sets sys.path
import api_switch  # noqa: E402  Blockfrost GET and the built-in Ogmios endpoint
import chain  # noqa: E402  bech32
import check as clients_check  # noqa: E402  where two Ogmios answers differ
import clients_flow  # noqa: E402  stock Ogmios endpoint, follower and answers
import cluster  # noqa: E402
import contracts  # noqa: E402  the pinned openapi document and its checker
import forkproof  # noqa: E402  the anchor server and the isolation report
import genesis11  # noqa: E402
import gov_compare  # noqa: E402
import n2c  # noqa: E402
import ogmios  # noqa: E402
import ogmios7  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402  only its hashes
import utxo  # noqa: E402

MOUNT_MARK = "MARROW_API_EPOCH_RUN"  # inside the namespaces: the folder for the run's tmpfs
MAGIC, EPOCH_SLOTS = vote_cycle.MAGIC, vote_cycle.EPOCH_SLOTS
STOCK_OGMIOS_PORT = 1338  # Marrow has api_switch's OGMIOS_PORT and BLOCKFROST_PORT, not 3030
FEED_PORT = vote_cycle.PROXY_PORT + 1  # the reference's link to the producer
LIFETIME = 1  # epochs that a governance action can be voted on after its own
ACTIONS = ("param-a", "param-c", "treasury", "info")
VOTES = [ballot for ballot in vote_cycle.VOTES_2 if ballot[0] in ACTIONS]
VOTER2 = vote_cycle.VOTERS["voter2"]  # its funds
ABSENT = api_switch.ABSENT
PREDEFINED = {"abstain": "drep_always_abstain", "noConfidence": "drep_always_no_confidence"}
HEADERS = {"drep": ("drep", 0x22), "constitutional_committee": ("cc_hot", 0x02),
           "cold": ("cc_cold", 0x12)}  # CIP-129 prefix and header of a key credential
ROLES = {"constitutionalCommittee": "constitutional_committee",
         "delegateRepresentative": "drep", "stakePoolOperator": "spo"}  # in the ledger's order
DREP_CERTIFICATES = {"delegateRepresentativeRegistration": "registered",
                     "delegateRepresentativeUpdate": "updated",
                     "delegateRepresentativeRetirement": "deregistered"}
TYPES = {"ParameterChange": "parameter_change", "HardForkInitiation": "hard_fork_initiation",
         "TreasuryWithdrawals": "treasury_withdrawals", "NoConfidence": "no_confidence",
         "UpdateCommittee": "new_committee", "NewConstitution": "new_constitution",
         "InfoAction": "info_action"}
# Blockfrost's name of each protocol parameter: the CLI's path, and those that are strings.
PARAMETERS = {
    "min_fee_a": "txFeePerByte", "min_fee_b": "txFeeFixed", "max_block_size": "maxBlockBodySize",
    "max_tx_size": "maxTxSize", "max_block_header_size": "maxBlockHeaderSize",
    "e_max": "poolRetireMaxEpoch", "n_opt": "stakePoolTargetNum", "a0": "poolPledgeInfluence",
    "rho": "monetaryExpansion", "tau": "treasuryCut",
    "protocol_major_ver": "protocolVersion.major", "protocol_minor_ver": "protocolVersion.minor",
    "price_mem": "executionUnitPrices.priceMemory", "price_step": "executionUnitPrices.priceSteps",
    "collateral_percent": "collateralPercentage", "max_collateral_inputs": "maxCollateralInputs",
    "min_fee_ref_script_cost_per_byte": "minFeeRefScriptCostPerByte",
    **{f"pvt_{name}": f"poolVotingThresholds.{field}" for name, field in (
        ("motion_no_confidence", "motionNoConfidence"), ("committee_normal", "committeeNormal"),
        ("committee_no_confidence", "committeeNoConfidence"),
        ("hard_fork_initiation", "hardForkInitiation"), ("p_p_security_group", "ppSecurityGroup"))},
    "pvtpp_security_group": "poolVotingThresholds.ppSecurityGroup",
    **{f"dvt_{name}": f"dRepVotingThresholds.{field}" for name, field in (
        ("motion_no_confidence", "motionNoConfidence"), ("committee_normal", "committeeNormal"),
        ("committee_no_confidence", "committeeNoConfidence"),
        ("update_to_constitution", "updateToConstitution"),
        ("hard_fork_initiation", "hardForkInitiation"), ("p_p_network_group", "ppNetworkGroup"),
        ("p_p_economic_group", "ppEconomicGroup"), ("p_p_technical_group", "ppTechnicalGroup"),
        ("p_p_gov_group", "ppGovGroup"), ("treasury_withdrawal", "treasuryWithdrawal"))}}
AMOUNTS = {
    "key_deposit": "stakeAddressDeposit", "pool_deposit": "stakePoolDeposit",
    "min_pool_cost": "minPoolCost", "max_tx_ex_mem": "maxTxExecutionUnits.memory",
    "max_tx_ex_steps": "maxTxExecutionUnits.steps",
    "max_block_ex_mem": "maxBlockExecutionUnits.memory",
    "max_block_ex_steps": "maxBlockExecutionUnits.steps", "max_val_size": "maxValueSize",
    "coins_per_utxo_size": "utxoCostPerByte", "coins_per_utxo_word": "utxoCostPerByte",
    "min_utxo": "utxoCostPerByte", "committee_min_size": "committeeMinSize",
    "committee_max_term_length": "committeeMaxTermLength",
    "gov_action_lifetime": "govActionLifetime", "gov_action_deposit": "govActionDeposit",
    "drep_deposit": "dRepDeposit", "drep_activity": "dRepActivity"}
FIELDS = {path: name for name, path in PARAMETERS.items()}  # of a parameter update
POOL_FIELDS = ("live_stake", "live_delegators", "active_stake", "blocks_minted", "blocks_epoch")
OGMIOS_QUERIES = ("queryNetwork/tip", "queryNetwork/blockHeight", *(
    f"queryLedgerState/{name}" for name in (
        "tip", "epoch", "protocolParameters", "constitution", "constitutionalCommittee",
        "delegateRepresentatives", "governanceProposals", "treasuryAndReserves",
        "liveStakeDistribution")))
OGMIOS_GOVERNANCE = tuple(f"queryLedgerState/{name}" for name in (  # Marrow's pkg/oggov
    "constitution", "constitutionalCommittee", "delegateRepresentatives", "governanceProposals",
    "treasuryAndReserves"))
NOT_COVERED = ["script credentials and hard-fork, committee and constitution actions",
               "rollbacks and restarts (api_switch.py)",
               "/pools lists and histories, epoch blocks and stakes"]
# --documents. Marrow gets DOCUMENT, not UNLISTED; the stock CLI reads both from the anchor
# server. DOCUMENT is not a JSON writer's form: its spacing, escapes, non-ASCII text and the
# spaces and newline after it are part of its bytes and of its hash.
DOCUMENT = (r'''{
  "@context": {"@language": "en-us", "CIP100": "https://cips.cardano.org/cip/CIP-0100#"},
  "hashAlgorithm" : "blake2b-256",
  "body": {
    "title": "Private lab: “Marrow” keeps naïve café, 投票 and 𐐷 as written",
    "abstract": "Quotes \"inside\", a backslash \\, a slash \/ and an escaped \u00e9.",
    "motivation": "Keep these bytes,\nnot only what they mean.",
    "rationale":"A proof:   three spaces here, none after the colon.",
    "references": [ ]
  },
  "authors": []
}''' + "  \n").encode()
UNLISTED = b'{"body": {"title": "Marrow gets no copy of this document"}}\n'
UNLISTED_ACTION, UNLISTED_DREP = "param-c", "drep2"  # they anchor UNLISTED, the others DOCUMENT
DOCUMENTS_FILE = "governance-documents.json"  # in config/, which --keep copies


def identifier(role, key):
    """The CIP-129 id of a key credential, or the bech32 id of a pool."""
    if role == "spo":
        return chain.bech32("pool", bytes.fromhex(key))
    prefix, header = HEADERS[role]
    return chain.bech32(prefix, bytes([header]) + bytes.fromhex(key))


def action_parts(ident):
    tx, index = ident.split("#")
    return tx, int(index)


def gov_action_id(ident):  # CIP-129; an index of the lab is below 256
    tx, index = action_parts(ident)
    return chain.bech32("gov_action", bytes.fromhex(tx) + bytes([index]))


def issuer(block):
    return peers.blake2b(bytes.fromhex(block["issuer"]["verificationKey"]), 28).hex()


def governance(blocks):
    """The proposals, ballots and DRep certificates of the stock chain, in chain order."""
    proposals, ballots, certified = [], [], {}
    order = list(ROLES.values())
    for block in blocks:
        epoch = block["slot"] // EPOCH_SLOTS
        for tx in block.get("transactions", []):
            proposals += [(tx["id"], index, proposal)
                          for index, proposal in enumerate(tx.get("proposals", []))]
            for index, certificate in enumerate(tx.get("certificates", [])):
                if action := DREP_CERTIFICATES.get(certificate["type"]):
                    drep = certificate["delegateRepresentative"]["id"]
                    certified.setdefault(drep, []).append({
                        "tx": tx["id"], "index": index, "action": action, "epoch": epoch,
                        "deposit": str(certificate["deposit"]["ada"]["lovelace"])
                        if action == "registered" else None,
                        "anchor": certificate.get("metadata")})
            cast = []
            for vote in tx.get("votes", []):
                role, voter = ROLES[vote["issuer"]["role"]], vote["issuer"]["id"]
                if role == "spo":
                    voter = utxo.bech32(voter)[1].hex()
                action = vote["proposal"]
                cast.append((order.index(role), voter, action["transaction"]["id"],
                             action["index"], role, vote["vote"]))
            own = collections.Counter()  # a ballot's index is among those of its voter
            for _, voter, proposal, position, role, choice in sorted(cast):
                ballots.append({"tx": tx["id"], "index": own[role, voter], "role": role,
                                "voter": voter, "action": f"{proposal}#{position}",
                                "vote": choice, "epoch": epoch, "slot": block["slot"],
                                "height": block["height"]})
                own[role, voter] += 1
    return proposals, ballots, certified


def tally(ballots):
    """The rows of a proposal's votes: a voter's latest ballot counts. No voting DRep of the lab
    deregisters, which would uncount its ballots too."""
    latest = {(b["role"], b["voter"]): b for b in ballots}
    return [{"tx_hash": b["tx"], "cert_index": b["index"], "voter_role": b["role"],
             "voter": identifier(b["role"], b["voter"]), "vote": b["vote"],
             "counted": latest[b["role"], b["voter"]] is b} for b in ballots]


def parameters(epoch, stock, nonce):
    """/epochs/{epoch}/parameters, from the CLI's protocol parameters and epoch nonce."""
    def at(path):
        return functools.reduce(dict.__getitem__, path.split("."), stock)

    return {"epoch": epoch, "nonce": nonce, "cost_models_raw": stock["costModels"],
            "decentralisation_param": 0, "extra_entropy": None,
            **{name: at(path) for name, path in PARAMETERS.items()},
            **{name: str(at(path)) for name, path in AMOUNTS.items()}}


def rounded(truth):
    """Reads the parameter fields of `truth`; a ratio within float rounding is equal."""
    def read(body):
        return {name: want if isinstance(want, float) and isinstance(body[name], (int, float))
                and math.isclose(body[name], want, rel_tol=1e-9) else body[name]
                for name, want in truth.items()}
    return read


def proposed(body):
    """A proposal's /parameters answer: the action and the fields that it changes."""
    return ({key: body[key] for key in ("id", "tx_hash", "cert_index")},
            {key: value for key, value in dict(body["parameters"]).items()
             if value is not None and key != "epoch"})


def keep_governance(session, samples):
    """Makes the Ogmios `session` record each governance request, as sent, with its reply."""
    send, call, sent = session.frame, session.call, []

    def frame(opcode, payload):
        if opcode == 1:  # a text frame: a request
            sent.append(payload)
        send(opcode, payload)

    def recorded(method, params=None):
        reply = call(method, params)
        if method in OGMIOS_GOVERNANCE:
            samples.record({"api": "ogmios", "request": json.loads(sent[-1]), "response": reply})
        return reply

    session.frame, session.call = frame, recorded


class DocumentAnchor(forkproof.Anchor):
    """The anchor server of --documents. A path is the last part of an anchor URL."""

    def do_GET(self):
        body = UNLISTED if self.path[1:] in (UNLISTED_ACTION, UNLISTED_DREP) else DOCUMENT
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ApiEpoch(vote_cycle.Lifecycle):
    """vote_cycle's network and keys, with Marrow's APIs compared where the chain rests."""

    large_registry = False
    with_documents = False  # --documents

    def __init__(self, options, run, stock, release, executable, contract):
        super().__init__(options, run, stock, release)
        self.mode, self.executable, self.contract = options.mode, executable, contract
        self.feed = self.stock_ogmios = self.follower = None
        self.stock_at = self.stock_held = None
        self.history, self.described, self.records, self.unavailable = {}, {}, {}, []
        self.recorded, self.gap = None, False  # the last epoch recorded; an epoch was skipped
        self.samples = None  # sample.Observations of Marrow's answers, with --samples
        self.supplied, self.unlisted = {}, None  # {anchor hash: bytes} for Marrow; UNLISTED's
        self.anchored = set()  # (route kind, has a document) of each anchor that a route shows

    def log(self, message):
        print(f"api_epoch: [{max(0, (time.time() - self.start) / self.slot):.0f}] {message}",
              file=sys.stderr, flush=True)

    def missing(self, label, what):
        self.log(f"unavailable: {label}: {what}")
        self.unavailable.append(f"{label}: {what}")

    def verdict(self, fine):
        if not all(self.checks.values()):
            return 1
        if fine:
            return fine
        if self.unavailable:
            return 3
        return 0 if all(self.expected.values()) else 2

    # The network

    def cli(self, *argv):
        # vote_cycle.action_file gives each action the one hash self.anchor.
        if self.unlisted and f"{vote_cycle.ANCHOR_URL}/{UNLISTED_ACTION}" in argv:
            argv = list(argv)
            argv[argv.index("--anchor-data-hash") + 1] = self.unlisted
        return super().cli(*argv)

    def anchor_documents(self):
        """The anchor hashes of --documents, as the stock CLI reads them from the anchor server
        and as Python's BLAKE2b-256 gives them, and the file that Marrow reads at its start."""
        hashes = []
        for name, data in (("drep3", DOCUMENT), (UNLISTED_DREP, UNLISTED)):
            url = f"{vote_cycle.ANCHOR_URL}/{name}"
            found = self.cli("hash", "anchor-data", "--url", url).strip()
            if found != peers.blake2b(data).hex():
                raise cluster.Failure(f"the CLI's anchor hash of {url} is {found}")
            hashes.append(found)
        self.anchor, self.unlisted = hashes
        self.supplied = {self.anchor: DOCUMENT}
        (self.config / DOCUMENTS_FILE).write_text(
            json.dumps({self.anchor: DOCUMENT.decode()}) + "\n")

    def make_chain(self):
        super().make_chain()
        self.edit_genesis("conway", lambda genesis: genesis.update(govActionLifetime=LIFETIME))
        if self.large_registry:
            import api_registry
            self.edit_genesis("conway", api_registry.populate)

    def plan(self):
        """vote_cycle's nodes, but the reference reads the producer through a link."""
        self.nodes = {}
        self.stock_node("producer", genesis11.PRODUCER_PORT, [],
                        ["--bulk-credentials-file", self.bulk])
        self.feed = peers.Link(FEED_PORT, genesis11.PRODUCER_PORT, 0.005)
        self.stock_node("reference", genesis11.REFERENCE_PORT, [FEED_PORT])
        self.proxy = peers.Link(vote_cycle.PROXY_PORT, genesis11.REFERENCE_PORT, 0.005)
        config, topology = self.write_node("relay", [vote_cycle.PROXY_PORT])
        argv = self.run_argv(self.marrow_bin, "relay", genesis11.TARGET_PORT, config, topology)
        self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv, self.marrow_env)

    def run_argv(self, binary, name, port, config, topology):
        if binary != self.marrow_bin:
            return super().run_argv(binary, name, port, config, topology)
        if self.mode == "serve":
            argv = [binary, "serve", "--cardano-config", config, "--topology", topology,
                    "--data-dir", self.run / name / "db", "--socket-path", self.socket(name),
                    "--bind-addr", "127.0.0.1", "--port", str(port), "--storage-mode", "api",
                    "--peer-sharing=false"]
        else:
            argv = super().run_argv(binary, name, port, config, topology)
            if self.large_registry:
                settings = json.loads(config.read_bytes())
                settings["TraceOptions"][""]["backends"].append("PrometheusSimple suffix 127.0.0.1 12798")
                config.write_text(json.dumps(settings, indent=1) + "\n")
        api = ["--ogmios-port", str(api_switch.OGMIOS_PORT),
               "--blockfrost-port", str(api_switch.BLOCKFROST_PORT)]
        if self.with_documents:
            api += ["--governance-documents", self.config / DOCUMENTS_FILE]
        return [*argv, *api]

    def execute(self):
        self.prepare_marrow()
        self.make_chain()
        self.plan()
        self.make_keys()
        self.write_manifest()
        checked = self.check_config()
        if not self.check("marrow check-config accepts the launch", checked["pass"], checked):
            raise vote_cycle.Stopped("check-config")
        anchors = http.server.ThreadingHTTPServer(
            ("127.0.0.1", forkproof.ANCHOR_PORT),
            DocumentAnchor if self.with_documents else forkproof.Anchor)
        threading.Thread(target=anchors.serve_forever, daemon=True).start()
        if self.with_documents:
            self.anchor_documents()
        else:
            self.anchor = self.cli("hash", "anchor-data", "--text",
                                   forkproof.ANCHOR.decode()).strip()
        self.start_nodes()
        for port in (api_switch.OGMIOS_PORT, api_switch.BLOCKFROST_PORT):
            self.listening("relay", port)
        self.stock_ogmios = clients_flow.Endpoint(
            self.run, "reference", self.socket("reference"), self.config / "reference.json",
            self.executable, STOCK_OGMIOS_PORT)
        if not self.wait(self.stock_ogmios.connected, 60):
            raise cluster.Failure("the stock Ogmios does not connect to the reference")
        self.follower = clients_flow.Follower(self.stock_ogmios, ["origin"])
        self.drive()

    def close(self):
        if self.follower:
            self.follower.stop()
        if self.stock_ogmios:
            self.stock_ogmios.close()
        super().close()

    def keep(self, target, report):
        super().keep(target, report)
        for path in self.run.glob("ogmios-*.log"):
            shutil.copyfile(path, target / path.name)

    # The scenario

    def drive(self):
        if self.large_registry:
            import api_registry
            return api_registry.exercise(self)
        self.enter(0)
        self.setup()
        self.done_in(0)
        self.at_rest("setup", 0)

        self.enter(1)
        self.propose("propose", list(ACTIONS))
        self.vote("votes", VOTES)
        self.transact("change-1", certificates=[
            self.delegation("voter2", "drep2"),
            self.certificate("voter2-pool", "stake-address", "stake-delegation-certificate",
                             "--stake-verification-key-file", self.vkey("voter2"),
                             "--cold-verification-key-file", self.vkey("pool1"))],
            votes=[self.vote_file("treasury", "drep2", "yes")], signers=["voter2", "drep2"])
        self.done_in(1)
        self.at_rest("voted", 1, live=ACTIONS)

        self.enter(2)
        certificates = [
            self.drep_certificate("drep3", "update", "--drep-metadata-url",
                                  f"{vote_cycle.ANCHOR_URL}/drep3", "--drep-metadata-hash",
                                  self.anchor),
            self.drep_certificate("sleeper", "retirement", "--deposit-amt",
                                  self.deposits["drep"]),
            self.committee_certificate("cc3", "cold-key-resignation")]
        signers = ["drep3", "sleeper", "cc3", "drep1"]
        if self.with_documents:  # a second DRep anchor, without a document
            certificates.append(self.drep_certificate(
                UNLISTED_DREP, "update", "--drep-metadata-url",
                f"{vote_cycle.ANCHOR_URL}/{UNLISTED_DREP}", "--drep-metadata-hash",
                self.unlisted))
            signers.append(UNLISTED_DREP)
        self.transact("change-2", certificates=certificates,
                      votes=[self.vote_file("param-a", "drep1", "no")], signers=signers)
        self.done_in(2)
        self.at_rest("ratified", 2, live=ACTIONS, pending=("param-a", "treasury"))

        self.enter(3)
        self.at_rest("enacted", 3, live=("info",), expiring=("info",), returned=3,
                     paid=vote_cycle.WITHDRAWAL, more=lambda state: {
                         "the parameter change": state["govState"]["currentPParams"][
                             "maxTxSize"] == 16385})

        self.enter(4)
        self.at_rest("expired", 4, returned=4, paid=vote_cycle.WITHDRAWAL)
        # (ratified, enacted, dropped, expired) of each action, on the stock ledger
        planned = {"param-a": (2, 3, None, None), "treasury": (2, 3, None, None),
                   "param-c": (None, None, 3, None), "info": (None, None, 4, 3)}
        found = {name: tuple(self.history.get(self.ids[name], {}).get(f"{key}_epoch") for key in (
            "ratified", "enacted", "dropped", "expired")) for name in ACTIONS}
        self.expect("each action went through its planned epochs", found == planned, found)
        if self.with_documents:  # each kind of route, with and without a document
            self.expect("proposals and DReps had anchors with and without a document",
                        len(self.anchored) == 4, sorted(self.anchored))

    # One point

    @contextlib.contextmanager
    def quiet(self):
        """Mute the reference's link to the producer; yields the tip where the reference rests."""
        self.feed.mute()
        try:
            seen = []

            def resting():
                time.sleep(0.25)
                seen.append(self.tip("reference"))
                return len(seen) >= 4 and seen[-1] and seen[-1][0] and len(set(seen[-4:])) == 1

            if not self.wait(resting, 30):
                raise cluster.Failure("the reference chain does not rest")
            yield seen[-1]
        finally:
            self.feed.deliver()

    def held(self, name, point):
        """vote_cycle.held, asked once for the reference at each point."""
        if name != "reference":
            return super().held(name, point)
        if self.stock_at != point:
            self.stock_at, self.stock_held = point, super().held(name, point)
        return self.stock_held

    def at_rest(self, label, epoch, more=lambda state: {}, **planned):
        """Compare everything where the chain rests in `epoch`; `planned` and `more` are the
        expectations of vote_cycle.point on the stock node."""
        with self.quiet() as rest:
            (slot, block), _ = rest
            self.expect(f"{label}: the point is in epoch {epoch}", slot // EPOCH_SLOTS == epoch,
                        slot)
            dump, state = self.held("reference", [slot, block])
            gov = gov_compare.decode(dump)
            self.record(slot // EPOCH_SLOTS, gov)
            if self.gap:
                self.missing(label, "an epoch had no point: proposal epochs are not compared")
            view = self.view(label, slot, block, gov, state)
            if view:
                self.cases(label, view)
            if not self.wait(lambda: self.tip("relay") == rest, 60):
                theirs = self.tip("relay")
                if theirs and theirs[0] and theirs[0][0] >= slot:
                    self.check(f"{label}: the target holds the reference's blocks", False,
                               [theirs[0][0], theirs[0][1].hex()])
                else:
                    self.missing(label, f"Marrow did not reach slot {slot}")
                return
            try:
                self.point(label, at=[slot, block], more=more, **planned)
            except vote_cycle.Stopped as error:  # Marrow's node socket gives no answer
                self.checks.pop(f"{label}: the target answers at the point", None)
                self.missing(label, str(error))
            found = self.points.setdefault(label, {})
            found["apis"] = apis = {}
            self.compare_ogmios(label, {"slot": slot, "id": block.hex()}, apis)
            if view:
                found["stake"] = view["stake"]
                self.compare_blockfrost(label, view, apis)

    def record(self, epoch, gov):
        """What the stock ledger showed of each proposal so far, in db-sync's epochs."""
        self.gap = self.gap or (self.recorded is not None and epoch > self.recorded + 1)
        self.recorded = epoch
        live, ratify = gov["govState"]["proposals"]["actions"], gov["ratifyState"]
        for ident, action in live.items():
            self.history.setdefault(ident, {
                "ratified_epoch": None, "enacted_epoch": None, "dropped_epoch": None,
                "expired_epoch": None, "expiration": action["expiresAfter"] + 1})
        for key, decided in (("ratified_epoch", ratify["enacted"]["order"]),
                             ("expired_epoch", ratify["expired"])):
            for ident in decided:
                if self.history[ident][key] is None:
                    self.history[ident][key] = epoch
        for ident, epochs in self.history.items():
            if ident not in live and epochs["enacted_epoch"] is None \
                    and epochs["dropped_epoch"] is None:
                left = "enacted_epoch" if epochs["ratified_epoch"] is not None else "dropped_epoch"
                epochs[left] = epoch

    def view(self, label, slot, block, gov, state):
        """The stock side at the point: the ledger by node-to-client and the CLI, the blocks from
        origin by the stock chain sync. None: the chain sync did not reach the point."""
        net = ["--testnet-magic", MAGIC, "--socket-path", self.socket("reference"),
               "--output-json"]

        def query(*argv):
            return json.loads(self.cli("conway", "query", *argv, *net))

        epoch = slot // EPOCH_SLOTS
        delegations, rewards = n2c.decode(state["rewards"])
        delegations = {key.hex(): pool.hex() for (_, key), pool in delegations.items()}
        rewards = {key.hex(): coin for (_, key), coin in rewards.items()}
        funds = collections.Counter()  # by stake key hash
        unspent = query("utxo", "--whole-utxo").values()
        for output in unspent:
            if output["address"].startswith("addr"):
                data = utxo.bech32(output["address"])[1]
                if len(data) == 57:  # a base address: payment and stake credential
                    funds[data[29:].hex()] += output["value"]["lovelace"]
        known = {key for _, key in self.accounts.values()}
        self.expect(f"{label}: every stake credential with funds is one of the run",
                    set(funds) <= known, sorted(set(funds) - known))
        for entry in query("gov-state")["proposals"]:
            ident = f"{entry['actionId']['txId']}#{entry['actionId']['govActionIx']}"
            self.described[ident] = entry["proposalProcedure"]["govAction"]
        snapshot = query("stake-snapshot", "--all-stake-pools")
        active = {pool: row["stakeSet"] for pool, row in snapshot["pools"].items()}
        self.records[epoch] = {
            "parameters": parameters(epoch, query("protocol-parameters"),
                                     query("protocol-state")["epochNonce"]),
            "active": sum(active.values())}  # the CLI's total is 1 when there is no stake
        if not self.wait(lambda: self.follower.position() == block.hex(), 30):
            self.missing(label, f"the stock Ogmios chain sync: {self.follower.ended}")
            return None
        # The CLI's genesis mark elects the first leaders before there is a set snapshot.
        leaders = "stakeMark" if epoch == 0 else "stakeSet"
        supply = json.loads(self.genesis["shelley"][0].read_bytes())["maxLovelaceSupply"]
        circulating = sum(output["value"]["lovelace"] for output in unspent) + sum(rewards.values())
        return {"gov": gov, "epoch": epoch, "hash": block.hex(), "blocks": self.follower.blocks(),
                "supply": supply, "circulating": circulating,
                "leader_stake": sum(row[leaders] for row in snapshot["pools"].values()),
                "delegations": delegations, "rewards": rewards,
                "live": {key: funds[key] + coin for key, coin in rewards.items()},
                "active_pools": active}

    def cases(self, label, view):
        """That the points show the live state beside the ledger's snapshots, on the stock side."""
        gov = view["gov"]
        live, frozen = gov["govState"]["proposals"]["actions"], gov["proposals"]["actions"]
        drep2, voter2 = f"key:{self.hash('drep2')}", self.hash("voter2")
        pool1 = self.hash("pool1")
        view["stake"] = stake = {
            "drep2": {"live": sum(view["live"].get(key[4:], 0) for key, drep in
                                  gov["delegatees"].items() if drep == drep2),
                      "snapshot": gov["drepDistr"].get(drep2, 0)},
            "pool1": {"live": sum(view["live"].get(key, 0) for key, pool in
                                  view["delegations"].items() if pool == pool1),
                      "active": view["active_pools"].get(pool1, 0)}}
        before = self.records.get(view["epoch"] - 1, {})
        if label == "voted":
            self.expect("voted: the proposals are live and not yet in the boundary snapshot",
                        len(live) == len(ACTIONS) and not frozen, [len(live), len(frozen)])
            self.expect("voted: voter2 delegates to drep2, whose snapshot stake lacks its funds",
                        gov["delegatees"].get(f"key:{voter2}") == drep2
                        and stake["drep2"]["live"] - stake["drep2"]["snapshot"] >= VOTER2,
                        stake["drep2"])
        elif label == "ratified":
            action, drep1 = self.ids["param-a"], f"key:{self.hash('drep1')}"
            votes = [held.get(action, {}).get("drepVotes", {}).get(drep1)
                     for held in (live, frozen)]
            self.expect("ratified: the vote changed after ratification is live, the snapshot "
                        "keeps the first one", votes == ["no", "yes"], votes)
            self.expect("ratified: the new snapshot holds voter2's funds for drep2",
                        "drep2" in before
                        and stake["drep2"]["snapshot"] >= before["drep2"] + VOTER2, stake["drep2"])
        if label in ("voted", "ratified"):
            self.expect(f"{label}: voter2's funds are in pool1's live stake, not its active stake",
                        view["delegations"].get(voter2) == pool1
                        and stake["pool1"]["live"] - stake["pool1"]["active"] >= VOTER2,
                        stake["pool1"])
        elif label == "enacted":
            self.expect("enacted: voter2's funds are in pool1's active stake now",
                        "pool1" in before
                        and stake["pool1"]["active"] >= before["pool1"] + VOTER2, stake["pool1"])
        self.records[view["epoch"]].update(drep2=stake["drep2"]["snapshot"],
                                           pool1=stake["pool1"]["active"])

    # The APIs

    def acquired(self, endpoint, at, asked, samples=None):
        """What `endpoint` answers while it holds the point `at`; None when it cannot."""
        try:
            with endpoint.session(timeout=120) as session:
                if samples is not None:
                    keep_governance(session, samples)
                deadline = time.monotonic() + 30
                while session.call("acquireLedgerState", {"point": at}).get("result", {}).get(
                        "acquired") != "ledgerState":
                    if time.monotonic() > deadline:
                        return None
                    self.pause(0.2)
                return {label: clients_flow.answer(session, method, params)
                        for label, method, params in asked}
        except (ogmios.ClientError, OSError, ValueError) as error:
            self.log(f"Ogmios: {error}")
            return None

    def compare_ogmios(self, label, at, apis):
        """Marrow's answers at the point against the stock Ogmios's, both acquired."""
        asked = [(name, name, None) for name in OGMIOS_QUERIES] + [
            ("rewardAccountSummaries", "queryLedgerState/rewardAccountSummaries",
             {"keys": sorted(key for _, key in self.accounts.values())}),
            ("stakePools with voting stake", "queryLedgerState/stakePools",
             {"includeStake": True})]
        if "param-a" in self.ids:
            asked.append(("governanceProposals by reference",
                          "queryLedgerState/governanceProposals",
                          {"proposals": [clients_flow.output_reference(self.ids["param-a"])]}))
        stock = self.acquired(self.stock_ogmios, at, asked)
        target = self.acquired(api_switch.BuiltIn(), at, asked, self.samples)
        if stock is None or target is None:
            self.missing(label, f"{'the stock' if stock is None else 'Marrow'} Ogmios cannot "
                                "answer at the point")
            return
        compared, differ = [], {}
        for name, want in stock.items():
            got = target[name]
            if isinstance(want, dict) and "error" in want:
                self.missing(label, f"the stock Ogmios: {name}: {want['error']}")
            elif isinstance(got, dict) and got.get("error", {}).get("code") == -32000:
                self.missing(label, f"Marrow's Ogmios: {name}: {got['error']}")
            else:
                compared.append(name)
                if got != want:
                    differ[name] = clients_check.difference(want, got)
        apis["ogmios"] = {"compared": compared, "differ": differ}
        if compared:
            self.check(f"{label}: Marrow's Ogmios answers as the stock Ogmios {ogmios7.VERSION}",
                       not differ, differ)

    def misfits(self, path, status, body):
        """Check the pinned response type, including the document fields when present."""
        _, _, problems, _ = contracts.check_blockfrost(
            self.contract, {"path": path, "status": status, "body": body}, None, [])
        return [f"{p.path}: {p.detail}" for p in problems]

    def compare_blockfrost(self, label, view, apis):
        def serving():
            status, body = api_switch.get("/blocks/latest")
            return status == 200 and body.get("hash") == view["hash"]

        if not self.wait(serving, 60):
            self.missing(label, "Blockfrost does not serve the point: "
                                f"{genesis11.short(api_switch.get('/blocks/latest'))}")
            return
        compared, differ, misfits = 0, [], []
        for question in self.expected_routes(view):
            status, body = api_switch.get(question.path)
            if self.samples is not None and isinstance(body, (dict, list)):
                path, _, query = question.path.partition("?")
                self.samples.record({"api": "blockfrost", "method": "GET", "path": path,
                                     "query": query, "status": status, "body": body,
                                     "expect": {"status": 404 if question.truth == ABSENT else 200}})
            if status in (None, 503):
                self.missing(label, f"{question.path}: {status} {genesis11.short(body)}")
                continue
            compared += 1
            got = api_switch.seen(question, status, body)
            if got != question.truth:
                differ.append({"path": question.path, "stock": genesis11.short(question.truth),
                               "marrow": genesis11.short(got)})
            if found := self.misfits(question.path, status, body):
                misfits.append({"path": question.path, "problems": found[:3]})
        apis["blockfrost"] = {"compared": compared, "differ": differ, "schema": misfits}
        if compared:
            self.check(f"{label}: Marrow's Blockfrost answers as the stock ledger and chain",
                       not differ, differ[:3])
            self.check(f"{label}: every Blockfrost answer fits the openapi schema",
                       not misfits, misfits[:3])

    def block_time(self, slot):
        return (self.start * 1000 + slot * round(self.slot * 1000)) // 1000

    @staticmethod
    def network(view):
        pots = view["gov"]["accountState"]
        return {
            "supply": {"max": str(view["supply"]), "total": str(view["supply"] - pots["reserves"]),
                       "circulating": str(view["circulating"]), "locked": "0",
                       "treasury": str(pots["treasury"]), "reserves": str(pots["reserves"])},
            "stake": {"live": str(sum(view["live"][key] for key in view["delegations"])),
                      "active": str(view["leader_stake"])}}

    def offchain(self, anchor):
        """What the document of `anchor` adds to an answer, or null fields. `bytes` is the
        document in PostgreSQL's bytea text."""
        data = self.supplied.get(anchor["hash"])
        if data is None:
            return {"json_metadata": None, "bytes": None}
        return {"json_metadata": json.loads(data), "bytes": "\\x" + data.hex()}

    def expected_routes(self, view):
        """A GET of each route with what the stock ledger and chain answer at the point."""
        gov, epoch, live = view["gov"], view["epoch"], view["live"]
        proposals, ballots, certified = governance(view["blocks"])
        stake = {key: address for address, key in self.accounts.values()}
        asked = []

        def route(path, truth, read=lambda body: body):
            asked.append(api_switch.Question(path, truth, read))

        listed = []
        for tx, index, proposal in proposals:
            ident, head = f"{tx}#{index}", {"id": gov_action_id(f"{tx}#{index}"),
                                            "tx_hash": tx, "cert_index": index}
            described = self.described[ident]
            listed.append({**head, "governance_type": TYPES[described["tag"]]})
            detail = {**listed[-1], "governance_description": described,
                      "deposit": str(proposal["deposit"]["ada"]["lovelace"]),
                      "return_address": proposal["returnAccount"], **self.history[ident]}
            votes = tally([b for b in ballots if b["action"] == ident])
            update = described["contents"][1] if described["tag"] == "ParameterChange" else None
            for base in (f"/governance/proposals/{tx}/{index}",
                         f"/governance/proposals/{head['id']}"):
                if not self.gap:
                    route(base, detail)
                route(f"{base}/votes?count=100", votes)
                route(f"{base}/parameters", ABSENT if update is None
                      else (head, {FIELDS[key]: value for key, value in update.items()}), proposed)
                route(f"{base}/withdrawals", [
                    {"stake_address": to, "amount": str(value["ada"]["lovelace"])}
                    for to, value in proposal["action"].get("withdrawals", {}).items()])
            # The old route joins a fetched document. The action-ID route returns
            # the on-chain anchor even when no document has been fetched.
            anchor = proposal["metadata"]
            fetched = anchor["hash"] in self.supplied
            self.anchored.add(("proposal", fetched))
            answer = {**head, **anchor, **self.offchain(anchor)}
            route(f"/governance/proposals/{tx}/{index}/metadata", answer if fetched else ABSENT)
            route(f"/governance/proposals/{head['id']}/metadata", answer)
        route("/governance/proposals?count=100", listed)
        route("/governance/proposals?order=desc&count=100", listed[::-1])

        # DReps: Marrow may name a key hash in CIP-105 or CIP-129 form; both read as the hash.
        names, entries, delegators = {}, [], {}
        for key, drep in gov["delegatees"].items():
            delegators.setdefault(drep, []).append((stake[key[4:]], str(live[key[4:]])))

        def named(value):
            return names.get(value, value)

        def read_drep(body):
            return (named(body["drep_id"]), named(body["hex"]), *(body[key] for key in (
                "amount", "active", "active_epoch", "has_script", "retired", "expired",
                "last_active_epoch")))

        def read_delegators(body):
            return sorted((row["address"], row["amount"]) for row in body)

        def read_metadata(body):
            return {**body, "drep_id": named(body["drep_id"]), "hex": named(body["hex"])}

        def read_dreps(body):
            return [(named(row["drep_id"]), *(row[key] for key in (
                "amount", "has_script", "retired", "expired", "last_active_epoch", "metadata")))
                for row in body]

        genesis_keys = sorted([self.hash("drep1"), self.hash("drep2")])
        activity = int(self.records[epoch]["parameters"]["drep_activity"])
        for drep in dict.fromkeys([*genesis_keys, *certified]):
            full, legacy = identifier("drep", drep), chain.bech32("drep", bytes.fromhex(drep))
            names.update(dict.fromkeys((drep, f"22{drep}", full, legacy), drep))
            key, certificates = f"key:{drep}", certified.get(drep, [])
            registered = key in gov["drepState"]
            cast = [b for b in ballots if b["role"] == "drep" and b["voter"] == drep]
            last = max((item["epoch"] for item in (*certificates, *cast)), default=None)
            since = max((c["epoch"] for c in certificates if c["action"] == "registered"),
                        default=None)
            # Blockfrost counts dormant epochs too. Ogmios reports the ledger mandate.
            expired = registered and last is not None and epoch - last > activity
            anchor = next((c["anchor"] for c in reversed(certificates) if c["anchor"]), None)
            if anchor:
                self.anchored.add(("DRep", anchor["hash"] in self.supplied))
            metadata = anchor and {**anchor, **self.offchain(anchor)}
            amount = str(gov["drepDistr"].get(key, 0))
            entries.append((drep, amount, False, not registered, expired, last, metadata))
            detail = (drep, drep, amount, registered, since if registered else None, False,
                      not registered, expired, last)
            route(f"/governance/dreps/{full}", detail, read_drep)
            if drep == self.hash("drep3"):
                route(f"/governance/dreps/{legacy}", detail, read_drep)
            route(f"/governance/dreps/{full}/delegators?count=100",
                  sorted(delegators.get(key, [])), read_delegators)
            route(f"/governance/dreps/{full}/updates?count=100", [
                {"tx_hash": c["tx"], "cert_index": c["index"], "action": c["action"],
                 "deposit": c["deposit"]} for c in certificates])
            route(f"/governance/dreps/{full}/votes?count=100", [
                {"tx_hash": b["tx"], "cert_index": b["index"],
                 "proposal_id": gov_action_id(b["action"]),
                 "proposal_tx_hash": action_parts(b["action"])[0],
                 "proposal_cert_index": action_parts(b["action"])[1], "vote": b["vote"]}
                for b in cast])
            route(f"/governance/dreps/{full}/metadata", ABSENT if anchor is None else {
                "drep_id": drep, "hex": drep, **metadata}, read_metadata)
        for drep, name in PREDEFINED.items():
            entries.append((name, str(gov["drepDistr"].get(drep, 0)), False, False, False, None,
                            None))
            route(f"/governance/dreps/{name}/delegators?count=100",
                  sorted(delegators.get(drep, [])), read_delegators)
        # The genesis credentials come first. The stock setup registers drep3 and
        # sleeper, then delegates to abstain and noConfidence in certificate order.
        base = "/governance/dreps"
        route(f"{base}?count=100", entries, read_dreps)
        active = [row for row in entries if not row[3] and not row[4]]
        retired = [row for row in entries if row[3]]
        route(f"{base}?retired=true", retired, read_dreps)
        route(f"{base}?expired=true", [row for row in entries if row[4]], read_dreps)
        route(f"{base}?retired=false&expired=false&order=desc", active[::-1], read_dreps)
        # The amount sort keeps the first-reference order of ties, even descending.
        for order in ("asc", "desc"):
            ranked = sorted(active, key=lambda row: int(row[1]), reverse=order == "desc")
            query = f"retired=false&expired=false&order_by=amount&order={order}&count=2"
            for start in range(0, len(ranked) + 2, 2):
                route(f"{base}?{query}&page={start // 2 + 1}", ranked[start:start + 2], read_dreps)

        seated, members = gov["govState"]["committee"], []
        for key, expiry in seated["members"].items():
            cold, hot = key[4:], gov["committeeState"]["members"][key]["hot"]
            status = ("resigned" if isinstance(hot, dict) else
                      "authorized" if hot else "not_authorized")
            hot = hot[4:] if status == "authorized" else None
            members.append({
                "cc_cold_id": identifier("cold", cold), "cc_cold_hex": cold,
                "cc_cold_has_script": False,
                "cc_hot_id": hot and identifier("constitutional_committee", hot),
                "cc_hot_hex": hot, "cc_hot_has_script": False if hot else None,
                "status": status, "expiration_epoch": expiry})
        numerator, denominator = map(int, seated["threshold"].split("/"))
        route("/governance/committee", {
            "gov_action_id": None, "proposal_tx_hash": None, "proposal_index": None,
            "is_dissolved": False,
            "quorum": {"numerator": numerator, "denominator": denominator},
            "members": sorted(members, key=lambda member: member["cc_cold_hex"])})
        seats = [{"tx_hash": b["tx"],
                  "voter_hot_id": identifier("constitutional_committee", b["voter"]),
                  "proposal_id": gov_action_id(b["action"]),
                  "proposal_tx_hash": action_parts(b["action"])[0],
                  "proposal_index": action_parts(b["action"])[1],
                  "governance_type": TYPES[self.described[b["action"]]["tag"]], "vote": b["vote"],
                  "metadata_url": None, "metadata_hash": None, "block_height": b["height"],
                  "block_time": self.block_time(b["slot"])}
                 for b in ballots if b["role"] == "constitutional_committee"]
        route("/governance/committee/votes?count=100", seats)
        for hot in sorted({row["voter_hot_id"] for row in seats}):
            route(f"/governance/committee/{hot}/votes?count=100",
                  [row for row in seats if row["voter_hot_id"] == hot])

        route("/network", self.network(view))
        for index in range(1, genesis11.POOLS + 1):
            pool = self.hash(f"pool{index}")
            name = identifier("spo", pool)
            route(f"/pools/{name}/votes?count=100", [
                {"tx_hash": b["tx"], "cert_index": b["index"], "vote": b["vote"]}
                for b in ballots if b["role"] == "spo" and b["voter"] == pool])
            held = [live[key] for key, to in view["delegations"].items() if to == pool]
            minted = [b for b in view["blocks"] if issuer(b) == pool]
            # The ledger can seed `set` at genesis. db-sync only writes epoch_stake
            # in the previous epoch, so epoch 0 has no indexed members.
            active_stake = view["active_pools"].get(pool, 0) if epoch else 0
            route(f"/pools/{name}", (
                str(sum(held)), len(held), str(active_stake), len(minted),
                sum(b["slot"] // EPOCH_SLOTS == epoch for b in minted)),
                lambda body: tuple(body[key] for key in POOL_FIELDS))

        for number in range(epoch + 1):
            made = [b for b in view["blocks"] if b["slot"] // EPOCH_SLOTS == number]
            if number not in self.records or not made:  # a point overran its epoch
                continue
            txs = [tx for block in made for tx in block.get("transactions", [])]
            active = self.records[number]["active"] if number else None
            record = {
                "epoch": number, "start_time": self.block_time(number * EPOCH_SLOTS),
                "end_time": self.block_time((number + 1) * EPOCH_SLOTS),
                "first_block_time": self.block_time(made[0]["slot"]),
                "last_block_time": self.block_time(made[-1]["slot"]),
                "block_count": len(made), "tx_count": len(txs),
                "output": str(sum(output["value"]["ada"]["lovelace"]
                                  for tx in txs for output in tx.get("outputs", []))),
                "fees": str(sum(tx["fee"]["ada"]["lovelace"] for tx in txs)),
                "active_stake": str(active) if active else None}
            params = self.records[number]["parameters"]
            route(f"/epochs/{number}", record)
            route(f"/epochs/{number}/parameters", params, rounded(params))
        route("/epochs/latest", record)
        route("/epochs/latest/parameters", params, rounded(params))

        for name in ("proposer", "payee", *vote_cycle.VOTERS):
            address, key = self.accounts[name]
            drep = gov["delegatees"].get(f"key:{key}")
            drep = PREDEFINED.get(drep, drep and drep[4:])
            pool = view["delegations"].get(key)
            route(f"/accounts/{address}", (
                str(live[key]), str(view["rewards"][key]), pool and identifier("spo", pool),
                drep, True),
                lambda body: (body["controlled_amount"], body["withdrawable_amount"],
                              body["pool_id"], named(body["drep_id"]), body["registered"]))
        return asked


def stock_inputs(fetch):
    """The stock Ogmios executable and the checker of the pinned openapi document."""
    executable = ogmios7.binary(clients_flow.cache(), fetch)
    pins, store = contracts.load_pins(), contracts.cache_root(None)
    if fetch:
        contracts.fetch(store, {"sources": {"blockfrost": pins["sources"]["blockfrost"]}})
    document = json.loads(contracts.pinned(store, pins, "blockfrost", "openapi.json"))
    return executable, contracts.Blockfrost(document)


def inside(options, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # no ambient capabilities for the nodes and the CLI
    os.umask(0o077)  # the node refuses keys that others can read
    stock, release, _ = genesis11.pinned_inputs()
    samples = None
    if options.samples:
        import sample  # noqa: E402  only for --samples
        samples = sample.Observations()
    lab = ApiEpoch(options, run, stock, release, *stock_inputs(fetch=False))
    lab.large_registry = options.large_registry
    lab.with_documents = options.documents
    lab.samples = samples
    binary = options.marrow / "bin/marrow" if options.marrow.is_dir() else options.marrow
    header = {"node": f"cardano-node {vote_cycle.RELEASE}", "ogmios": ogmios7.VERSION,
              "blockfrost_openapi": contracts.load_pins()["sources"]["blockfrost"]["version"],
              "marrow_sha256": reference.sha256(binary), "mode": options.mode,
              "magic": MAGIC, "epoch_slots": EPOCH_SLOTS, "slot_seconds": options.slot,
              "isolation": forkproof.isolation()}
    report, status = {}, 125
    try:
        lab.execute()
        status = lab.verdict(0)
    except vote_cycle.Stopped as error:
        status, report["stopped"] = lab.verdict(125), str(error)
    except cluster.NodeExit as error:
        report["error"] = str(error)
        lab.log_tails()
        if error.name == "relay":
            lab.check("the target stays up", False, str(error))
        status = lab.verdict(125)
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except Exception as error:  # a harness failure still reports what it saw
        lab.log(traceback.format_exc())
        lab.log_tails()
        report["error"] = f"{type(error).__name__}: {error}"
        status = lab.verdict(125)
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        lab.close()
    if options.documents:
        header["documents"] = {digest: len(data) for digest, data in lab.supplied.items()}
    report = {"harness": header, "actions": lab.ids,
              "history": {name: lab.history.get(ident) for name, ident in lab.ids.items()},
              "points": lab.points, "transactions": lab.transactions, "checks": lab.checks,
              "scenario": lab.expected, "unavailable": lab.unavailable,
              "target_warnings": lab.warnings(), **report,
              "not_covered": NOT_COVERED if options.documents else
              ["anchor documents (--documents)", *NOT_COVERED],
              "status": status, "pass": status == 0}
    if options.keep and lab.config.is_dir():
        lab.keep(options.keep.resolve(), report)
    print(json.dumps(report, indent=1, default=str), flush=True)
    if samples is not None and samples.lines:
        samples.save(options.samples.resolve(), lab.marrow_bin)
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
    parser.add_argument("--documents", action="store_true", help="anchor JSON documents, give "
                        "Marrow one with --governance-documents and check its metadata routes")
    parser.add_argument("--large-registry", action="store_true",
                        help="check large concurrent governance reads instead of the epoch scenario")
    parser.add_argument("--samples", type=Path, help="save Marrow's answers at the points to DIR: "
                        "every compared Blockfrost route and the Ogmios governance queries, "
                        "for tools/apilab")
    options = parser.parse_args(argv)
    options.marrow = options.marrow.resolve()
    if options.large_registry and options.samples:
        parser.error("--samples records only the epoch scenario")
    if options.large_registry and options.documents:
        parser.error("--documents checks only the epoch scenario")
    if options.samples and options.samples.exists() and any(options.samples.iterdir()):
        parser.error("--samples needs a new or empty folder")
    return options


def main(argv):
    options = parse_args(argv)
    if MOUNT_MARK in os.environ:
        return inside(options, Path(os.environ.pop(MOUNT_MARK)))
    genesis11.pinned_inputs()  # fetches the inputs once, while there is still a network
    stock_inputs(fetch=True)
    mount = tempfile.mkdtemp(prefix="marrow-api-epoch.")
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
