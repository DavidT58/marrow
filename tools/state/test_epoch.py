"""Tests of epoch.py on synthetic node answers: python3 -m unittest discover -s tools/state"""

import copy
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import epoch
import utxo

# CIP-19 test vectors, cardano-foundation/CIPs at 86b89208d3b2aabb5dcc5b778dfbe09096b4e114.
STAKE_KEY = "stake_vk1px4j0r2fk7ux5p23shz8f3y5y2qam7s954rgf3lg5merqcj6aetsft99wu"
SCRIPT = "script1cda3khwqv60360rp5m7akt50m6ttapacs8rqhn5w342z7r35m37"
STAKE_ADDRESSES = {  # (network id, kind): address
    (1, "key"): "stake1uyehkck0lajq8gr28t9uxnuvgcqrc6070x3k9r8048z8y5gh6ffgw",
    (1, "script"): "stake178phkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtcccycj5",
    (0, "key"): "stake_test1uqehkck0lajq8gr28t9uxnuvgcqrc6070x3k9r8048z8y5gssrtvn",
    (0, "script"): "stake_test17rphkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtcljw6kf",
}
POINTER_ADDRESS = "addr_test1gz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer5pnz75xxcrdw5vky"

A, B, C = "aa" * 28, "bb" * 28, "cc" * 28  # stake credentials
P, Q = "11" * 28, "22" * 28  # pools
POINTER = {"slot": 2498243, "txIndex": 27, "certIndex": 3}
SUPPLY = 1000


def pool(reward_owner):
    return {"cost": 5, "margin": Decimal("0.05"), "metadata": None, "owners": [reward_owner],
            "pledge": 7, "publicKey": P, "relays": [], "vrf": "33" * 32,
            "rewardAccount": {"credential": {"keyHash": reward_owner}, "network": "Testnet"}}


def account(reward, spool, ptr=()):
    return {"reward": reward, "deposit": 2, "ptr": list(ptr), "spool": spool, "drep": None}


def snapshot(stake, delegations, pools):
    return {"stake": {f"keyHash-{k}": v for k, v in stake.items()},
            "delegations": {f"keyHash-{k}": v for k, v in delegations.items()},
            "poolParams": pools}


def params(major, a0=Decimal("0.3")):
    return {"protocolVersion": {"major": major, "minor": 0}, "poolPledgeInfluence": a0,
            "monetaryExpansion": Decimal("1e-05"),
            "treasuryCut": {"numerator": 1, "denominator": 3}, "stakePoolTargetNum": 100,
            "minPoolCost": 0, "stakeAddressDeposit": 2, "stakePoolDeposit": 3,
            "poolRetireMaxEpoch": 18}


def answers(major=7):
    """A state of two pools and three accounts. C has no stake; A holds a pointer."""
    utxos = [("00" * 32, 0, utxo.address_bytes(POINTER_ADDRESS).hex(), 4, "-", "-", "-"),
             ("01" * 32, 0, "00" + "dd" * 28 + A, 100, "-", "-", "-"),
             ("02" * 32, 0, "00" + "dd" * 28 + B, 200, "-", "-", "-"),
             ("03" * 32, 0, "61" + "dd" * 28, 640, "-", "-", "-")]
    registered = {f"keyHash-{A}": account(3, P, [POINTER]), f"keyHash-{B}": account(8, Q),
                  f"keyHash-{C}": account(0, P)}
    pools = {P: pool(A), Q: pool(B)}
    mark = snapshot({A: 103, B: 208}, {A: P, B: Q, C: P}, pools)
    held = snapshot({A: 50}, {A: P, C: P}, {P: pool(A)})
    ledger = {
        "lastEpoch": 3, "blocksBefore": {P: 4}, "blocksCurrent": {Q: 1},
        "stateBefore": {
            "esAccountState": {"treasury": 20, "reserves": 10},
            "esSnapshots": {"pstakeMark": mark, "pstakeSet": held,
                            "pstakeGo": snapshot({}, {}, {}), "feeSS": 6},
            "esLState": {
                "utxoState": {
                    "utxo": {}, "deposited": 7, "fees": 8,
                    "ppups": {"curPParams": params(major), "prevPParams": params(major - 1),
                              "proposals": [], "futureProposals": []},
                    "stake": {"credentials": {f"keyHash-{A}": 100, f"keyHash-{B}": 200},
                              "pointers": [[POINTER, 4]]}},
                "delegationState": {
                    "dstate": {"unified": {"credentials": registered, "pointers": []},
                               "fGenDelegs": [], "genDelegs": {},
                               "irwd": {"iRReserves": {}, "iRTreasury": {f"keyHash-{A}": 9},
                                        "deltaReserves": -1, "deltaTreasury": 1}},
                    "pstate": {"stakePoolParams": pools, "futureStakePoolParams": {},
                               "retiring": {Q: 5}, "deposits": {P: 1}}}},
            "esNonMyopic": {}},
        "possibleRewardUpdate": {
            "deltaT": 4, "deltaR": -2, "deltaF": -6,
            "rs": {f"keyHash-{A}": [
                {"rewardType": "MemberReward", "rewardPool": P, "rewardAmount": 1},
                {"rewardType": "LeaderReward", "rewardPool": P, "rewardAmount": 3}]},
            "nonMyopic": {"likelihoodsNM": {}, "rewardPotNM": 11}},
        "stakeDistrib": {"pdTotalActiveStake": 50, "unPoolDistr": {P: {
            "individualPoolStake": {"numerator": 1, "denominator": 1},
            "individualPoolStakeVrf": "33" * 32, "individualTotalPoolStake": 50}}},
    }
    chain = {"candidateNonce": "44" * 32, "epochNonce": "55" * 32, "evolvingNonce": "44" * 32,
             "labNonce": "66" * 32, "lastEpochBlockNonce": None, "lastSlot": 9,
             "oCertCounters": {}}
    return {"ledger": ledger, "chain": chain, "utxo": utxos, "network": "testnet",
            "tip": {"slot": 9, "hash": "77" * 32, "era": "Babbage", "slotInEpoch": 9},
            "window": Fraction(5), "supply": SUPPLY, "mainnet": 0}


def conway(found):
    """The state of answers() in Conway, with one DRep and one proposal; 5 lovelace donated."""
    state = found["ledger"]["stateBefore"]["esLState"]
    utxo_state, delegation = state["utxoState"], state["delegationState"]
    utxo_state["ppups"] = {
        "committee": None, "constitution": {}, "currentPParams": params(9),
        "futurePParams": {"tag": "NoPParamsUpdate"}, "nextRatifyState": {},
        "previousPParams": params(9), "proposals": [{"proposalProcedure": {"deposit": 30}}]}
    utxo_state["stake"] = {"credentials": utxo_state["stake"]["credentials"]}
    utxo_state["deposited"] += 50
    delegation["vstate"] = {"committeeState": {}, "numDormantEpochs": 2,
                            "dreps": {f"keyHash-{C}": {"deposit": 20, "expiry": 9}}}
    found["supply"] = SUPPLY + 50 + 5
    return found


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        status = epoch.main([str(arg) for arg in argv])
    return status, out.getvalue(), err.getvalue()


def lines(document, name):
    return {line.split()[0]: line for line in document["rows"][name]}


class Projection(unittest.TestCase):
    def test_pots_snapshots_and_reward_update(self):
        document, _ = epoch.project(answers(), detail=True)
        self.assertEqual(document["pots"], {
            "reserves": 10, "treasury": 20, "fees": 8, "deposits": 7, "donation": 0,
            "feeSnapshot": 6, "rewards": 11, "utxo": 944})
        mark = document["snapshots"]["mark"]
        self.assertEqual((mark["stakers"], mark["stake"], mark["delegators"]), (2, 311, 3))
        self.assertEqual(mark["pools"][P]["delegators"], 2)  # C delegates without stake
        self.assertEqual(mark["pools"][P]["stake"], 103)
        self.assertEqual(lines(document, "mark")[f"key:{B}"], f"key:{B} 208 {Q}")
        update = document["rewardUpdate"]
        self.assertEqual([update[k] for k in ("treasury", "reserves", "fees", "pot", "total")],
                         [4, -2, 6, 11, 4])
        self.assertEqual(document["rows"]["rewards"],
                         [f"key:{A} Leader {P} 3", f"key:{A} Member {P} 1"])
        self.assertEqual(document["parameters"]["current"]["rho"], "1/100000")
        self.assertEqual(document["parameters"]["current"]["tau"], "1/3")
        self.assertEqual(document["pools"][P]["margin"], "1/20")
        self.assertEqual(document["pools"][Q]["retiring"], 5)
        self.assertEqual(document["instantaneous"], {
            "reserves": 0, "treasury": 9, "deltaReserves": -1, "deltaTreasury": 1})

    def test_current_snapshot_counts_pointer_stake_before_conway(self):
        for major, stake in ((8, 107), (9, 103)):  # A: outputs 100, reward 3, pointer 4
            document, _ = epoch.project(answers(major), detail=True)
            self.assertEqual(lines(document, "now")[f"key:{A}"], f"key:{A} {stake} {P}")
            self.assertNotIn(f"key:{C}", lines(document, "now"))

    def test_reward_update_before_and_after_its_window(self):
        found = answers()
        found["ledger"]["possibleRewardUpdate"] = None
        for slot_in_epoch, expected in ((5, None), (6, "pulsing")):
            found["tip"]["slotInEpoch"] = slot_in_epoch
            self.assertEqual(epoch.project(found)[0]["rewardUpdate"], expected)

    def test_reuse_checks_the_chain_era_and_point(self):
        found = answers()
        tip = found["tip"]
        headers = {"network": found["network"], "point": f"{tip['slot']} {tip['hash']}", "era": tip["era"]}
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "outputs.tsv")
            path.write_text(utxo.canonical(headers, found["utxo"]))
            with path.open("rb") as stream:
                rows = epoch.stock_utxo(stream, found["network"], tip)
                document, internals = epoch.project(found | {"utxo": rows})
            self.assertEqual(document["pots"]["utxo"], 944)
            self.assertEqual(internals["output_stakes"],
                             ({f"key:{A}": 100, f"key:{B}": 200}, {(2498243, 27, 3): 4}))
            for field in ("network", "point", "era", "replay"):
                path.write_text(utxo.canonical(headers | {field: "foreign"}, found["utxo"]))
                with path.open("rb") as stream, self.assertRaises(utxo.Bad):
                    epoch.stock_utxo(stream, found["network"], tip)

    def test_node_11_accounts_keep_the_delegation_and_refuse_inconsistent_balances(self):
        state = {"accounts": {f"keyHash-{A}": {"reward": 7, "balance": 7, "deposit": 2,
                                               "spool": P, "drep": f"drep-keyHash-{C}"}}}
        self.assertEqual(epoch.accounts(state)[f"key:{A}"],
                         {"reward": 7, "deposit": 2, "pool": P, "drep": f"key:{C}", "pointers": []})
        state["accounts"][f"keyHash-{A}"]["balance"] += 1
        with self.assertRaises(utxo.Bad):
            epoch.accounts(state)

    def test_node_11_pending_registration_keeps_its_own_parameters(self):
        found = answers()
        pending = pool(B)
        pending["poolId"] = pending.pop("publicKey")
        pending["accountAddress"] = pending.pop("rewardAccount")
        pending.update(blsKey=None, cost=15)
        pools = found["ledger"]["stateBefore"]["esLState"]["delegationState"]["pstate"]
        pools["futureStakePoolParams"][P] = pending
        active = epoch.project(found)[0]["pools"][P]
        self.assertEqual((active["cost"], active["rewardAccount"]), (5, f"testnet:key:{A}"))
        self.assertEqual(active["future"], epoch.pool_params(pool(B) | {"cost": 15}))
        for change in ({"poolId": Q}, {"blsKey": "00"}, {"publicKey": P}):
            pools["futureStakePoolParams"][P] = pending | change
            with self.assertRaises(utxo.Bad, msg=change):
                epoch.project(found)

    def test_unknown_shapes_are_refused(self):
        def extra(found):
            found["ledger"]["stateBefore"]["esAccountState"]["donation"] = 1

        def missing(found):
            del found["ledger"]["stateBefore"]["esSnapshots"]["feeSS"]

        def credential(found):
            stake = found["ledger"]["stateBefore"]["esSnapshots"]["pstakeMark"]["stake"]
            stake[A] = 1

        def account_field(found):
            state = found["ledger"]["stateBefore"]["esLState"]["delegationState"]
            state["dstate"]["unified"]["credentials"][f"keyHash-{A}"]["bonus"] = 0

        for damage in (extra, missing, credential, account_field):
            found = answers()
            damage(found)
            with self.assertRaises(utxo.Bad, msg=damage.__name__):
                epoch.project(found)


class Addresses(unittest.TestCase):
    def test_cli_11_pool_id_must_agree_in_both_encodings(self):
        pool = {"stakePoolBech32": "pool1e0arfuamnymdkmjztvkryasxv9d8u8key27ajgc4mquz2nr8mk9",
                "stakePoolHex": "cbfa34f3bb9936db6e425b2c327606615a7e1ed922bdd92315d83825"}
        self.assertEqual(epoch.pool_of(pool), pool["stakePoolHex"])
        with self.assertRaises(utxo.Bad):
            epoch.pool_of(pool | {"stakePoolHex": P})

    def test_cip19_stake_addresses(self):
        key = hashlib.blake2b(utxo.bech32(STAKE_KEY)[1], digest_size=28).hexdigest()
        hashes = {"key": key, "script": utxo.bech32(SCRIPT)[1].hex()}
        for (mainnet, kind), address in STAKE_ADDRESSES.items():
            self.assertEqual(epoch.stake_address(f"{kind}:{hashes[kind]}", mainnet), address)

    def test_cip19_pointer_reference(self):
        address = utxo.address_bytes(POINTER_ADDRESS).hex()
        self.assertEqual(epoch.stake_reference(address), (2498243, 27, 3))
        # A certificate index of 2^16 does not fit: the ledger reads the pointer as (0, 0, 0).
        self.assertEqual(epoch.stake_reference("41" + "dd" * 28 + "0101848000"), (0, 0, 0))
        self.assertIsNone(epoch.stake_reference("61" + "dd" * 28))


class Checks(unittest.TestCase):
    def check(self, found, info=None, refusal=None):
        document, internals = epoch.project(found)
        circulation = found["supply"] - 10

        def query(*what):
            if refusal:
                raise utxo.Bad(f"cardano-cli query {what[0]} failed: {refusal}")
            name = what[what.index("--address") + 1]
            state = found["ledger"]["stateBefore"]["esLState"]["delegationState"]["dstate"]
            registered = state["unified"]["credentials"]
            for credential, held in registered.items():
                address = epoch.stake_address("key:" + credential.split("-")[1], 0)
                if address == name:
                    pool_id = epoch.bech32_encode("pool", bytes.fromhex(held["spool"]))
                    answer = {"address": name, "delegation": pool_id, "delegationDeposit": 2,
                              "rewardAccountBalance": held["reward"]} | (info or {})
                    return json.dumps([answer]).encode()
            raise AssertionError(name)

        now = document["snapshots"]["now"]["pools"]
        major = document["protocol"]["current"][0]
        found |= {
            "snapshot": None, "pools": None,
            "parameters": params(major),
            "distribution": {epoch.bech32_encode("pool", bytes.fromhex(p)): {
                "numerator": now[p]["stake"], "denominator": circulation} for p in now}}
        return epoch.checks(document, internals, found, query, 8)

    def test_accepts_the_consistent_state(self):
        report = self.check(answers())
        self.assertIn("check supply: 1000 lovelace in all pots", report)
        self.assertIn("check stake-address-info: 3 of 3 accounts", report)
        self.assertIn("check reward update: pots and rewards balance (4 paid)", report)

    def test_signed_fees_still_have_to_balance(self):
        found = answers()
        state = found["ledger"]["stateBefore"]
        state["esLState"]["utxoState"]["fees"] = -5
        state["esSnapshots"]["feeSS"] = -5
        state["esAccountState"]["treasury"] += 13
        document, _ = epoch.project(found)
        self.assertEqual((document["pots"]["fees"], document["pots"]["feeSnapshot"]), (-5, -5))
        self.assertIn("check supply: 1000 lovelace in all pots", self.check(found))
        state["esLState"]["utxoState"]["fees"] -= 1
        with self.assertRaises(utxo.Bad):
            self.check(found)
        state["esLState"]["utxoState"]["fees"] = -(2**63) - 1
        with self.assertRaises(utxo.Bad):
            epoch.project(found)

    def test_reports_the_account_cross_check_that_old_cli_refuses(self):
        report = self.check(answers(), refusal=OptionalQueries.MISMATCH)
        self.assertIn("check stake-address-info: unavailable in this era", report)
        with self.assertRaises(utxo.Bad):
            self.check(answers(), refusal="Network.Socket.connect: does not exist")

    def test_rejects_disagreement(self):
        def supply(found):
            found["ledger"]["stateBefore"]["esAccountState"]["reserves"] += 1

        def output_stake(found):
            stake = found["ledger"]["stateBefore"]["esLState"]["utxoState"]["stake"]
            stake["credentials"][f"keyHash-{B}"] -= 1

        def leader_distribution(found):
            found["ledger"]["stakeDistrib"]["pdTotalActiveStake"] = 51

        for damage in (supply, output_stake, leader_distribution):
            found = answers()
            damage(found)
            with self.assertRaises(utxo.Bad, msg=damage.__name__):
                self.check(found)
        with self.assertRaises(utxo.Bad, msg="account"):
            self.check(answers(), info={"rewardAccountBalance": 999})

    def test_conway_deposits_and_implied_donation(self):
        document, _ = epoch.project(conway(answers()), detail=True)
        self.assertEqual(document["governance"], {
            "dreps": 1, "drepDeposits": 20, "dormantEpochs": 2, "proposals": 1,
            "proposalDeposits": 30})
        self.assertEqual(document["pots"]["donation"], 5)
        self.assertEqual(lines(document, "now")[f"key:{A}"], f"key:{A} 103 {P}")
        report = self.check(conway(answers()))  # the node tracks no pointer stake here
        self.assertIn("check deposits: 57 lovelace", report)
        self.assertIn("check supply: 1055 lovelace in all pots, of which 5 donations implied by "
                      "this sum (not in the JSON)", report)


class Comparison(unittest.TestCase):
    def compare(self, a, b, *options):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for name, document in (("a", a), ("b", b)):
                paths.append(Path(directory, name))
                paths[-1].write_text(json.dumps(document))
            return run("compare", *paths, *options)

    def test_reports_the_first_difference_by_section(self):
        document, _ = epoch.project(answers(), detail=True)
        other = copy.deepcopy(document)
        self.assertEqual(self.compare(document, other)[0], 0)
        other["snapshots"]["mark"]["stake"] += 1
        other["pots"]["treasury"] += 1
        status, out, _ = self.compare(document, other)
        self.assertEqual(status, 1)
        self.assertIn("differences 2: pots 1, snapshots 1\n", out)
        self.assertIn("first difference pots.treasury: A 20, B 21\n", out)

    def test_partial_checks_only_what_b_has(self):
        document, _ = epoch.project(answers())
        part = {"format": document["format"], "point": document["point"],
                "pots": {"treasury": 20}, "rewardUpdate": {"total": 4}}
        self.assertEqual(self.compare(document, part)[0], 1)  # strict: the rest is missing
        status, out, _ = self.compare(document, part, "--partial")
        self.assertEqual(status, 0, out)
        self.assertIn("not compared", out)
        part["extra"] = 1
        self.assertEqual(self.compare(document, part, "--partial")[0], 1)
        del part["extra"]
        document["rewardUpdate"] = "pulsing"
        self.assertEqual(self.compare(document, part, "--partial")[0], 0)

    def test_different_points_are_an_error(self):
        document, _ = epoch.project(answers())
        other = copy.deepcopy(document)
        other["point"]["slot"] += 1
        status, _, err = self.compare(document, other)
        self.assertEqual(status, 2)
        self.assertIn("different point", err)
        self.assertEqual(self.compare(document, other, "--any-point")[0], 1)


class OptionalQueries(unittest.TestCase):
    MISMATCH = "A query from Babbage era was applied to a ledger from a different era: Allegra"

    def test_old_cli_era_mismatch_skips_only_the_cross_checks(self):
        def refusing(message):
            def query(*what):
                raise utxo.Bad(f"cardano-cli query {what[0]} failed: {message}")
            return query

        for name in ("pool-state", "stake-snapshot", "stake-address-info"):
            self.assertIsNone(epoch.optional(refusing(self.MISMATCH), name))
        for name, message in (("ledger-state", self.MISMATCH),
                              ("pool-state", self.MISMATCH.replace("Allegra", "Conway")),
                              ("stake-address-info", "Network.Socket.connect: does not exist")):
            with self.assertRaises(utxo.Bad):
                epoch.optional(refusing(message), name)


if __name__ == "__main__":
    unittest.main()
