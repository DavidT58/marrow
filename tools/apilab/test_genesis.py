"""genesis.py derives the Conway genesis answer from the pinned file:
python3 -m unittest discover -s tools/apilab -p test_genesis.py"""
from decimal import Decimal
import json
import unittest

import genesis  # first: it puts the lab modules on the path

GENESIS = json.loads("""{
 "genDelegs": {},
 "poolVotingThresholds": {"committeeNormal": 0.81, "committeeNoConfidence": 0.81,
  "hardForkInitiation": 0.81, "motionNoConfidence": 0.81, "ppSecurityGroup": 0.81},
 "dRepVotingThresholds": {"motionNoConfidence": 0, "committeeNormal": 0, "committeeNoConfidence": 0,
  "updateToConstitution": 0, "hardForkInitiation": 0, "ppNetworkGroup": 0, "ppEconomicGroup": 0,
  "ppTechnicalGroup": 0, "ppGovGroup": 0, "treasuryWithdrawal": 0},
 "committeeMinSize": 0, "committeeMaxTermLength": 1825, "govActionLifetime": 10,
 "govActionDeposit": 1000000000, "dRepDeposit": 2000000, "dRepActivity": 7300,
 "minFeeRefScriptCostPerByte": 15, "plutusV3CostModel": [3, 1, 2],
 "constitution": {"anchor": {"url": "https://example.org/c", "dataHash": "%s"}, "script": "%s"},
 "committee": {"members": {"keyHash-%s": 7, "scriptHash-%s": 9, "keyHash-%s": 8},
  "threshold": {"numerator": 4, "denominator": 6}}
}""" % ("ab" * 32, "cd" * 28, "0a" * 28, "ff" * 28, "09" * 28), parse_float=Decimal)


class Expected(unittest.TestCase):
    def test_follows_the_ledger_order_and_the_encoder_forms(self):
        found = genesis.expected(GENESIS)
        committee = found["constitutionalCommittee"]
        # A script sorts before every key, then by the hash bytes: not the order of the file's keys.
        self.assertEqual([(m["from"], m["id"], m["mandate"]) for m in committee["members"]],
                         [("script", "ff" * 28, {"epoch": 9}),
                          ("verificationKey", "09" * 28, {"epoch": 8}),
                          ("verificationKey", "0a" * 28, {"epoch": 7})])
        self.assertEqual(committee["quorum"], "2/3")
        self.assertEqual(found["constitution"]["guardrails"], {"hash": "cd" * 28})
        parameters = found["updatableParameters"]
        self.assertEqual(parameters["stakePoolVotingThresholds"]["noConfidence"], "81/100")
        self.assertEqual(parameters["delegateRepresentativeVotingThresholds"]["constitution"], "0/1")
        # The ledger keeps each value of the file in its order, whatever their number is.
        self.assertEqual(parameters["plutusCostModels"], {"plutus:v3": [3, 1, 2]})
        self.assertNotIn("maxReferenceScriptsSizePerTransaction", parameters)

    def test_a_release_that_writes_no_cost_models_is_compared_on_the_rest(self):
        want = {"result": genesis.expected(GENESIS)}
        older = json.loads(json.dumps(want["result"]))
        for name in ("plutusCostModels", "minFeeReferenceScripts"):
            del older["updatableParameters"][name]
        response = {"jsonrpc": "2.0", "id": 1, "result": older}
        self.assertEqual(genesis.verdict(want, response, genesis.UNWRITTEN["6.8.0"]), "match")
        older["updatableParameters"]["governanceActionLifetime"] = 11
        self.assertEqual(genesis.verdict(want, response, genesis.UNWRITTEN["6.8.0"]),
                         "differs at result.updatableParameters.governanceActionLifetime: "
                         "expected 10, got 11")


if __name__ == "__main__":
    unittest.main()
