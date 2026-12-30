"""Tests of contracts.py: python3 -m unittest discover -s tools/apilab

The tests of the real documents need `contracts.py fetch` first; without it they are skipped.
The answers that they check are built from the pinned documents and the upstream test vectors.
"""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

import contracts
from contracts import Failure, Schemas

CACHE = contracts.cache_root(None)
PINS = contracts.load_pins()
try:
    OGMIOS, BLOCKFROST = contracts.load(CACHE, PINS)
except Failure:
    OGMIOS = BLOCKFROST = None
needs_documents = unittest.skipUnless(OGMIOS, "run contracts.py fetch first")
HASH, SPENT = "ab" * 32, "cd" * 32
VALUES = {"block_hash": HASH, "block_number": 7, "slot": 42, "epoch": 3, "epoch_slot": 5,
          "tx_hash": SPENT, "output_index": 0, "address": "addr1used",
          "unused_address": "addr1unused", "asset": "ee" * 28, "policy_id": "ee" * 28,
          "lab_tx_cbor": "84a0"}


def found(value, schema):
    return [(p.kind, p.path) for p in Schemas({}).problems(value, schema, "")]


def instance(schema):
    """A minimal Blockfrost value of a schema of openapi.json."""
    if "$ref" in schema:
        return instance(BLOCKFROST.schemas.resolve(schema["$ref"], "openapi.json")[0])
    if "enum" in schema:
        return schema["enum"][0]
    for keyword in ("anyOf", "oneOf"):
        if keyword in schema:
            return instance(schema[keyword][0])
    kind = schema.get("type")
    if kind == "object":
        return {k: instance(v) for k, v in schema.get("properties", {}).items()}
    if kind == "array":
        return [instance(schema["items"])]
    if kind == "string":
        return "1" * schema.get("minLength", 1)
    return {"integer": 1, "number": 1, "boolean": True, None: "any"}[kind]


def answer(key, status=200, **sample):
    """A Blockfrost sample of a route whose body conforms to the spec."""
    body = instance(BLOCKFROST.response(key, status)[1])
    if status != 200:
        body["status_code"] = status
    method, path = key.split(" ")
    return {"api": "blockfrost", "method": method, "path": path, "status": status,
            "content_type": "application/json; charset=utf-8", "body": body} | sample


def rpc(method, request_id=None, **fields):
    request = {"jsonrpc": "2.0", "method": method} | fields
    return request if request_id is None else request | {"id": request_id}


def reply(method, request_id=None, **fields):
    return {"jsonrpc": "2.0", "method": method, "id": request_id} | fields


def run(samples, **options):
    return contracts.check(OGMIOS, BLOCKFROST, [(str(i), s, []) for i, s in enumerate(samples)],
                           **options)


def kinds(report):
    return [(f["sample"], f["kind"], f["path"]) for f in report["findings"]]


class Checker(unittest.TestCase):
    def test_missing_extra_and_type_have_paths(self):
        schema = {"type": "object", "required": ["slot", "id"],
                  "properties": {"slot": {"type": "integer"}, "id": {"type": "string"}}}
        self.assertEqual(found({"slot": "1", "more": 0}, schema),
                         [("missing", "$.id"), ("type", "$.slot"), ("extra", "$.more")])

    def test_json_types_are_not_python_types(self):
        hex_string = {"type": "string", "pattern": "^[a-f]+$"}
        for value, schema in ((True, {"type": "integer"}), (1.5, {"type": "integer"}),
                              (None, {"type": "string"}), ("ab\n", hex_string),
                              (1.0, {"enum": [1]}), ([1], {"type": "array", "minItems": 2})):
            with self.subTest(value=value, schema=schema):
                self.assertTrue(found(value, schema))
        for value, schema in ((1.0, {"type": "integer"}), ("ab", hex_string),
                              (None, {"type": "string", "nullable": True})):
            with self.subTest(value=value, schema=schema):
                self.assertEqual(found(value, schema), [])

    def test_one_of_reports_the_branch_that_the_discriminator_names(self):
        def branch(tag, field):
            return {"type": "object", "additionalProperties": False, "required": ["kind", field],
                    "properties": {"kind": {"enum": [tag]}, field: {"type": "integer"}}}

        schema = {"oneOf": [branch("a", "x"), branch("b", "y")]}
        self.assertEqual(found({"kind": "b", "y": "1"}, schema), [("type", "$.y")])
        overlap = {"oneOf": [{"type": "integer"}, {"type": "number"}]}
        self.assertEqual(found(1, overlap), [("value", "$")])
        self.assertEqual(found(1.5, overlap), [])

    def test_a_failed_alternative_is_picked_by_its_members_and_named(self):
        other_message = {"type": "object", "additionalProperties": False, "required": ["error"],
                         "properties": {"error": {}}}
        body = {"title": "Body", "type": "object", "additionalProperties": False,
                "required": ["era", "inner"], "properties": {"era": {}, "inner": {
                    "type": "object", "required": list("abcd"),
                    "properties": dict.fromkeys("abcd", {})}}}
        problems = Schemas({}).problems({"era": 1, "inner": {}},
                                        {"oneOf": [other_message, body]}, "")
        self.assertEqual([p.path for p in problems], [f"$.inner.{key}" for key in "abcd"])
        self.assertTrue(all("[against Body]" in p.detail for p in problems))

    def test_property_names_bind_only_undeclared_keys(self):
        schema = {"type": "object", "propertyNames": {"pattern": "^[0-9a-f]{4}$"},
                  "properties": {"ada": {"type": "integer"}},
                  "additionalProperties": {"type": "integer"}}
        self.assertEqual(found({"ada": 1, "abcd": 2, "zz": 3}, schema), [("value", "$.zz(name)")])

    def test_an_unknown_keyword_stops_the_check(self):
        with self.assertRaises(Failure):
            found(1, {"type": "integer", "not": {}})

    def test_duplicate_keys_and_nan_are_seen(self):
        duplicates = []
        contracts.parse('{"a": {"b": 1, "b": 2}}', duplicates)
        self.assertEqual(duplicates, ["b"])
        with self.assertRaises(ValueError):
            contracts.parse('{"a": NaN}', [])


class Pins(unittest.TestCase):
    def test_an_altered_document_is_refused(self):
        with tempfile.TemporaryDirectory() as cache:
            pins = {"sources": {"x": {"commit": "0" * 40,
                                      "files": {"a.json": contracts.sha256(b"{}")}}}}
            path = contracts.source_folder(Path(cache), pins, "x") / "a.json"
            contracts.write(path, b"{}")
            self.assertEqual(contracts.pinned(Path(cache), pins, "x", "a.json"), b"{}")
            path.write_bytes(b"{ }")
            with self.assertRaises(Failure):
                contracts.pinned(Path(cache), pins, "x", "a.json")

    def test_a_tree_keeps_only_the_pinned_bytes_of_its_paths(self):
        files = {"top/server/test/vectors/a.json": b"1", "top/server/other": b"2"}
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            for name, data in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
        line = f"{contracts.sha256(b'1')}  server/test/vectors/a.json\n"
        tree = {"paths": ["server/test/vectors"], "sha256": contracts.sha256(line.encode())}
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch("contracts.download", return_value=archive.getvalue()):
            target = Path(folder) / "ogmios"
            with self.assertRaises(Failure):
                contracts.fetch_tree(target, "url", tree | {"sha256": "0" * 64})
            self.assertFalse((target / "server").exists())
            contracts.fetch_tree(target, "url", tree)
            self.assertEqual(sorted(p.relative_to(target).as_posix()
                                    for p in target.rglob("*") if p.is_file()),
                             ["server/test/vectors/a.json"])


@needs_documents
class Catalog(unittest.TestCase):
    def test_every_process_writes_the_same_bytes_offline(self):
        script = str(Path(contracts.__file__))
        outputs = [subprocess.run([sys.executable, script, "catalog"], check=True,
                                  capture_output=True,
                                  env=os.environ | {"PYTHONHASHSEED": seed}).stdout
                   for seed in ("1", "2")]
        self.assertEqual(*outputs)
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")), \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(contracts.main(["catalog"]), 0)
            self.assertEqual(contracts.main(["cases"]), 0)
        self.assertTrue(out.getvalue().startswith(outputs[0].decode()))

    def test_the_catalog_covers_the_pinned_documents(self):
        catalog = contracts.build_catalog(PINS, OGMIOS, BLOCKFROST)
        totals = catalog["totals"]
        self.assertEqual((totals["ogmios"]["methods"], totals["blockfrost"]["operations"],
                          totals["blockfrost"]["excluded"]), (35, 129, 13))
        self.assertEqual(sorted(catalog["ogmios"]["excluded"]),
                         ["GET /", "queryLedgerState/dump"])
        self.assertIn(3133, catalog["ogmios"]["methods"]["submitTransaction"]["errors"][0]
                      ["codes"])
        named = set(catalog["shapes"])

        def references(node):
            if isinstance(node, dict):
                if "ref" in node:
                    self.assertIn(node["ref"], named)
                for value in node.values():
                    references(value)
            elif isinstance(node, list):
                for value in node:
                    references(value)

        references(catalog)
        for route, fields in contracts.OFFCHAIN.items():
            body = json.dumps(instance(BLOCKFROST.response(route, 200)[1]))
            for field in fields:
                self.assertIn(f'"{field.rpartition(".")[2]}"', body, route)


@needs_documents
class Answers(unittest.TestCase):
    def test_the_upstream_vectors_pass(self):
        report = contracts.check_vectors(CACHE, PINS, OGMIOS)
        self.assertEqual((report["vectors"], report["findings"]), (747, []))

    def test_byron_genesis_follows_the_server_encoding(self):
        pool, key = "cd" * 28, "ab" * 64
        role = {"verificationKey": key}
        size = {"bytes": 1}
        parameters = {"scriptVersion": 0, "slotDuration": 20000, "maxBlockBodySize": size,
                      "maxBlockHeaderSize": size, "maxTransactionSize": size,
                      "maxUpdateProposalSize": size, "unlockStakeEpoch": 2 ** 64 - 1,
                      "multiPartyComputationThreshold": "1/50", "heavyDelegationThreshold": "1/9",
                      "updateVoteThreshold": "1/9", "updateProposalThreshold": "1/9",
                      "updateProposalTimeToLive": 1, "softForkInitThreshold": "9/10",
                      "softForkMinThreshold": "3/5", "softForkDecrementThreshold": "1/20",
                      "minFeeConstant": {"ada": {"lovelace": 1}}, "minFeeCoefficient": 44}
        genesis = {"era": "byron", "genesisKeyHashes": [pool],
                   "genesisDelegations": {pool: {"issuer": role, "delegate": role}},
                   "startTime": "2026-12-30T00:00:00Z", "initialFunds": {}, "initialVouchers": {},
                   "securityParameter": 2160, "networkMagic": 3311,
                   "updatableParameters": parameters}
        method = "queryNetwork/genesisConfiguration"
        short = copy.deepcopy(genesis)
        short["genesisDelegations"][pool]["issuer"] = {"verificationKey": "ab" * 32}
        failed = {"code": 2004, "message": "m", "data": "no such file"}
        answers = [reply(method, result=genesis), reply(method, result=short),
                   reply(method, error=failed)]
        request = rpc(method, params={"era": "byron"})
        report = run([{"api": "ogmios", "request": request, "response": r} for r in answers])
        self.assertEqual(kinds(report), [
            ("1", "value", f"$.result.genesisDelegations.{pool}.issuer.verificationKey")])

    def test_a_3010_carries_the_3004_of_a_context_that_cannot_be_built(self):
        # What stock Ogmios v7.0.0 answers for a mint of a private chain whose input is spent.
        failure = {"code": 3004,
                   "message": "Unable to create the evaluation context from the given transaction.",
                   "data": {"reason": "Unknown transaction input (missing from UTxO set): "
                            "be8a6d1109f2f90b6b35912a01034101457c28d77720fda8f0550d18e103ce8f#0"}}
        method = "evaluateTransaction"
        request = rpc(method, 1, params={"transaction": {"cbor": "84a0"}})

        def sample(redeemer_error):
            error = {"code": 3010,
                     "message": "Some scripts of the transactions terminated with error(s).",
                     "data": [{"validator": {"index": 0, "purpose": "mint"},
                               "error": redeemer_error}]}
            return {"api": "ogmios", "request": request, "status": 400,
                    "response": reply(method, 1, error=error)}

        report = run([sample(failure), sample(failure | {"code": 3005}),
                      sample(failure | {"data": {"reason": 0}})])
        self.assertEqual(kinds(report), [("1", "value", "$.error.data[0].error.code"),
                                         ("2", "type", "$.error.data[0].error.data.reason")])

    def test_a_changed_vector_is_found(self):
        tree = contracts.source_folder(CACHE, PINS, "ogmios") / "server/test/vectors"
        tip = json.loads((tree / "QueryLedgerStateTip/000.json").read_bytes())
        request = rpc("queryLedgerState/tip")
        missing, extra = copy.deepcopy(tip), copy.deepcopy(tip)
        del missing["result"]["id"]
        extra["result"]["height"] = 1
        answers = [tip, missing, extra, tip | {"id": 1}, tip | {"method": "queryNetwork/tip"}]
        samples = [{"api": "ogmios", "request": request, "response": r} for r in answers]
        report = run(samples)
        self.assertEqual(kinds(report), [("1", "missing", "$.result.id"),
                                         ("2", "extra", "$.result.height"),
                                         ("3", "protocol", "$.id"),
                                         ("4", "value", "$.method")])
        self.assertEqual(report["ogmios"]["queryLedgerState/tip"]["status"], "failing")

    def test_protocol_errors_and_acceptance_of_requests(self):
        def error(code, **fields):
            return {"jsonrpc": "2.0", "error": {"code": code, "message": "m"}, "id": None} | fields

        mismatch = error(2001, method="queryLedgerState/tip")
        mismatch["error"]["data"] = {"queryEra": "babbage", "ledgerEra": "conway"}
        tip = rpc("queryLedgerState/tip")
        bad = rpc("queryLedgerState/utxo", params={"addresses": "x"})
        samples = [
            {"api": "ogmios", "request_text": "{", "response": error(-32600), "status": 400},
            {"api": "ogmios", "request": bad, "response": error(-32600), "status": 400},
            {"api": "ogmios", "request": tip, "response": error(-32601), "status": 400},
            {"api": "ogmios", "request": bad,
             "response": reply("queryLedgerState/utxo", result=[])},
            {"api": "ogmios", "request": tip, "response": mismatch},
            {"api": "ogmios", "request": tip,
             "response": error(4000, method="queryLedgerState/tip")},
        ]
        report = run(samples)
        self.assertEqual([(s, k) for s, k, _ in kinds(report)],
                         [("2", "error"), ("3", "request"), ("5", "error")])

    def test_health_status_must_agree_with_the_body(self):
        body = {"startTime": "2026-12-30T00:00:00Z", "lastKnownTip": "origin",
                "lastTipUpdate": None, "networkSynchronization": 1.0, "currentEra": "conway",
                "metrics": {"runtimeStats": dict.fromkeys(
                    ("maxHeapSize", "currentHeapSize", "cpuTime", "gcCpuTime"), 0),
                    "activeConnections": 0, "totalConnections": 0,
                    "sessionDurations": {"mean": 0, "min": 0, "max": 0},
                    "totalMessages": 0, "totalUnrouted": 0},
                "connectionStatus": "connected", "currentEpoch": 1, "slotInEpoch": 2,
                "version": "v7.0.0 (b3a830a1)", "network": "unknown (3311)"}
        sample = {"api": "ogmios", "path": "/health", "body": body}
        report = run([sample | {"status": 200}, sample | {"status": 202}])
        self.assertEqual(kinds(report), [("1", "error", "$")])

    def test_blockfrost_answers(self):
        latest, txs = "GET /blocks/latest", "GET /blocks/latest/txs"
        self.assertEqual(run([answer(latest)])["verdict"], "pass")
        missing, extra = answer(latest), answer(latest)
        del missing["body"]["hash"]
        extra["body"]["more"] = 1
        wrong_code = answer(latest, 404)
        wrong_code["body"]["status_code"] = 400
        crowded = answer(txs, query="count=1")
        crowded["body"] *= 2
        samples = [missing, extra, wrong_code, answer(txs, query="count=101"), crowded,
                   answer(latest, path="/api/v0/blocks/latest"),
                   answer(latest, content_type="text/html"), answer(txs, query="order=up"),
                   answer(latest, 500)]
        self.assertEqual(kinds(run(samples)), [
            ("0", "missing", "$.hash"), ("1", "extra", "$.more"), ("2", "error", "$.status_code"),
            ("3", "request", "$"), ("4", "value", "$"), ("6", "protocol", "$"),
            ("7", "request", "$"), ("8", "error", "$")])
        self.assertIsNone(BLOCKFROST.match("GET", "/blocks")[0])
        self.assertEqual(BLOCKFROST.match("GET", "/pools/retired")[0], "GET /pools/retired")

    def test_absent_governance_documents_have_typed_errors(self):
        for route in ("GET /governance/dreps/{drep_id}/metadata",
                      "GET /governance/proposals/{tx_hash}/{cert_index}/metadata"):
            path = route.split(" ")[1].format(drep_id="drep_always_abstain",
                                              tx_hash="ab" * 32, cert_index=0)
            missing = answer(route, 404, path=path)
            self.assertEqual(run([missing])["verdict"], "pass")
            self.assertEqual(run([missing | {"body": {}}])["verdict"], "fail")
            self.assertEqual(run([missing | {"expect": {"status": 200}}])["verdict"], "fail")

    def test_a_pool_without_metadata_is_an_empty_object_only(self):
        route = "GET /pools/{pool_id}/metadata"
        empty, partial = answer(route, path="/pools/pool1x/metadata"), \
            answer(route, path="/pools/pool1x/metadata")
        empty["body"], partial["body"] = {}, {"url": "u"}
        self.assertEqual({s for s, _, _ in kinds(run([empty, partial]))}, {"1"})

    def test_required_first_routes_stay_unmet_without_samples(self):
        report = run([answer("GET /blocks/latest")], require=["first"])
        self.assertEqual(report["verdict"], "fail")
        self.assertNotIn("blockfrost GET /blocks/latest", report["required_unverified"])
        self.assertIn("ogmios queryLedgerState/utxo", report["required_unverified"])


@needs_documents
class Cases(unittest.TestCase):
    def setUp(self):
        self.cases = contracts.build_cases(PINS, BLOCKFROST, VALUES)
        self.by_id = {case["id"]: case for case in self.cases["cases"]}

    def test_ogmios_requests_match_the_expected_outcome(self):
        for case in self.cases["cases"]:
            for step in case["steps"] if case["api"] == "ogmios" else ():
                request = step.get("request")
                if request is None:
                    continue  # the non-JSON request
                schema = OGMIOS.requests.get(request["method"])
                problems = schema and OGMIOS.schemas.problems(request, schema[0], "ogmios.json")
                with self.subTest(case=case["id"], method=request["method"]):
                    refused = step["expect"].get("code") == -32600
                    self.assertEqual(refused, schema is None or bool(problems))

    def test_every_first_route_has_a_case_and_facts_are_never_invented(self):
        covered = {case["entry"] for case in self.cases["cases"]} | {
            step["request"]["method"] for case in self.cases["cases"] for step in case["steps"]
            if "request" in step}
        first = set(contracts.FIRST_OGMIOS) | {k for k in BLOCKFROST.operations
                                               if BLOCKFROST.first(k)}
        self.assertEqual(first - covered, set())
        self.assertEqual(self.cases["unfilled"], {})
        partial = contracts.build_cases(PINS, BLOCKFROST, {"tx_hash": SPENT})
        self.assertNotIn("None", json.dumps(partial["cases"]))
        self.assertEqual(partial["unfilled"]["og-utxo-by-reference"], ["output_index"])
        with self.assertRaises(Failure):
            contracts.build_cases(PINS, BLOCKFROST, {"slot": "42"})

    def test_refusals_follow_the_upstream_server(self):
        def step(case_id):
            return self.by_id[case_id]["steps"][0]

        def tail(case_id):
            return step(case_id)["path"].rpartition("/")[2]

        self.assertEqual(step("bf-txs-hash-malformed")["expect"], {"status": 404})
        self.assertEqual(step("bf-blocks-hash_or_number-malformed")["expect"], {"status": 400})
        self.assertFalse(tail("bf-blocks-hash_or_number-unknown").isdigit())  # else a number
        missing, outside = ("bf-blocks-slot-slot_number-unknown",
                            "bf-blocks-slot-slot_number-out-of-range")
        self.assertLess(int(tail(missing)), 2 ** 31)
        self.assertGreaterEqual(int(tail(outside)), 2 ** 31)
        self.assertEqual((step(missing)["expect"], step(outside)["expect"]),
                         ({"status": 404}, {"status": 400}))

    def test_submission_cases_require_the_actual_request_and_the_fixed_outcome(self):
        empty = answer("POST /tx/submit", 400, case="bf-tx-submit-empty", request_text="",
                       request_content_type="application/cbor")
        self.assertEqual(run([empty], cases=self.cases)["cases"]["satisfied"], 1)
        for changed in ({"request_text": "00"}, {"request_content_type": "application/json"},
                        {"case": "bf-tx-submit-garbage"}, {"expect": {"status": 200}}):
            self.assertEqual(run([empty | changed], cases=self.cases)["verdict"], "fail")

    def test_answers_of_cases_are_judged(self):
        point = {"slot": VALUES["slot"], "id": HASH}
        results = [{"acquired": "ledgerState", "point": point}, point,
                   {"released": "ledgerState"}]
        steps = self.by_id["og-acquire"]["steps"]
        samples = [{"api": "ogmios", "case": "og-acquire", "step": n, "request": s["request"],
                    "response": reply(s["request"]["method"], s["request"]["id"], result=r)}
                   for n, (s, r) in enumerate(zip(steps, results))]
        blocks = answer("GET /blocks/latest", case="bf-blocks-latest")
        report = run(samples + [blocks], cases=self.cases, require=["cases"])
        self.assertEqual((report["findings"], report["cases"]["satisfied"]), ([], 4))
        self.assertEqual(report["verdict"], "fail")  # the other cases have no sample
        self.assertIn("og-queryNetwork-tip#0", report["cases"]["unsampled"])

        samples[1]["response"]["result"] = {"slot": 1, "id": HASH}  # not the acquired point
        other = answer("GET /blocks/latest", case="bf-blocks-latest", query="count=1")
        report = run(samples + [other], cases=self.cases)
        self.assertEqual(report["cases"]["failed"], ["og-acquire#1", "bf-blocks-latest#0"])


if __name__ == "__main__":
    unittest.main()
