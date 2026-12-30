"""Tests of coverage.py: python3 -m unittest discover -s tools/apilab

They need `contracts.py fetch` first; without the pinned documents they are skipped.
"""
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest

import contracts
import coverage
import sample
from test_contracts import BLOCKFROST, HASH, PINS, VALUES, answer, needs_documents, reply, rpc

LATEST, BLOCK = "GET /blocks/latest", "GET /blocks/{hash_or_number}"
TIP, UTXO = "queryLedgerState/tip", "queryLedgerState/utxo"


def tip(slot):
    return {"api": "ogmios", "request": rpc(TIP, "t"), "status": 200,
            "response": reply(TIP, "t", result={"slot": slot, "id": HASH})}


def refused(**request):
    error = {"jsonrpc": "2.0", "error": {"code": -32600, "message": "m"}, "id": None}
    return {"api": "ogmios", "status": 400, "response": error} | request


def cases(**changes):
    return {"schema": contracts.CASES_SCHEMA, "sources": PINS["sources"], "cases": [],
            "unfilled": {}} | changes


@needs_documents
class Matrix(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def capture(self, name, records, document=None, skipped=(), failed=(), **run):
        folder = self.root / name
        folder.mkdir(parents=True)
        lines = [r if isinstance(r, str) else json.dumps(r) for r in records]
        run = {"schema": sample.RUN_SCHEMA, "samples": len(lines),
               "skipped": [{"id": i, "reason": r} for i, r in skipped],
               "failed": [{"id": i, "reason": r} for i, r in failed]} | run
        (folder / "samples.jsonl").write_text("".join(f"{line}\n" for line in lines))
        (folder / "cases.json").write_text(json.dumps(document or cases()))
        (folder / "run.json").write_text(json.dumps(run))
        return str(folder)

    def matrix(self, *captures):
        out = self.root / "coverage.json"
        out.unlink(missing_ok=True)
        text = io.StringIO()
        with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
            status = coverage.main([*captures, "--out", str(out)])
        return status, json.loads(out.read_bytes()) if out.exists() else None, text.getvalue()

    def test_a_route_seen_at_two_points_counts_once(self):
        status, report, _ = self.matrix(self.capture("mainnet", [tip(1), answer(LATEST)]),
                                        self.capture("testnet", [tip(2), answer(LATEST)]))
        self.assertEqual((status, report["verdict"]), (0, "pass"))
        self.assertEqual(report["totals"]["ogmios"], {"answered": 1, "unexercised": 33})
        self.assertEqual(report["totals"]["blockfrost"], {"answered": 1, "unexercised": 115})
        self.assertEqual(report["routes"]["ogmios"][TIP]["captures"],
                         {"mainnet": {"status": "answered", "answer": 1},
                          "testnet": {"status": "answered", "answer": 1}})

    def test_bad_replies_are_never_answers_and_fail_despite_a_grade(self):
        missing, short = answer(BLOCK, path=f"/blocks/{HASH}"), tip(2)
        del missing["body"]["hash"]
        del short["response"]["result"]["id"]
        good = self.capture("good", [tip(1), answer(LATEST)])
        broken = self.capture("broken", [short, answer(LATEST, 500), missing, "{not JSON"])
        (self.root / "broken/grade.json").write_text('{"verdict": "pass", "findings": []}')
        status, report, text = self.matrix(good, broken)
        self.assertEqual((status, report["verdict"]), (1, "fail"))
        latest = report["routes"]["blockfrost"][LATEST]
        self.assertEqual((latest["status"], latest["captures"]["broken"]),
                         ("mixed", {"status": "failing", "server_error": 1}))
        self.assertEqual(report["routes"]["ogmios"][TIP]["status"], "mixed")
        self.assertEqual(report["routes"]["blockfrost"][BLOCK]["status"], "failing")
        self.assertIn(("broken:4", "input"), {(f["sample"], f["kind"]) for f in report["findings"]})
        self.assertIn(f"{BLOCK}: failing (broken: wrong=1)", text)

    def test_valid_errors_and_unknown_objects_pass_but_are_not_answers(self):
        lab = self.capture("lab", [
            answer(BLOCK, 404, path=f"/blocks/{'0' * 64}"),
            refused(request=rpc(UTXO, params={"addresses": "x"})), refused(request_text="{")])
        status, report, _ = self.matrix(lab)
        self.assertEqual(status, 0)
        self.assertEqual(report["routes"]["blockfrost"][BLOCK]["captures"]["lab"],
                         {"status": "errors-only", "not_found": 1})
        self.assertEqual(report["routes"]["ogmios"][UTXO]["captures"]["lab"],
                         {"status": "errors-only", "error": 1})
        self.assertEqual(report["captures"]["lab"]["unrouted"], {"ogmios": {"error": 1}})

    def test_skips_failed_requests_and_cases_stay_per_route(self):
        document = contracts.build_cases(PINS, BLOCKFROST,
                                         {k: v for k, v in VALUES.items() if k != "asset"})
        acquire = next(c for c in document["cases"] if c["id"] == "og-acquire")["steps"][0]
        acquired = {"api": "ogmios", "case": "og-acquire", "step": 0,
                    "request": acquire["request"], "response": reply(
                        "acquireLedgerState", "acquire", result=acquire["expect"]["result"])}
        first = self.capture(
            "a", [acquired, answer(LATEST, case="bf-blocks-latest", step=0)], document,
            skipped=[("og-cov-mempool", "no --ogmios-port"),
                     ("og-cov-queryLedgerState/dump", "state-changing: writes a server file"),
                     ("bf-assets-asset", "missing values ['asset']")],
            failed=[("og-acquire", "TimeoutError: timed out")])
        second = self.capture("b", [answer(LATEST, 404, case="bf-blocks-latest", step=0)],
                              document)
        status, report, _ = self.matrix(first, second)
        self.assertEqual(status, 1)
        self.assertEqual(report["captures"]["a"]["unrouted"], {})  # the dump is excluded
        ogmios = report["routes"]["ogmios"]
        self.assertEqual(ogmios["acquireLedgerState"]["captures"]["a"],
                         {"status": "answered", "answer": 1})
        self.assertEqual(ogmios[TIP]["captures"]["a"], {"status": "failing", "failed": 1})
        for method in ("nextTransaction", "sizeOfMempool"):
            self.assertEqual(ogmios[method]["captures"]["a"],
                             {"status": "unexercised", "skipped": 1})
        self.assertEqual(report["routes"]["blockfrost"]["GET /assets/{asset}"]["captures"]["a"],
                         {"status": "unexercised", "skipped": 1})
        self.assertEqual(report["routes"]["blockfrost"][LATEST]["status"], "mixed")
        judged = report["cases"]["not_satisfied"]
        self.assertEqual(judged["og-acquire"]["captures"], {"a": "failed", "b": "unexercised"})
        self.assertEqual(judged["bf-blocks-latest"]["status"], "mixed")
        self.assertEqual((judged["bf-assets-asset"]["entry"], judged["bf-assets-asset"]["status"]),
                         ("GET /assets/{asset}", "unexercised"))
        self.assertEqual(report["cases"]["expectations_differ"], [])
        older = copy.deepcopy(document)
        next(c for c in older["cases"] if c["id"] == "bf-blocks-latest")["steps"][0]["expect"] = {
            "status": 404}
        third = self.capture("c", [answer(LATEST, 404, case="bf-blocks-latest", step=0)], older)
        self.assertEqual(self.matrix(first, third)[1]["cases"]["expectations_differ"],
                         ["bf-blocks-latest"])

    def test_the_requested_binary_must_match_every_run(self):
        source = self.root / "server"
        source.write_bytes(b"one")
        run = self.root / "lab"
        seen = sample.Observations()
        seen.record(tip(1))
        seen.save(run, source)
        option = ["--server-binary", str(source)]
        self.assertEqual(self.matrix(str(run), *option)[0], 0)
        other = self.capture("unknown", [tip(2)])
        self.assertEqual(self.matrix(str(run), other, *option)[:2], (2, None))
        source.write_bytes(b"two")
        self.assertEqual(self.matrix(str(run), *option)[:2], (2, None))

    def test_a_valid_refusal_is_not_a_success_or_a_complete_case_set(self):
        path = self.capture("lab", [answer(BLOCK, 404, path=f"/blocks/{HASH}")])
        status, report, _ = self.matrix(path, "--require", "cases", "--require", "answers")
        self.assertEqual((status, report["verdict"]), (2, "unproven"))
        self.assertIn(f"blockfrost {BLOCK}", report["unverified"])
        self.assertIn("case bf-blocks-latest", report["unverified"])

    def test_repeated_or_inconsistent_captures_are_refused(self):
        one, other = self.capture("x/lab", [tip(1)]), self.capture("y/lab", [tip(2)])
        refusals = {
            "the same run twice": [one, f"again={one}"],
            "one label for two runs": [one, other],
            "a sample count": [self.capture("short", [tip(1)], samples=2)],
            "other pins": [self.capture("old", [tip(1)], cases(sources={}))],
            "a repeated sample": [self.capture("twice", [tip(3), tip(3)])],
            "no steps": [self.capture("empty", [], cases(cases=[{"id": "x", "steps": []}]))],
        }
        for why, captures in refusals.items():
            with self.subTest(why):
                self.assertEqual(self.matrix(*captures)[:2], (2, None))
        self.assertEqual(self.matrix(one, f"b={other}")[0], 0)


if __name__ == "__main__":
    unittest.main()
