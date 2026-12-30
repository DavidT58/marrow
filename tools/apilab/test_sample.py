"""Tests of sample.Observations: python3 -m unittest discover -s tools/apilab

The grading test needs `contracts.py fetch` first; without the pinned documents it is skipped.
"""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import contracts
import coverage
import sample
from test_contracts import HASH, answer, needs_documents, reply, rpc

LATEST, BLOCK = "GET /blocks/latest", "GET /blocks/{hash_or_number}"


class Observations(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name) / "lab"
        self.observed = sample.Observations()

    def test_each_distinct_exchange_is_kept_once_as_it_was(self):
        method = "queryNetwork/blockHeight"
        record = {"api": "ogmios", "request": rpc(method, 1),
                  "response": reply(method, 1, result=7)}
        first = dict(record)
        self.observed.record(record)
        self.observed.record(dict(reversed(record.items())))
        record["response"] = reply(method, 1, result=8)  # a driver that reuses its record
        self.observed.record(record)
        self.observed.save(self.folder)
        lines = (self.folder / "samples.jsonl").read_text().splitlines()
        self.assertEqual([json.loads(line) for line in lines], [first, record])

    def test_no_headers_no_empty_capture_and_no_overwrite(self):
        with self.assertRaises(contracts.Failure):
            self.observed.record({"api": "blockfrost", "headers": {"project_id": "x"}})
        with self.assertRaises(contracts.Failure):
            self.observed.save(self.folder)
        self.assertFalse(self.folder.exists())
        self.observed.record({"api": "blockfrost", "path": "/", "status": 200})
        self.observed.save(self.folder)
        saved = {file.name: file.read_bytes() for file in self.folder.iterdir()}
        with self.assertRaises(FileExistsError):
            self.observed.save(self.folder)
        self.assertEqual({file.name: file.read_bytes() for file in self.folder.iterdir()}, saved)
        other = self.folder.with_name("other")
        other.mkdir()
        (other / "run.json").write_text("{}")
        with self.assertRaises(FileExistsError):
            self.observed.save(other)
        self.assertEqual([file.name for file in other.iterdir()], ["run.json"])

    @needs_documents
    def test_coverage_counts_wrong_answers_and_errors(self):
        wrong = answer(BLOCK, path=f"/blocks/{HASH}")
        del wrong["body"]["hash"]
        for record in (answer(LATEST), answer(LATEST), answer(LATEST, 500),
                       answer(BLOCK, 404, path=f"/blocks/{'0' * 64}"), wrong):
            self.observed.record(record)
        self.observed.save(self.folder)
        out = self.folder.with_name("coverage.json")
        with contextlib.redirect_stdout(io.StringIO()):
            status = coverage.main([str(self.folder), "--out", str(out)])
        report = json.loads(out.read_bytes())
        self.assertEqual((status, report["captures"]["lab"]["samples"]), (1, 4))
        routes = report["routes"]["blockfrost"]
        self.assertEqual(routes[LATEST]["captures"]["lab"],
                         {"status": "mixed", "answer": 1, "server_error": 1})
        self.assertEqual(routes[BLOCK]["captures"]["lab"],
                         {"status": "mixed", "not_found": 1, "wrong": 1})


if __name__ == "__main__":
    unittest.main()
