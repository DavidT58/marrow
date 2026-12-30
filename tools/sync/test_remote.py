"""Inputs to a remote timing run must agree before a candidate is started."""

import socket
import struct
import unittest

import bench
import remote


class Manifest(unittest.TestCase):
    plan = {"network": "vector-mainnet", "chunks": 10, "served_chunks": 10,
            "harness": {"tools/sync/probe.py": "18" * 32}, "state": "full", "magic": 764824073,
            "stock": "cardano-node 10.5.3"}

    def record(self):
        tip = {"slot": 215999, "hash": "a0" * 32, "block": 96000, "era": "Mary"}
        return {"schema": remote.SCHEMA, "identity": remote.identity(self.plan),
                "info": {"node": self.plan["stock"], "profile": self.plan["network"],
                         "magic": 764824073, "chunks": 10, "tip": tip},
                "target": {"tip": dict(tip)}}

    def receive(self, offer, plan):
        sender, receiver = socket.socketpair()
        with sender, receiver:
            remote.send_record(sender, offer)
            return remote.receive_record(receiver, plan)

    def test_same_magic_does_not_permit_another_chain_or_sample(self):
        record = self.record()
        self.assertEqual(self.receive(record, self.plan)["target"]["tip"], record["info"]["tip"])
        for field, value in {"network": "vector-testnet", "state": "light", "chunks": 9,
                             "harness": {"tools/sync/probe.py": "33" * 32},
                             "stock": "cardano-node 10.4.1"}.items():
            with self.subTest(field=field), self.assertRaises(bench.reference.Failure):
                self.receive(record, self.plan | {field: value})
        record["target"]["tip"]["hash"] = "bb" * 32
        with self.assertRaises(bench.reference.Failure):
            self.receive(record, self.plan)

    def test_partial_or_oversized_records_fail_before_replay(self):
        for raw in (b"\0\0", struct.pack("!I", 12) + b"{}", struct.pack("!I", 2**32 - 1)):
            sender, receiver = socket.socketpair()
            with sender, receiver:
                sender.sendall(raw)
                sender.shutdown(socket.SHUT_WR)
                with self.assertRaises(bench.reference.Failure):
                    remote.receive_record(receiver, self.plan)
