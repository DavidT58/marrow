"""Inputs to a remote timing run must agree before a candidate is started, and the source must
outlast the quiet of the run."""

import os
import socket
import struct
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import bench
import bridge
import remote


class Manifest(unittest.TestCase):
    plan = {"network": "vector-mainnet", "chunks": 10, "served_chunks": 10,
            "harness": {"tools/sync/probe.py": "18" * 32}, "state": "full", "magic": 764824073,
            "stock": "cardano-node 10.5.3"}

    @classmethod
    def record(cls):
        tip = {"slot": 215999, "hash": "a0" * 32, "block": 96000, "era": "Mary"}
        return {"schema": remote.SCHEMA, "identity": remote.identity(cls.plan),
                "info": {"node": cls.plan["stock"], "profile": cls.plan["network"],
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


class Control(unittest.TestCase):
    """publish() on a real loopback connection in place of the one that bridge opens."""

    plan = Manifest.plan | {"source_timeout": 10, "timeout": 0.1, "source_cpus": [0],
                            "host": {}, "available_chunks": 10}

    def setUp(self):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            self.controller = socket.create_connection(listener.getsockname(), 10)
            self.served = listener.accept()[0]
        self.addCleanup(self.served.close)
        pool = ThreadPoolExecutor(1)
        self.addCleanup(pool.shutdown)
        self.addCleanup(self.controller.close)  # first of the three: it ends a waiting publisher
        for patch in (mock.patch.object(bridge, "accept", return_value=self.served),
                      mock.patch.object(bridge, "connect", return_value=self.controller),
                      mock.patch.dict(os.environ, {"REFERENCE_IMMUTABLE": "."})):
            patch.start()
            self.addCleanup(patch.stop)
        record = Manifest.record()
        self.published = pool.submit(remote.publish, None, self.plan, record["info"],
                                     record["target"], os.getpid())

    def test_a_quiet_controller_outlasts_the_record_timeout(self):
        with remote.connect(None, self.plan, 0) as source:
            for _ in range(2):
                time.sleep(0.4)  # a sync or a recovery: much longer than the publisher's timeout
                self.assertEqual(source.sample()[-1], 0)
            # Without probes, a controller host that is gone holds the publisher forever.
            self.assertTrue(self.served.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE))
        self.assertEqual(self.published.result(10), 0)

    def test_a_controller_that_leaves_while_quiet_still_fails_the_publisher(self):
        remote.receive_record(self.controller, self.plan)
        time.sleep(0.4)
        self.controller.close()
        with self.assertRaisesRegex(bench.reference.Failure, "lost its control channel"):
            self.published.result(10)
