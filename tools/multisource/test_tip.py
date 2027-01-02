"""Regression tests for the near-tip measurement: unittest discover -s tools/multisource."""
import socket
import time
import unittest
from types import SimpleNamespace

from probe import neartip as tip
import peers
import test_peers as wire


class DelayedBodies(unittest.TestCase):
    def test_another_peer_finishes_while_four_delays_share_one_stream(self):
        record = tip.Record(every=1, seconds=0.05)
        target = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(target.close)
        target.settimeout(5)
        link = tip.TipLink(0, record)
        self.addCleanup(link.close)
        link.target = target.getsockname()[1]
        client = socket.create_connection(link.server.getsockname(), timeout=5)
        self.addCleanup(client.close)
        producer = target.accept()[0]
        self.addCleanup(producer.close)
        observer = peers.Observer("relay", target.getsockname(), tip.MAGIC)
        args = SimpleNamespace(blocks=4, timeout=5)
        messages = []
        for n in range(tip.WARMUP + 1, tip.WARMUP + 1 + args.blocks):
            block = wire.block(n)
            record.header(peers.block_info(block), time.monotonic())
            # The observer already saw the relay adopt the copies from the other peer.
            observer.forward(peers.decode(wire.roll_forward(block))[0][1])
            messages.append(peers.MSG_BLOCK + peers.encode(block))
        chain = observer.snapshot()
        record.request(link, [chain[0]["slot"]], [chain[-1]["slot"]])
        producer.sendall(wire.segment(wire.SERVER | peers.BLOCK_FETCH, b"".join(messages)))
        tip.follow(args, None, record, observer)
        facts = tip.facts_of(args, record, observer)
        self.assertEqual(facts["stalled"], args.blocks)
        self.assertEqual(facts["missing"], 0)
        for message in messages:
            self.assertEqual(wire.receive(client) + wire.receive(client), message)

    def test_a_fast_copy_and_a_later_delay_do_not_satisfy_the_missing_one(self):
        record = tip.Record(every=1, seconds=1)
        last = tip.WARMUP + 1
        for n in (last, last + 1):
            record.header({"hash": str(n), "slot": n, "block": n}, time.monotonic())
        record.request("first", [last], [last + 1])
        record.body(tip.Body(b"a", str(last), 1))
        record.body(tip.Body(b"b", str(last + 1), 1, seconds=1))
        with self.assertRaisesRegex(tip.Failure, rf"blocks \[{last}\]"):
            record.drain(last, time.monotonic())


if __name__ == "__main__":
    unittest.main()
