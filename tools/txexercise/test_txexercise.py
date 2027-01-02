"""Tests of the parts the checks read from: python3 -m unittest discover -s tools/txexercise"""
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path

import run  # puts tools/cluster on the path
import peers
import tap
import wire

SERVER = 0x8000  # the mode bit of what a responder sends


def segment(mode_protocol, payload):
    return struct.pack(">IHH", 0, mode_protocol, len(payload)) + payload


def exactly(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def receive(sock):
    """(mode and protocol, payload) of one segment."""
    head = exactly(sock, 8)
    return int.from_bytes(head[4:6]), exactly(sock, int.from_bytes(head[6:8]))


class PoolSize(unittest.TestCase):
    def test_retention_counts_encoded_outputs_not_their_container_or_metadata(self):
        outputs = [peers.encode([bytes(29), 10]), peers.encode({0: bytes(57), 1: 123456})]
        for head, end in ((b"\x82", b""), (b"\x9f", b"\xff")):
            tx = b"\x84\xa3\x00\x80\x01" + head + b"".join(outputs) + end
            tx += b"\x02\x05\xa0\xf5" + peers.encode({2: bytes(70)})
            self.assertEqual(run.retained_bytes(tx), len(tx) + sum(map(len, outputs)))


class Taps(unittest.TestCase):
    def setUp(self):
        target = socket.create_server(("127.0.0.1", 0))
        probe = socket.create_server(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        self.tap = tap.Tap(port, target.getsockname()[1], "test")
        self.client = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.node = target.accept()[0]
        self.node.settimeout(5)
        for end in (target, self.client, self.node, self.tap.server):
            self.addCleanup(end.close)

    def test_holds_one_side_in_order_and_reads_messages_split_across_segments(self):
        ids = peers.encode([1, [[[6, bytes(32)], 100]]])
        self.client.sendall(segment(4, ids[:5]) + segment(4, ids[5:]))
        self.assertEqual(receive(self.node)[1] + receive(self.node)[1], ids)

        self.tap.hold("server")
        first, second = peers.encode([0, True, 0, 1]), peers.encode([2, [[6, bytes(32)]]])
        self.node.sendall(segment(SERVER | 4, first) + segment(SERVER | 8, b"\x82\x01\x07")
                          + segment(SERVER | 4, second))
        self.assertEqual(receive(self.client), (SERVER | 8, b"\x82\x01\x07"))  # not held
        self.client.settimeout(0.3)
        self.assertRaises(TimeoutError, receive, self.client)
        self.client.settimeout(5)
        self.tap.release()
        self.assertEqual([receive(self.client)[1], receive(self.client)[1]], [first, second])

        self.assertEqual([tx for _, tx in self.tap.announced()], [bytes(32).hex()])
        self.assertEqual([tx for _, tx in self.tap.requested()], [bytes(32).hex()])

    def test_keeps_the_responders_own_instance_apart(self):
        """A duplex connection: the node's MsgReplyTxIds (mode 1) is not the client's."""
        ids = peers.encode([1, [[[6, bytes(32)], 100]]])
        self.node.sendall(segment(SERVER | 4, ids))
        self.assertEqual(receive(self.client)[1], ids)
        self.assertEqual(self.tap.announced(), [])

    def test_waits_without_a_limit_only_on_await_reply_and_a_blocking_request(self):
        """A reply held after RequestNext or a non-blocking request would time out."""
        def node_sends(protocol, message):
            self.node.sendall(segment(SERVER | protocol, peers.encode(message)))
            receive(self.client)
        node_sends(2, [1])  # MsgAwaitReply
        node_sends(4, [0, False, 0, 1])
        self.assertFalse(self.tap.waiting())
        node_sends(4, [0, True, 0, 1])
        self.assertTrue(self.tap.waiting())
        node_sends(2, [3, [], []])  # MsgRollBackward: the client asks again
        self.assertFalse(self.tap.waiting())
        node_sends(2, [1])
        self.client.sendall(segment(4, peers.encode([1, [[[6, bytes(32)], 100]]])))
        receive(self.node)
        self.assertFalse(self.tap.waiting())


def fake_node(path, replies):
    """A node socket that accepts the handshake and then answers each client message with the
    next list of segments of `replies`."""
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.listen()

    def serve():
        with server, server.accept()[0] as peer:
            receive(peer)
            peer.sendall(segment(SERVER, peers.encode([1, 0x8000 | 19, [42, False]])))
            for answer in replies:
                receive(peer)
                for part in answer:
                    peer.sendall(part)
                    time.sleep(0.05)
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return thread


class Sessions(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "node.socket"

    def test_a_pending_client_distinguishes_server_close_from_a_late_reply(self):
        for part in (b"", b"\x81", b"\x81\x01"):
            with self.subTest(reply=part), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "node.socket"
                node = fake_node(path, [[segment(SERVER | 6, part)] if part else []])
                with wire.Submission(path, 42) as session:
                    session.submit(b"\x80")
                    self.assertEqual(session.disconnect_pending(5), not part)
                node.join(5)

    def test_reads_a_snapshot_whose_transaction_spans_segments(self):
        tx = bytes([0x84]) + bytes(40)  # only the framing matters here
        message = b"\x82\x06" + wire.tx_item(wire.CONWAY, tx)
        node = fake_node(self.path, [[segment(SERVER | 9, peers.encode([2, 7]))],
                                     [segment(SERVER | 9, message[:9]),
                                      segment(SERVER | 9, message[9:])],
                                     [segment(SERVER | 9, b"\x81\x06")]])
        with wire.Monitor(self.path, 42) as monitor:
            self.assertEqual(monitor.acquire(), 7)
            self.assertEqual(monitor.walk(), [tx])
        node.join(5)

    def test_tells_accept_from_reject_and_keeps_the_reason_bytes(self):
        reason = peers.encode([6, [1]])
        node = fake_node(self.path, [[segment(SERVER | 6, b"\x81\x01")],
                                     [segment(SERVER | 6, b"\x82\x02" + reason)]])
        with wire.Submission(self.path, 42) as session:
            session.submit(b"\x80")
            self.assertEqual(session.answer(5), (True, b""))
            session.submit(b"\x80")
            self.assertEqual(session.answer(5), (False, reason))
            self.assertIsNone(session.answer(0))
        node.join(5)


class Shapes(unittest.TestCase):
    def test_compares_the_rule_and_replay_bytes_but_not_the_error_text(self):
        stock = [[1, [True, [[1, "The budget was overspent: ...", b"\x01" * 40]]]]]
        relay = [[1, [True, [[1, "mint:0 BudgetExhausted", b"\x01" * 40]]]]]
        other_rule = [[2, [True, [[1, "mint:0 BudgetExhausted", b"\x01" * 40]]]]]
        missing_data = [[1, [True, [[1, "mint:0 BudgetExhausted", b""]]]]]
        self.assertEqual(run.shape(stock), run.shape(relay))
        self.assertNotEqual(run.shape(stock), run.shape(other_rule))
        self.assertNotEqual(run.shape(stock), run.shape(missing_data))
        self.assertEqual(run.texts(stock), ["The budget was overspent: ..."])


class Parents(unittest.TestCase):
    def test_reads_the_inputs_of_a_tagged_set(self):
        inputs = b"\xd9\x01\x02" + peers.encode([[bytes([7]) * 32, 1], [bytes([9]) * 32, 0]])
        body = b"\xa1\x00" + inputs
        tx = b"\x84" + body + b"\xa0\xf5\xf6"
        self.assertEqual(run.parents(tx), {bytes([7]).hex() * 32, bytes([9]).hex() * 32})


def block(number, bodies):
    """[era, [header, transaction bodies, witnesses, auxiliary data, invalid]]."""
    header = [[number, 2 * number, bytes(32), bytes(32)], bytes(8)]
    return peers.encode([7, [header, bodies, [], {}, []]])


class Views(unittest.TestCase):
    def test_timeout_reports_the_lost_block_without_reading_transactions_from_headers(self):
        exercise = run.Exercise.__new__(run.Exercise)
        local = exercise.local = run.LocalView("local", "/nonexistent", 42)
        control = peers.Observer("reference", "/nonexistent", 42)
        remote = peers.Observer("producer1", ("127.0.0.1", 3001), 42)
        exercise.observers = {run.CONTROL: control, "producer1": remote}
        body = block(1, [[7]])
        local.forward(["tag", 24, body])
        header = peers.block_parts(body)[1][0]
        remote.forward([7, ["tag", 24, header]])
        local.backward([])
        control.forward(["tag", 24, block(2, [])])
        tx_id = peers.blake2b(peers.encode([7])).hex()
        self.assertEqual(exercise.positions(), {})
        self.assertEqual(exercise.seen_blocks(tx_id), {
            "relay": [peers.blake2b(header).hex()], run.CONTROL: []})

    def test_a_transaction_is_on_the_chain_until_its_block_is_rolled_back(self):
        view = run.LocalView("test", "/nonexistent", 42)
        first, second = block(1, []), block(2, [[1]])
        view.forward(["tag", 24, first])
        view.forward(["tag", 24, second])
        tx_id = peers.blake2b(peers.encode([1])).hex()
        added = time.monotonic()
        self.assertEqual(view.held(added), {tx_id})
        time.sleep(0.01)
        view.backward([2, bytes.fromhex(view.chain[0]["hash"])])
        self.assertEqual(view.held(time.monotonic()), set())
        self.assertEqual(view.held(added), {tx_id})


if __name__ == "__main__":
    unittest.main()
