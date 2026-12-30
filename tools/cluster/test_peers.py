"""Tests of peers.py: python3 -m unittest discover -s tools/cluster"""
import select
import socket
import struct
import unittest
import warnings

import peers

SERVER = 0x8000  # the mode bit of what a responder sends


def block(number):
    """An empty Babbage block [era, [header, bodies, witnesses, auxiliary data, invalid]] with
    a made-up header: its body hash is what `claimed_body_hash` must find."""
    header = [[number, 10 * number, bytes(32), bytes(32), bytes(32), [bytes(64), bytes(80)], 4,
               bytes([number]) * 32, [bytes(32), 0, 0, bytes(64)], [8, 0]], bytes(448)]
    return peers.encode([6, [header, [], [], {}, []]])


def header_of(wrapped):
    return peers.block_parts(wrapped)[1][0]


def roll_forward(wrapped):
    """ChainSync [2, [era, #6.24(header)], tip]."""
    return (b"\x83\x02\x82\x06\xd8\x18" + peers.encode(header_of(wrapped))
            + peers.encode([[], 9]))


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
    head = exactly(sock, 8)
    return exactly(sock, int.from_bytes(head[6:8]))


class AlteredBody(unittest.TestCase):
    def test_the_header_stays_and_no_longer_commits_to_the_body(self):
        genuine = block(7)
        sent = peers.altered(genuine)
        self.assertEqual(header_of(sent), header_of(genuine))
        self.assertEqual(peers.block_info(sent)["hash"], peers.block_info(genuine)["hash"])
        self.assertEqual(peers.claimed_body_hash(sent), bytes([7]) * 32)
        self.assertNotEqual(peers.body_hash(sent), peers.body_hash(genuine))
        self.assertEqual(len(peers.block_info(sent)["txs"]), 1)
        self.assertRaises(ValueError, peers.altered, sent)


class Links(unittest.TestCase):
    def setUp(self):
        # The proxy shuts its sockets down and they close when collected.
        warnings.simplefilter("ignore", ResourceWarning)
        self.target = socket.create_server(("127.0.0.1", 0))
        self.target.settimeout(5)
        self.addCleanup(self.target.close)

    def connect(self, link):
        """A connection through `link`: (the client's end, the target's end)."""
        client = socket.create_connection(link.server.getsockname(), timeout=2)
        server = self.target.accept()[0]
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        return client, server

    def quiet(self, sock):
        self.assertEqual(select.select([sock], [], [], 0.2)[0], [], "something arrived")

    def test_a_gate_holds_single_headers_across_segment_borders(self):
        gate = peers.Gate()
        link = peers.MessageLink(0, self.target.getsockname()[1], 0, gate, True)
        client, server = self.connect(link)
        first, second, third = (roll_forward(block(n)) for n in (1, 2, 3))
        gate.headers = {peers.block_info(block(1))["hash"]}
        # One segment ends inside the second message; the gate must still cut between them.
        server.sendall(segment(SERVER | 2, first + second[:9])
                       + segment(SERVER | 2, second[9:] + third))
        self.assertEqual(receive(client), first)
        self.quiet(client)
        gate.headers.add(peers.block_info(block(2))["hash"])
        link.release()
        self.assertEqual(receive(client), second)
        self.quiet(client)
        gate.headers = None
        link.release()
        self.assertEqual(receive(client), third)

    def test_a_gate_changes_one_block_and_passes_what_the_relay_asks(self):
        gate = peers.Gate()
        link = peers.MessageLink(0, self.target.getsockname()[1], 0, gate, True)
        client, server = self.connect(link)
        messages = [peers.MSG_BLOCK + peers.encode(block(n)) for n in (1, 2)]
        gate.alter = peers.block_info(block(1))["hash"]
        server.sendall(b"".join(segment(SERVER | 3, m) for m in messages))
        self.assertEqual(receive(client), peers.MSG_BLOCK + peers.encode(peers.altered(block(1))))
        self.assertEqual(receive(client), messages[1])
        self.assertEqual(gate.genuine, block(1))
        gate.bodies = False  # holds what the producer serves, not what the relay asks
        client.sendall(segment(3, b"\x81\x01"))
        self.assertEqual(receive(server), b"\x81\x01")

    def test_a_held_message_of_a_rule_arrives_on_deliver(self):
        link = peers.Link(0, self.target.getsockname()[1], 0)
        link.rule = lambda protocol, body: protocol == 2 and body == b"\x81\x01"  # AwaitReply
        client, server = self.connect(link)
        server.sendall(segment(SERVER | 2, b"\x81\x01"))
        self.quiet(client)
        link.deliver()
        self.assertEqual(receive(client), b"\x81\x01")

    def test_an_outage_closes_and_refuses_until_the_peer_returns(self):
        link = peers.Link(0, self.target.getsockname()[1], 0)
        client, server = self.connect(link)
        server.sendall(segment(SERVER | 8, b"\x82\x01\x00"))
        self.assertEqual(receive(client), b"\x82\x01\x00")
        link.down()
        self.assertEqual(client.recv(1), b"")
        with socket.create_connection(link.server.getsockname(), timeout=2) as refused:
            self.assertEqual(refused.recv(1), b"")
        self.assertEqual((link.cut, link.refused), (1, 1))
        link.up()
        client, server = self.connect(link)
        client.sendall(segment(8, b"\x82\x00\x01"))
        self.assertEqual(receive(server), b"\x82\x00\x01")


if __name__ == "__main__":
    unittest.main()
