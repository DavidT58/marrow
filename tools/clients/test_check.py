"""Tests of check.py's ledger dumps: python3 -m unittest discover -s tools/clients"""
import base64
import binascii
import hashlib
import json
import re
import socket
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

import check

chain, ogmios = check.chain, check.ogmios


def frame(payload, opcode=1, fin=True):
    """One WebSocket frame of a server."""
    head = bytes([(0x80 if fin else 0) | opcode])
    size = len(payload)
    if size < 126:
        return head + bytes([size]) + payload
    return head + (b"\x7e" + size.to_bytes(2, "big")) + payload


def serve(frames):
    """The port of a WebSocket server that sends `frames` to one client after the upgrade."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def run():
        with server, server.accept()[0] as client:
            request = b""
            while b"\r\n\r\n" not in request:
                request += client.recv(4096)
            key = re.search(rb"Sec-WebSocket-Key: (\S+)", request)[1]
            accept = base64.b64encode(hashlib.sha1(
                key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            client.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                           b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
            try:
                client.sendall(frames)
                while client.recv(4096):  # the request and the close
                    pass
            except OSError:
                pass  # a client that refuses the reply closes early

    threading.Thread(target=run, daemon=True).start()
    return server.getsockname()[1]


def reply(result):
    return json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()


class ArchiveInputs(unittest.TestCase):
    def test_empty_blocks_keep_their_points_and_cannot_hide_a_payment(self):
        address = b"\x60" + bytes(28)
        tx = b"\xa1\x01\x81\x82\x58\x1d" + address + b"\x05"
        digest = chain.blake256(tx)
        data, table, points = bytearray(), bytearray(), []
        for slot, bodies in enumerate([b"\x80", b"\x81" + tx, b"\x9f\xff"], start=1):
            header = bytes((0x81, slot))
            witnesses = b"\x81\xa0" if slot == 2 else b"\x80"
            block = b"\x82\x07\x85" + header + bodies + witnesses + b"\xa0\x80"
            points.append((slot, chain.blake256(header)))
            table += chain.utxo.SECONDARY.pack(len(data), 3, len(header), binascii.crc32(block), points[-1][1], slot)
            data += block
        profile = {"network_id": "Testnet", "genesis": {k: {"path": "empty"} for k in ("byron", "shelley")}}
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "empty").write_text("{}")
            (folder / "00000.chunk").write_bytes(data)
            index = folder / "00000.secondary"
            index.write_bytes(table)
            inputs = chain.read(folder, 1, profile, folder, "Conway")
            self.assertEqual(inputs.points, points)
            self.assertEqual(inputs.unspent_outputs(2), [(digest, 0, address)])
            self.assertEqual(inputs.transaction, (digest, b"\x84" + tx + b"\xa0\xf5\xf6"))
            # A bad header length could make the empty invalid-index list look like the body list.
            table[chain.utxo.SECONDARY.size + 11] += len(tx) + 4
            index.write_bytes(table)
            with self.assertRaisesRegex(chain.reference.Failure, "wrong indexed header"):
                chain.read(folder, 1, profile, folder, "Conway")


class Replies(unittest.TestCase):
    def call(self, frames, limit):
        with ogmios.Session(serve(frames), max_bytes=limit, max_frames=check.DUMP_FRAMES) as session:
            return session.call(check.DUMP)

    def test_a_fragmented_reply_within_the_limit(self):
        message = reply("ab" * 200)
        frames = (frame(message[:150], fin=False) + frame(b"", opcode=9)
                  + frame(message[150:], opcode=0))
        self.assertEqual(self.call(frames, len(message))["result"], "ab" * 200)

    def test_a_larger_reply_is_refused_before_its_payload(self):
        declared = b"\x81\x7f" + (1 << 40).to_bytes(8, "big")  # no payload follows
        with self.assertRaisesRegex(ogmios.ClientError, "over 1000 bytes"):
            self.call(declared, 1000)

    def test_too_many_frames_are_refused(self):
        frames = frame(b"x", fin=False) * (check.DUMP_FRAMES + 1)
        with self.assertRaisesRegex(ogmios.ClientError, f"over {check.DUMP_FRAMES} frames"):
            self.call(frames, 1 << 20)


class Writing:
    """An Ogmios 6.15.0 session: it writes `state` to the "to" file and replies null."""

    def __init__(self, state):
        self.state = state

    def call(self, method, params=None):
        Path(params["to"]).write_bytes(self.state)
        return {"result": None}


class Dumps(unittest.TestCase):
    def test_both_forms_compare_the_bytes_of_the_state(self):
        state = bytes(range(200))
        expected = {"bytes": 200, "sha256": hashlib.sha256(state).hexdigest()}

        class Replying:  # 6.10.0
            def call(self, method, params=None):
                return {"result": state.hex()}

        self.assertEqual(check.ledger_dump(Replying(), None, 1000)["result"], expected)
        self.assertEqual(check.ledger_dump(Writing(state), {"to": None}, 200)["result"], expected)

    def test_a_larger_or_missing_dump_of_a_file_fails(self):
        # One byte more, and more than the pipe buffers, so that the write of Ogmios fails.
        for data, limit in ((bytes(200), 199), (bytes(1 << 20), 1000)):
            with self.assertRaisesRegex(ogmios.ClientError, f"over {limit} bytes"):
                check.ledger_dump(Writing(data), {"to": None}, limit)
        with self.assertRaisesRegex(ogmios.ClientError, "empty"):  # a result without a write
            check.ledger_dump(Writing(b""), {"to": None}, 200)

    def test_the_stdout_of_cardano_cli_is_capped(self):
        def run(text):
            code = f"import sys; sys.stdout.write({text!r})"
            probe = check.Probe("cli", "query ledger-state", ["-c", code], limit=100)
            return check.run_cli(probe, sys.executable, [], "node.socket")

        status, value, _ = run(json.dumps("x" * 98))  # 100 bytes: at the limit
        self.assertEqual((status, value), ("ok", "x" * 98))
        self.assertEqual(run(json.dumps("x" * 99)),
                         ("failed", None, "cardano-cli wrote over 100 bytes"))


class Selection(unittest.TestCase):
    def test_the_dump_needs_the_flag_and_a_release_that_has_it(self):
        inputs = chain.Inputs({"network_id": "Testnet"}, "Shelley")
        inputs.points = [(slot, bytes(32)) for slot in range(8)]
        tip = {"slot": 7, "hash": "00" * 32, "era": "Shelley"}

        def dumps(version, dump):
            return [probe.steps for probe in check.ogmios_probes(version, inputs, tip, dump)
                    if probe.name == check.DUMP]

        self.assertEqual(dumps("6.10.0", False), [])
        self.assertEqual(dumps("6.8.0", True), [])
        self.assertEqual(dumps("6.10.0", True), [[(check.DUMP, None)]])
        self.assertEqual(dumps("6.15.0", True), [[(check.DUMP, {"to": None})]])
        tip["era"] = "Conway"  # Ogmios 6.10.0 cannot decode it
        self.assertEqual(dumps("6.10.0", True), [])
        for version, era, probed in (("6.8.0", "Shelley", False), ("6.10.0", "Babbage", True),
                                     ("6.10.0", "Conway", False), ("6.15.0", "Conway", True)):
            self.assertEqual(check.DUMP not in check.not_probed(version, era, True), probed,
                             (version, era))
        self.assertIn(f"{check.DUMP}, query ledger-state",
                      check.not_probed("6.10.0", "Babbage", False))
        start = datetime(2025, 1, 1, tzinfo=timezone.utc)
        for major, since in ((10, "shelley"), (11, "conway")):
            self.assertEqual([p.since for p in check.cli_probes(inputs, start, major, dump=True)
                              if p.name == "query ledger-state"], [since])
            self.assertFalse([p for p in check.cli_probes(inputs, start, major)
                              if p.name == "query ledger-state"])


if __name__ == "__main__":
    unittest.main()
