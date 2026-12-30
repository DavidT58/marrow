"""A commitment to a frozen prefix must reject every candidate that does not serve it:
python3 -m unittest discover -s tools/sync"""

import binascii
import contextlib
import hashlib
import itertools
import json
import random
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TOOLS / name) for name in ("sync", "reference", "state", "clients")]

import minicbor  # noqa: E402
import n2c  # noqa: E402
import probe  # noqa: E402
import reference  # noqa: E402
import utxo  # noqa: E402

MAGIC = 42
# Chunks sampled at both ends around a gap, whole at the limit, and a short final one.
SIZES = (2 * reference.SAMPLE + 6, 2 * reference.SAMPLE, 3)
TIP = n2c.encode([[1, bytes(32)], 1])


def synthetic(sizes):
    """Per chunk, the (slot, header hash, header, block) of a chain of Conway blocks."""
    chunks, number = [], 0
    for size in sizes:
        chunk = []
        for _ in range(size):
            number += 1
            header = n2c.encode([number, b"header"])
            body = [[b"tx"] * (number % 3), [{}] * (number % 3), {}, []]
            block = n2c.encode([7, [[number, b"header"], *body]])
            chunk.append((1000 + number, hashlib.blake2b(header, digest_size=32).digest(),
                          header, block))
        chunks.append(chunk)
    return chunks


def store(folder, chunks):
    """Write the chunks as ImmutableDB files."""
    folder.mkdir()
    for number, blocks in enumerate(chunks):
        offset, index, data = 0, b"", b""
        for slot, block_hash, header, block in blocks:
            index += struct.pack(">QHHI32sQ", offset, block.index(header), len(header),
                                 binascii.crc32(block), block_hash, slot)
            offset += len(block)
            data += block
        (folder / f"{number:05}.chunk").write_bytes(data)
        (folder / f"{number:05}.primary").write_bytes(b"\x01")
        (folder / f"{number:05}.secondary").write_bytes(index)
    return folder


class Session(socketserver.StreamRequestHandler):
    """One node-to-node connection to a Candidate."""

    def handle(self):
        with contextlib.suppress(ConnectionError):  # the harness hangs up on a fault
            self.serve()

    def serve(self):
        candidate, asked, sent = self.server, 0, 0
        active = None
        while header := self.rfile.read(8):
            _, protocol, length = struct.unpack(">IHH", header)
            request = minicbor.value(self.rfile.read(length))
            if protocol in (2, 3):
                active = protocol
            if protocol == 0:
                replies = [b"\x83\x01\x0e" + n2c.encode([MAGIC, True, 0, False])]
            elif protocol == 8:
                candidate.pings.add(active)
                cookie = request[1] ^ int(candidate.wrong_cookie)
                replies = [b"\x82", bytes((1, cookie))]  # even a pong can span segments
            elif protocol == 3:  # BlockFetch MsgRequestRange
                replies = candidate.batch(*request[1:])
            elif request[0] == 4:  # ChainSync MsgFindIntersect [origin]
                replies = [b"\x83\x05\x80" + TIP]
            else:  # MsgRequestNext
                replies, asked = [candidate.roll(asked)], asked + 1
            for reply in replies:
                frame = struct.pack(">IHH", 0, 0x8000 | protocol, len(reply)) + reply
                sent += protocol in (2, 3)
                if candidate.cut and candidate.cut[:2] == (protocol, sent):
                    return self.hang_up(frame[:8 + len(reply) // 2] if candidate.cut[2] else b"")
                self.wfile.write(frame)

    def hang_up(self, rest):
        self.wfile.write(rest)
        self.request.shutdown(socket.SHUT_WR)  # the harness reads `rest`, then the end
        while self.rfile.read(4096):  # take its requests, so that the close is no reset
            pass


class Candidate(socketserver.ThreadingTCPServer):
    """A node-to-node peer on loopback that serves `chain`. cut = (protocol, n, partial)
    hangs up at the n-th reply of that mini-protocol, after half of it if partial."""

    daemon_threads = True

    def __init__(self, chain, cut=None):
        super().__init__(("127.0.0.1", 0), Session)
        self.headers = [header for _, _, header, _ in chain]
        self.blocks = [(block_hash, block) for _, block_hash, _, block in chain]
        self.cut, self.ranges = cut, []
        self.pings, self.wrong_cookie = set(), False
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()

    def __exit__(self, *_):
        self.shutdown()
        self.server_close()

    def roll(self, asked):
        """The answer to the MsgRequestNext after `asked` others: rollback to origin, each
        header as MsgRollForward, then MsgAwaitReply."""
        if asked == 0:
            return b"\x83\x03\x80" + TIP
        if asked > len(self.headers):
            return b"\x81\x01"
        return b"\x83\x02\x82\x06\xd8\x18" + n2c.encode(self.headers[asked - 1]) + TIP

    def batch(self, first, last):
        """The replies to a range: its blocks, or MsgNoBlocks."""
        self.ranges.append((first, last))
        at = {block_hash: i for i, (block_hash, _) in enumerate(self.blocks)}
        if first[1] not in at or last[1] not in at:
            return [b"\x81\x03"]
        blocks = self.blocks[at[first[1]]:at[last[1]] + 1]
        return [b"\x81\x02", *(b"\x82\x04\xd8\x18" + n2c.encode(block) for _, block in blocks),
                b"\x81\x05"]


class LocalSession(socketserver.StreamRequestHandler):
    """One node-to-client connection to a LocalNode."""

    timeout = 10  # a harness that waits for bytes that never come must fail, not hang

    def handle(self):
        with contextlib.suppress(OSError):  # the harness hangs up on a fault
            self.serve()

    def serve(self):
        while header := self.rfile.read(8):
            _, protocol, length = struct.unpack(">IHH", header)
            message = n2c.decode(self.rfile.read(length))
            if protocol == n2c.HANDSHAKE:
                [version] = message[1]
                self.reply(protocol, n2c.encode([1, version, [MAGIC, False]]))
            elif message == [8]:  # MsgAcquire of the tip
                self.reply(protocol, n2c.encode([1]))
            else:  # MsgQuery
                self.reply(protocol, self.server.replies[n2c.encode(message[1])])
                if self.server.hang_up:
                    return self.request.shutdown(socket.SHUT_WR)  # then the end of input

    def reply(self, protocol, data):
        size, piece = self.server.segment, self.server.piece
        frames = b"".join(struct.pack(">IHH", 0, 0x8000 | protocol, len(part)) + part
                          for part in (data[at:at + size] for at in range(0, len(data), size)))
        for at in range(0, len(frames), piece):
            self.wfile.write(frames[at:at + piece])


class LocalNode(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """A node-to-client server that answers each query with its message in `replies`, keyed
    by the encoded request, in mux segments of `segment` bytes written in pieces of `piece`
    bytes. hang_up closes the connection after a reply."""

    daemon_threads = True

    def __init__(self, path, replies, segment=65535, piece=65536, hang_up=False):
        super().__init__(str(path), LocalSession)
        self.replies, self.segment, self.piece, self.hang_up = replies, segment, piece, hang_up
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()

    def __exit__(self, *_):
        self.shutdown()
        self.server_close()


def ask(replies, **node):
    """probe.ask of the queries named in `replies` against a LocalNode that sends them."""
    queries = probe.queries("Conway", True)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "node.socket"
        served = {n2c.encode(queries[name]): reply for name, reply in replies.items()}
        with LocalNode(path, served, **node):
            return probe.ask(path, MAGIC, 20, {name: queries[name] for name in replies})


ONE, TWO = bytes(range(32)), bytes([0xF0]) * 32
EPOCH = n2c.encode([[7]])


def output_key(txid, index):
    """[txid, index]; `index` is CBOR, so that a test can write it in a longer form."""
    return b"\x82" + n2c.encode(txid) + index


def embedded(data):
    return b"\xd8\x18" + n2c.encode(data)  # tag 24, CBOR inside a byte string


def ledger_outputs():
    """(key, output) of a UTxO map in the ledger's order, in the encodings that nodes write:
    array and map outputs, datum hashes, inline datums, reference scripts, indefinite
    lengths, chunked byte strings, and indexes that sort by number, not by their digits."""
    address, policy = b"\x61" + bytes(28), bytes([7]) * 28
    outputs = [
        n2c.encode([address, 4]),
        n2c.encode([address, [5, {policy: {b"": 1, b"n": 2}}], bytes(32)]),
        b"\xa4\x00" + n2c.encode(address) + b"\x01" + n2c.encode([6, {policy: {b"a": 1}}])
        + b"\x02\x82\x01" + embedded(b"\x19\x01\x00")
        + b"\x03" + embedded(n2c.encode([3, b"\x01\x02"])),
        b"\x9f\x5f\x41\x61\x58\x1c" + bytes(28) + b"\xff\x82\x07\xbf" + n2c.encode(policy)
        + b"\xbf\x41z\x09\xff\xff\xff",
    ]
    keys = [(ONE, b"\x00"), (ONE, b"\x02"), (ONE, b"\x0a"), (ONE, b"\x19\x01\x00"),
            (ONE, b"\x19\xff\xff"), (TWO, b"\x19\x00\x01"), (TWO, b"\x03")]
    keys += [(hashlib.sha256(n.to_bytes(2)).digest(), n2c.encode(n % 5)) for n in range(40)]
    keys.sort(key=lambda key: (key[0], utxo.uint(key[1])))
    return [(output_key(*key), outputs[n % len(outputs)]) for n, key in enumerate(keys)]


def utxo_result(pairs, definite=True):
    """The result of GetUTxOWhole: [map]."""
    body = b"".join(key + output for key, output in pairs)
    return b"\x81" + (n2c.head(5, len(pairs)) + body if definite else b"\xbf" + body + b"\xff")


def in_memory(result):
    """The commitment of a whole result in memory, by tools/state/utxo.py."""
    rows = utxo.from_cbor(memoryview(result)[1:])
    return {"outputs": len(rows), "rows_blake2b256": utxo.summary(rows)[-1].split()[1],
            "wire_sha256": hashlib.sha256(result).hexdigest()}


class Outputs(unittest.TestCase):
    a = (bytes(32), 1)
    b = (bytes([1]) * 32, 0)

    def result(self, entries):
        return ask({"UTxO": b"\x82\x04" + n2c.encode([dict(entries)])})["UTxO"]

    def test_match_requires_all_amounts_and_keys_not_serialization_order(self):
        entries = [(self.a, [b"one", 4]), (self.b, [b"two", 7])]
        stock = {"UTxO": self.result(entries)}
        self.assertEqual(probe.compare(stock, json.loads(json.dumps(stock)))["UTxO"], "exact")
        rows = f"{self.a[0].hex()}\t1\t6f6e65\t4\t-\t-\t-\n{self.b[0].hex()}\t0\t74776f\t7\t-\t-\t-\n"
        self.assertEqual(stock["UTxO"]["rows_blake2b256"],
                         hashlib.blake2b(rows.encode(), digest_size=32).hexdigest())
        self.assertEqual(probe.compare(stock, {"UTxO": self.result(reversed(entries))})["UTxO"],
                         "equivalent")
        for changed in (entries[:1], [(self.a, [b"one", 5]), (self.b, [b"two", 6])],
                        [(self.a, entries[1][1]), (self.b, entries[0][1])]):
            self.assertEqual(probe.compare(stock, {"UTxO": self.result(changed)})["UTxO"],
                             "different")

    def test_any_order_length_form_and_segmentation_give_the_commitment_of_utxo_py(self):
        pairs = ledger_outputs()
        orders = {"ledger": pairs, "reversed": pairs[::-1],
                  "shuffled": random.Random(1).sample(pairs, len(pairs))}
        # Segments of 1 and 7 bytes split every header; pieces split the mux headers too.
        # Small RUN_BYTES sends the rows through many sorted runs on disk.
        for (order, chosen), definite, (segment, piece), run_bytes in itertools.product(
                orders.items(), (True, False), ((1, 5), (7, 3), (65535, 65536)), (1 << 20, 200)):
            result = utxo_result(chosen, definite)
            # The reply to the next query is behind it, in the same segments.
            replies = {"UTxO": b"\x82\x04" + result + b"\x82\x04" + EPOCH, "epoch": b""}
            with self.subTest(order=order, definite=definite, segment=segment,
                              run_bytes=run_bytes), mock.patch.object(probe, "RUN_BYTES",
                                                                     run_bytes):
                self.assertEqual(ask(replies, segment=segment, piece=piece),
                                 {"UTxO": in_memory(result), "epoch": EPOCH})

    def test_an_output_repeated_anywhere_fails(self):
        pairs = ledger_outputs()
        again = (output_key(TWO, b"\x01"), pairs[0][1])  # one of them in its short form
        for at, run_bytes in itertools.product((0, len(pairs) // 2, len(pairs)), (1 << 20, 200)):
            result = utxo_result([*pairs[:at], again, *pairs[at:]], definite=False)
            with self.subTest(at=at, run_bytes=run_bytes), \
                    mock.patch.object(probe, "RUN_BYTES", run_bytes):
                self.assertIn("appears twice", ask({"UTxO": b"\x82\x04" + result})["UTxO"])

    def test_a_failed_result_is_a_reason_and_the_next_query_still_runs(self):
        key, output = ledger_outputs()[0]
        cases = ((b"\x82\x00\x01", False, "measured era"), (b"\x81\x80", False, "major type"),
                 (b"\x81\xa2" + key + output, True, "closed"),
                 (b"\x81\xbf" + key + output[:-1], True, "closed"))
        for result, hang_up, reason in cases:
            replies = {"UTxO": b"\x82\x04" + result, "epoch": b"\x82\x04" + EPOCH}
            with self.subTest(result=result[:4].hex()):
                answers = ask(replies, hang_up=hang_up)
                self.assertIn(reason, answers["UTxO"])
                self.assertEqual(answers["epoch"], EPOCH)


class Commitment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        cls.chunks = synthetic(SIZES)
        cls.chain = [block for chunk in cls.chunks for block in chunk]
        cls.immutable = store(cls.folder / "immutable", cls.chunks)
        # As a candidate on another host receives it.
        cls.commitment = json.loads(json.dumps(probe.commitment(cls.immutable, len(SIZES))))

    def check(self, candidate, count=None):
        return probe.check_commitment(candidate.port, MAGIC, self.commitment["proof"],
                                      len(self.chain) if count is None else count)

    def test_work_digest_and_end_block_describe_the_prefix(self):
        files = hashlib.sha256()
        for number in range(len(SIZES)):
            for suffix in reference.SUFFIXES:
                files.update((self.immutable / f"{number:05}.{suffix}").read_bytes())
        work = {"blocks": len(self.chain),  # block n has n % 3 transactions
                "transactions": sum(n % 3 for n in range(1, len(self.chain) + 1)),
                "redeemers": 0, "repeated_redeemers": 0, "collateral_transactions": 0,
                "bytes": sum(len(block) for *_, block in self.chain)}
        self.assertEqual([self.commitment[key] for key in ("work", "digest", "block")],
                         [{"Conway": work}, files.hexdigest(), self.chain[-1][3].hex()])

    def test_work_counts_planned_redeemers_even_when_collateral_is_spent(self):
        # Indefinite outer segments. The auxiliary data is not an extra witness.
        bodies = b"\x9f\xa0\xa0\xff"
        witnesses = b"\x9f\xa0\xbf\x00\x80\x05"
        tail = b"\xff\xff" + n2c.encode({0: {5: [1, 2, 3]}}) + b"\x9f\x01\xff"
        # Two spend entries at pointer 0 with different data, one mint at
        # index 0. The second spend replaces the first, not the mint.
        entries = [[0, 0, 1, [30, 80]], [1, 0, 2, [10, 90]], [0, 0, 3, [20, 70]]]
        for era, redeemers in (
                (5, n2c.encode(entries)),
                (6, b"\x9f" + b"".join(map(n2c.encode, entries)) + b"\xff"),
                (7, b"\xbf" + b"".join(n2c.encode(v[:2]) + n2c.encode(v[2:]) for v in entries) + b"\xff")):
            with self.subTest(era=era):
                header = n2c.encode([5, b"header"])
                block = bytes((0x82, era, 0x85)) + header + bodies + witnesses + redeemers + tail
                chunk = [(1001, hashlib.blake2b(header, digest_size=32).digest(), header, block)]
                work = probe.commitment(store(self.folder / f"era-{era}", [chunk]), 1)["work"]
                self.assertEqual(work[probe.ERAS[era]], {"blocks": 1, "transactions": 2, "redeemers": 2,
                                                        "repeated_redeemers": 1, "collateral_transactions": 1,
                                                        "bytes": len(block)})

    def test_rejects_an_index_with_the_right_slot_but_the_wrong_header_extent(self):
        folder = store(self.folder / "short-header", self.chunks[:1])
        index = folder / "00000.secondary"
        data = bytearray(index.read_bytes())
        data[11] -= 1  # the low byte of the header length; block CRC is still correct
        index.write_bytes(data)
        with self.assertRaisesRegex(reference.Failure, "header hash mismatch"):
            probe.commitment(folder, 1)

    def test_the_source_chain_passes_on_the_ranges_of_compare_blocks(self):
        with Candidate(self.chain) as candidate:
            with reference.Client(candidate.port, MAGIC) as client:
                sampled = reference.compare_blocks(client, self.immutable, len(SIZES))
            full, candidate.ranges = candidate.ranges, []
            self.assertEqual(self.check(candidate), (len(self.chain), sampled))
            self.assertEqual(candidate.ranges, full)

    def test_a_long_chain_and_a_long_fetch_keep_their_own_connections_alive(self):
        with Candidate(self.chain) as candidate, mock.patch.object(reference, "time") as clock:
            clock.monotonic.side_effect = itertools.count(0, 0.25)
            self.assertEqual(self.check(candidate), (len(self.chain), sum(
                length for _, _, length, _ in self.commitment["proof"]["ranges"])))
            self.assertEqual(candidate.pings, {2, 3})

    def test_a_wrong_keepalive_cookie_fails_even_if_the_headers_match(self):
        with Candidate(self.chain) as candidate, mock.patch.object(reference, "time") as clock:
            clock.monotonic.side_effect = itertools.count(0, 0.25)
            candidate.wrong_cookie = True
            self.assertRaisesRegex(reference.Failure, "wrong cookie", self.check, candidate)

    def test_an_equal_prefix_verifies_a_longer_chain_but_not_a_shorter_one(self):
        prefix = probe.commitment(store(self.folder / "prefix", self.chunks[:2]), 2)
        self.assertEqual(probe.commitment(self.immutable, 2), prefix)
        count = prefix["proof"]["count"]
        with Candidate(self.chain) as longer:
            self.assertEqual(
                probe.check_commitment(longer.port, MAGIC, prefix["proof"], count),
                (count, 4 * reference.SAMPLE))
        with Candidate(self.chain[:-1]) as shorter:  # one block short: MsgAwaitReply
            self.assertRaisesRegex(reference.Failure, "8101", self.check, shorter)
        with Candidate(self.chain) as candidate:
            for other in (len(self.chain) - 1, len(self.chain) + 1):
                with self.assertRaisesRegex(reference.Failure, "commitment holds"):
                    self.check(candidate, other)

    def test_changed_or_reordered_headers_fail(self):
        def unsampled(headers):  # in the gap of the first chunk, whose blocks are not sent
            headers[reference.SAMPLE + 2] = n2c.encode([1, b"forged"])

        def final_chunk(headers):
            headers[-2] = n2c.encode([2, b"forged"])

        def swapped(headers):
            headers[10], headers[11] = headers[11], headers[10]

        for fault in (unsampled, final_chunk, swapped):
            with Candidate(self.chain) as candidate, self.subTest(fault.__name__):
                fault(candidate.headers)  # its blocks stay the source's
                self.assertRaisesRegex(reference.Failure, "headers differ", self.check,
                                       candidate)

    def test_missing_or_mismatched_blocks_fail(self):
        def mutated(blocks, at):
            blocks[at] = (blocks[at][0], blocks[at][1][:-1] + b"\x00")

        def first_end(blocks):
            mutated(blocks, 1)

        def last_end(blocks):
            mutated(blocks, SIZES[0] - 2)

        def final_chunk(blocks):  # its whole chunk is the sample
            mutated(blocks, -2)

        def missing(blocks):
            del blocks[1]

        def extra(blocks):
            blocks.insert(1, (bytes(32), blocks[1][1]))

        def swapped(blocks):
            (first, one), (second, two) = blocks[-2:]
            blocks[-2:] = (first, two), (second, one)

        def no_end(blocks):  # BlockFetch then answers MsgNoBlocks
            del blocks[-1]

        for fault in (first_end, last_end, final_chunk, missing, extra, swapped, no_end):
            with Candidate(self.chain) as candidate, self.subTest(fault.__name__):
                fault(candidate.blocks)  # its headers stay the source's
                self.assertRaisesRegex(reference.Failure, "blocks .*differ|8103", self.check,
                                       candidate)

    def test_partial_answers_never_pass(self):
        count = len(self.chain)
        batches = [blocks + 2 for _, _, blocks, _ in self.commitment["proof"]["ranges"]]
        # ChainSync: intersection, rollback, first, middle and last header. BlockFetch:
        # StartBatch, a block, BatchDone of the first range and of the last.
        cuts = [(2, n) for n in (1, 2, 3, count // 2, count + 2)]
        cuts += [(3, n) for n in (1, 2, batches[0], sum(batches))]
        for protocol, n in cuts:
            for partial in (False, True):
                with (Candidate(self.chain, (protocol, n, partial)) as candidate,
                      self.subTest(protocol=protocol, reply=n, partial=partial)):
                    self.assertRaisesRegex(reference.Failure, "closed", self.check, candidate)
