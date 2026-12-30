"""A commitment to a frozen prefix must reject every candidate that does not serve it:
python3 -m unittest discover -s tools/sync"""

import contextlib
import hashlib
import json
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TOOLS / name) for name in ("sync", "reference", "state", "clients")]

import minicbor  # noqa: E402
import n2c  # noqa: E402
import probe  # noqa: E402
import reference  # noqa: E402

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
            body = [[b"tx"] * (number % 3), [], {}, []]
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
        for slot, block_hash, _, block in blocks:
            index += offset.to_bytes(8) + bytes(8) + block_hash + slot.to_bytes(8)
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
        while header := self.rfile.read(8):
            _, protocol, length = struct.unpack(">IHH", header)
            request = minicbor.value(self.rfile.read(length))
            if protocol == 0:
                replies = [b"\x83\x01\x0e" + n2c.encode([MAGIC, True, 0, False])]
            elif protocol == 3:  # BlockFetch MsgRequestRange
                replies = candidate.batch(*request[1:])
            elif request[0] == 4:  # ChainSync MsgFindIntersect [origin]
                replies = [b"\x83\x05\x80" + TIP]
            else:  # MsgRequestNext
                replies, asked = [candidate.roll(asked)], asked + 1
            for reply in replies:
                frame = struct.pack(">IHH", 0, 0x8000 | protocol, len(reply)) + reply
                sent += protocol != 0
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


class Outputs(unittest.TestCase):
    a = (bytes(32), 1)
    b = (bytes([1]) * 32, 0)

    def result(self, entries):
        return probe.output_commitment(n2c.encode([dict(entries)]))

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

    def test_wrong_era_missing_and_repeated_outputs_are_not_an_empty_set(self):
        entry = n2c.encode(self.a) + n2c.encode([b"one", 4])
        for answer in (b"\x82\x00\x01", b"\x81\xa1", b"\x81\xa2" + entry + entry):
            with self.assertRaises(n2c.Bad):
                probe.output_commitment(answer)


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
                "bytes": sum(len(block) for *_, block in self.chain)}
        self.assertEqual([self.commitment[key] for key in ("work", "digest", "block")],
                         [{"Conway": work}, files.hexdigest(), self.chain[-1][3].hex()])

    def test_the_source_chain_passes_on_the_ranges_of_compare_blocks(self):
        with Candidate(self.chain) as candidate:
            with reference.Client(candidate.port, MAGIC) as client:
                sampled = reference.compare_blocks(client, self.immutable, len(SIZES))
            full, candidate.ranges = candidate.ranges, []
            self.assertEqual(self.check(candidate), (len(self.chain), sampled))
            self.assertEqual(candidate.ranges, full)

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
