"""What the harness asks a candidate over node-to-client and node-to-node, and the commitment
to the frozen prefix that a candidate on another host is checked against."""

import binascii
import hashlib
import heapq
import socket
import struct
import tempfile
from pathlib import Path

import minicbor
import n2c
import reference
import utxo

# The node-to-client version offered to the nodes of each network, as in tests/relay.py.
N2C_VERSIONS = {"vector-mainnet": 20, "vector-testnet": 20, "prime-mainnet": 18,
                "prime-testnet": 18, "cardano-mainnet": 23, "cardano-preprod": 23}
# Answers that must equal the stock node's answers at the fixed point.
READY = ("chain point", "epoch", "protocol parameters")
CORE = READY + ("block number", "ledger tip", "stake pools", "UTxO")
# The consensus nonces and counters too, except for Dingo: v0.103.3 encodes them with one
# field more than the 10.x nodes (and era bounds and genesis values otherwise).
STRICT = CORE + ("chain dep state", "system start", "era history", "current era", "genesis config")
PIPELINE = 100  # ChainSync requests in flight
# A window of MsgRequestNext frames. Keep the same SDU boundaries on every
# node, but refill a half-empty window with one write, not one per header.
REQUEST_NEXT = struct.pack(">IHH", 0, 2, 2) + b"\x81\x00"
REQUESTS = memoryview(REQUEST_NEXT * PIPELINE)
ERAS = ("Byron", "Byron", "Shelley", "Allegra", "Mary", "Alonzo", "Babbage", "Conway")
# Bytes of canonical UTxO rows held in memory before they go, sorted, to a temporary run.
RUN_BYTES = 32 << 20


def _count(block, at):
    """Number of array items. Read the contents only for indefinite forms."""
    _, count, start = minicbor.head(block, at)
    if count is not None:
        return count
    count = 0
    while block[start] != 0xFF:
        start = minicbor.skip(block, start)
        count += 1
    return count


def _redeemers(block, at):
    """Distinct purposes, repeats and end offset. The ledger keeps the last
    value at each (purpose, index), even in the original list encoding."""
    kind, size, cursor = minicbor.head(block, at)
    if size in (0, 1):
        return size, 0, minicbor.skip(block, at)
    pointers, read = set(), 0
    while block[cursor] != 0xFF if size is None else read < size:
        # List entry [purpose, index, data, units] or map key [purpose, index].
        _, _, first = minicbor.head(block, cursor)
        _, purpose, second = minicbor.head(block, first)
        _, index, _ = minicbor.head(block, second)
        pointers.add((purpose, index))
        cursor = minicbor.skip(block, cursor)
        if kind == 5:
            cursor = minicbor.skip(block, cursor)
        read += 1
    return len(pointers), read - len(pointers), cursor + (size is None)


def _measure_body(block, at, entry):
    """Count the inputs to validation in a stock-validated block, not evaluator calls."""
    era = block[1]
    if era == 0:  # Byron epoch boundary block
        return
    if era == 1:  # a Byron body is [tx payload, ssc, delegation, update]
        _, _, at = minicbor.head(block, at)
    count = _count(block, at)
    entry["transactions"] += count
    if not count or era < 5:  # No phase two before Alonzo.
        return

    # One map of witness fields per body. Field 5 is a list of redeemers
    # or, in Conway, a map from purpose and index to data and budget.
    _, sets, at = minicbor.head(block, minicbor.skip(block, at))
    if sets is not None and sets != count:
        raise reference.Failure("body and witness counts differ")
    for _ in range(count):
        _, fields, at = minicbor.head(block, at)
        seen = 0
        while block[at] != 0xFF if fields is None else seen < fields:
            _, key, at = minicbor.head(block, at)
            if key == 5:
                unique, repeats, at = _redeemers(block, at)
                entry["redeemers"] += unique
                entry["repeated_redeemers"] += repeats
            else:
                at = minicbor.skip(block, at)
            seen += 1
        if fields is None:
            at += 1
    if sets is None:
        if block[at] != 0xFF:
            raise reference.Failure("more witness sets than transaction bodies")
        at += 1
    # Skip the auxiliary data map to reach the array of invalid transaction indices.
    entry["collateral_transactions"] += _count(block, minicbor.skip(block, at))


def range_digest(blocks):
    """(count, SHA-256) of the blocks in order, each preceded by its length."""
    digest, count = hashlib.sha256(), 0
    for block in blocks:
        digest.update(len(block).to_bytes(8))
        digest.update(block)
        count += 1
    return count, digest.hexdigest()


def _inspect_chunk(immutable, chunk, files, eras, headers):
    """Read each file once. Retain only the two samples, not the entire chunk's blocks."""
    parts = {}
    for suffix in reference.SUFFIXES:
        raw = (immutable / f"{chunk:05}.{suffix}").read_bytes()
        files.update(raw)
        if suffix != "primary":
            parts[suffix] = raw
    data, table = memoryview(parts["chunk"]), parts["secondary"]
    if len(table) % utxo.SECONDARY.size:
        raise reference.Failure(f"chunk {chunk}: partial secondary entry")
    entries = list(utxo.SECONDARY.iter_unpack(table))
    if (entries and entries[0][0]) or (not entries and data):
        raise reference.Failure(f"chunk {chunk}: unindexed first block")
    sample = reference.SAMPLE
    groups = [[]] if len(entries) <= 2 * sample else [[], []]
    for i, (start, offset, size, crc, digest, slot) in enumerate(entries):
        end = entries[i + 1][0] if i + 1 < len(entries) else len(data)
        block = data[start:end]
        # [era, [header, ...]]. The index gives the end of the header without a
        # CBOR walk through every certificate. Check the span before using it.
        if (not start < end <= len(data) or offset != 3 or not size or offset + size >= len(block)
                or block[0] != 0x82 or block[1] >= len(ERAS) or block[2] >> 5 != 4
                or binascii.crc32(block) != crc):
            raise reference.Failure(f"chunk {chunk}, block {i}: invalid block or index")
        header = hashlib.blake2b(digest_size=32)
        if block[1] <= 1:  # The Byron hash includes [kind, header].
            header.update(block[:2])
        header.update(block[offset:offset + size])
        if header.digest() != digest:
            raise reference.Failure(f"chunk {chunk}, block {i}: header hash mismatch")
        headers.update(digest)
        era = ERAS[block[1]]
        if era not in eras:
            eras[era] = {"blocks": 0, "transactions": 0, "redeemers": 0, "repeated_redeemers": 0,
                         "collateral_transactions": 0, "bytes": 0}
        entry = eras[era]
        entry["blocks"] += 1
        _measure_body(block, offset + size, entry)
        entry["bytes"] += len(block)
        if i < sample or i >= len(entries) - sample:
            point = reference.block_slot(chunk, i, slot), digest
            groups[0 if i < sample else -1].append((point, block))
    return groups


def commitment(immutable, chunks):
    """The prefix, ready for JSON: "work", input counts and bytes by era; "digest",
    SHA-256 of its files; "block", its end block; and "proof" for check_commitment: the number
    of blocks, SHA-256 over all header hashes in chain order and, for each range that
    reference.compare_blocks fetches, [first point, last point, blocks, range_digest], a point
    being [slot, header hash]. Reading every file also leaves the source's chunks in the page
    cache for all runs."""
    eras, files, headers, ranges, tip = {}, hashlib.sha256(), hashlib.sha256(), [], ""
    for chunk in range(chunks):
        samples = _inspect_chunk(immutable, chunk, files, eras, headers)
        for part in filter(None, samples):
            (first, first_hash), (last, last_hash) = part[0][0], part[-1][0]
            ranges.append([[first, first_hash.hex()], [last, last_hash.hex()],
                           *range_digest(block for _, block in part)])
        if samples[-1]:
            tip = samples[-1][-1][1].hex()
            del part, samples  # release the backing chunk before reading the next
    count = sum(entry["blocks"] for entry in eras.values())
    return {"work": eras, "digest": files.hexdigest(), "block": tip,
            "proof": {"count": count, "headers": headers.hexdigest(), "ranges": ranges}}


class Watcher:
    """One LocalStateQuery connection that reacquires the volatile tip for each sample."""

    def __init__(self, path, magic, version, timeout=30):
        self.path, self.magic, self.version, self.timeout = path, magic, version, timeout
        self.client = None

    def close(self):
        if self.client:
            self.client.__exit__()
            self.client = None

    def sample(self):
        """(slot, hash) of the tip or None at origin, and its block number; None while the
        node does not answer."""
        try:
            if self.client is None:
                if not self.path.exists():
                    return None
                self.client = n2c.Client(self.path, self.magic, timeout=self.timeout,
                                         version=self.version)
            else:
                self.client.send(n2c.STATE_QUERY, [9])  # reacquire the volatile tip
                if n2c.decode(self.client.receive(n2c.STATE_QUERY)) != [1]:
                    raise n2c.Bad("the node did not reacquire the tip")
            point = minicbor.value(self.client.query([3]))
            number = minicbor.value(self.client.query([2]))
        except (OSError, n2c.Bad):
            self.close()
            return None
        return (tuple(point) if point else None), (number[1] if len(number) > 1 else 0)


def queries(era, full):
    """{name: request} of the state compared at the fixed point."""
    out = {"chain point": [3], "block number": [2], "system start": [1],
           "current era": [0, [2, [1]]], "era history": [0, [2, [0]]]}
    if era != "Byron":  # cardano-node has no Byron block queries
        shelley = {"ledger tip": [0], "epoch": [1], "protocol parameters": [3],
                   "genesis config": [11], "chain dep state": [13], "stake pools": [16]}
        if full:
            shelley["UTxO"] = [7]
        index = n2c.ERAS.index(era)
        out.update({name: [0, [0, [index, query]]] for name, query in shelley.items()})
    return out


def connect(path, magic, version, at):
    """A LocalStateQuery connection at the point `at`, or at the tip."""
    client = n2c.Client(path, magic, timeout=600, version=version)
    if at:
        client.send(n2c.STATE_QUERY, [6, list(at)])  # MsgReAcquire of a point
        if (reply := n2c.decode(client.receive(n2c.STATE_QUERY))) != [1]:
            client.__exit__()
            raise n2c.Bad(f"the node cannot acquire the end block: {reply}")
    return client


class Reply(utxo.Cbor):
    """A LocalStateQuery message while it arrives: utxo.Cbor that reads the next mux segment
    when it needs more bytes. It reads into the client's buffer of the mini-protocol, so the
    bytes after the message stay there for the next one."""

    def __init__(self, client):
        self.client, self.at = client, 0
        self.data = client.received[n2c.STATE_QUERY]

    def need(self, size):
        while len(self.data) - self.at < size:
            _, number, length = struct.unpack(">IHH", self.client.exactly(8))
            if number != 0x8000 | n2c.STATE_QUERY:
                raise n2c.Bad(f"mux segment of protocol {number:#x} in a LocalStateQuery reply")
            self.data += self.client.exactly(length)

    def take(self, size):
        self.need(size)
        return super().take(size)

    def brk(self):
        self.need(1)
        return super().brk()

    def consume(self):
        """The bytes read since the last call; they leave the buffer."""
        read = self.data[:self.at]
        del self.data[:self.at]
        self.at = 0
        return read


def row_order(line):
    """The order of utxo.ordered for a canonical row: the txid, then the index as a number."""
    return line[:64], int(line[65:line.index(b"\t", 65)])


class Rows:
    """The canonical rows of a UTxO set, added in any order: their count and the digest that
    utxo.summary gives for them. Memory holds about RUN_BYTES of rows; a larger set goes
    through sorted runs in unnamed temporary files in `scratch`."""

    def __init__(self, scratch):
        self.scratch, self.runs, self.batch, self.size, self.count = scratch, [], [], 0, 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for run in self.runs:
            run.close()

    def add(self, line):
        self.batch.append(line)
        self.size += len(line)
        self.count += 1
        if self.size >= RUN_BYTES:
            self.batch.sort(key=row_order)
            run = tempfile.TemporaryFile(dir=self.scratch)
            self.runs.append(run)
            run.writelines(self.batch)
            run.seek(0)
            self.batch, self.size = [], 0

    def digest(self):
        """BLAKE2b-256 of the rows in order; an output that appears twice is an error."""
        self.batch.sort(key=row_order)
        digest, previous = hashlib.blake2b(digest_size=32), None
        for line in heapq.merge(*self.runs, self.batch, key=row_order):
            if (key := row_order(line)) == previous:
                raise n2c.Bad(f"{key[0].decode()}#{key[1]} appears twice")
            previous = key
            digest.update(line)
        return digest.hexdigest()


def output_commitment(client, request, scratch):
    """GetUTxOWhole can exceed the private link's entire manifest limit, and on a large chain
    the memory of this process. Read its result [map] while it arrives, one output at a time,
    and retain both the exact encoding and the canonical result as digests, not the map. The
    node may send the map in any order. The canonical digest is the one that
    tools/state/utxo.py summary reports."""
    client.send(n2c.STATE_QUERY, [3, request])
    reply = Reply(client)
    if reply.take(2) != b"\x82\x04":  # MsgResult [4, result]
        raise n2c.Bad(f"LocalStateQuery answered {reply.data[:64].hex()}")
    reply.consume()  # the MsgResult head is no part of the result
    if reply.take(1) != b"\x81":
        raise n2c.Bad("the UTxO query did not return a result in the measured era")
    major, count = reply.head()
    if major != 5:
        raise n2c.Bad(f"CBOR major type {major}, expected 5")
    wire = hashlib.sha256()
    with Rows(scratch) as rows:
        while rows.count < count if count is not None else not reply.brk():
            key, output = reply.raw(), reply.raw()
            txid, index = utxo.array(key, 2)
            row = (utxo.bytestring(txid, 32).hex(), utxo.uint(index, 0xFFFF),
                   *utxo.tx_out(output))
            rows.add(f"{utxo.row_line(row)}\n".encode())
            wire.update(reply.consume())
        wire.update(reply.consume())
        return {"outputs": rows.count, "rows_blake2b256": rows.digest(),
                "wire_sha256": wire.hexdigest()}


def ask(path, magic, version, requests, at=None):
    """{name: answer bytes, UTxO commitment, or the reason why there is no result}. A large
    UTxO set is sorted next to the node's socket, in the run folder."""
    answers, client = {}, None
    for name, request in requests.items():
        try:
            client = client or connect(path, magic, version, at)
            if name == "UTxO":
                answers[name] = output_commitment(client, request, Path(path).parent)
            else:
                answers[name] = client.query(request)
        except (OSError, n2c.Bad) as error:
            answers[name] = str(error)
            if client:
                client.__exit__()
            client = None  # a node closes the connection on a query that it does not know
    if client:
        client.__exit__()
    return answers


def flat(value):
    if isinstance(value, list):
        return [leaf for item in value for leaf in flat(item)]
    return [value]


def compare(expected, actual):
    """{name: exact | equivalent | different | unavailable ...} against the source."""
    results = {}
    for name, stock in expected.items():
        answer = actual[name]
        if isinstance(stock, str):
            results[name] = f"the source did not answer: {stock}"
        elif isinstance(answer, str):
            results[name] = f"unavailable: {answer}"
        elif answer == stock:
            results[name] = "exact"
        elif name == "UTxO":
            same = (answer["outputs"] == stock["outputs"]
                    and answer["rows_blake2b256"] == stock["rows_blake2b256"])
            results[name] = "equivalent" if same else "different"
        else:  # another encoding of the same value, e.g. another map order
            ours, theirs = minicbor.value(answer), minicbor.value(stock)
            if name == "protocol parameters":  # Dingo writes the version as two fields
                ours, theirs = flat(ours), flat(theirs)
            results[name] = "equivalent" if ours == theirs else "different"
    return results


def state_problems(results, node):
    """Why the state comparison does not verify the final state; empty when it does."""
    required = CORE if node == "dingo" else STRICT
    return [f"{name}: {result}" for name, result in results.items()
            if name in required and result not in ("exact", "equivalent")]


class Downstream(reference.Client):
    """A node-to-node downstream that follows the candidate's chain from origin."""

    def __init__(self, port, magic):
        super().__init__(port, magic)
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.pending = bytearray()

    def message(self):
        while (end := minicbor.skip(self.pending, 0)) is None:
            self.pending += self.sdu(2)
        message = bytes(self.pending[:end])
        del self.pending[:end]
        return message

    def follow(self, count):
        """ChainSync from origin through `count` blocks: SHA-256 over their header hashes in
        order. Fails if the candidate does not roll forward through all of them."""
        self.send(2, b"\x82\x04\x81\x80")  # MsgFindIntersect [origin]
        if (reply := self.message())[:2] != b"\x83\x05":
            raise reference.Failure(f"ChainSync did not find origin: {reply.hex()}")
        headers, sent = hashlib.sha256(), 0
        # MsgRequestNext: the first answer rolls back to origin, each later one forward.
        for received in range(count + 1):
            pending = sent - received
            if pending <= PIPELINE // 2 and sent < count + 1:
                refill = min(count + 1 - sent, PIPELINE - pending)
                self.socket.sendall(REQUESTS[:refill * len(REQUEST_NEXT)])
                sent += refill
            reply = self.message()
            expected = b"\x83\x03" if received == 0 else b"\x83\x02"
            if reply[:2] != expected:
                raise reference.Failure(f"ChainSync answered {reply[:16].hex()} after "
                                        f"{received} of {count} headers")
            if received:
                headers.update(header_hash(reply))
        return headers.hexdigest()


def header_hash(roll_forward):
    """The hash of the header of MsgRollForward [2, wrapped header, tip]."""
    era, payload = minicbor.value(roll_forward, 2)
    if era == 0:  # Byron: [[boundary or main, size], header]
        (kind, _), header = payload
        payload = bytes((0x82, kind)) + header
    return hashlib.blake2b(payload, digest_size=32).digest()


def check_commitment(port, magic, proof, count):
    """The candidate's `count` headers from origin and every committed range of blocks, byte
    for byte, must be those of the proof of a commitment(). Returns (headers, blocks)."""
    if proof["count"] != count:
        raise reference.Failure(f"the commitment holds {proof['count']} blocks, not {count}")
    with Downstream(port, magic) as downstream:
        if downstream.follow(count) != proof["headers"]:
            raise reference.Failure(f"the {count} headers differ from the source")
    blocks = 0
    with reference.Client(port, magic) as client:
        for first, last, length, digest in proof["ranges"]:
            fetched = client.fetch((first[0], bytes.fromhex(first[1])),
                                   (last[0], bytes.fromhex(last[1])))
            if range_digest(fetched) != (length, digest):
                raise reference.Failure(f"blocks from slot {first[0]} to {last[0]} differ "
                                        "from the source")
            blocks += length
    return count, blocks


def fetch_block(port, magic, point, block):
    """A downstream finds `point` and receives exactly `block` over BlockFetch."""
    with reference.Client(port, magic) as client:
        client.find_intersect(point)
        if list(client.fetch(point, point)) != [block]:
            raise reference.Failure("BlockFetch sent another block than the source")
