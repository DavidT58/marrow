"""What the harness asks a candidate over node-to-client and node-to-node, and the commitment
to the frozen prefix that a candidate on another host is checked against."""

import hashlib

import minicbor
import n2c
import reference
import utxo

# The node-to-client version offered to the nodes of each network, as in tests/relay.py.
N2C_VERSIONS = {"vector-mainnet": 20, "vector-testnet": 20, "prime-mainnet": 18,
                "prime-testnet": 18, "cardano-mainnet": 23, "cardano-preprod": 23}
# Answers that must equal the stock node's answers at the fixed point.
CORE = ("chain point", "block number", "ledger tip", "epoch", "protocol parameters",
        "stake pools", "UTxO")
# The consensus nonces and counters too, except for Dingo: v0.103.3 encodes them with one
# field more than the 10.x nodes (and era bounds and genesis values otherwise).
STRICT = CORE + ("chain dep state",)
PIPELINE = 100  # ChainSync requests in flight
ERAS = ("Byron", "Byron", "Shelley", "Allegra", "Mary", "Alonzo", "Babbage", "Conway")


def transactions(block):
    """The number of transactions in a stored block [era, block]."""
    era = block[1]
    if era == 0:  # Byron epoch boundary block
        return 0
    _, _, at = minicbor.head(block, 0)
    _, _, at = minicbor.head(block, minicbor.skip(block, at))  # the block itself
    at = minicbor.skip(block, at)  # its header
    if era == 1:  # a Byron body is [tx payload, ssc, delegation, update]
        _, _, at = minicbor.head(block, at)
    _, count, at = minicbor.head(block, at)
    if count is None:
        count = 0
        while block[at] != 0xFF:
            at = minicbor.skip(block, at)
            count += 1
    return count


def range_digest(blocks):
    """(count, SHA-256) of the blocks in order, each preceded by its length."""
    digest, count = hashlib.sha256(), 0
    for block in blocks:
        digest.update(len(block).to_bytes(8))
        digest.update(block)
        count += 1
    return count, digest.hexdigest()


def commitment(immutable, chunks):
    """The prefix, ready for JSON: "work", blocks, transactions and bytes by era; "digest",
    SHA-256 of its files; "block", its end block; and "proof" for check_commitment: the number
    of blocks, SHA-256 over all header hashes in chain order and, for each range that
    reference.compare_blocks fetches, [first point, last point, blocks, range_digest], a point
    being [slot, header hash]. Reading every file also leaves the source's chunks in the page
    cache for all runs."""
    eras, files, headers, ranges, tip = {}, hashlib.sha256(), hashlib.sha256(), [], b""
    for chunk in range(chunks):
        for suffix in reference.SUFFIXES:
            files.update((immutable / f"{chunk:05}.{suffix}").read_bytes())
        blocks = list(reference.chunk_blocks(immutable, chunk))
        for (_, block_hash), block in blocks:
            entry = eras.setdefault(ERAS[block[1]],
                                    {"blocks": 0, "transactions": 0, "bytes": 0})
            entry["blocks"] += 1
            entry["transactions"] += transactions(block)
            entry["bytes"] += len(block)
            headers.update(block_hash)
            tip = block
        # Both ends of the chunk, or all of a small one, as reference.compare_blocks does.
        ends = ((blocks[:reference.SAMPLE], blocks[-reference.SAMPLE:])
                if len(blocks) > 2 * reference.SAMPLE else (blocks,))
        for part in filter(None, ends):
            (first, first_hash), (last, last_hash) = part[0][0], part[-1][0]
            ranges.append([[first, first_hash.hex()], [last, last_hash.hex()],
                           *range_digest(block for _, block in part)])
    count = sum(entry["blocks"] for entry in eras.values())
    return {"work": eras, "digest": files.hexdigest(), "block": tip.hex(),
            "proof": {"count": count, "headers": headers.hexdigest(), "ranges": ranges}}


class Watcher:
    """One LocalStateQuery connection that reacquires the volatile tip for each sample."""

    def __init__(self, path, magic, version):
        self.path, self.magic, self.version = path, magic, version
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
                self.client = n2c.Client(self.path, self.magic, timeout=30,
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


def output_commitment(answer):
    """GetUTxOWhole can exceed the private link's entire manifest limit. Retain
    both the exact encoding and the canonical result as digests, not the map.
    The canonical digest is the same one reported by tools/state/utxo.py."""
    if answer[:1] != b"\x81":
        raise n2c.Bad("the UTxO query did not return a result in the measured era")
    rows = utxo.from_cbor(memoryview(answer)[1:])
    digest = hashlib.blake2b(digest_size=32)
    for row in rows:
        digest.update(f"{utxo.row_line(row)}\n".encode())
    return {"outputs": len(rows), "rows_blake2b256": digest.hexdigest(),
            "wire_sha256": hashlib.sha256(answer).hexdigest()}


def ask(path, magic, version, requests, at=None):
    """{name: answer bytes, UTxO commitment, or the reason why there is no result}."""
    answers, client = {}, None
    for name, request in requests.items():
        try:
            client = client or connect(path, magic, version, at)
            if name == "UTxO":
                answers[name] = output_commitment(client.query(request))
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
        self.pending = bytearray()

    def message(self):
        while (end := minicbor.skip(self.pending, 0)) is None:
            payload = self.sdu()
            if not payload:
                raise reference.Failure("the candidate closed ChainSync")
            self.pending += payload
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
            while sent < count + 1 and sent - received < PIPELINE:
                self.send(2, b"\x81\x00")
                sent += 1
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
