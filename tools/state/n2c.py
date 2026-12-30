"""A minimal node-to-client client of the stock node (handshake and LocalStateQuery) and a CBOR
reader for its answers. cardano-cli 11.7 refuses the ledger, chain state and stake queries before
Conway, and cardano-node 11.2.4 offers only NodeToClientV_23, so older releases cannot connect:
the oracle then asks the node itself."""

import socket
import struct
from fractions import Fraction

import utxo
from utxo import Bad

HANDSHAKE, STATE_QUERY = 0, 7
ERAS = ("Byron", "Shelley", "Allegra", "Mary", "Alonzo", "Babbage", "Conway")

# Shelley block queries (ouroboros-consensus-shelley), after QueryIfCurrent [era, query].
STAKE_DISTRIBUTION = [37]  # GetStakeDistribution2; node 11.2.4 drops the older [5]
NEW_EPOCH_STATE = [12]  # DebugNewEpochState
CHAIN_DEP_STATE = [13]  # DebugChainDepState
POOL_STATE = [19, []]  # all pools
STAKE_SNAPSHOTS = [20, []]  # all pools


def account_queries(credentials):
    """The delegations and rewards, and the deposits, of (kind, hash) credentials. Before
    Conway the first takes its set as a plain array (the era's encoding), the second tag 258."""
    return [10, sorted(credentials)], [22, frozenset(credentials)]


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    size = next(size for size in (1, 2, 4, 8) if value < 1 << 8 * size)
    return bytes([major << 5 | 23 + size.bit_length()]) + value.to_bytes(size, "big")


def encode(item):
    if isinstance(item, bool):
        return b"\xf5" if item else b"\xf4"
    if isinstance(item, int):
        return head(0, item)
    if isinstance(item, bytes):
        return head(2, len(item)) + item
    if isinstance(item, (list, tuple)):
        return head(4, len(item)) + b"".join(map(encode, item))
    if isinstance(item, dict):
        return head(5, len(item)) + b"".join(encode(k) + encode(v) for k, v in item.items())
    if isinstance(item, frozenset):  # a set, tag 258
        return head(6, 258) + encode(sorted(item))
    raise TypeError(f"no CBOR encoding for {item!r}")


def decode(data):
    """The one item of `data`: maps as dicts (array keys as tuples), sets as lists, rationals
    (tag 30) as Fraction, simple values as None, False, True, floats as ("float", bits)."""
    cursor = utxo.Cbor(data)
    value = read(cursor)
    cursor.end()
    return value


def frozen(key):
    return tuple(map(frozen, key)) if isinstance(key, list) else key


def read(cursor):
    start = cursor.data[cursor.at] if cursor.at < len(cursor.data) else None
    major, value = cursor.head()
    if major == 0:
        return value
    if major == 1:
        return -1 - value
    if major in (2, 3):
        if value is None:
            chunks = []
            while not cursor.brk():
                chunks.append(read(cursor))
            return (b"" if major == 2 else "").join(chunks)
        raw = bytes(cursor.take(value))
        return raw if major == 2 else raw.decode()
    if major == 4:
        if value is not None:
            return [read(cursor) for _ in range(value)]
        items = []
        while not cursor.brk():
            items.append(read(cursor))
        return items
    if major == 5:
        found = {}
        remaining = value
        while remaining != 0 and not (value is None and cursor.brk()):
            key = frozen(read(cursor))
            if key in found:
                raise Bad(f"CBOR map repeats a key at byte {cursor.at}")
            found[key] = read(cursor)
            remaining = None if remaining is None else remaining - 1
        return found
    if major == 6:
        content = read(cursor)
        if value == 2 and isinstance(content, bytes):  # era bound in picoseconds
            return int.from_bytes(content)
        if value == 30 and isinstance(content, list) and len(content) == 2:
            return Fraction(*content)
        if value == 258 and isinstance(content, list):
            return content
        raise Bad(f"unexpected CBOR tag {value}")
    if start in (0xF4, 0xF5, 0xF6):
        return {0xF4: False, 0xF5: True, 0xF6: None}[start]
    if start in (0xF9, 0xFA, 0xFB):
        return ("float", value)
    raise Bad(f"unexpected CBOR simple value {value}")


class Scanner:
    """Finds where the first CBOR item of a growing buffer ends, without reading it again."""

    def __init__(self):
        self.at, self.pending = 0, [1]  # items left per open container, None if indefinite

    def end(self, data):
        while self.pending:
            if self.pending[-1] == 0:
                self.pending.pop()
                continue
            if self.at >= len(data):
                return None
            byte = data[self.at]
            major, info = byte >> 5, byte & 31
            size = 1 << info - 24 if 24 <= info < 28 else 0
            if self.at + 1 + size > len(data):
                return None
            if byte == 0xFF:
                self.at += 1
                self.pending.pop()
                continue
            value = info if info < 24 else None if info == 31 else \
                int.from_bytes(data[self.at + 1:self.at + 1 + size], "big")
            if major in (2, 3) and value is not None:
                if self.at + 1 + size + value > len(data):
                    return None
                size += value
            self.at += 1 + size
            if self.pending[-1] is not None:
                self.pending[-1] -= 1
            if major in (2, 3, 4) and value is None or major == 5 and value is None:
                self.pending.append(None)
            elif major == 4:
                self.pending.append(value)
            elif major == 5:
                self.pending.append(2 * value)
            elif major == 6:
                self.pending.append(1)
        return self.at


class Client:
    """A node-to-client connection that holds the state of the node's volatile tip."""

    def __init__(self, path, magic, timeout=600, version=23):
        """`version`: the node-to-client version to offer, 16 to 23; 23 is the only one of
        cardano-node 11.2.4."""
        if not 16 <= version <= 23:
            raise ValueError(f"unsupported node-to-client version {version}")
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(timeout)
        self.socket.connect(str(path))
        self.received = {HANDSHAKE: bytearray(), STATE_QUERY: bytearray()}
        offered = version | 0x8000  # node-to-client versions have bit 15 set
        self.send(HANDSHAKE, [0, {offered: [magic, False]}])
        reply = decode(self.receive(HANDSHAKE))
        if reply[:2] != [1, offered]:
            raise Bad(f"the node refused node-to-client {version}: {reply}")
        self.send(STATE_QUERY, [8])  # MsgAcquire of the volatile tip
        if (reply := decode(self.receive(STATE_QUERY))) != [1]:
            raise Bad(f"LocalStateQuery did not acquire the tip: {reply}")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.socket.close()

    def send(self, protocol, message):
        data = encode(message)
        # Mux segment header: time, mode bit (0: initiator) and protocol number, length.
        self.socket.sendall(struct.pack(">IHH", 0, protocol, len(data)) + data)

    def exactly(self, size):
        data = bytearray()
        while len(data) < size:
            chunk = self.socket.recv(size - len(data))
            if not chunk:
                raise Bad("the node closed the node-to-client connection")
            data += chunk
        return data

    def receive(self, protocol):
        """The bytes of the next message of `protocol`, which may span segments."""
        buffer, scanner = self.received[protocol], Scanner()
        while (end := scanner.end(buffer)) is None:
            _, number, size = struct.unpack(">IHH", self.exactly(8))
            if number != 0x8000 | protocol:
                raise Bad(f"mux segment of protocol {number:#x} while waiting for {protocol}")
            buffer += self.exactly(size)
        message = bytes(buffer[:end])
        del buffer[:end]
        return message

    def query(self, request):
        """The bytes of the result of a query."""
        self.send(STATE_QUERY, [3, request])
        reply = self.receive(STATE_QUERY)
        if reply[:2] != b"\x82\x04":  # MsgResult [4, result]
            raise Bad(f"LocalStateQuery answered {reply[:64].hex()}")
        return reply[2:]

    def current_cbor(self, era, request):
        """The bytes of the result of a block query of era `era` (QueryIfCurrent)."""
        result = self.query([0, [0, [ERAS.index(era), request]]])
        if result[:1] != b"\x81":  # [result]; an era mismatch has two elements
            raise Bad(f"the node is not in era {era}: {decode(result)}")
        return result[1:]

    def current(self, era, request):
        """current_cbor, decoded."""
        return decode(self.current_cbor(era, request))
