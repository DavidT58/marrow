"""The node-to-client protocols that submit and watch pending transactions, on one socket:
LocalTxSubmission and LocalTxMonitor as cardano-cli and Ogmios speak them. Replies that the
caller compares stay bytes. Node-to-client versions 16 to 20 write these messages alike;
version 18 of node 10.1.x has no MsgGetMeasures."""

import socket
import struct
import time

import peers

HANDSHAKE, SUBMISSION, MONITOR = 0, 6, 9
VERSIONS = range(16, 21)
BABBAGE, CONWAY = 5, 6  # era indices of the hard-fork combinator
SEGMENT = 12288


def tx_item(era, tx):
    """[era, #6.24(the transaction)], as the node socket carries it."""
    return b"\x82" + peers.encode(era) + b"\xd8\x18" + peers.encode(tx)


def txid(tx):
    """The hex id of a Shelley to Conway transaction: the hash of its body bytes."""
    start, end = peers.elements(tx)[0]
    return peers.blake2b(tx[start:end]).hex()


class Session:
    def __init__(self, path, magic, era=CONWAY, timeout=30, versions=VERSIONS):
        self.era = era  # of the transactions it submits and asks about
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.sock.settimeout(timeout)
            self.sock.connect(str(path))
            self.raw, self.streams = bytearray(), {}
            self.send(HANDSHAKE, peers.encode([0, {0x8000 | v: [magic, False] for v in versions}]))
            reply = self.expect(HANDSHAKE, timeout)
            if reply[0] != 1:
                raise ValueError(f"node-to-client handshake refused: {reply}")
        except BaseException:
            self.sock.close()
            raise
        self.version = reply[1] & 0x7FFF

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def send(self, protocol, payload):
        self.sock.settimeout(30)
        for at in range(0, len(payload), SEGMENT):
            part = payload[at:at + SEGMENT]
            self.sock.sendall(struct.pack(">IHH", 0, protocol, len(part)) + part)

    def message(self, protocol, timeout):
        """The bytes of the next message of `protocol`, or None after `timeout` seconds."""
        deadline = time.monotonic() + timeout
        while True:
            stream = self.streams.setdefault(protocol, bytearray())
            if stream:
                try:
                    end = peers.decode(stream)[1]
                except peers.Truncated:
                    pass
                else:
                    message = bytes(stream[:end])
                    del stream[:end]
                    return message
            self.sock.settimeout(max(deadline - time.monotonic(), 0.001))
            try:
                data = self.sock.recv(1 << 16)
            except TimeoutError:
                return None
            if not data:
                raise ConnectionError("the node closed the node-to-client connection")
            self.raw += data
            while len(self.raw) >= 8 and len(self.raw) >= (end := 8 + int.from_bytes(self.raw[6:8])):
                number = int.from_bytes(self.raw[4:6]) & 0x7FFF
                self.streams.setdefault(number, bytearray()).extend(self.raw[8:end])
                del self.raw[:end]

    def expect(self, protocol, timeout=30):
        message = self.message(protocol, timeout)
        if message is None:
            raise TimeoutError(f"no answer of mini-protocol {protocol} within {timeout} s")
        return peers.decode(message)[0]


class Submission(Session):
    def submit(self, tx):
        """MsgSubmitTx; the node answers once it judged and, if valid, took the transaction."""
        self.send(SUBMISSION, b"\x82\x00" + tx_item(self.era, tx))

    def disconnect_pending(self, timeout):
        """End the request stream and wait for the node to close its end.
        An answer, even a partial one, is not a cancelled submission."""
        self.sock.shutdown(socket.SHUT_WR)
        self.sock.settimeout(timeout)
        return not self.raw and not self.streams.get(SUBMISSION) and not self.sock.recv(1)

    def answer(self, timeout):
        """None, or (True, b"") for MsgAcceptTx, or (False, reason bytes) for MsgRejectTx."""
        message = self.message(SUBMISSION, timeout)
        if message is None:
            return None
        if message == b"\x81\x01":
            return True, b""
        if message[:2] == b"\x82\x02":
            return False, message[2:]
        raise ValueError(f"LocalTxSubmission answered {message[:32].hex()}")


class Monitor(Session):
    def acquire(self):
        """The slot of a new snapshot."""
        self.send(MONITOR, peers.encode([1]))
        slot = self.acquired(30)
        if slot is None:
            raise TimeoutError("no MsgAcquired")
        return slot

    def await_change(self):
        """MsgAwaitAcquire: while a snapshot is held, MsgAcquired comes only once the pool or
        the slot changed. Read it with `acquired`."""
        self.send(MONITOR, peers.encode([1]))

    def acquired(self, timeout):
        """The slot of MsgAcquired, or None after `timeout` seconds."""
        message = self.message(MONITOR, timeout)
        if message is None:
            return None
        reply = peers.decode(message)[0]
        if reply[0] != 2:
            raise ValueError(f"LocalTxMonitor answered {message[:32].hex()} to MsgAcquire")
        return reply[1]

    def ask(self, request, tag):
        self.send(MONITOR, peers.encode(request))
        reply = self.expect(MONITOR)
        if reply[0] != tag:
            raise ValueError(f"LocalTxMonitor answered {reply} to {request[0]}")
        return reply

    def has(self, tx_id):
        return self.ask([7, [self.era, bytes.fromhex(tx_id)]], 8)[1]

    def sizes(self):
        """(capacity in bytes, bytes, number of transactions) of the snapshot."""
        return tuple(self.ask([9], 10)[1])

    def walk(self):
        """Every remaining transaction of the snapshot, oldest first."""
        found = []
        while len(reply := self.ask([5], 6)) == 2:
            _era, (_tag, _number, tx) = reply[1]
            found.append(tx)
        return found

    def measures(self):
        """[number of transactions, {measure: [size, capacity]}], from version 20."""
        return self.ask([11], 12)[1:]

    def release(self):
        self.send(MONITOR, peers.encode([3]))
