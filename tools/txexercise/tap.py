"""A TCP proxy between two nodes of the lab. It records the TxSubmission2 messages of every
connection and can hold one side's, while the other mini-protocols go on. It also notes
whether the client waits for a new ChainSync header without a time limit.

The client is the node that connected: the initiator of the TxSubmission2 instance that sends
ids and transactions (mux mode 0). The server's requests use mode 1. A duplex connection can
also carry the server's own instance; it is recorded apart and never counted as the client's."""

import socket
import threading
import time
from collections import deque

import peers

CHAIN_SYNC, TX_SUBMISSION = 2, 4
AWAIT_REPLY = 1
REQUEST_IDS, REPLY_IDS, REQUEST_TXS, REPLY_TXS = 0, 1, 2, 3


class Tap:
    def __init__(self, port, target, name):
        self.name, self.target = name, target
        self.messages = []   # TxSubmission2: (time, connection, from client, mux mode, message)
        self.awaiting = {}   # connection: whether the server's last ChainSync message was AwaitReply
        self.failures = []   # why a connection could not be recorded
        self.holding = set()  # sides: "client", "server"
        self.lock = threading.Lock()
        self.pipes = []
        self.server = socket.create_server(("127.0.0.1", port))
        threading.Thread(target=self.accept, daemon=True).start()

    def hold(self, *sides):
        with self.lock:
            self.holding.update(sides)

    def release(self):
        """Stop holding and send what was held, in order."""
        with self.lock:
            self.holding.clear()
            pipes = list(self.pipes)
        for pipe in pipes:
            pipe.flush()

    def accept(self):
        number = 0
        while True:
            try:
                client = self.server.accept()[0]
            except OSError:
                return  # closed
            number += 1
            threading.Thread(target=self.connect, args=(number, client), daemon=True).start()

    def connect(self, number, client):
        deadline = time.monotonic() + 5
        while True:
            try:
                server = socket.create_connection(("127.0.0.1", self.target), timeout=5)
                break
            except OSError:
                if time.monotonic() > deadline:
                    client.close()
                    return
                time.sleep(0.1)
        server.settimeout(None)
        for source, sink, side in ((client, server, "client"), (server, client, "server")):
            pipe = Pipe(self, number, source, sink, side)
            with self.lock:
                self.pipes.append(pipe)
            threading.Thread(target=pipe.run, daemon=True).start()

    def record(self, connection, protocol, from_client, mode, message):
        with self.lock:
            if protocol == TX_SUBMISSION:
                self.messages.append((time.monotonic(), connection, from_client, mode, message))
            elif not from_client and mode == 1:
                self.awaiting[connection] = message[0] == AWAIT_REPLY

    def connections(self):
        """How many connections carried ChainSync or TxSubmission2."""
        with self.lock:
            return len(set(self.awaiting) | {message[1] for message in self.messages})

    def waiting(self):
        """Whether the newest connection waits with no time limit on both protocols: the
        server owes a new header after MsgAwaitReply, and a blocking MsgRequestTxIds is
        unanswered."""
        with self.lock:
            numbers = set(self.awaiting) | {message[1] for message in self.messages}
            if not numbers:
                return False
            newest = max(numbers)
            last = next((entry for entry in reversed(self.messages)
                         if entry[1] == newest and entry[3] == (0 if entry[2] else 1)), None)
            return (self.awaiting.get(newest, False) and last is not None and not last[2]
                    and last[4][:2] == [REQUEST_IDS, True])

    def of(self, tag, from_client):
        """(time, message) of the client's instance with this tag, from the named side."""
        mode = 0 if from_client else 1
        with self.lock:
            return [(at, message) for at, _, client, seen, message in self.messages
                    if client == from_client and seen == mode and message[0] == tag]

    def announced(self):
        """(time, id) of each MsgReplyTxIds entry of the client."""
        return [(at, entry[0][1].hex()) for at, message in self.of(REPLY_IDS, True)
                for entry in message[1]]

    def announced_sizes(self):
        """id: the size that the client announced for it."""
        return {entry[0][1].hex(): entry[1] for _, message in self.of(REPLY_IDS, True)
                for entry in message[1]}

    def requested(self):
        """(time, id) of each id that the server asked the transaction of."""
        return [(at, key[1].hex()) for at, message in self.of(REQUEST_TXS, False)
                for key in message[1]]

    def delivered(self):
        """(time, id) of each transaction that the client sent."""
        out = []
        for at, message in self.of(REPLY_TXS, True):
            for _era, (_tag, _number, tx) in message[1]:
                start, end = peers.elements(tx)[0]
                out.append((at, peers.blake2b(tx[start:end]).hex()))
        return out

    def first_request(self):
        """The time of the server's first MsgRequestTxIds, or None."""
        requests = self.of(REQUEST_IDS, False)
        return requests[0][0] if requests else None


class Pipe:
    def __init__(self, tap, connection, source, sink, side):
        self.tap, self.connection = tap, connection
        self.source, self.sink, self.side = source, sink, side
        self.lock = threading.Lock()  # the order of writes to `sink`
        self.held = deque()
        self.streams = {}  # (protocol, mux mode): bytes not yet a whole message

    def run(self):
        try:
            stream = self.source.makefile("rb")
            while len(header := stream.read(8)) == 8:
                body = stream.read(int.from_bytes(header[6:8]))
                number = int.from_bytes(header[4:6])
                protocol, mode = number & 0x7FFF, number >> 15
                if protocol in (CHAIN_SYNC, TX_SUBMISSION):
                    self.record(protocol, mode, body)
                with self.lock:
                    if protocol == TX_SUBMISSION and (self.side in self.tap.holding or self.held):
                        self.held.append(header + body)
                    else:
                        self.sink.sendall(header + body)
        except OSError:
            pass
        finally:
            for end in (self.source, self.sink):
                try:
                    end.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def flush(self):
        with self.lock:
            try:
                while self.held:
                    self.sink.sendall(self.held.popleft())
            except OSError:
                self.held.clear()

    def record(self, protocol, mode, body):
        buffer = self.streams.setdefault((protocol, mode), bytearray())
        buffer += body
        while buffer:
            try:
                message, end = peers.decode(buffer)
            except peers.Truncated:
                return
            except (ValueError, TypeError) as error:
                self.tap.failures.append(f"{self.tap.name}: {error}")
                buffer.clear()
                return
            del buffer[:end]
            self.tap.record(self.connection, protocol, self.side == "client", mode, message)
