"""The optional Ogmios reader of tests/stream_while_sync.py and tests/stream_while_fork.py --api.

Read a complete UTxO set with a small TCP receive window across a change to that
set. The expected values come from the stock node's answers on its socket. With
stream_while_sync.py --saturate, readers of this kind hold every scan reader of
Marrow at once.
"""
import fcntl
import http.client
import io
import json
from pathlib import Path
import socket
import sys
import termios
import time

import builtin_api as api

METHOD = 'queryLedgerState/utxo'
# READERS of pkg/api/reader.blood: the streamed and historical answers that are open at once.
READERS = 4
# What Ogmios 7.0.0 says of MsgFailure AcquireFailurePointNotOnChain.
NOT_ON_CHAIN = "Target doesn't or no longer exist."
# At least what Marrow holds of a stream before its socket: the 1 MiB gate, one page of 512
# outputs past it, and a gathered part.
QUEUED = 3 << 19


def point_json(point):
    return {'slot': point[0], 'id': point[1].hex()}


def expected(reply):
    # MsgResult [4, [result]] on the node socket.
    assert reply[:3] == b'\x82\x04\x81'
    return api.ogmios_utxo(api.decode_utxo(memoryview(reply)[3:]))


def check_rows(label, rows, reply):
    wanted = expected(reply)
    assert len(rows) == len(wanted), (label, len(rows), len(wanted))
    for i, (row, entry) in enumerate(zip(rows, wanted)):
        assert row == entry, f'{label}: wrong UTxO at position {i}'
    return len(rows)


def refused(session, point):
    """`session` cannot acquire `point`, which is not on the chain."""
    error = session.error('acquireLedgerState', 2000, {'point': point})
    assert error.get('data') == NOT_ON_CHAIN, error


def unacknowledged(port, peer):
    """The bytes that the loopback TCP socket from `port` to `peer` still has to deliver."""
    for line in Path('/proc/net/tcp').read_text().splitlines()[1:]:
        local, remote, state, queues = line.split()[1:5]
        if state == '01' and (int(local[-4:], 16), int(remote[-4:], 16)) == (port, peer):
            return int(queues[:8], 16)
    raise AssertionError(f'no connection from port {port} to {peer}')


class Slow:
    """A WebSocket client that holds `point` and reads the whole set there. With `start` false it
    only sends the query, whose answer then waits for [[take]]."""

    def __init__(self, stack, point, identifier='held', start=True):
        self.session = stack.enter_context(api.Session())
        self.session.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65_536)
        self.point = point_json(point)
        held = self.session.result('acquireLedgerState', {'point': self.point})
        assert held == {'acquired': 'ledgerState', 'point': self.point}, held
        self.identifier = identifier
        self.session.send(METHOD, identifier)
        self.fragments = 0
        self.data = bytearray()
        self.complete = False
        if start:
            self.take()
            assert not self.complete, 'expected a fragmented UTxO response'

    def read_frame(self):
        """The first byte and the payload of the next frame of the server."""
        first, second = self.session.read(2)
        assert second < 128, 'a server frame must be unmasked'
        n = second if second < 126 else int.from_bytes(self.session.read(2 if second == 126 else 8), 'big')
        assert n < 2**20, f'oversized UTxO fragment of {n} bytes'
        return first, self.session.read(n)

    def take(self):
        while True:
            first, payload = self.read_frame()
            if first == 0x89:
                self.session.frame(10, payload)
                continue
            assert first & 0x7f == (1 if not self.fragments else 0), f'bad continuation: {first}'
            self.fragments += 1
            self.data.extend(payload)
            self.complete = bool(first & 0x80)
            self.taken = time.monotonic()
            return

    def keep(self):
        if not self.complete and time.monotonic() - self.taken >= 8:
            self.take()

    def drain(self, beside, seconds=60):
        """Take the whole answer within `seconds`; the readers `beside` stay open meanwhile."""
        deadline = time.monotonic() + seconds
        while not self.complete:
            assert time.monotonic() < deadline, f'{self.identifier}: not complete within {seconds} s'
            self.take()
            beside.keep()

    def begin_close(self):
        """Cancel the answer, without draining the socket."""
        self.session.frame(8, b'\x03\xe8')

    def finish_close(self):
        """The server drops unsent fragments and echoes the close after the buffered bytes."""
        while True:
            first, payload = self.read_frame()
            if first == 0x88:
                assert payload == b'\x03\xe8', payload
                return
            # Only more of the unfinished answer and a ping may come before the echo.
            assert first in (0x00, 0x89), f'a frame {first:#x} after the close'

    def produced(self):
        """How much of the open answer Marrow can have made by now, at most: what this client
        took or has buffered, what Marrow's socket has to deliver, and what Marrow holds."""
        client = self.session.socket
        # Marrow's side first: bytes move from there to this client meanwhile.
        undelivered = unacknowledged(api.OGMIOS_PORT, client.getsockname()[1])
        unread = int.from_bytes(fcntl.ioctl(client.fileno(), termios.FIONREAD, bytes(4)), sys.byteorder)
        return {'bytes_taken': len(self.data), 'bytes_undelivered': undelivered,
                'bytes_in_socket': unread,
                'produced_at_most': len(self.data) + io.DEFAULT_BUFFER_SIZE + unread + undelivered + QUEUED}

    def rest(self):
        """The rows of the held answer; the connection still holds the point after it."""
        while not self.complete:
            self.take()
        rows = api.result_of('slow WebSocket', json.loads(self.data), METHOD, self.identifier)
        assert self.session.result('queryLedgerState/tip') == self.point
        return rows

    def beside(self, tip, refs, found):
        """While the answer is open, another connection cannot acquire the held point, and it
        gets those of `refs` that are there at `tip` at once. `found` is the stock node's
        GetUTxOByTxIn result for `refs` at `tip`."""
        refs = [{'transaction': {'id': tx.hex()}, 'index': index} for tx, index in refs]
        with api.Session() as other:
            refused(other, self.point)
            assert other.result('queryLedgerState/tip') == tip
            rows = other.result(METHOD, {'outputReferences': refs})
            assert rows == api.ogmios_utxo(api.decode_utxo(found)), rows

    def abandoned(self, tip):
        """Once the held point left the chain and the answer is read: the connection cannot
        acquire it again. Returns the whole set that it reads then, at `tip`."""
        refused(self.session, self.point)
        assert self.session.result('queryLedgerState/tip') == tip
        return self.session.result(METHOD)

    def verify(self, before, after, newly_created):
        assert not self.complete, 'the read was not held across commits'
        taken = len(self.data)
        # A second connection can read a newly created output before the first
        # can send the whole set. It must not wait for our slow receiver.
        ref = {'transaction': {'id': newly_created}, 'index': 0}
        rows = api.http_result(METHOD, {'outputReferences': [ref]})
        assert len(rows) == 1 and rows[0]['transaction'] == ref['transaction'] and rows[0]['index'] == 0
        conn = http.client.HTTPConnection('127.0.0.1', api.OGMIOS_PORT, timeout=60)
        try:
            conn.request('POST', '/', json.dumps(api.request(METHOD, 'fresh')), {'Content-Type': 'application/json'})
            response = conn.getresponse()
            assert response.status == 200 and response.chunked, (response.status, response.getheaders())
            current = api.result_of('fresh HTTP', json.loads(response.read()), METHOD, 'fresh')
        finally:
            conn.close()
        # A small answer alone would not prove that another scan can progress.
        # The old answer must still exceed all buffers after the new one ends.
        pending = self.produced()
        held = self.rest()
        assert self.session.result('releaseLedgerState') == {'released': 'ledgerState'}
        assert self.session.result('queryLedgerState/tip') != self.point
        count = check_rows('slow WebSocket', held, before)
        assert pending['produced_at_most'] < len(self.data), pending
        fresh = check_rows('fresh HTTP', current, after)
        assert count != fresh
        return {'taken_before_drain': taken, 'bytes': len(self.data), 'fragments': self.fragments,
                'held_outputs': count, 'current_outputs': fresh, 'at_http_completion': pending}


class Group(list):
    """Slow readers that a wait keeps open together."""

    def keep(self):
        for reader in self:
            reader.keep()
