"""The optional Ogmios reader of tests/stream_while_sync.py --api.

Read a complete UTxO set with a small TCP receive window across a change to that
set. The expected values come from the two answers on the stock producer's socket.
"""
import http.client
import json
import socket
import time

import builtin_api as api

METHOD = 'queryLedgerState/utxo'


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


class Slow:
    def __init__(self, stack, point):
        self.session = stack.enter_context(api.Session())
        self.session.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65_536)
        self.point = {'slot': point[0], 'id': point[1].hex()}
        held = self.session.result('acquireLedgerState', {'point': self.point})
        assert held == {'acquired': 'ledgerState', 'point': self.point}, held
        self.session.frame(1, json.dumps(api.request(METHOD, 'held')).encode())
        self.fragments = 0
        self.data = bytearray()
        self.take()
        assert not self.complete, 'expected a fragmented UTxO response'

    def take(self):
        while True:
            first, second = self.session.read(2)
            assert second < 128, 'a server frame must be unmasked'
            n = second if second < 126 else int.from_bytes(self.session.read(2 if second == 126 else 8), 'big')
            assert n < 2**20, f'oversized UTxO fragment of {n} bytes'
            payload = self.session.read(n)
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

    def verify(self, before, after, newly_created):
        assert not self.complete, 'the read was not held across commits'
        taken = len(self.data)
        # A second connection can read a newly created output before the first
        # can send the whole set. It must not wait for our slow receiver.
        ref = {'transaction': {'id': newly_created}, 'index': 0}
        rows = api.http_result(METHOD, {'outputReferences': [ref]})
        assert len(rows) == 1 and rows[0]['transaction'] == ref['transaction'] and rows[0]['index'] == 0
        while not self.complete:
            self.take()
        reply = api.result_of('slow WebSocket', json.loads(self.data), METHOD, 'held')
        assert self.session.result('queryLedgerState/tip') == self.point
        assert self.session.result('releaseLedgerState') == {'released': 'ledgerState'}
        assert self.session.result('queryLedgerState/tip') != self.point
        count = check_rows('slow WebSocket', reply, before)
        conn = http.client.HTTPConnection('127.0.0.1', api.OGMIOS_PORT, timeout=60)
        try:
            conn.request('POST', '/', json.dumps(api.request(METHOD, 'fresh')), {'Content-Type': 'application/json'})
            response = conn.getresponse()
            assert response.status == 200 and response.chunked, (response.status, response.getheaders())
            current = api.result_of('fresh HTTP', json.loads(response.read()), METHOD, 'fresh')
            fresh = check_rows('fresh HTTP', current, after)
            assert count != fresh
        finally:
            conn.close()
        return {'taken_before_drain': taken, 'bytes': len(self.data), 'fragments': self.fragments,
                'held_outputs': count, 'current_outputs': fresh}
