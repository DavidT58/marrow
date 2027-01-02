#!/usr/bin/env python3
"""A large point-bound UTxO answer held by a slow reader while the relay commits further blocks.

    python3 tests/stream_while_sync.py MARROW [--mode run|serve] [--funds N] [--api] [--saturate]
                                       [--keep DIR]

MARROW is a binary or a release prefix with bin/marrow. The run is a private Conway network in the
namespaces and tmpfs of tools/cluster, with the stock cardano-node and CLI of that lab: one block
producer, Marrow with the producer as its only upstream, and a stock reader with Marrow as its
only peer. All keys are made for the run and go away with it. The genesis gives N outputs
(30,000: a whole-UTxO answer of about 3 MB) to addresses of one payment key.

A client takes the tip P of Marrow, asks for the whole UTxO set and takes the first content of the
answer. With that answer open, three transactions spend outputs all over the set and make new
ones, each in its own block. Then, before the slow client reads the rest:
- a second client reads the whole set at the new tip T, then at P acquired anew;
- the stock reader holds T, which it got from Marrow alone.
The answer of the slow client is the stock node's answer at P, byte for byte, with spent outputs
in the part that Marrow had not produced yet when they were spent. The second client got the stock
answers at T and P, which differ by exactly what the transactions spent and made. The slow client
releases P, which frees the last snapshot of the store, then acquires the tip and reads the stock
answer there.
With --api, a WebSocket client holds the same point across the three transactions.
A new HTTP read must see their outputs before the WebSocket client takes the rest.
Compare both complete JSON results with the respective stock node socket results.

With --saturate (which implies --api), the run then fills every scan reader of Marrow: four
WebSocket clients acquire one point and take the whole set slowly, and a fifth sends the same
query, which must wait. While the four are open, unrelated clients read by reference and by
address at a new block, and the stock reader gets that block. Then one of the four drops its
connection: the fifth takes its reader and reads the stock answer at the point, while the other
three stay open. One of them then reads all, one closes with the WebSocket handshake and one
drops. The closing client must
free its reader and snapshot before it drains the bytes that precede the close echo.


The slow reader takes 64 KiB more every 8 s while it waits, so that Marrow's stall rule (30 s with
no byte taken) does not end it. stdout: one JSON report. Exit status: 0 all checks pass, 1 a check
fails, 125 the harness fails.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import termios
import time

import governance_stream as governance  # the stock bytes of point-bound replies, and relay

sys.path.append(str(governance.relay.ROOT / 'tools/txexercise'))
import cluster  # noqa: E402  the private stock network
import peers  # noqa: E402
import wallet  # noqa: E402
import ogmios  # noqa: E402  the built-in Ogmios sessions raise its ClientError

relay, matrix, n2c = governance.relay, governance.matrix, governance.n2c

PRODUCER = cluster.RELAY_PORT + 1
METRICS = 12798
VERSION = 20  # the newest node-to-client version of the stock 10.5.3 nodes
WHOLE = governance.block([7])  # GetUTxOWhole
ADA = 1_000_000
FUND = 2 * ADA  # of each genesis output
TXS, SPENT, MADE = 3, 100, 50  # each transaction spends SPENT genesis outputs and makes MADE
FEE = ADA  # above the minimum fee of any transaction: at most 45 * 16384 + 156253
KEEP_S, BITE = 8, 1 << 16  # well below Marrow's 30 s stall rule, and past one socket buffer
BUFFERS = 1 << 19  # at least what the socket, Marrow's 256 KiB queue and one page hold
GAUGES = ('ogmios_readers', 'api_queued_bytes', 'snapshots', 'snapshot_overlay_bytes')

HELD = 'Marrow committed a block for each transaction while the slow answer was open'
SECOND = 'a second client read the stock answers at the new tip and at the old point meanwhile'
DOWN = 'the stock reader behind Marrow reached the new tip meanwhile'
EXACT = 'the slow reader got exactly the stock answer at its point, spent outputs included'
RELEASED = 'release freed the snapshot, and a new acquisition read the stock answer at the tip'
SATURATED = 'four slow Ogmios scans held every reader, and a fifth waited'
UNRELATED = 'unrelated clients read a new block while every reader was held'
CANCELLED = 'after a drop, the fifth read the stock answer at its point beside three open scans'
DETACHED = 'the closing WebSocket freed its reader and snapshot before the close echo drained'
RECOVERED = 'drained, closed and dropped scans freed every reader and snapshot'


def acquire(client, message):
    """Send MsgAcquire or MsgReAcquire `message`; the node must answer MsgAcquired."""
    client.send(n2c.STATE_QUERY, message)
    reply = client.receive(n2c.STATE_QUERY)
    assert reply == governance.ACQUIRED, f'{message}: {reply.hex()}'


def place(client):
    """The point and block number of the acquired state."""
    block = n2c.decode(client.query([2]))  # [1, number], or [0] at origin
    return relay.point(client), block[-1]


def unspent(client, tx_id):
    """Output 0 of transaction `tx_id` in the acquired state, if it is there."""
    query = [15, frozenset([(bytes.fromhex(tx_id), 0)])]  # GetUTxOByTxIn
    return n2c.decode(client.result(governance.CONWAY, query))


def outputs(reply):
    """The UTxO map of a GetUTxOWhole MsgResult."""
    return n2c.decode(reply)[1][0]


class Held:
    """The reader of the open reply `expected`: it takes the first content at once, then only
    BITE bytes every KEEP_S."""

    def __init__(self, client, expected):
        self.client, self.expected, self.at = client, expected, 0
        self.api = None
        self.take(governance.FIRST)

    def take(self, upto):
        self.at = governance.compare(self.client, self.expected, self.at, upto=upto)
        self.taken = time.monotonic()

    def keep(self):
        if self.api:
            self.api.keep()
        if time.monotonic() - self.taken >= KEEP_S:
            self.take(self.at + BITE)

    def unread(self):
        """The bytes that wait in the socket."""
        found = fcntl.ioctl(self.client.socket.fileno(), termios.FIONREAD, bytes(4))
        return int.from_bytes(found, sys.byteorder)


class HeldReply(cluster.Cluster):
    def __init__(self, *args):
        super().__init__(*args)
        self.funds = []  # the transaction id of each added genesis output
        self.slow = None
        self.evidence = {'mode': self.args.mode, 'funds': self.args.funds}
        self.verdicts = dict.fromkeys((HELD, SECOND, DOWN, EXACT, RELEASED), False)

    def make_genesis(self):
        super().make_genesis()
        vkey = json.loads((self.run / 'testnet/utxo-keys/utxo1/utxo.vkey').read_bytes())
        payment = peers.blake2b(bytes.fromhex(vkey['cborHex'])[2:], 28)
        path = self.genesis['shelley'][0]
        genesis = json.loads(path.read_bytes())
        for i in range(self.args.funds):
            # Base addresses of one payment key; the stake part only makes each one distinct.
            address = b'\x00' + payment + peers.blake2b(i.to_bytes(4), 28)
            genesis['initialFunds'][address.hex()] = FUND
            self.funds.append(peers.blake2b(address))  # its genesis input is (this, 0)
        genesis['maxLovelaceSupply'] += FUND * self.args.funds
        path.write_text(json.dumps(genesis))
        self.genesis['shelley'] = (path, self.cli('hash', 'genesis-file', '--genesis', path).strip())

    def plan(self):
        keys = self.run / 'testnet/pools-keys/pool1'
        self.stock_node('producer1', PRODUCER, [cluster.RELAY_PORT], [
            '--shelley-kes-key', keys / 'kes.skey', '--shelley-vrf-key', keys / 'vrf.skey',
            '--shelley-operational-certificate', keys / 'opcert.cert'])
        config, topology = self.write_node('relay', [PRODUCER])
        if self.args.mode == 'run':  # `serve` has its own metrics, at the same port
            settings = json.loads(config.read_bytes())
            settings['TraceOptions']['']['backends'].append(f'PrometheusSimple suffix 127.0.0.1 {METRICS}')
            config.write_text(json.dumps(settings, indent=1) + '\n')
            argv = self.run_argv(self.marrow_bin, 'relay', cluster.RELAY_PORT, config, topology)
        else:
            argv = [self.marrow_bin, 'serve', '--cardano-config', config, '--bind-addr', '127.0.0.1',
                    '--data-dir', self.run / 'relay/db', '--peer-sharing=false', '--storage-mode', 'core',
                    '--topology', topology, '--socket-path', self.socket('relay'),
                    '--port', str(cluster.RELAY_PORT)]
        if self.args.api:
            import builtin_api
            argv.extend(['--ogmios-port', str(builtin_api.OGMIOS_PORT)])
        self.nodes['relay'] = cluster.Node('relay', self.run / 'relay', argv, self.marrow_env)
        self.stock_node('reader', cluster.READER_PORT, [cluster.RELAY_PORT])

    def execute(self):
        self.make_genesis()
        self.prepare_marrow()
        self.plan()
        self.write_manifest()
        self.nodes['relay'].start()
        self.listening('relay', cluster.RELAY_PORT)
        self.nodes['producer1'].start()
        self.nodes['reader'].start()
        if self.args.saturate:
            self.verdicts.update(dict.fromkeys((SATURATED, UNRELATED, CANCELLED, DETACHED, RECOVERED), False))
        try:
            self.scenario()
        except (AssertionError, n2c.Bad, OSError, ogmios.ClientError) as error:
            cluster.log(f'failed: {type(error).__name__}: {error}')
            self.evidence['error'] = f'{type(error).__name__}: {error}'
            self.log_tails()
        return self.evidence, self.verdicts

    def session(self, name, point=None):
        return matrix.connect(self.socket(name), self.args.magic, VERSION, governance.QUERY_S, point)

    def holds(self, name, point):
        """Whether node `name` lets a client acquire `point`."""
        try:
            with self.session(name, point):
                return True
        except (n2c.Bad, OSError):  # not started yet, or without the block
            return False

    def until(self, what, ready, seconds=120):
        """The first true value of ready(); the open reply stays alive while it waits."""
        deadline = time.monotonic() + seconds
        while not (value := ready()):
            self.check_alive()
            if self.slow:
                self.slow.keep()
            assert time.monotonic() < deadline, f'{what}: not within {seconds} s'
            time.sleep(0.1)
        return value

    def first_blocks(self):
        """A point that the producer, Marrow and the reader hold, past the second block."""
        def forged():
            try:
                with n2c.Client(self.socket('producer1'), self.args.magic, timeout=30,
                                version=VERSION) as client:
                    point, number = place(client)
            except (n2c.Bad, OSError):
                return None
            return point if point and number >= 2 else None

        point = self.until('the producer forges its first blocks', forged)
        self.until('Marrow and the reader follow', lambda: self.holds('relay', point) and self.holds('reader', point))

    def spending(self):
        """TXS signed transactions that spend disjoint genesis outputs all over the UTxO set, and
        the outputs that they spend and make."""
        self.payer = wallet.Wallet(self.cli, self.run / 'payer', self.args.magic, FEE, 'conway')
        txs, spent = [], set()
        for k in range(TXS):
            tx, chosen = self.spend(f'spend{k}', k)
            txs.append(tx)
            spent.update((ref, 0) for ref in chosen)
        made = {(bytes.fromhex(tx.id), i) for tx in txs for i in range(len(tx.outputs))}
        return txs, spent, made

    def spend(self, label, k, change=None):
        """A transaction of the payer of [[spending]] that spends SPENT genesis outputs all over
        the UTxO set, and those outputs. Each `k` below len(funds) // SPENT gives others."""
        key = self.run / 'testnet/utxo-keys/utxo1/utxo.skey'
        refs = sorted(self.funds)  # the order of the ledger's UTxO set
        chosen = refs[k::len(refs) // SPENT][:SPENT]
        inputs = [wallet.Output(f'{ref.hex()}#0', FUND, key) for ref in chosen]
        return self.payer.build(label, inputs, [FUND] * MADE, change=change), chosen

    def scenario(self):
        txs, spent, made = self.spending()
        self.first_blocks()
        with self.session('relay') as slow, contextlib.ExitStack() as stack:
            acquire(slow, [8])
            point, number = place(slow)
            with self.session('producer1', point) as stock:
                expected = governance.read_reply(stock, WHOLE)[0]
            slow.send(n2c.STATE_QUERY, [3, WHOLE])
            self.slow = Held(slow, expected)
            if self.args.api:
                import api_stream
                self.slow.api = api_stream.Slow(stack, point)
            cluster.log(f'the slow reader holds {len(expected)} bytes at block {number}')

            blocks = []
            with self.session('relay') as second:
                acquire(second, [8])
                for tx in txs:
                    self.cli('conway', 'transaction', 'submit', '--tx-file', tx.path, '--testnet-magic',
                             self.args.magic, '--socket-path', self.socket('producer1'))

                    def committed():
                        acquire(second, [9])
                        return unspent(second, tx.id) and place(second)

                    blocks.append(self.until(f'{tx.label} in a block of Marrow', committed))
                    cluster.log(f'Marrow committed {tx.label} by block {blocks[-1][1]}')
                new, new_number = blocks[-1]
                assert [n for _, n in blocks] == sorted({n for _, n in blocks}) and blocks[0][1] > number, \
                    f'the transactions are not in further blocks of their own: {number}, {blocks}'

                with self.session('producer1', new) as stock:
                    current = governance.read_reply(stock, WHOLE)[0]
                self.slow.keep()
                took_new = governance.same_reply(second, WHOLE, current)
                self.slow.keep()
                acquire(second, [6, point])  # the old point, pinned anew below the tip
                assert place(second) == (point, number)
                took_old = governance.same_reply(second, WHOLE, expected)
                self.slow.keep()
                overlay = int(relay.sync_metrics()['snapshot_overlay_bytes'])
                self.verdicts[SECOND] = True

            self.until('the stock reader holds the new tip', lambda: self.holds('reader', new))
            with self.session('reader', new) as down:
                assert unspent(down, txs[-1].id), 'the reader has no output of the last transaction'
            self.verdicts[DOWN] = True

            queued = self.slow.unread()
            produced = self.slow.at + queued + BUFFERS  # no more than this existed when they committed
            self.evidence['held'] = {
                'point': [point[0], point[1].hex()], 'block': number,
                'bytes': len(expected) - 2, 'sha256': hashlib.sha256(memoryview(expected)[2:]).hexdigest(),
                'bytes_taken': self.slow.at, 'bytes_in_socket': queued,
                'snapshots': int(relay.sync_metrics()['snapshots'])}
            assert produced < len(expected), f'{len(expected)} bytes fit in the buffers: {produced}'
            activity = relay.sync_metrics()
            if self.slow.api:
                assert activity['ogmios_readers'] == 1, 'no reader holds the slow WebSocket reply'
            else:
                assert 'api_seconds_total' not in activity, 'data APIs are disabled'
            self.verdicts[HELD] = True
            self.evidence['meanwhile'] = {
                'transactions': [{'id': tx.id, 'bytes': len(tx.cbor), 'block': n}
                                 for tx, (_, n) in zip(txs, blocks)],
                'tip': [new[0], new[1].hex()], 'block': new_number,
                'second_client_new_tip_s': took_new, 'second_client_old_point_s': took_old,
                'snapshot_overlay_bytes_at_old_point': overlay}

            started = time.monotonic()
            governance.compare(slow, expected, self.slow.at)
            self.evidence['held']['rest_s'] = round(time.monotonic() - started, 3)
            if self.slow.api:
                self.evidence['ogmios'] = self.slow.api.verify(expected, current, txs[-1].id)
                assert relay.sync_metrics()['ogmios_readers'] == 0, 'a completed stream retained its reader'
            self.slow = None
            assert place(slow) == (point, number), 'the old point after the reply'

            before, after = outputs(expected), outputs(current)
            assert before.keys() - after.keys() == spent and after.keys() - before.keys() == made, (
                f'spent {len(before.keys() - after.keys())} and made {len(after.keys() - before.keys())} '
                f'outputs, not {len(spent)} and {len(made)}')
            late = sum(expected.find(tx_id) >= produced for tx_id, _ in spent)
            assert late, 'no spent output lay past what Marrow had produced'
            self.evidence['held']['spent_outputs_past_the_buffers'] = late
            self.verdicts[EXACT] = True

            assert relay.sync_metrics()['snapshots'] >= 1, 'the acquired point holds no snapshot'
            slow.send(n2c.STATE_QUERY, [5])  # MsgRelease
            self.until('the store frees its snapshots', lambda: relay.sync_metrics()['snapshots'] == 0, 30)
            acquire(slow, [8])
            latest, latest_number = place(slow)
            assert latest_number >= new_number, f'the tip went back to block {latest_number}'
            with self.session('producer1', latest) as stock:
                newest = governance.read_reply(stock, WHOLE)[0]
            assert newest != expected, 'the new acquisition answers as the old one'
            governance.same_reply(slow, WHOLE, newest)
            self.evidence['released'] = {'tip': [latest[0], latest[1].hex()], 'block': latest_number,
                                         'bytes': len(newest) - 2}
            self.verdicts[RELEASED] = True
        if self.args.saturate:
            self.saturate()

    def saturate(self):
        """Hold every scan reader of the built-in Ogmios at one point, queue a fifth scan, drop one
        of the four, then drain or close the rest."""
        import api_stream
        import builtin_api as api
        # Each session of the checks above is closed: no reader or snapshot of theirs remains.
        self.until('the store frees every snapshot', lambda: relay.sync_metrics()['snapshots'] == 0, 30)
        # The payer has more than one page. The change address has just one output.
        change = self.payer.address_of(self.payer.other)
        tx, _ = self.spend('saturate', TXS, change)
        refs = [{'transaction': {'id': tx.id}, 'index': 0}]
        with self.session('relay') as node:
            acquire(node, [8])
            point, number = place(node)
        with self.session('producer1', point) as stock:
            expected = governance.read_reply(stock, WHOLE)[0]
        evidence = self.evidence['saturation'] = {'point': [point[0], point[1].hex()], 'block': number}

        def gauges(readers, waiting):
            """The GAUGES once Marrow holds `readers` scans, with requests that wait or without."""
            found = relay.sync_metrics()
            if found['ogmios_readers'] == readers and (found['api_queued_bytes'] > 0) == waiting:
                return {name: int(found[name]) for name in GAUGES}

        def small(label, ask):
            """The answer of an unrelated client, which must not wait for the scans."""
            started = time.monotonic()
            answer = ask()
            evidence[label] = round(time.monotonic() - started, 3)
            assert evidence[label] < governance.FAST_S, f'{label}: {evidence[label]} s'
            return answer

        def websocket():
            with api.Session() as other:
                return other.result(api_stream.METHOD, {'outputReferences': refs})

        def http():
            return api.http_result(api_stream.METHOD, {'outputReferences': refs})

        with contextlib.ExitStack() as stack:
            self.slow = held = api_stream.Group()  # each wait keeps them open
            for i in range(api_stream.READERS):
                held.append(api_stream.Slow(stack, point, f'held{i}'))
            dropped, drained, closed, aborted = held
            fifth = api_stream.Slow(stack, point, 'fifth', start=False)
            evidence['saturated'] = self.until('four scans hold every reader and a fifth waits',
                                               lambda: gauges(api_stream.READERS, True), 10)
            self.verdicts[SATURATED] = True

            self.cli('conway', 'transaction', 'submit', '--tx-file', tx.path, '--testnet-magic',
                     self.args.magic, '--socket-path', self.socket('producer1'))
            self.until('an unrelated client reads an output of a new block', http, 60)
            rows = small('unrelated_http_s', http)
            assert small('unrelated_websocket_s', websocket) == rows, 'the clients read different outputs'
            with self.session('relay') as node:
                acquire(node, [8])
                new, new_number = place(node)
            assert new_number > number, f'the tip is still block {new_number}'
            with self.session('producer1', new) as stock:
                found = stock.result(governance.CONWAY, [15, frozenset([(bytes.fromhex(tx.id), 0)])])
                outputs = api.decode_utxo(found)
                address = outputs[tx.id, 0].address
                by_address = stock.result(governance.CONWAY, [6, frozenset([address])])
                returned = stock.result(governance.CONWAY, [15, frozenset([(bytes.fromhex(tx.id), MADE)])])
            assert rows == api.ogmios_utxo(outputs), rows
            change_rows = small('change_http_s', lambda: api.http_result(api_stream.METHOD, {'addresses': [change]}))
            assert change_rows == api.ogmios_utxo(api.decode_utxo(returned)) and len(change_rows) == 1, change_rows
            params = {'addresses': [api.address_text(address)]}
            actual = small('address_http_s', lambda: api.http_result(api_stream.METHOD, params))
            assert actual == api.ogmios_utxo(api.decode_utxo(by_address)) and len(actual) > 128, actual
            self.until('the stock reader holds the new tip', lambda: self.holds('reader', new), 60)
            still = gauges(api_stream.READERS, True)
            assert still, f'the scans no longer hold every reader: {relay.sync_metrics()}'
            evidence['progress'] = {'tip': [new[0], new[1].hex()], 'block': new_number, **still}
            self.verdicts[UNRELATED] = True

            held.remove(dropped)
            started = time.monotonic()
            dropped.session.drop()
            self.until('the fifth scan takes the reader of the dropped one',
                       lambda: gauges(api_stream.READERS, False), 10)
            evidence['drop_to_fifth_s'] = round(time.monotonic() - started, 3)
            fifth.drain(held)
            evidence['drop_to_fifth_complete_s'] = round(time.monotonic() - started, 3)
            beside = self.until('the fifth scan frees its reader',
                                lambda: gauges(api_stream.READERS - 1, False), 10)
            open_now = [reader.produced() for reader in held]
            assert all(not reader.complete and at['produced_at_most'] < len(fifth.data)
                       for reader, at in zip(held, open_now)), open_now
            evidence['beside_fifth'] = {**beside, 'fifth_bytes': len(fifth.data), 'open': open_now}
            fifth_rows = fifth.rest()

            held.remove(drained)
            drained.drain(held)
            drained_rows = drained.rest()
            for reader in (fifth, drained):
                assert reader.session.result('releaseLedgerState') == {'released': 'ledgerState'}
            held.remove(closed)
            held_bytes = closed.produced()['bytes_undelivered']
            assert held_bytes > 0, 'the closing client has no pending output'
            started = time.monotonic()
            closed.begin_close()
            evidence['close_pending'] = self.until(
                'a close releases the reader and pin without waiting for a drain',
                lambda: (found := gauges(1, False)) and found['snapshots'] == 1 and found, 5)
            evidence['close_release_s'] = round(time.monotonic() - started, 3)
            evidence['close_undelivered'] = held_bytes
            closed.finish_close()
            self.verdicts[DETACHED] = True
            aborted.session.drop()
            held.clear()
            evidence['recovered'] = self.until(
                'every scan reader and snapshot is free',
                lambda: (found := gauges(0, False)) and found['snapshots'] == 0 and found, 10)
            self.verdicts[RECOVERED] = True
        self.slow = None
        evidence['outputs'] = api_stream.check_rows('the fifth scan', fifth_rows, expected)
        api_stream.check_rows('the drained scan', drained_rows, expected)
        self.verdicts[CANCELLED] = True


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('marrow', type=Path, help='marrow binary or release prefix')
    parser.add_argument('--mode', choices=('run', 'serve'), default='run')
    parser.add_argument('--funds', type=int, default=30_000, help='genesis outputs (30000)')
    parser.add_argument('--api', action='store_true', help='hold the same state on the built-in Ogmios')
    parser.add_argument('--saturate', action='store_true', help='then fill every Ogmios scan reader, '
                        'queue a fifth scan and drop one of the four (implies --api)')
    parser.add_argument('--keep', type=Path, help='copy configurations, logs and the report to DIR '
                        '(never keys or transaction files)')
    args = parser.parse_args(argv)
    if args.funds < 20_000:
        parser.error('--funds below 20000 gives an answer that can fit in the buffers')
    # A security parameter that keeps P within reach of both nodes while blocks go on.
    options = ['--relay', 'marrow', '--marrow', str(args.marrow), '--producers', '1', '--no-tx',
               '--conway-epoch', '0', '--k', '200']
    if args.keep:
        options += ['--keep', str(args.keep)]
    settings = cluster.parse_args(options)
    settings.mode, settings.funds, settings.saturate = args.mode, args.funds, args.saturate
    settings.api = args.api or args.saturate
    cluster.Cluster = HeldReply  # inside() keeps the namespaces, the tmpfs and the cleanup
    if cluster.MOUNT_MARK in os.environ:
        return cluster.inside(settings, Path(os.environ.pop(cluster.MOUNT_MARK)))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix='marrow-stream.')
    try:
        if subprocess.run([*cluster.UNSHARE, 'true']).returncode:
            cluster.log('cannot make private user, network, mount and pid namespaces')
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, cluster.MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == '__main__':
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
