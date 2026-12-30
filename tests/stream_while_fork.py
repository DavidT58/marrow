#!/usr/bin/env python3
"""A large point-bound UTxO answer, partly sent to a slow reader, while its branch loses.

    python3 tests/stream_while_fork.py MARROW [--mode run|serve] [--funds N] [--depth D]
                                       [--api] [--keep DIR]

MARROW is a binary or a release prefix with bin/marrow. The network is that of
tools/forkproof in its namespaces and tmpfs: three stock producers, Marrow and a stock control
behind their own partition links, a stock reader behind Marrow. The genesis has the N outputs
of tests/stream_while_sync.py (30,000: a whole-UTxO answer of about 3 MB).

The proxies cut producers 2 and 3 off Marrow and the control. Two transactions spend 100
genesis outputs each, all over the set, one of them in common: one goes to producer 1, the
other to producers 2 and 3. When the transaction of producer 1 is in a block and D (2) or more
blocks follow the fork, producer 1 stops forging. A client of Marrow acquires that tip L, asks
for the whole UTxO set, takes the first content and then 64 KiB every 8 s. When producers 2 and
3 have a longer chain with their transaction, they stop forging and the cut heals: Marrow and
the control switch to their tip W while the reply is open.

Against the stock nodes, byte for byte: a new acquisition reads the control's answer at W; L
is refused as by the control, although the open reply pins it; the reader behind Marrow rolls
back the same blocks and reads the same answer at W; the slow reader gets the control's answer
at L; after it, that session cannot re-acquire L and reads W. The two answers differ by exactly
the two transactions, also in outputs past what Marrow had produced when it switched, so a
reply with bytes of the winner would differ.

With --api, Marrow also serves Ogmios, and a WebSocket client of it holds L as well. It takes
the first fragment of the same set before the competing branch grows, then one fragment every
8 s. At the switch, what this client has, what Marrow's socket still has to deliver and what
Marrow can hold before its socket bound how much of that answer Marrow had made. While both
answers are open, a new Ogmios session cannot acquire L and reads outputs of the two
transactions at W. The slow client then gets the control's set at L, cannot acquire L again,
and reads the control's set at W. The two JSON sets differ by the two transactions also past
what Marrow had made.

stdout: forkproof's JSON report. --keep gets it with configurations and logs, never keys, in
DIR/D-minority-boundary. Exit status: 0 all checks pass, 1 a check fails, 2 inconclusive (the
stock chain did not take the shape that the scenario needs), 125 the harness fails.
"""
import argparse
import bisect
import contextlib
import functools
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

import stream_while_sync as stream  # the funded genesis, the slow reader and stock replies

sys.path.append(str(stream.relay.ROOT / 'tools/forkproof'))
import forkproof  # noqa: E402  the partitioned stock network
import ogmios  # noqa: E402  the built-in Ogmios sessions raise its ClientError

cluster, governance, n2c, probes = stream.cluster, stream.governance, stream.n2c, forkproof.probes

# The fork and the switch stay well within the forecast range of 3k/f = 180 slots, and no
# epoch ends during the run.
K, EPOCH = 30, 600
NOT_ON_CHAIN = '820201'  # MsgFailure AcquireFailurePointNotOnChain

LOSING = 'Marrow held the losing branch when the slow reply started'
SWITCHED = 'Marrow replaced the losing blocks while the slow reply was partly sent'
NEW = 'a new acquisition read the stock bytes of the winning state'
REFUSED = 'Marrow refused the abandoned point as the stock node while the open reply pinned it'
DOWN = 'the stock reader behind Marrow switched and read the stock bytes of the winning state'
EXACT = 'the slow reader got exactly the stock bytes of the losing state'
AFTER = 'the slow session could not re-acquire the abandoned point and then read the winner'
DIFFER = 'the winning state differs past what Marrow had produced when it switched'
API_OPEN = 'Ogmios sent the first fragment of the losing set to a slow client'
API_NEW = 'a new Ogmios session was refused the abandoned point and read the winner meanwhile'
API_SWITCHED = 'Marrow replaced the losing blocks while the Ogmios answer was partly made'
API_EXACT = 'the slow Ogmios client got the stock losing set and still held its point'
API_AFTER = 'the slow Ogmios client could not acquire the abandoned point again and read the winner'
API_DIFFER = 'the Ogmios sets differ past what Marrow had made when it switched'


def facts(point, number, reply):
    return {'point': [point[0], point[1].hex()], 'block': number, 'bytes': len(reply) - 2,
            'sha256': hashlib.sha256(memoryview(reply)[2:]).hexdigest()}


def includes(chain, tx):
    """Whether a block of `chain` holds the transaction `tx`."""
    return any(tx.id in block['txs'] for block in chain)


class StreamFork(forkproof.Fork, stream.HeldReply):
    """The fork network of forkproof with the funded genesis and sessions of HeldReply."""

    def __init__(self, args, run, stock, release, apex, *, mode, funds, api):
        args.mode, args.funds, args.api = mode, funds, api  # HeldReply reads them
        super().__init__(args, run, stock, release, apex)
        self.ogmios = None  # the slow Ogmios reply of --api

    def prepare_marrow(self):
        super().prepare_marrow()
        if threads := os.environ.get('BLOOD_THREADS'):
            self.marrow_env['BLOOD_THREADS'] = threads

    def run_argv(self, binary, name, port, config, topology):
        if name != 'relay':
            return super().run_argv(binary, name, port, config, topology)
        if self.args.mode == 'run':
            argv = super().run_argv(binary, name, port, config, topology)
        else:
            argv = [binary, 'serve', '--cardano-config', config, '--bind-addr', '127.0.0.1',
                    '--data-dir', self.run / name / 'db', '--peer-sharing=false',
                    '--storage-mode', 'core', '--topology', topology,
                    '--socket-path', self.socket(name), '--port', str(port)]
        if self.args.api:
            import builtin_api
            argv += ['--ogmios-port', str(builtin_api.OGMIOS_PORT)]
        return argv

    def wait(self, ready, limit):
        """As Cluster.wait; an open slow reply takes its next bite meanwhile."""
        def alive():
            self.feed()
            return ready()
        return super().wait(alive, limit)

    def feed(self):
        if self.slow:
            with self.decides(EXACT):
                self.slow.keep()
        if self.ogmios:
            with self.decides(API_EXACT):
                self.ogmios.keep()

    @contextlib.contextmanager
    def decides(self, check):
        """What Marrow sends here decides `check`: wrong bytes or a lost session fail it."""
        try:
            yield
        except (AssertionError, OSError, ValueError, n2c.Bad, ogmios.ClientError) as error:
            self.results['failure'] = f'{type(error).__name__}: {error}'
            self.check(check, False, self.results['failure'])
            raise forkproof.Stopped(check) from error

    def transactions(self):
        """(transaction, spent outputs, made outputs) for the 'lost' and the 'won' branch. Each
        spends genesis outputs all over the UTxO set, one of them the same, so that no chain
        holds both."""
        payer = stream.wallet.Wallet(self.cli, self.run / 'payer', self.args.magic, stream.FEE,
                                     'conway')
        key = self.run / 'testnet/utxo-keys/utxo1/utxo.skey'
        refs = sorted(self.funds)  # the order of the ledger's UTxO set
        step = len(refs) // stream.SPENT
        lost = refs[::step][:stream.SPENT]
        won = [lost[0], *refs[step // 2::step][:stream.SPENT - 1]]
        txs, spent, made = {}, {}, {}
        for side, chosen in (('lost', lost), ('won', won)):
            tx = payer.build(side, [stream.wallet.Output(f'{ref.hex()}#0', stream.FUND, key)
                                    for ref in chosen], [stream.FUND] * stream.MADE)
            txs[side], spent[side] = tx, {(ref, 0) for ref in chosen}
            made[side] = {(bytes.fromhex(tx.id), i) for i in range(len(tx.outputs))}
        return txs, spent, made

    def refusal(self, name, point):
        """The reply of node `name` to a new session's MsgAcquire of `point`."""
        with self.session(name) as client:
            client.send(n2c.STATE_QUERY, [0, point])
            return client.receive(n2c.STATE_QUERY).hex()

    def drive(self):
        txs, spent, made = self.transactions()
        removed, added = spent['won'] - spent['lost'], spent['lost'] - spent['won']  # at W
        evidence = self.results['stream'] = self.evidence
        evidence['transactions'] = {side: tx.id for side, tx in txs.items()}
        followers = ('control', 'relay', 'reader')
        nodes = (*self.producers, *followers)

        def tips(names):
            return {name: self.tip(name) for name in names}

        self.shape('every node holds the first blocks', self.wait(
            lambda: len(self.chain('control')) >= 2 and len(set(tips(nodes).values())) == 1, 90),
            tips(nodes))
        for name in self.far:  # the cut
            for link in self.links[name]:
                link.rule = forkproof.partitioned
        self.submit(txs['lost'].path, self.near)
        self.submit(txs['won'].path, self.far)

        def lost_branch():
            chain = self.chain('control')
            common = cluster.common_prefix(chain, self.chain(self.far[0]))
            return len(chain) >= common + self.depth and includes(chain[common:], txs['lost'])

        self.shape('the losing branch reaches the depth with its transaction',
                   self.wait(lost_branch, 120), tips(nodes))
        self.forging(self.near, False)
        self.require(LOSING, self.settle(followers) and self.agreed(followers, limit=30),
                     tips(followers))

        with self.session('relay') as slow, contextlib.ExitStack() as stack:
            slow.socket.settimeout(60)  # a stall of Marrow ends the run well within its limit
            with self.decides(LOSING):
                stream.acquire(slow, [8])
                lost, number = stream.place(slow)
                assert lost == probes.point_of(self.chain('control')[-1]), f'acquired {lost}'
            with self.session('control', lost) as stock:
                old = governance.read_reply(stock, stream.WHOLE)[0]
            evidence['lost'] = facts(lost, number, old)
            with self.decides(EXACT):
                slow.send(n2c.STATE_QUERY, [3, stream.WHOLE])
                self.slow = stream.Held(slow, old)
            if self.args.api:
                import api_stream
                with self.decides(API_OPEN):
                    self.ogmios = api_stream.Slow(stack, lost)
                evidence['ogmios'] = {'bytes_taken_first': len(self.ogmios.data)}
                self.check(API_OPEN, True)

            def won_branch():
                chain, losing = self.chain(self.far[0]), self.chain('control')
                common = cluster.common_prefix(chain, losing)
                return len(chain) > len(losing) and includes(chain[common:], txs['won'])

            self.shape('the competing branch grows longer with its transaction',
                       self.wait(won_branch, 120), tips(nodes))
            self.forging(self.far, False)
            self.shape('the competing producers stop at one tip',
                       self.settle(self.far) and self.agreed(self.far, limit=30), tips(self.far))
            near, far = self.chain('control'), self.chain(self.far[0])
            common = cluster.common_prefix(near, far)
            depth = len(near) - common
            evidence.update(fork_point=[near[common - 1]['slot'], near[common - 1]['hash']],
                            losing_blocks=depth, winning_blocks=len(far) - common)

            def sides(chain):
                return {side for side, tx in txs.items() if includes(chain, tx)}

            self.shape('each branch holds its own transaction only and a switch is allowed',
                       0 < depth <= self.args.k and len(far) > len(near)
                       and far[len(near)]['slot']
                       < near[common - 1]['slot'] + round(3 * self.args.k / self.args.f)
                       and sides(near) == {'lost'} and sides(far) == {'won'}, evidence)
            winner = probes.point_of(far[-1])

            marks = {name: len(self.observers[name].rollbacks) for name in followers}
            healed = time.monotonic()
            self.heal()
            self.shape('the control switches to the competing branch',
                       self.agreed(['control'], far[-1]['hash'], limit=60), tips(followers))
            switched = self.agreed(['relay'], far[-1]['hash'], limit=60)
            evidence['switch_s'] = round(time.monotonic() - healed, 3)
            queued = self.slow.unread()
            produced = self.slow.at + queued + stream.BUFFERS  # no more existed at the switch
            held = evidence['held'] = {'bytes_taken': self.slow.at, 'bytes_in_socket': queued,
                                       'produced_at_most': produced}
            if self.ogmios:
                with self.decides(API_SWITCHED):
                    at_switch = evidence['ogmios']['at_switch'] = self.ogmios.produced()
            self.agreed(['reader'], far[-1]['hash'], limit=30)  # DOWN decides
            rolled = held['rollbacks'] = {name: self.observers[name].rollbacks[marks[name]:]
                                          for name in followers}
            # The first rollback of a switch removes the losing blocks, and no others.
            self.shape('the control rolls back the losing blocks',
                       rolled['control'][:1] == [depth], rolled)
            self.require(SWITCHED,
                         switched and rolled['relay'][:1] == [depth] and produced < len(old),
                         {**held, 'bytes': len(old), 'tips': tips(followers)})

            with self.session('control', winner) as stock:
                head = stream.place(stock)
                new = governance.read_reply(stock, stream.WHOLE)[0]
            evidence['won'] = facts(*head, new)
            self.feed()
            with self.decides(NEW), self.session('relay') as second:
                stream.acquire(second, [8])
                assert stream.place(second) == head, 'not the winning tip'
                governance.same_reply(second, stream.WHOLE, new)
            self.check(NEW, True)

            self.feed()
            refusal = self.refusal('control', lost)
            self.shape('the control refuses the abandoned point as not on its chain',
                       refusal == NOT_ON_CHAIN, refusal)
            with self.decides(REFUSED):
                refused = self.refusal('relay', lost)
            self.require(REFUSED, refused == refusal, refused)

            self.feed()
            with self.decides(DOWN):
                with self.session('reader', winner) as down:
                    governance.same_reply(down, stream.WHOLE, new)
                gone = self.refusal('reader', lost)
            self.require(DOWN, rolled['reader'][:1] == [depth] and gone == refusal,
                         {'rollbacks': rolled['reader'], 'abandoned': gone})
            if self.ogmios:
                self.feed()
                # An output that each transaction made and one that only the other spent.
                refs = [min(made['won']), min(added), min(made['lost']), min(removed)]
                with self.session('control', winner) as stock:
                    found = stock.result(governance.CONWAY, [15, frozenset(refs)])  # GetUTxOByTxIn
                with self.decides(API_NEW):
                    self.ogmios.beside(api_stream.point_json(head[0]), refs, found)
                self.check(API_NEW, True)

            with self.decides(EXACT):
                governance.compare(slow, old, self.slow.at)
                assert stream.place(slow) == (lost, number), 'the open acquisition moved'
            self.slow = None
            self.check(EXACT, True)
            with self.decides(AFTER):
                slow.send(n2c.STATE_QUERY, [6, lost])  # MsgReAcquire of the abandoned point
                reply = slow.receive(n2c.STATE_QUERY)
                assert reply.hex() == NOT_ON_CHAIN, f'MsgReAcquire: {reply.hex()}'
                stream.acquire(slow, [8])
                assert stream.place(slow) == head, 'not the winning tip'
                governance.same_reply(slow, stream.WHOLE, new)
            self.check(AFTER, True)
            if self.ogmios:
                # Read all first: to compare the sets takes long, and a held state lapses unused.
                with self.decides(API_EXACT):
                    held_rows = self.ogmios.rest()
                with self.decides(API_AFTER):
                    rows = self.ogmios.abandoned(api_stream.point_json(head[0]))
                with self.decides(API_EXACT):
                    api_stream.check_rows('slow WebSocket', held_rows, old)
                self.check(API_EXACT, True)
                with self.decides(API_AFTER):
                    evidence['ogmios']['outputs_at_winner'] = api_stream.check_rows('after the switch', rows, new)
                self.check(API_AFTER, True)
                size = evidence['ogmios']['bytes'] = len(self.ogmios.data)
                evidence['ogmios']['fragments'] = self.ogmios.fragments
                self.check(API_SWITCHED, switched and rolled['relay'][:1] == [depth]
                           and at_switch['produced_at_most'] < size, evidence['ogmios'])

        before, after = stream.outputs(old), stream.outputs(new)
        self.shape('the two states differ by exactly the two transactions',
                   before.keys() - after.keys() == made['lost'] | removed
                   and after.keys() - before.keys() == made['won'] | added)
        ordered = list(before)
        assert ordered == sorted(ordered), 'the stock answer is not in ledger order'

        def past(answer, produced, marker):
            """The changes past the first `produced` bytes of `answer`, the old set: an output
            is where `marker` finds it, or the entry that would follow it."""
            def offset(ref):
                at = bisect.bisect_left(ordered, ref)
                return answer.find(marker(ordered[at])) if at < len(ordered) else len(answer)
            return {'removed by the winner': sum(offset(ref) >= produced for ref in removed),
                    'only in the winner': sum(offset(ref) >= produced for ref in added)}

        late = evidence['differences_past_produced'] = past(old, produced, lambda ref: ref[0])
        self.require(DIFFER, all(late.values()), late)
        if self.ogmios:
            late = evidence['ogmios']['differences_past_produced'] = past(
                self.ogmios.data, at_switch['produced_at_most'], lambda ref: ref[0].hex().encode())
            self.require(API_DIFFER, all(late.values()), late)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('marrow', type=Path, help='marrow binary or release prefix')
    parser.add_argument('--mode', choices=('run', 'serve'), default='run')
    parser.add_argument('--funds', type=int, default=30_000, help='genesis outputs (30000)')
    parser.add_argument('--depth', type=int, default=2, help='losing blocks, at least (2)')
    parser.add_argument('--api', action='store_true', help='hold the same state on the built-in Ogmios too')
    parser.add_argument('--keep', type=Path, help='keep the report, configurations and logs in '
                        'DIR (never keys)')
    args = parser.parse_args(argv)
    if args.funds < 20_000:
        parser.error('--funds below 20000 gives an answer that can fit in the buffers')
    if not 1 <= args.depth <= 10:
        parser.error('--depth must be 1 to 10')
    scenario = forkproof.parse_args(['--marrow', str(args.marrow), '--k', str(K), '--epoch',
                                     str(EPOCH), '--depth', str(args.depth),
                                     *(['--keep', str(args.keep)] if args.keep else [])])
    if cluster.MOUNT_MARK in os.environ:
        kind = functools.partial(StreamFork, mode=args.mode, funds=args.funds, api=args.api)
        return forkproof.inside(scenario, Path(os.environ.pop(cluster.MOUNT_MARK)), kind)
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    if subprocess.run([*cluster.UNSHARE, 'true']).returncode:
        cluster.log('cannot make private user, network, mount and pid namespaces')
        return 125
    mount = tempfile.mkdtemp(prefix='marrow-stream-fork.')
    try:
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
