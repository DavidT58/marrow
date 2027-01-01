#!/usr/bin/env python3
"""The immutable tip on the node socket at chosen chain lengths, against the stock node.

    tools/reference/reference.py --network NAME --profile-release [--source DIR] --chunks CHUNKS \\
        -- python3 tests/immutable_tip.py .build/bin/marrow [--mode serve]

CHUNKS must give at least 4,000 blocks: 1 for both Vector networks and Cardano mainnet, 5 for Prime
testnet, 12 for Cardano preprod, 143 for Prime mainnet. The Cardano networks need no --source.

A stock node holds the first N blocks of the reference chain and serves them. Marrow and another
stock node take them into empty databases. A rollback can take back 2,160 blocks. So the immutable
tip is the origin up to N = 2,160, and block N - 2,160 of the chain after that. A client reaches it
in three ways: from the acquired tip, after a release and by its point. Each way must give the same
bytes on both nodes. For N = 1 on Cardano mainnet, the stock node keeps the genesis boundary block
that it makes itself, and Marrow takes the block of the chain.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), *(str(ROOT / 'tools' / part) for part in ('reference', 'state'))]
import duplex
import n2c
import reference
import relay

WINDOW = 2_160  # securityParam of every profile
LENGTHS = (1, 2, 100, WINDOW - 1, WINDOW, WINDOW + 1, WINDOW + 2, WINDOW + 100, 3_000, 4_000)
RELEASE, ACQUIRE_IMMUTABLE, REACQUIRE_TIP, REACQUIRE_IMMUTABLE = [5], [10], [9], [11]


class Chain:
    """The first blocks of the reference chain, to cut after any of them."""

    def __init__(self, info, most):
        self.immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
        self.magic = info['magic']
        self.blocks = []  # of each of the first `most` blocks: its chunk, its end there and its point
        for number in range(info['chunks']):
            if len(self.blocks) == most:
                break
            entries = reference.index_entries(self.immutable, number)
            ends = [offset for offset, _, _ in entries[1:]]
            ends.append((self.immutable / f'{number:05}.chunk').stat().st_size)
            self.blocks += [(number, end, [reference.block_slot(number, index, value), digest])
                            for index, ((_, digest, value), end)
                            in enumerate(zip(entries[:most - len(self.blocks)], ends))]

    def point(self, length):
        return self.blocks[length - 1][2] if length else []

    def write(self, database, length):
        """A database of a stock node with the first `length` blocks. The node makes the indexes
        of the last chunk, which has only its blocks here."""
        number, end, _ = self.blocks[length - 1]
        reference.copy_chunks(self.immutable, database / 'immutable', number)
        (database / 'protocolMagicId').write_text(str(self.magic))
        with open(self.immutable / f'{number:05}.chunk', 'rb') as chunk:
            (database / 'immutable' / f'{number:05}.chunk').write_bytes(chunk.read(end))


def answers(path, magic, version, tip):
    """The bytes of each query at the immutable tip, for each way to it."""
    with n2c.Client(path, magic, version=version) as node:
        def switch(message):
            node.send(n2c.STATE_QUERY, message)
            reply = n2c.decode(node.receive(n2c.STATE_QUERY))
            assert reply == [1], f'{message}: {reply}'

        def read():
            era = n2c.decode(node.query([0, [2, [1]]]))
            ledger = [[0, [0, [0, 0]]]] if era == 0 else [[0, [0, [era, [1]]]], [0, [0, [era, [3]]]]]
            return {json.dumps(q): bytes(node.query(q)) for q in
                    ([1], [2], [3], [0, [2, [0]]], [0, [2, [1]]], *ledger)}

        assert relay.point(node) == tip
        switch(REACQUIRE_IMMUTABLE)
        found = {'from the tip': read()}
        anchor = relay.point(node)
        switch(REACQUIRE_TIP)
        assert relay.point(node) == tip
        node.send(n2c.STATE_QUERY, RELEASE)
        switch(ACQUIRE_IMMUTABLE)
        found['after a release'] = read()
        switch(REACQUIRE_TIP)
        switch([6, anchor])  # the same state by its point; the origin is a point too
        found['by its point'] = read()
        return anchor, found


@contextlib.contextmanager
def serving(folder, config, name):
    """A stock node without a peer that serves the database in `folder`."""
    topology = folder / 'topology.json'
    topology.write_text(json.dumps(relay.topology(name, None)))
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, 'rb') as read, os.fdopen(write_fd, 'wb') as write:
        command = [Path(os.environ['REFERENCE_CLI']).with_name('cardano-node'), 'run', '--config', config,
                   '--topology', topology, '--database-path', folder / 'db', '--socket-path',
                   folder / 'node.socket', '--host-addr', '127.0.0.1', '--port', str(duplex.PEER_PORT),
                   '--shutdown-ipc', str(read_fd)]
        with relay.running(command, folder, 'source', ipc=(read, write)) as process:
            yield process


def own_block(work, config, name, magic, version, timeout):
    """The tip of a stock node with an empty database: on a chain that starts in Byron, the genesis
    epoch boundary block that it makes itself, else the origin."""
    work.mkdir()

    def answer():
        try:
            with n2c.Client(work / 'node.socket', magic, version=version) as node:
                return [relay.point(node)]
        except (FileNotFoundError, ConnectionRefusedError):
            return None

    with serving(work, config, name) as process:
        return duplex.wait_for(answer, 'answer of the stock node', [process], timeout)[0]


def observe(target, work, config, topology, tip, version, magic, timeout):
    work.mkdir()
    sock = work / 'node.socket'
    with duplex.running(target, work, config, topology, sock, None) as process:
        relay.wait_tip(process, sock, magic, version, tip, timeout)
        return answers(sock, magic, version, tip)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--mode', choices=('run', 'serve'), default='run')
    parser.add_argument('--timeout', type=float, default=120)
    args = parser.parse_args()
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    name, magic = info['profile'], info['magic']
    version = 23 if name.startswith('cardano-') else 18 if name.startswith('prime-') else 20
    chain = Chain(info, max(LENGTHS))
    assert len(chain.blocks) == max(LENGTHS), f'{len(chain.blocks)} blocks: take more chunks'
    marrow = SimpleNamespace(mode=args.mode, binary=args.binary.resolve(), sharing=False, stock=False)
    stock = SimpleNamespace(mode='run', binary=None, stock=True)
    compared = 0
    with tempfile.TemporaryDirectory(prefix='marrow-immutable-tip-') as root:
        root = Path(root)
        config = duplex.peer_config(root)
        topology = root / 'upstream.json'
        topology.write_text(json.dumps(relay.topology(name, duplex.PEER_PORT)))
        genesis = own_block(root / 'empty', config, name, magic, version, args.timeout)
        shown = f'slot {genesis[0]} {genesis[1].hex()}' if genesis else 'the origin'
        print(f'{name} {args.mode}: a stock node without blocks is at {shown}', flush=True)
        for length in LENGTHS:
            work = root / str(length)
            source = work / 'source'
            chain.write(source / 'db', length)
            tip, wanted = chain.point(length), chain.point(max(0, length - WINDOW))
            # A stock node keeps its own block while the chain has no longer one to replace it. On
            # Cardano mainnet that is not the first block of the chain.
            stock_tip = genesis if length == 1 and genesis else tip
            with serving(source, config, name):
                expected = observe(stock, work / 'stock', config, topology, stock_tip, version, magic, args.timeout)
                actual = observe(marrow, work / 'marrow', config, topology, tip, version, magic, args.timeout)
            assert expected[0] == wanted, f'{length} blocks: the stock node gives {expected[0]}, not {wanted}'
            assert actual[0] == wanted, f'{length} blocks: Marrow gives {actual[0]}, not {wanted}'
            assert expected[1].keys() == actual[1].keys()
            for way, replies in expected[1].items():
                for query, reply in replies.items():
                    given = actual[1][way][query]
                    assert given == reply, (f'{length} blocks, {way}, query {query}: stock {reply[:64].hex()}, '
                                            f'Marrow {given[:64].hex()}')
                    compared += 1
            shutil.rmtree(work)
            print(f'{name} {args.mode}: {length} blocks, immutable tip '
                  f'{"origin" if not wanted else f"slot {wanted[0]}"} on both nodes', flush=True)
    print(f'{name} {args.mode}: {compared} equal replies at {len(LENGTHS)} chain lengths', flush=True)


if __name__ == '__main__':
    main()
