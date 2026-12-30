#!/usr/bin/env python3
"""Exercise Genesis selection without a trusted local root.

    python3 tools/reference/reference.py --network cardano-preprod --chunks 12 -- \
        python3 tests/bootstrap.py BINARY

Both nodes start empty. They see the same stock history over distinct private
connections from a synthetic ledger peer snapshot. This tests the availability
threshold, not independence of the sources or real stake weights. Start with
one fewer reachable peer than required. Open the remaining links only after
the relay has reached the limit. No more blocks are produced.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import tempfile
import time

import relay
from relay import n2c, peers


class Link(peers.Link):
    """Observe accepted handshakes. ChainSync can delegate work to one peer."""

    def __init__(self, source):
        self.accepted = False
        self.answers = 0
        self.jumps = 0
        super().__init__(0, source, 0)
        self.port = self.server.getsockname()[1]

    def verdict(self, stream, unit, from_target):
        if from_target and stream == 0 and unit[8:10] == b'\x83\x01':
            self.accepted = True
        if not from_target and stream == peers.REMOTE_CHAIN_SYNC and unit[8:10] == b'\x82\x04':
            # A jump asks only for a non-origin point. A normal intersection
            # starts with origin alone or offers the whole negotiation list.
            request, end = peers.decode(unit[8:])
            if end == len(unit) - 8 and len(request[1]) == 1 and request[1][0]:
                self.jumps += 1
        if from_target and stream == peers.REMOTE_CHAIN_SYNC:
            if unit[8:10] == b'\x83\x02':
                self.answers += 1
            elif unit[8:] == b'\x81\x01':
                # The static reference node uses the real date. Hold only the
                # final historical MsgAwaitReply until it has all the bodies.
                return peers.HOLD
        return unit


def setup(info, folder, links, args):
    minimum, active = args.minimum, args.sync_active
    source = Path(os.environ['REFERENCE_CONFIG'])
    settings = json.loads(source.read_bytes())
    config = settings['Configuration']
    assert config.get('Consensus', {}).get('ConsensusMode') == 'GenesisMode', config.get('Consensus')
    if args.csj or args.jump_size:
        options = config['Consensus'].setdefault('LowLevelGenesisOptions', {})
        if args.csj:
            options['EnableCSJ'] = args.csj == 'on'
        if args.jump_size:
            options['CSJJumpSize'] = args.jump_size
    if minimum is not None or active is not None or args.csj or args.jump_size:
        network = config.setdefault('Network', {})
        if minimum is not None:
            network['MinBigLedgerPeersForTrustedState'] = minimum
        if active is not None:
            network['SyncTargetNumberOfActiveBigLedgerPeers'] = active
        copy = folder / 'config'
        shutil.copytree(source.parent, copy)
        source = copy / source.name
        source.write_text(json.dumps(settings))
    genesis = source.parent / config['Protocol']['ShelleyGenesisFile']
    k = json.loads(genesis.read_bytes())['securityParam']
    assert info['tip']['block'] > k * 2, 'give at least 12 preprod chunks'
    snapshot = folder / 'peers.json'
    # The file lists only the top 90%. Make the last pool one of the few
    # reachable peers, so rescaling this prefix to 100% cannot go unnoticed.
    share = 0.9 / len(links)
    pools = [{'accumulatedStake': (i + 1) * share, 'relativeStake': share,
              'relays': [{'address': '127.0.0.1', 'port': link.port}]}
             for i, link in enumerate(links[1:] + links[:1])]
    snapshot.write_text(json.dumps({'NodeToClientVersion': 23, 'NetworkMagic': info['magic'],
                                    'Point': {'blockPointSlot': info['tip']['slot'],
                                              'blockPointHash': info['tip']['hash']},
                                    'bigLedgerPools': pools}))
    topology = folder / 'topology.json'
    topology.write_text(json.dumps({'localRoots': [], 'publicRoots': [], 'bootstrapPeers': None,
                                    'useLedgerAfterSlot': 0, 'peerSnapshotFile': str(snapshot)}))
    return source, topology, k


def held_point(process, sock, magic, k, links, reachable, timeout):
    """A live node stays at the same point with more headers available."""
    until = time.monotonic() + timeout
    start, previous, observed = None, None, None
    with n2c.Client(sock, magic, version=23, timeout=10) as reader:
        while time.monotonic() < until:
            relay.check_running(process)
            reader.send(n2c.STATE_QUERY, [9])
            assert n2c.decode(reader.receive(n2c.STATE_QUERY)) == [1]
            point, number = relay.point(reader), n2c.decode(reader.query([2]))
            height = number[-1] if number else 0
            active = sum(link.accepted and bool(link.live) for link in links)
            observed = (height, active, [link.answers for link in links])
            assert height <= k, f'selected past k with only {reachable} peers: {observed}'
            if active == reachable and any(link.answers for link in links) and height >= k - 10:
                if point != previous:
                    previous, start = point, time.monotonic()
                elif time.monotonic() - start >= 2:
                    return point, height
            else:
                previous = None
            time.sleep(0.1)
    raise AssertionError(f'no stable limit near k={k}: last block, peers and segments {observed}')


def exercise(name, binary, info, folder, args):
    timeout = args.timeout
    required = args.minimum if args.minimum is not None else 5
    reachable = required - 1
    links = [Link(info['port']) for _ in range(10)]
    for link in links[reachable:]:
        link.down()
    source, topology, k = setup(info, folder, links, args)
    sock = folder / 's'
    command = [binary, 'run', '--config', source, '--topology', topology, '--database-path', folder / 'db',
               '--socket-path', sock, '--host-addr', '127.0.0.1', '--port', '22442']
    read, write = os.pipe()
    with os.fdopen(read, 'rb') as rx, os.fdopen(write, 'wb') as tx:
        ipc = None
        if name == 'stock':
            command += ['--shutdown-ipc', str(read)]
            ipc = rx, tx
        with relay.running(command, folder, name, ipc=ipc) as process:
            deadline = time.monotonic() + timeout
            while not sock.exists():
                relay.check_running(process)
                assert time.monotonic() < deadline, 'no client socket'
                time.sleep(0.05)
            point, number = held_point(process, sock, info['magic'], k, links, reachable, timeout)
            print(f'{name}: {reachable} peers held at slot {point[0]}, block {number}, k={k}', flush=True)
            if name == 'marrow':
                process.send_signal(signal.SIGHUP)
            started = time.monotonic()
            if args.cut_dynamo:
                sender = max(links[:reachable], key=lambda link: link.answers)
                assert sender.answers > 0
                sender.down()
                print(f'{name}: disconnected the largest header source after {sender.answers} replies', flush=True)
            for link in links[reachable:]:
                link.up()
            tip = info['tip']
            wanted = [tip['slot'], bytes.fromhex(tip['hash'])]
            relay.wait_tip(process, sock, info['magic'], 23, wanted, timeout)
            count = sum(link.accepted for link in links)
            assert count >= required, f'reached the tip over only {count} accepted sessions'
            print(f'{name}: {count} accepted sessions, reached {tip["hash"]} '
                  f'in {time.monotonic() - started:.2f} s after restoration', flush=True)
            jumps = [link.jumps for link in links]
            print(f'{name}: single-point ChainSync jumps by endpoint: {jumps}', flush=True)
            if args.csj and reachable > 1:
                assert bool(sum(jumps)) == (args.csj == 'on'), (name, args.csj, jumps)
            relay.compare_local(sock, info, 23)
            relay.check_blocks(info, 22442)
    return point


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--timeout', type=float, default=120)
    parser.add_argument('--minimum', type=int, choices=range(2, 8), help='override the Genesis trust threshold')
    parser.add_argument('--sync-active', type=int, choices=range(2, 9), help='override the Genesis active peer target')
    parser.add_argument('--csj', choices=('on', 'off'), help='set and check ChainSync jumping on the wire')
    parser.add_argument('--jump-size', type=int, help='jump interval in slots')
    parser.add_argument('--cut-dynamo', action='store_true', help='disconnect the busiest header source before catch-up')
    args = parser.parse_args()
    if args.sync_active and args.sync_active < (args.minimum or 5):
        parser.error('sync target cannot reach the selected threshold')
    if args.jump_size is not None and args.jump_size < 1:
        parser.error('the jump size must be positive')
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run through the private reference lab')
    control = Path(os.environ['REFERENCE_CLI']).with_name('cardano-node')
    points = []
    for name, binary in [('stock', control), ('marrow', args.binary)]:
        with tempfile.TemporaryDirectory(prefix='bootstrap-') as work:
            points.append(exercise(name, binary, info, Path(work), args))
    assert points[0] == points[1], f'different limits: {points}'
    print(f'Genesis: the same limit point with {(args.minimum or 5) - 1} peers and the same final ledger')


if __name__ == '__main__':
    main()
