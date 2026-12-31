#!/usr/bin/env python3
"""Stock Dingo 0.103.3 as a downstream node of Marrow, in the private reference network.

    tools/reference/reference.py ... -- python3 tests/dingo_transit.py BINARY [--mode serve]

Marrow starts empty and gets its chain from the stock node over the network. Dingo starts
empty, has Marrow as its only peer and validates strictly (core storage, APIs off, no tip
intersection or Mithril; tools/sync/nodes.py). A link between the stock node and Marrow
passes the headers of the first half of the chain and is then cut. Marrow restarts while the
source is cut, and Dingo syncs that half from it. The link comes back, Marrow fetches the rest
and Dingo follows it. Both must end at the stock tip, serve every header and block as the
stock node has them and give the state answers of tools/sync/probe.py. Dingo 0.103.3
encodes era history, genesis config and chain dep state otherwise (also after its own
import, fixtures/dingowire), so only probe.CORE is required from it; all answers are printed.

While Marrow serves Dingo, three more peers each offer it a Byron transaction of the capture:
one in the forms of cardano-node, which both modes must take, and two with the forms of Dingo
0.103.3 (an id without its kind, a body in tag 24), which `serve` must take as Dingo does and
`run` must refuse as cardano-node does. In `serve`, Dingo is also Marrow's upstream after the
restart, and a redemption from the second half, offered while the source is cut, must reach
Dingo's mempool through Marrow. A capture without Byron transactions skips these.

No public network, keys, transactions or submissions.
"""
import argparse
import collections
import hashlib
import itertools
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'cluster', 'clients', 'sync')]
import minicbor
import n2c
import nodes
import peers
import probe
import reference
import relay

SOURCE_LINK = 24650  # Marrow's only upstream: the stock node behind a link that we can cut
# Blocks of one BlockFetch range, as Dingo's own client asks. Dingo 0.103.3 answers NoBlocks
# to a range of more than max(3 k, 5000) blocks (ouroboros/blockfetch.go).
RANGE = 500
TX_SUBMISSION, TX_MONITOR = 4, 9
# Whether the id goes without its kind, and whether the body goes in tag 24 (Dingo's forms).
BYRON_FORMS = {'cardano-node': (False, False), 'dingo': (True, True), 'dingo body': (False, True)}


def byron_txs(immutable, chunks):
    """(slot, [tx, witnesses]) of each Byron transaction of the capture, in chain order."""
    for chunk in range(chunks):
        for (slot, _), block in reference.chunk_blocks(immutable, chunk):
            (era_at, _), (body_at, _) = minicbor.items(block, 0)
            if minicbor.value(block, era_at) != 1:
                continue
            body = minicbor.items(block, body_at)[1][0]
            for start, end in minicbor.items(block, minicbor.items(block, body)[0][0]):
                yield slot, block[start:end]


def redeems(txaux):
    """Whether each witness of `txaux` is a redemption (type 2): it spends only genesis vouchers."""
    witnesses = minicbor.items(txaux, 0)[1][0]
    return all(minicbor.value(txaux, minicbor.items(txaux, at)[0][0]) == 2
               for at, _ in minicbor.items(txaux, witnesses))


def mempool_holds(path, magic, version, txaux):
    """Whether the mempool of the node at `path` holds `txaux` (LocalTxMonitor)."""
    with n2c.Client(path, magic, timeout=30, version=version) as client:
        client.received[TX_MONITOR] = bytearray()
        client.send(TX_MONITOR, [1])  # MsgAcquire
        client.receive(TX_MONITOR)
        while True:
            client.send(TX_MONITOR, [5])  # MsgNextTx
            reply = client.receive(TX_MONITOR)
            if reply == b'\x81\x06':  # no more
                return False
            if txaux in reply:
                return True


def byron_offer(port, magic, form, txaux, outcomes):
    """A peer of the node on `port` offers `txaux` in `form`. `outcomes[form]` becomes 'taken' when
    the node asks for the body by the offered id and keeps the connection, or 'closed'."""
    def head(major, n):  # the CBOR head for 24 <= n < 2^16
        return bytes((major << 5 | 24, n)) if n < 256 else bytes((major << 5 | 25,)) + n.to_bytes(2)

    bare, tagged = BYRON_FORMS[form]
    tx = minicbor.items(txaux, 0)[0]
    digest = hashlib.blake2b(txaux[tx[0]:tx[1]], digest_size=32).digest()
    txid = (b'\x82\x00' if bare else b'\x82\x00\x82\x00') + b'\x58\x20' + digest
    body = b'\x82\x00' + (b'\xd8\x18' + head(2, len(txaux)) if tagged else b'\x82\x00') + txaux
    client = reference.Client(port, magic)
    client.socket.settimeout(120)  # `run` asks for ids a minute after MsgInit
    received, offered, sent = bytearray(), False, False
    try:
        client.send(TX_SUBMISSION, b'\x81\x06')  # MsgInit
        while len(header := client.replies.read(8)) == 8:
            _, channel, size = struct.unpack('>IHH', header)
            data = client.replies.read(size)
            if channel != 0x8000 | TX_SUBMISSION:
                continue
            received += data
            while (end := minicbor.skip(received, 0)) is not None:
                message = bytes(received[:end])
                del received[:end]
                if message[1] == 0 and not offered:  # MsgRequestTxIds
                    entry = b'\x82' + txid + head(0, len(body))
                    client.send(TX_SUBMISSION, b'\x82\x01\x9f' + entry + b'\xff')
                    offered = True
                elif message[1] == 0 and message[2] == 0xf4:  # not blocking: nothing more
                    client.send(TX_SUBMISSION, b'\x82\x01\x9f\xff')
                elif message[1] == 2 and txid in message:  # MsgRequestTxs
                    client.send(TX_SUBMISSION, b'\x82\x03\x9f' + body + b'\xff')
                    sent = True
                    client.socket.settimeout(5)  # a node that refuses the body closes within this
        outcomes[form] = 'closed'
    except TimeoutError:
        if sent:
            outcomes[form] = 'taken'
    except ConnectionError:
        outcomes[form] = 'closed'
    finally:
        client.socket.close()



def wait_point(label, watcher, processes, wanted, timeout):
    """Wait until the tip of the node of `watcher` is `wanted`; its block number."""
    deadline, last = time.monotonic() + timeout, None
    while True:
        for process in processes:
            relay.check_running(process)
        last = watcher.sample() or last
        if last and last[0] == wanted:
            return last[1]
        if time.monotonic() > deadline:
            raise RuntimeError(f'{label} did not reach slot {wanted[0]}; last tip and block number {last}')
        time.sleep(0.1)


def check_served(label, port, magic, count, headers, immutable, chunks):
    """The node on `port` has the source's chain: every header over ChainSync from origin and
    every block over BlockFetch, byte for byte."""
    with probe.Downstream(port, magic) as downstream:
        assert downstream.follow(count) == headers, f'{label}: other headers'
    eras = collections.Counter()
    with reference.Client(port, magic) as peer:
        for chunk in range(chunks):
            for part in itertools.batched(reference.chunk_blocks(immutable, chunk), RANGE):
                served = peer.fetch(part[0][0], part[-1][0])
                for ((slot, _), expected), body in zip(part, served, strict=True):
                    assert body == expected, f'{label}: chunk {chunk} differs at slot {slot}'
                    eras[probe.ERAS[body[1]]] += 1
    print(f'{label}: all {count} headers and blocks are those of the source, by era {dict(eras)}',
          flush=True)


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    name, magic, tip = info['profile'], info['magic'], info['tip']
    version = probe.N2C_VERSIONS[name]
    immutable = Path(os.environ['REFERENCE_IMMUTABLE'])
    chunks = info['chunks']
    count = sum((immutable / f'{n:05}.secondary').stat().st_size // 56 for n in range(chunks))
    if count < 2:
        raise ValueError('the transit check needs at least two blocks')
    split, digest = count // 2, hashlib.sha256()
    start = sent = 0
    for chunk in range(chunks):
        for i, (_, header_hash, value) in enumerate(reference.index_entries(immutable, chunk)):
            digest.update(header_hash)
            if start == split - 1:
                half = (reference.block_slot(chunk, i, value), header_hash)
            if start == split:
                barrier = header_hash
            if start == count - 1:
                end = (reference.block_slot(chunk, i, value), header_hash)
            start += 1
    assert end == (tip['slot'], bytes.fromhex(tip['hash'])), (end, tip)
    headers = digest.hexdigest()

    def gate(protocol, message):
        """Hold the first header past halfway and all subsequent messages on its stream."""
        nonlocal sent
        if barrier is not None and protocol == peers.REMOTE_CHAIN_SYNC and message[:2] == b'\x83\x02':
            if probe.header_hash(message) == barrier:
                return peers.HOLD
        elif protocol == peers.BLOCK_FETCH and message.startswith(peers.MSG_BLOCK):
            sent += 1
        return message

    link = peers.MessageLink(SOURCE_LINK, info['port'], 0, gate, True)
    config, env = Path(os.environ['REFERENCE_CONFIG']), None
    if name.startswith('cardano-'):  # as tests/relay.py: the time of the capture, one trusted peer
        env = relay.historical_clock(info, work)
        shutil.copytree(config.parent, work / 'config')
        config = work / 'config' / config.name
        config.write_text(nodes.lone_peer(config.read_text()))
    sock, upstream, db = work / 'node.socket', work / 'topology.json', work / 'ledger'
    upstream.write_text(json.dumps(relay.topology(name, SOURCE_LINK)))
    node = [args.binary, 'run', '--config', config, '--host-addr', '127.0.0.1', '--database-path', db]
    if args.mode == 'serve':
        node = [args.binary, 'serve', '--cardano-config', config, '--bind-addr', '127.0.0.1', '--data-dir', db,
                '--peer-sharing=false', '--storage-mode', 'core']
    node += ['--topology', upstream, '--socket-path', sock, '--port', str(relay.RELAY_PORT)]

    root = Path(os.environ.get('MARROW_CACHE') or Path.home() / '.cache/marrow/m0').resolve()
    binary = reference.unpacked(root, 'dingo-0.103.3', reference.DINGO_URL, reference.DINGO_SHA256,
                                ['dingo']) / 'dingo'
    release = subprocess.run([binary, 'version'], capture_output=True, text=True, timeout=30, check=True)
    profile = next(p for p in json.loads(reference.MANIFEST.read_bytes())['profiles'] if p['name'] == name)
    folder = work / 'dingo'
    plan = {'files': reference.profile_files(root, profile), 'config': profile['config']['path'],
            'network': name, 'port': relay.DOWNSTREAM_PORT, 'tracing': 'pinned', 'genesis_mode': False,
            'nodes': {'dingo': {'binary': binary, 'env': {}}}}
    nodes.write_config(folder, plan)
    dingo, dingo_env = nodes.configure(folder, plan, 'dingo', relay.RELAY_PORT)
    dingo += ['--metrics-port', '0', '--health-port', '0']  # Marrow serve owns the default ports

    dingo_socket = folder / 'node.socket'
    relay_tip, dingo_tip = (probe.Watcher(path, magic, version) for path in (sock, dingo_socket))
    started = time.monotonic()
    with relay.running(node, work, 'marrow', signal.SIGTERM, env=env) as marrow:
        wait_point('marrow', relay_tip, [marrow], half, args.timeout)
        link.down()
    print(f'{name}: {args.mode}: empty Marrow has {split} of {count} blocks from the stock node '
          f'after {time.monotonic() - started:.1f} s; the source is cut and Marrow restarts', flush=True)
    new = None
    if args.mode == 'serve':
        new = next((txaux for slot, txaux in byron_txs(immutable, chunks) if slot > half[0] and redeems(txaux)), None)
    if new:  # a Byron capture is one of cardano-node's topology format
        topology = relay.topology(name, SOURCE_LINK)
        root = topology['localRoots'][0]
        root['accessPoints'].append({'address': '127.0.0.1', 'port': relay.DOWNSTREAM_PORT})
        root['hotValency'] = root['warmValency'] = 2
        upstream.write_text(json.dumps(topology))
    with relay.running(node, work, 'restart', signal.SIGTERM, env=env) as marrow:
        wait_point('restarted marrow', relay_tip, [marrow], half, args.timeout)
        txs = [txaux for _, txaux in itertools.islice(byron_txs(immutable, chunks), len(BYRON_FORMS))]
        outcomes = {}
        forms = list(BYRON_FORMS) if len(txs) == len(BYRON_FORMS) else []
        offers = [threading.Thread(target=byron_offer, args=(relay.RELAY_PORT, magic, form, txaux, outcomes),
                                   daemon=True) for form, txaux in zip(forms, txs)]
        for offer in offers:
            offer.start()
        started = time.monotonic()
        with relay.running(dingo, work, 'dingo', env=dingo_env) as down:
            wait_point('dingo', dingo_tip, [marrow, down], half, args.timeout)
            print(f'{name}: empty {release.stdout.strip()} has the same block from the cut-off Marrow '
                  f'after {time.monotonic() - started:.1f} s', flush=True)
            if new:
                offered = {}
                byron_offer(relay.RELAY_PORT, magic, 'dingo', new, offered)
                assert offered == {'dingo': 'taken'}, offered
                deadline = time.monotonic() + args.timeout
                while not mempool_holds(dingo_socket, magic, version, new):
                    relay.check_running(marrow)
                    relay.check_running(down)
                    assert time.monotonic() < deadline, 'Dingo did not get the new Byron transaction'
                    time.sleep(0.5)
                print(f'{name}: {args.mode}: Dingo took a new Byron transaction from Marrow', flush=True)
            barrier = None
            link.up()
            started = time.monotonic()
            for label, watcher, processes in (('marrow', relay_tip, [marrow]),
                                              ('dingo', dingo_tip, [marrow, down])):
                number = wait_point(label, watcher, processes, end, args.timeout)
                assert number == tip['block'], (label, number, tip['block'])
                print(f'{name}: {label} at block {number}, slot {end[0]}, {time.monotonic() - started:.1f} s '
                      'after the source came back', flush=True)
            assert sent >= count, f'the stock node sent Marrow only {sent} of {count} blocks'
            served = (('marrow', relay.RELAY_PORT, sock), ('dingo', relay.DOWNSTREAM_PORT, dingo_socket))
            for label, port, _ in served:
                check_served(label, port, magic, count, headers, immutable, chunks)
            requests = probe.queries(tip['era'], True)
            stock = probe.ask(info['socket'], magic, version, requests)
            for label, _, path in served:
                results = probe.compare(stock, probe.ask(path, magic, version, requests))
                print(f'{label}: state against the stock node {results}', flush=True)
                problems = probe.state_problems(results, label)
                assert not problems, (label, problems)
            relay.check_running(marrow)
            relay.check_running(down)
            for offer in offers:
                offer.join()
            wanted = {form: 'taken' if args.mode == 'serve' or form == 'cardano-node' else 'closed'
                      for form in forms}
            assert outcomes == wanted, (outcomes, wanted)
            print(f'{name}: {args.mode}: Byron offers {outcomes or "skipped: no Byron transaction"}', flush=True)
            relay_tip.close()
            dingo_tip.close()
    print(f'{name}: {args.mode}: Dingo consumed the stock chain through Marrow alone')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', type=lambda path: Path(path).resolve())
    parser.add_argument('--mode', choices=['run', 'serve'], default='run')
    parser.add_argument('--timeout', type=float, default=600, help='seconds for each wait for a tip')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='marrow-dingo-transit-') as directory:
        os.chdir(directory)  # no node writes into the checkout
        exercise(args, Path(directory))
