#!/usr/bin/env python3
"""Learn a live upstream only by PeerSharing, then lose the original root.

    python3 tools/cluster/share_follow.py --marrow PATH [--mode run|serve] [--role learner|seed]
    python3 tools/cluster/share_follow.py --stock

One relay is Marrow; the other is cardano-node 11.2.4. With --stock, both relays are
cardano-node. The seed has two local roots to the producer. Only one has advertise=true.
The learner starts with just the seed. Observe the actual protocol in both directions,
without changing messages or the five-minute activation delay. After the learner
connects to the advertised address, cut the link to the seed. The
learner must still get the next blocks byte for byte. No transactions, public peers or saved
keys. The two root addresses share one producer: this does not test producer independence.

Use --node 10.5.3 for the old control. Its peer governor passes the random salt as
the count of addresses to keep. It can discard the only fresh address. Record this
as a failed connection check even if the reply arrived and decoded correctly.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

import cluster
import clients_flow
import genesis11
import peers

PRODUCER, SEED, LEARNER = 3001, 3002, 3003
ADVERTISED, PRIVATE, ROOT = 4001, 4002, 4003
SHARING = 10


class SharingLink(peers.Link):
    """Observe only requests by the learner and answers by the seed."""

    def __init__(self):
        self.requests, self.answers = [], []
        super().__init__(ROOT, SEED, 0)

    def units(self, header, body, from_target, partial):
        channel = int.from_bytes(header[4:6])
        if channel == (SHARING | 0x8000 if from_target else SHARING):
            pending = partial.setdefault(channel, bytearray())
            pending.extend(body)
            while pending:
                try:
                    message, end = peers.decode(pending)
                except peers.Truncated:
                    break
                if message[0] == (1 if from_target else 0):
                    (self.answers if from_target else self.requests).append((time.monotonic(), message[1]))
                del pending[:end]
        return super().units(header, body, from_target, partial)


class Sharing(cluster.Cluster):
    def plan(self):
        keys = self.run / 'testnet/pools-keys/pool1'
        self.stock_node('producer1', PRODUCER, [], [
            '--shelley-kes-key', keys / 'kes.skey', '--shelley-vrf-key', keys / 'vrf.skey',
            '--shelley-operational-certificate', keys / 'opcert.cert'])
        self.seed, self.learner = ('relay', 'stock') if self.args.role == 'seed' else ('stock', 'relay')
        for name, port in ((self.seed, SEED), (self.learner, LEARNER)):
            config, topology = self.write_node(name, [ROOT])
            settings = json.loads(config.read_bytes())
            settings.update(PeerSharing=True, DiffusionMode='InitiatorAndResponder')
            config.write_text(json.dumps(settings))
            if name == self.seed:
                roots = json.loads(topology.read_bytes())
                group, = roots['localRoots']
                roots['localRoots'] = [dict(group, advertise=target == ADVERTISED,
                                            accessPoints=[{'address': '127.0.0.1', 'port': target}])
                                       for target in (ADVERTISED, PRIVATE)]
                topology.write_text(json.dumps(roots))
            if name == 'stock' or self.args.relay == 'stock':
                argv = self.run_argv(self.node_bin, name, port, config, topology)
                env = {'PATH': os.defpath, 'HOME': str(self.run / name)}
            else:
                env = self.marrow_env
                if self.args.mode == 'run':
                    argv = self.run_argv(self.marrow_bin, name, port, config, topology)
                else:
                    argv = [self.marrow_bin, 'serve', '--cardano-config', config, '--topology', topology,
                            '--data-dir', self.run / name / 'db', '--socket-path', self.socket(name),
                            '--bind-addr', '127.0.0.1', '--port', str(port), '--storage-mode', 'core',
                            '--peer-sharing=true']
            self.nodes[name] = cluster.Node(name, self.run / name, argv, env)

    def execute(self):
        observer = peers.Observer
        if cluster.NODE_RELEASE == genesis11.NODE_RELEASE:
            observer = clients_flow.Observer23
            # Use the files that create-testnet-data writes, as in clients_flow.Flow11.
            for era in ('alonzo', 'conway'):
                self.apex[era] = self.run / f'testnet/{era}-genesis.json'
        self.make_genesis()
        if self.args.marrow:
            self.prepare_marrow()
        self.plan()
        if self.args.marrow:
            self.write_manifest()
        advertised = peers.Link(ADVERTISED, PRODUCER, 0)
        private = peers.Link(PRIVATE, PRODUCER, 0)
        root = SharingLink()
        report = {'mode': self.args.mode, 'role': self.args.role}
        for name, port in (('producer1', PRODUCER), (self.seed, SEED), (self.learner, LEARNER)):
            self.nodes[name].start()
            self.listening(name, port)
            # An observer on the local socket cannot supply the node with blocks.
            self.observers[name] = observer(name, str(self.socket(name)), self.args.magic)
            self.observers[name].start()

        def require(label, condition):
            self.verdicts[label] = bool(condition)
            cluster.log(f'{label}: {bool(condition)}')
            if not condition:
                raise AssertionError(label)

        def receiving():
            source = self.hashes('producer1')
            return len(source) >= 5 and source[-3] in self.hashes(self.learner)

        try:
            require('the learner follows through its only root', self.wait(receiving, 90))
            require('the seed has both connections before sharing',
                    len(advertised.live) == len(private.live) == 1 and not root.requests)
            answered = self.wait(lambda: root.answers, 370)
            report['requests'] = [amount for _, amount in root.requests]
            report['answers'] = [entries for _, entries in root.answers]
            require('a negotiated sharing request has a reply', root.requests and answered)
            delay = root.requests[0][0] - root.opened[0]
            report['activation_s'] = round(delay, 2)
            require('the learner waits for activation', delay >= 299)
            entries = root.answers[0][1]
            # The IPv4 word of 127.0.0.1 is little-endian in PeerSharing.
            require('only the advertised root is in the answer', entries == [[0, 0x0100007f, ADVERTISED]])
            connected = self.wait(lambda: len(advertised.live) == 2, 60)
            report['dials_after_reply_s'] = {
                port: [round(t - root.answers[0][0], 3) for t in link.opened]
                for port, link in ((ADVERTISED, advertised), (PRIVATE, private), (ROOT, root))}
            require('the advertised address gains a connection after the reply',
                    connected and advertised.opened[1] >= root.answers[0][0] and len(private.opened) == 1)
            root.down()
            private.down()
            start = len(self.hashes('producer1'))
            require('the stock producer continues after the cut',
                    self.wait(lambda: len(self.hashes('producer1')) >= start + 5, 90))
            source, learner = self.observers['producer1'], self.observers[self.learner]
            expected = self.hashes('producer1')[:start + 5]
            require('the learner receives the same chain without the seed',
                    self.wait(lambda: self.hashes(self.learner)[:len(expected)] == expected, 90))
            require('every observed block matches the producer',
                    all(source.wire[h] == learner.wire[h] for h in expected))
            report.update(before_cut=start, after_cut=len(expected), tip=expected[-1])
        except AssertionError as error:
            report.update(failure=str(error), heights={name: len(self.hashes(name)) for name in self.nodes})
            # An ordinary block can fill the tail of the node log. Keep a
            # separate trace of the stock governor's decision after PeerSharing.
            log = self.nodes[self.learner].log
            with log.open(errors='replace') as lines:
                events = [line.strip()[:450] for line in lines if
                          any(word in line for word in ('PeerShare', 'PeerSharing', 'PromoteCold', 'PromoteWarm'))]
            report['selection'] = events[-12:]
            self.log_tails()
        return report, self.verdicts


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--marrow', type=Path)
    target.add_argument('--stock', action='store_true')
    parser.add_argument('--mode', choices=('run', 'serve'), default='run')
    parser.add_argument('--role', choices=('learner', 'seed'), default='learner')
    parser.add_argument('--node', choices=(cluster.NODE_RELEASE, genesis11.NODE_RELEASE),
                        default=genesis11.NODE_RELEASE)
    options = parser.parse_args(argv)
    if options.stock and (options.mode != 'run' or options.role != 'learner'):
        parser.error('--stock takes neither a Marrow launch mode nor a Marrow role')
    subject = ['--relay', 'stock'] if options.stock else ['--relay', 'marrow', '--marrow', str(options.marrow)]
    args = cluster.parse_args([*subject, '--producers', '1',
                               '--no-tx', '--conway-epoch', '0', '--k', '30', '--epoch', '600'])
    args.mode, args.role = (None, 'control') if options.stock else (options.mode, options.role)
    args.scenario, args.seconds = 'peer-sharing', None
    cluster.NODE_RELEASE = options.node
    cluster.Cluster = Sharing
    if cluster.MOUNT_MARK in os.environ:
        return cluster.inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    if options.node == genesis11.NODE_RELEASE:
        # Prime the complete node 11 cache, including db-analyser.
        genesis11.pinned_inputs()
    cluster.pinned_inputs()
    with tempfile.TemporaryDirectory(prefix='marrow-share.') as mount:
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, cluster.MOUNT_MARK: mount}).returncode


if __name__ == '__main__':
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stopped:
        sys.exit(128 + stopped.signum)
