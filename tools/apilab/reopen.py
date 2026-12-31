#!/usr/bin/env python3
"""Check frozen replies in both Marrow modes on one copy of a closed database.

    tools/isolate/isolate.py offline -- python3 tools/apilab/reopen.py \
        --marrow BINARY --database DIR --work NEW --manifest PATH [--manifest PATH ...]

Use a ledger at the manifest point with or without a Blockfrost history. The pinned network
files must already be in the reference cache. `serve` builds any missing history. After a
clean stop, `run` reopens both stores without a peer. Both APIs must serve the specified
point before and after the reads in each mode. This is a correctness check, not a sync or
performance measurement. NEW holds the indexed copy, logs and report.json.
Add --members FILE to compare every page of active stake and live delegations against the
stock `epoch.py dump --detail` file of this network and point, in both launch modes.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import sys
import time

sys.dont_write_bytecode = True
import paired
from paired import nodes, reference, workload
sys.path.insert(0, str(paired.HERE.parents[1] / 'tests'))
import relay  # noqa: E402
import members  # noqa: E402

PORTS = paired.PORTS['marrow']


def inputs(paths):
    manifests = []
    for path in paths:
        data = path.read_bytes()
        manifest = json.loads(data)
        workload.validate(manifest, frozen=True)
        if not manifest.get('network') or 'height' not in manifest['point']:
            raise reference.Failure(f'{path}: supply the network and block height')
        identity = manifest['network'], manifest['point']
        if manifests and identity != (manifests[0][1]['network'], manifests[0][1]['point']):
            raise reference.Failure('the manifests must be for one network and one point')
        manifests.append((hashlib.sha256(data).hexdigest(), manifest))
    return manifests


def point_error(point):
    for api in paired.APIS:
        session = workload.Http(PORTS[api], '/api/v0' if api == 'blockfrost' else '', 10, True)
        if problem := workload.at_point({'api': api, 'point': point}, session):
            return f'{api}: {problem[1]}'
    return None


def wait_ready(proc, mode, point, timeout):
    tip = {'slot': point['slot'], 'hash': point['id'], 'block': point['height']}
    start = report = time.monotonic()
    below = {}
    while True:
        relay.check_running(proc)
        now = time.monotonic()
        if wrong := paired.off_point('marrow', tip, below):
            raise reference.Failure(f'the closed database {wrong}')
        if mode == 'serve':
            gauges = paired.measures('marrow')
            if gauges.get('marrow_blockfrost_history_stops_total'):
                raise reference.Failure('history projection stopped')
            ready = gauges.get('marrow_blockfrost_current') == 1
            problem = point_error(point) if ready else str(gauges)
        else:
            problem = point_error(point)
        if not problem:
            return round(time.monotonic() - start, 3)
        if now - start > timeout:
            raise reference.Failure(f'{mode}: point unavailable after {timeout} s: {problem}')
        if now >= report:
            print(f'{mode}: waiting after {now - start:.0f} s: {problem}', flush=True)
            report = now + 300
        time.sleep(paired.POLL)


def probe(checksum, manifest):
    api = manifest['api']
    prefix = '/api/v0' if api == 'blockfrost' else ''
    results = {}
    with contextlib.closing(workload.connector(manifest, PORTS[api], prefix, factor=10)) as client:
        for name, entry in manifest['requests'].items():
            status, body = client.exchange(workload.request_of(api, name, entry))
            outcome, label, digest = workload.judge(api, name, entry, status, body)
            results[name] = {'outcome': outcome, 'status': label, 'bytes': len(body), 'digest': digest}
            if outcome != 'ok':
                results[name]['detail'] = body[:1024].decode(errors='replace')
    failed = [name for name, row in results.items() if row['outcome'] != 'ok']
    print(f'{api} {checksum[:12]}: {len(results)} answers; {len(failed)} failures {failed[:5]}', flush=True)
    return {'manifest_sha256': checksum, 'api': api, 'results': results, 'failed': failed}


def run(args):
    if {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise reference.Failure('run in an isolated network with only loopback')
    work, source = args.work.resolve(), args.database.resolve()
    if work.is_relative_to(source) or not (source / 'CURRENT').is_file():
        raise reference.Failure('use a closed Marrow database and a separate new work directory')
    if len(os.fsencode(work / 'node.socket')) >= 108:
        raise reference.Failure('work path too long for the node socket')
    manifests = inputs(args.manifest)
    first = manifests[0][1]
    network, point = first['network'], first['point']
    pins = json.loads(reference.MANIFEST.read_bytes())
    profile = next((p for p in pins['profiles'] if p['name'] == network), None)
    if profile is None:
        raise reference.Failure(f'no profile for {network}')
    reader = members.Members(args.members, network, point) if args.members else None
    root = Path(os.environ.get('MARROW_CACHE') or Path.home() / '.cache/marrow/m0')
    exe = args.marrow.resolve()
    specs = {'marrow': {'binary': str(exe), 'env': {}}}
    plan = {'network': nodes.DINGO_NETWORKS.get(network, network), 'files': reference.profile_files(root, profile),
            'tracing': 'quiet', 'config': profile['config']['path'], 'servers': specs, 'nodes': specs,
            'genesis_mode': profile.get('consensus_mode') == 'GenesisMode',
            'peers': profile['peers'], 'port': PORTS['node']}
    report = {'schema': 'marrow-api-reopen/1', 'network': network, 'point': point,
              'marrow_sha256': reference.sha256(exe), 'modes': {}}
    work.mkdir(mode=0o700, parents=True)
    report['database'] = paired.copy_database(source, work / 'db')
    nodes.write_config(work, plan)
    (work / 'topology.json').write_text(json.dumps(nodes.topology(profile['peers'], None)))
    for mode in ('serve', 'run'):
        if mode == 'serve':
            argv, env = paired.server_command(plan, 'marrow', work)
        else:
            argv, env = nodes.configure(work, plan, 'marrow', None)
            argv += ['--ogmios-port', str(PORTS['ogmios']), '--blockfrost-port', str(PORTS['blockfrost'])]
        with relay.running(argv, work, mode, signal.SIGTERM, env=env) as proc:
            elapsed = wait_ready(proc, mode, point, args.timeout)
            print(f'{mode}: both APIs serve slot {point["slot"]} after {elapsed} s', flush=True)
            checks = [probe(*item) for item in manifests]
            if reader:
                checks.append({'api': 'blockfrost-members', **reader.check(PORTS['blockfrost'])})
            if problem := point_error(point):
                raise reference.Failure(f'{mode} left the point: {problem}')
            relay.check_running(proc)
        report['modes'][mode] = {'open_s': elapsed, 'checks': checks, 'exit': proc.returncode}
        (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return int(any(check['failed'] for result in report['modes'].values() for check in result['checks']))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--marrow', type=Path, required=True)
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, action='append', required=True)
    parser.add_argument('--members', type=Path, help='the stock epoch report with detailed rows')
    parser.add_argument('--timeout', type=int, default=3600, help='seconds to open or build the index, per mode')
    args = parser.parse_args()
    try:
        return run(args)
    except (reference.Failure, workload.Refused, OSError, ValueError, RuntimeError) as exc:
        print(f'reopen: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
