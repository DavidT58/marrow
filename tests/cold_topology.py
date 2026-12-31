#!/usr/bin/env python3
"""A node on an empty database with the official files of its network.

    tools/reference/reference.py --network NAME [--source DIR] --chunks N --timeout 900 -- \\
        python3 tests/cold_topology.py BINARY

BINARY is the Marrow of a release bundle. Give Prime mainnet --chunks 800 and Prime testnet
--chunks 60: from there on their pools have relays. One command runs these cases, each on an
empty database and, unless it says otherwise, with the unedited topology file of the profile:

    stock      the stock cardano-node, the control of every case; 10.1.4 for Vector, the
               release of its reference, else the release of the profile
    run        Marrow run
    serve      Marrow serve with --topology and --cardano-config of the profile
    bundle     Marrow serve --network NAME alone: the files of its bundle
    dingo      Dingo 0.103.3, which serve replaces
    stock-bootstrap, run-bootstrap
               only the bootstrap peers of the file, where bootstrap mode applies

Each official host name has its own loopback address, from the only DNS server of a private
namespace; an unknown name gets NXDOMAIN. A legacy name has three addresses, so that
`valency` counts addresses. An address of the peer snapshot or of a ledger relay is added to
lo. A forwarder on each address and official port leads to the stock node of the reference,
which serves the whole chain, and records the dials and mini-protocols of the node. The
relays of the ledger come from the pool state of that node.

The wall clock of each node starts ten seconds after the lab tip, so that the ledger counts
as young once the node has the tip: labclock.c for Marrow, and for the static stock node a
copy whose __clock_gettime shifts the wall clocks. Dingo is a Go program and reads the real
time. The stock node also gets the lab's quiet tracing, as the reference node does; Marrow
and Dingo read the profile files as they are.

A case passes when it gets its first block and the lab tip in time, keeps the tip for
--window seconds, has ChainSync after that and uses its peers as the stock node does: the
sources that it dials in the first half of the sync, the sources after the tip, how many
peers got ChainSync, and for a legacy file the connections per name. Each value that
differs is printed. The frozen chain gives no block that would end a ChainSync wait, so
a node cannot finish a demotion; the counts include every peer that got ChainSync.
The values that serve has other than Dingo are printed too but not counted: Marrow serve
keeps the peer rules of cardano-node, as the stock control shows them, and Dingo's quota of
20 active peers per source (README, --active-peers-ledger-quota).
"""
import argparse
import calendar
import collections
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import resource
import selectors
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
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools/sync')]
import dns_follow  # the bridge to the stock node and the checks of the namespaces
import duplex  # the names of the mini-protocols
import nodes  # the Dingo settings of the sync lab

n2c, peers, reference = dns_follow.n2c, dns_follow.peers, dns_follow.reference

PORT = 24651  # where the node under test listens; no official relay uses it
TTL = 300
HOT = 'peers that got ChainSync, bootstrap aside'
LEDGER_QUOTA = 20  # the active ledger peers that serve keeps by default, as Dingo v0.103.3 does
# The control of each case. What serve does other than Dingo is printed, not counted.
CONTROLS = {'run': 'stock', 'serve': 'stock', 'bundle': 'stock', 'run-bootstrap': 'stock-bootstrap'}
RELEASES = {'vector-mainnet': '10.1.4', 'vector-testnet': '10.1.4'}  # 10.4.1 and 10.5.3 connect alike


def file_peers(folder, topology):
    """(host, port or None, kind) of each peer that a topology file and its snapshot name."""
    out = [(peer['addr'], peer['port'], 'legacy') for peer in topology.get('Producers', [])]
    for key, kind in (('localRoots', 'local'), ('publicRoots', 'public')):
        out += [(peer['address'], peer.get('port'), kind)
                for group in topology.get(key, []) for peer in group['accessPoints']]
    out += [(peer['address'], peer.get('port'), 'bootstrap') for peer in topology.get('bootstrapPeers') or []]
    if name := topology.get('peerSnapshotFile'):
        snapshot = json.loads((folder / name).read_bytes())
        out += [(relay['address'], relay.get('port'), 'snapshot')
                for pool in snapshot['bigLedgerPools'] for relay in pool['relays']]
    return out


def ledger_relays(info, version):
    """(host, port or None, 'ledger') of each relay of a registered pool."""
    with n2c.Client(info['socket'], info['magic'], version=version) as stock:
        pools = stock.current(info['tip']['era'], n2c.POOL_STATE)[0]
    out = []
    for params in pools.values():
        for relay in params[7]:  # [0, port, IPv4, IPv6], [1, port, name] or [2, name]
            if relay[0] == 2:
                out.append((relay[1], None, 'ledger'))
            elif relay[1] is None:
                continue
            elif relay[0] == 1:
                out.append((relay[2], relay[1], 'ledger'))
            elif relay[2] is not None:
                out.append((socket.inet_ntoa(relay[2]), relay[1], 'ledger'))
            elif relay[3] is not None:  # four little-endian words
                octets = bytes(relay[3][i - i % 4 + 3 - i % 4] for i in range(16))
                out.append((socket.inet_ntop(socket.AF_INET6, octets), relay[1], 'ledger'))
    return out


def lab_addresses(official):
    """Each official endpoint at an address of its own: ({(ip, port): [host, kinds]}, the A
    records of the names, the SRV records). A legacy name has three addresses, an IP address
    stays, and a name without a port is an SRV name (node 11.x)."""
    endpoints, names, services = {}, {}, {}
    for host, port, kind in official:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            name = host.lower().rstrip('.')
            if name not in names:
                index = len(names)
                names[name] = [f'127.{1 + i}.{index // 250}.{index % 250 + 1}'
                               for i in range(3 if kind == 'legacy' else 1)]
            addresses = names[name]
            if port is None:
                port = 3001
                services[name] = services[f'_cardano._tcp.{name}'] = (name, port)
        else:
            if address.is_unspecified or address.is_multicast or port is None:
                continue
            addresses = [str(address)]
        for ip in addresses:
            endpoints.setdefault((ip, port), [host, set()])[1].add(kind)
    return endpoints, names, services


def labels(name):
    return b''.join(bytes([len(part)]) + part.encode() for part in name.split('.')) + b'\0'


class Zone(threading.Thread):
    """The only DNS server of the namespace. It records each question; a name without
    records gets NXDOMAIN."""

    def __init__(self, names, services):
        super().__init__(daemon=True)
        self.names, self.services, self.asked = names, services, []
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(('127.0.0.1', 53))
        self.start()

    def run(self):
        while True:
            query, client = self.socket.recvfrom(4096)
            end, parts = 12, []
            while size := query[end]:
                parts.append(query[end + 1:end + 1 + size])
                end += 1 + size
            name, kind = b'.'.join(parts).decode(errors='replace').lower(), int.from_bytes(query[end + 1:end + 3])
            records = []
            if kind == 1:
                records = [socket.inet_aton(ip) for ip in self.names.get(name, [])]
            elif kind == 33 and name in self.services:
                target, port = self.services[name]
                records = [struct.pack('>3H', 0, 0, port) + labels(target)]
            known = name in self.names or name in self.services
            self.asked.append((time.monotonic(), name, kind, known))
            answers = b''.join(struct.pack('>3HIH', 0xC00C, kind, 1, TTL, len(data)) + data for data in records)
            header = query[:2] + struct.pack('>5H', 0x8180 if known else 0x8183, 1, len(records), 0, 0)
            self.socket.sendto(header + query[12:end + 5] + answers, client)


class Connection:
    """One dial of the node under test, passed on to the stock node. It reads the mux headers
    of both directions and the messages of the node."""

    def __init__(self, key, at):
        self.key, self.at = key, at
        self.offered = self.version = self.initiator_only = None
        self.sent = set()  # (mode, mini-protocol) of the node: 0 initiator, 1 responder
        self.chain_sync = None  # 'hot' from the first ChainSync message, 'done' after MsgDone
        self.closed = self.closer = None
        self.buffers = {'node': bytearray(), 'stock': bytearray()}
        self.messages = collections.defaultdict(bytearray)

    def segments(self, side, data):
        buffer = self.buffers[side]
        buffer += data
        while len(buffer) >= 8 and len(buffer) >= (size := 8 + int.from_bytes(buffer[6:8])):
            number = int.from_bytes(buffer[4:6])
            yield number >> 15, number & 0x7FFF, bytes(buffer[8:size])
            del buffer[:size]

    def from_node(self, data):
        for mode, protocol, payload in self.segments('node', data):
            self.sent.add((mode, protocol))
            if (mode, protocol) not in ((0, 0), (0, duplex.CHAIN_SYNC)):
                continue
            pending = self.messages[protocol]
            pending += payload
            while pending:
                try:
                    message, end = peers.decode(pending)
                except peers.Truncated:
                    break
                del pending[:end]
                if protocol == 0:  # [0, {version: [magic, initiatorOnly, peerSharing, query]}]
                    self.offered = sorted(message[1])
                    self.initiator_only = message[1][self.offered[-1]][1]
                else:
                    self.chain_sync = 'done' if message[0] == 7 else 'hot'

    def from_stock(self, data):
        for mode, protocol, payload in self.segments('stock', data):
            if (mode, protocol) == (1, 0):
                message = peers.decode(payload)[0]
                if message[0] == 1:  # [1, version, data]
                    self.version = message[1]

    def pump(self, source, sink, side, observe):
        try:
            while data := source.recv(1 << 16):
                observe(data)
                sink.sendall(data)
        except OSError:
            pass
        if self.closed is None:
            self.closed, self.closer = time.monotonic(), side
        peers.hang_up(source, sink)

    def run(self, client, stock):
        upstream = socket.socket(socket.AF_UNIX)
        upstream.connect(stock)
        back = threading.Thread(target=self.pump, args=(upstream, client, 'stock', self.from_stock), daemon=True)
        back.start()
        self.pump(client, upstream, 'node', self.from_node)
        back.join()
        client.close()
        upstream.close()

    def record(self, began, host, kinds):
        def named(mode):
            return sorted(duplex.NAMES.get(protocol, protocol) for bit, protocol in list(self.sent)
                          if bit == mode and protocol)

        return {'host': host, 'address': self.key[0], 'port': self.key[1], 'kinds': kinds,
                'at': self.at - began, 'closed': None if self.closed is None else self.closed - began,
                'closer': self.closer, 'version': self.version, 'initiator_only': self.initiator_only,
                'chain_sync': self.chain_sync, 'out': named(0), 'in': named(1)}


class Forwarder:
    """The listeners at the official addresses."""

    def __init__(self, endpoints, stock):
        self.stock, self.connections = stock, []
        self.selector = selectors.DefaultSelector()
        for key in endpoints:
            family = socket.AF_INET6 if ':' in key[0] else socket.AF_INET
            self.selector.register(socket.create_server(key, family=family), selectors.EVENT_READ, key)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            for ready, _ in self.selector.select():
                client = ready.fileobj.accept()[0]
                connection = Connection(ready.data, time.monotonic())
                self.connections.append(connection)
                threading.Thread(target=connection.run, args=(client, self.stock), daemon=True).start()


def enter(spec, work, endpoints):
    """Make this private namespace: the addresses of the relays on lo, and the lab DNS server as
    the only resolver."""
    if any(mine == theirs for mine, theirs in zip(dns_follow.namespaces(), spec['outside'])) \
            or not dns_follow.isolated():
        raise RuntimeError('refusing to set up a network outside namespaces of its own')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    added = sorted({ip for ip, _ in endpoints if not ipaddress.ip_address(ip).is_loopback})
    subprocess.run(['ip', '-batch', '-'], input=''.join(f'addr add {ip} dev lo\n' for ip in added),
                   text=True, check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    for path, text in (('/etc/resolv.conf', 'nameserver 127.0.0.1\n'),
                       ('/etc/hosts', '127.0.0.1 localhost\n::1 localhost\n'),
                       ('/etc/nsswitch.conf', 'hosts: files dns\n')):
        source = work / path.rsplit('/', 1)[1]
        source.write_text(text)
        target = os.fsencode(os.path.realpath(path))
        if libc.mount(os.fsencode(source), target, None, ctypes.c_ulong(4096), None):  # MS_BIND
            raise OSError(ctypes.get_errno(), 'cannot bind a lab file', path)
        assert Path(path).read_text() == text


def clock_patch(binary):
    """(entry of __clock_gettime, entry of __syscall_ret) of a static musl program."""
    listing = subprocess.run(['nm', binary], capture_output=True, text=True, check=True).stdout
    symbols = {parts[2]: int(parts[0], 16) for parts in map(str.split, listing.splitlines()) if len(parts) == 3}
    entry = symbols['__clock_gettime']
    if min(address for address in symbols.values() if address > entry) < entry + 39:
        raise RuntimeError(f'{binary}: __clock_gettime is too short for the clock shim')
    return entry, symbols['__syscall_ret']


def shifted(binary, target, patch, second):
    """labclock.c for a static program: a copy of `binary` whose __clock_gettime makes the system
    call itself and moves CLOCK_REALTIME and CLOCK_REALTIME_COARSE to start at `second`."""
    entry, errno_return = patch
    shift = second - int(time.time())
    code = (b'\xb8\xe4\x00\x00\x00' b'\x0f\x05'        # mov eax, SYS_clock_gettime; syscall
            b'\x48\x85\xc0' b'\x75\x13'                # test rax, rax; jnz fail
            b'\x85\xff' b'\x74\x05'                    # test edi, edi; jz move
            b'\x83\xff\x05' b'\x75\x07'                # cmp edi, 5; jne done
            b'\x48\x81\x06' + struct.pack('<i', shift)  # move: add qword [rsi], shift
            + b'\x31\xc0\xc3'                          # done: xor eax, eax; ret
            + b'\x48\x89\xc7\xe9')                     # fail: mov rdi, rax; jmp __syscall_ret
    code += struct.pack('<i', errno_return - (entry + len(code) + 4))
    shutil.copyfile(binary, target)
    os.chmod(target, 0o755)
    with open(target, 'r+b') as file:
        header = file.read(64)
        table_at, = struct.unpack_from('<Q', header, 32)
        size, count = struct.unpack_from('<HH', header, 54)
        file.seek(table_at)
        table = file.read(size * count)
        for i in range(count):
            kind, _, offset, address, _, length = struct.unpack_from('<IIQQQQ', table, i * size)
            if kind == 1 and address <= entry < address + length:  # PT_LOAD
                file.seek(offset + entry - address)
                file.write(code)
                return
    raise RuntimeError(f'{binary}: no segment holds __clock_gettime')


def chain_point(path, magic, version):
    """The tip over node-to-client, or None while the node does not answer."""
    try:
        with n2c.Client(path, magic, timeout=10, version=version) as client:
            return n2c.decode(client.query([3]))
    except (OSError, n2c.Bad):
        return None


def inside(spec):
    """In the private namespace: start the node, watch it and write what it did."""
    work = Path(spec['work'])
    endpoints = {(ip, port): (host, kinds) for ip, port, host, kinds in spec['endpoints']}
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 65536), hard))
    enter(spec, work, endpoints)
    zone = Zone(spec['names'], spec['services'])
    forwarder = Forwarder(endpoints, spec['stock'])
    if ctypes.CDLL(None).prctl(47, 4, 0, 0, 0):  # PR_CAP_AMBIENT_CLEAR_ALL: the node gets none
        raise RuntimeError('cannot clear the lab capabilities')
    argv = spec['argv']
    if patch := spec.get('patch'):
        shifted(argv[0], work / 'cardano-node', patch, spec['second'])
        argv = [str(work / 'cardano-node'), *argv[1:]]
    began = time.monotonic()
    with open(work / 'node.log', 'wb') as log:
        process = subprocess.Popen(argv, cwd=work, env=spec['env'], stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=log)
    first = tip_at = slot = None
    lost = []
    try:
        while process.poll() is None:
            point = chain_point(spec['socket'], spec['magic'], spec['version'])
            now = time.monotonic()
            if point:
                first, slot = first or now - began, point[0]
            if point is not None and point != [] and [point[0], point[1].hex()] == spec['tip']:
                tip_at = tip_at or now - began
            elif tip_at and point is not None:
                lost.append([now - began, point[:1]])
            if tip_at:
                if now - began > tip_at + spec['window']:
                    break
            elif now - began > (spec['limit'] if first else spec['first']):
                break
            time.sleep(1 if tip_at else 0.2)
        ended = time.monotonic() - began
        connections = [connection.record(began, *endpoints[connection.key])
                       for connection in list(forwarder.connections)]
        asked = [(at - began, name, kind, known) for at, name, kind, known in list(zone.asked)]
        died = process.poll()
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(40)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    if patch and first:  # the node has logged by then
        stamp = time.strftime('%Y-%m-%d', time.gmtime(spec['second'])).encode()
        with open(work / 'node.log', 'rb') as log:
            if stamp not in log.read(1 << 20):
                raise RuntimeError('the clock shim did not reach the stock node')
    record = {'first': first, 'tip': tip_at, 'slot': slot, 'ended': ended, 'lost': lost, 'died': died,
              'exit': process.returncode, 'connections': connections, 'asked': asked}
    (work / 'record.json').write_text(json.dumps(record))


def facts(record, legacy):
    """What a case did with its peers, for the comparison with its control."""
    tip, links = record['tip'], record['connections']
    live = [link for link in links if link['closed'] is None or link['closed'] > record['ended']]

    def kinds(chosen):
        return sorted({kind for link in chosen for kind in link['kinds']})

    bootstrap = [link for link in links if 'bootstrap' in link['kinds']]
    kept = [link for link in live if 'bootstrap' in link['kinds']]
    hot = [link for link in live if link['chain_sync'] == 'hot']
    out = {
        'first block': record['first'] is not None,
        'lab tip': tip is not None,
        'keeps the tip': tip is not None and not record['lost'],
        # The first half of the sync: a node is young only near the lab tip.
        'peers dialed while syncing': kinds(link for link in links if tip is None or link['at'] < tip / 2),
        'peers connected after the tip': kinds(live),
        'peers with ChainSync after the tip': kinds(hot),
        'bootstrap peers after the tip': ('never dialed' if not bootstrap else 'closed' if not kept else
                                          'kept with ChainSync' if any(x['chain_sync'] == 'hot' for x in kept)
                                          else 'kept without ChainSync'),
        HOT: len({link['host'] for link in links if link['chain_sync'] and 'bootstrap' not in link['kinds']}),
    }
    if legacy:
        out['connections per name after the tip'] = dict(sorted(
            collections.Counter(link['host'] for link in live).items()))
    return out


def seconds(value):
    return 'never' if value is None else f'{value:.1f} s'


def show(label, record):
    """The observations of one case."""
    reached = '' if record['tip'] is not None else f' (last tip slot {record["slot"]})'
    print(f'== {label}: first block {seconds(record["first"])}, lab tip {seconds(record["tip"])}{reached}, '
          f'exit status {record["exit"]}{" (stopped by itself)" if record["died"] is not None else ""}')
    first = {}
    for at, name, kind, known in record['asked']:
        first.setdefault(name, (at, known))
    listed = [f'{name} {at:.1f} s{"" if known else " (unknown, NXDOMAIN)"}'
              for name, (at, known) in first.items()]
    print(f'  names asked ({len(listed)}): {", ".join(listed[:12])}{" ..." if len(listed) > 12 else ""}')
    if unknown := sorted({name for name, (_, known) in first.items() if not known}):
        print(f'  unknown names, answered NXDOMAIN: {", ".join(unknown)}')
    by_host = {}
    for link in record['connections']:
        by_host.setdefault((link['host'], link['port']), []).append(link)
    for (host, port), links in list(by_host.items())[:16]:
        link = links[0]
        live = [x for x in links if x['closed'] is None or x['closed'] > record['ended']]
        last = links[-1]
        state = f'{len(live)} open, ChainSync {last["chain_sync"]}' if live else \
            f'closed {last["closed"]:.1f} s by the {last["closer"]}'
        print(f'  {link["at"]:6.1f} s {"+".join(link["kinds"])} {host}:{port} dials {len(links)}: '
              f'out {",".join(link["out"])}{" in " + ",".join(link["in"]) if link["in"] else ""}; '
              f'version {link["version"]}, initiatorOnly {link["initiator_only"]}; {state}')
    if len(by_host) > 16:
        print(f'  ... {len(by_host) - 16} more endpoints')
    totals = collections.defaultdict(lambda: [None, set(), 0, 0])
    for link in record['connections']:
        for kind in link['kinds']:
            entry = totals[kind]
            entry[0] = link['at'] if entry[0] is None else min(entry[0], link['at'])
            entry[1].add(link['host'])
            if link['closed'] is None or link['closed'] > record['ended']:
                entry[2] += 1
                entry[3] += link['chain_sync'] == 'hot'
    print('  by kind: ' + ('; '.join(f'{kind} first {at:.1f} s, {len(hosts)} hosts, {open_} open, {hot} with ChainSync'
                                    for kind, (at, hosts, open_, hot) in sorted(totals.items(), key=lambda x: x[1][0]))
                           or 'no dial at all'))


def tip_second(info, version):
    """The wall time of the slot of the lab tip."""
    with n2c.Client(info['socket'], info['magic'], version=version) as stock:
        year, day, picos = n2c.decode(stock.query([1]))  # GetSystemStart
        history = n2c.decode(stock.query([0, [2, [0]]]))  # the era history
    slot = info['tip']['slot']
    start, _, params = next(row for row in reversed(history) if row[0][1] <= slot)
    genesis = calendar.timegm((year, 1, 1, 0, 0, 0)) + (day - 1) * 86400
    return genesis + (picos + start[0]) // 10**12 + (slot - start[1]) * params[1] // 1000


def differs(key, theirs, mine):
    # The picks of ledger peers are random: half as many peers is a difference.
    return 2 * mine < theirs if key == HOT else mine != theirs


def compare(results, legacy):
    """Print the verdict of each case; the number of failures."""
    observed = {case: facts(record, legacy) for case, record in results.items()}
    failures = 0
    for case, mine in observed.items():
        control = CONTROLS.get(case)
        if control is None:
            print(f'control {case}: {json.dumps(mine)}')
            continue
        theirs, notes = observed.get(control), []
        if theirs and case in ('serve', 'bundle') and theirs[HOT] > LEDGER_QUOTA:
            notes.append(f'not counted: serve keeps at most {LEDGER_QUOTA} ledger peers active, as Dingo does; '
                         f'{HOT}: {control} {theirs[HOT]}, {case} {mine[HOT]}')
            theirs = {**theirs, HOT: LEDGER_QUOTA}
        problems = [f'{key}: no' for key in ('first block', 'lab tip', 'keeps the tip') if not mine[key]]
        if mine['lab tip'] and not mine['peers with ChainSync after the tip']:
            problems.append('no ChainSync after the tip')
        if results[case]['exit'] != 0:
            problems.append(f'exit status {results[case]["exit"]}')
        if theirs:
            problems += [f'{key}: {control} {theirs[key]}, {case} {mine[key]}'
                         for key in theirs if differs(key, theirs[key], mine[key])]
        failures += bool(problems)
        print(f'{"FAIL" if problems else "PASS"} {case} (control {control if theirs else "not run"})')
        for line in problems + notes:
            print(f'     {line}')
        if case in ('serve', 'bundle') and 'dingo' in observed:
            for key, value in observed['dingo'].items():
                if differs(key, value, mine[key]):
                    print(f'     differs from dingo, not counted: {key}: dingo {value}, {case} {mine[key]}')
    return failures


def launch(args, work):
    """In the reference network: run each case in namespaces of its own."""
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_bytes())
    if info['host'] != '127.0.0.1' or not dns_follow.isolated():
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    network = info['profile']
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(p for p in manifest['profiles'] if p['name'] == network)
    cache = Path(os.environ.get('MARROW_CACHE') or Path.home() / '.cache/marrow/m0').resolve()
    folder = cache / 'profiles' / network
    bundle = args.binary.parents[1] / 'share/marrow/profiles' / network
    for name in ('topology', 'peer_snapshot'):
        if name in profile:
            for source in (folder, bundle):
                if reference.sha256(source / profile[name]['path']) != profile[name]['sha256']:
                    raise RuntimeError(f'{source / profile[name]["path"]} is not the official file')
    official = json.loads((folder / profile['topology']['path']).read_bytes())
    version = 23 if network.startswith('cardano-') else 16
    legacy = 'Producers' in official
    second = tip_second(info, version) + 10
    print(f'{network}: lab tip slot {info["tip"]["slot"]} block {info["tip"]["block"]} {info["tip"]["era"]}, '
          f'{time.strftime("%F %T", time.gmtime(second - 10))}; topology {json.dumps(official)}')
    official_peers = file_peers(folder, official)
    after = official.get('useLedgerAfterSlot', -1)
    if after >= 0 and info['tip']['slot'] >= after and info['tip']['era'] != 'Byron':
        relays = ledger_relays(info, version)
        print(f'{network}: {len(relays)} ledger relays: {", ".join(sorted({f"{h}:{p}" for h, p, _ in relays}))[:600]}')
        official_peers += relays
    endpoints, names, services = lab_addresses(official_peers)
    clock = work / 'clock.so'
    subprocess.run([os.getenv('CC', 'cc'), '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                    f'-DLAB_UNIX_SECOND={second}', ROOT / 'tools/reference/labclock.c', '-o', clock, '-ldl'],
                   check=True)
    release = args.stock_release or RELEASES.get(network, profile['reference']['node'])
    pin = reference.release(manifest, release)
    stock = reference.unpacked(cache, f'cardano-node-{release}', pin['url'], pin['sha256'],
                               ['./bin/cardano-node', './bin/cardano-cli']) / 'cardano-node'
    patch = clock_patch(stock)
    dns_follow.bridge(work / 'stock.sock', info['port'])

    cases = ['stock', 'run', 'serve', 'bundle', 'dingo']
    if official.get('bootstrapPeers') and profile.get('consensus_mode') != 'GenesisMode':
        cases += ['stock-bootstrap', 'run-bootstrap']
    results = {}
    for case in [c for c in cases if not args.cases or c in args.cases]:
        place = work / case
        place.mkdir()
        dingo_name = nodes.DINGO_NETWORKS.get(network, network)
        config = place / 'config' / profile['config']['path']
        topology = place / 'config/topology.json'
        if case != 'bundle':
            shutil.copytree(folder, place / 'config')
            if case.endswith('-bootstrap'):
                topology.write_text(json.dumps(dict(official, localRoots=[], publicRoots=[])))
        if case.startswith('stock'):  # the official tracing writes each protocol message
            config.write_text(reference.lab_config(config.read_text()))
        sock = place / ('dingo.socket' if case == 'bundle' else 'node.socket')
        node = ['--config', config, '--topology', topology, '--database-path', place / 'db',
                '--socket-path', sock, '--host-addr', '0.0.0.0', '--port', PORT]
        env = {'PATH': os.defpath, 'HOME': str(place), 'LD_PRELOAD': str(clock)}
        spec = {}
        if case.startswith('stock'):
            argv = [stock, 'run', *node]
            del env['LD_PRELOAD']
            spec['patch'] = patch
        elif case.startswith('run'):
            argv = [args.binary, 'run', *node]
        elif case == 'serve':
            argv = [args.binary, 'serve', '--network', dingo_name, '--cardano-config', config, '--topology',
                    topology, '--data-dir', place / 'db', '--socket-path', sock, '--port', PORT]
        elif case == 'bundle':
            argv = [args.binary, 'serve', '--network', dingo_name, '--port', PORT]
        else:
            (place / 'dingo.yaml').write_text(reference.DINGO_CONFIG + nodes.DINGO_STRICT)
            argv = [args.dingo or cache / 'reference/dingo-0.103.3-5ed9f4b9/dingo', 'serve',
                    '--config', place / 'dingo.yaml', '--network', dingo_name, '--cardano-config', config,
                    '--data-dir', place / 'db', '--topology', topology, '--bind-addr', '0.0.0.0',
                    '--port', PORT, '--socket-path', sock]
            del env['LD_PRELOAD']
        spec |= {'work': str(place), 'argv': [str(part) for part in argv], 'env': env, 'socket': str(sock),
                 'magic': info['magic'], 'version': version, 'second': second,
                 'tip': [info['tip']['slot'], info['tip']['hash']],
                 'window': args.window, 'first': args.first_block, 'limit': args.limit,
                 'endpoints': [[ip, port, host, sorted(kinds)] for (ip, port), (host, kinds) in endpoints.items()],
                 'names': names, 'services': services, 'stock': str(work / 'stock.sock'),
                 'outside': dns_follow.namespaces()}
        (place / 'spec.json').write_text(json.dumps(spec))
        done = subprocess.run(['unshare', '--user', '--map-current-user', '--keep-caps', '--mount', '--net', '--',
                               sys.executable, __file__, '--inside', place / 'spec.json'],
                              timeout=args.limit + args.window + 300)
        shutil.rmtree(place / 'db', ignore_errors=True)
        shutil.rmtree(place / '.dingo', ignore_errors=True)
        (place / 'cardano-node').unlink(missing_ok=True)
        if done.returncode:
            raise RuntimeError(f'the {case} case failed with status {done.returncode}; see {place}')
        results[case] = json.loads((place / 'record.json').read_bytes())
        label = f'{case} (cardano-node {release})' if case.startswith('stock') else case
        show(f'{network} {label}', results[case])
        sys.stdout.flush()
    return compare(results, legacy)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', nargs='?', type=lambda path: Path(path).resolve(),
                        help='Marrow in a release bundle: bin/marrow next to share/marrow')
    parser.add_argument('--cases', type=lambda text: text.split(','), help='only these cases')
    parser.add_argument('--dingo', type=Path, help='the Dingo program (default: the pinned one)')
    parser.add_argument('--stock-release', help='the control release')
    parser.add_argument('--window', type=float, default=60, help='seconds that the node is watched at the tip')
    parser.add_argument('--first-block', type=float, default=180, help='seconds until the first block')
    parser.add_argument('--limit', type=float, default=900, help='seconds until the lab tip')
    parser.add_argument('--inside', type=Path, help=argparse.SUPPRESS)  # set by launch()
    args = parser.parse_args()
    if args.inside:
        inside(json.loads(args.inside.read_bytes()))
        return 0
    if args.binary is None:
        parser.error('give the Marrow program')
    work = Path(tempfile.mkdtemp(prefix='marrow-cold-'))
    try:
        failures = launch(args, work)
    except BaseException:
        print(f'logs kept in {work}', file=sys.stderr)
        raise
    if failures:
        print(f'{failures} cases failed; logs kept in {work}')
        return 1
    shutil.rmtree(work)
    return 0


if __name__ == '__main__':
    sys.exit(main())
