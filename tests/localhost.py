#!/usr/bin/env python3
"""The loopback names and literals of Dingo's bind settings on a real `serve` process: where it
listens, and which limit a node-to-client connection to the private listener takes.

    tools/isolate/isolate.py offline -- python3 tests/localhost.py BINARY [--only REGEX]
    tools/isolate/isolate.py offline -- python3 tests/localhost.py --reference

The second form runs the parity checks against Dingo 0.103.3, which proves the expectation.
"""
import contextlib
import http.client
from pathlib import Path
import socket
import struct
import sys

import operator_contract as contract
from operator_contract import HEALTH_PORT, METRICS_PORT, RELAY_PORT, check, check_exit, held_connection, socket_ready
import n2c

PRIVATE_PORT = 3002
contract.CHECKS.clear()  # this file runs its own checks with the helpers of the contract


def listeners():
    """port -> the addresses of its TCP listeners."""
    found = {}
    for table, family in (('/proc/net/tcp', socket.AF_INET), ('/proc/net/tcp6', socket.AF_INET6)):
        for line in Path(table).read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3] == '0A':
                words, port = fields[1].split(':')  # 32-bit words in little-endian order
                packed = b''.join(bytes.fromhex(words[at:at + 8])[::-1] for at in range(0, len(words), 8))
                found.setdefault(int(port, 16), set()).add(socket.inet_ntop(family, packed))
    return found


@contextlib.contextmanager
def held_ipv6(port, *, refused=False):
    """`held_connection` over IPv6: it dials 127.0.0.1 only."""
    version, magic = 0x8000 + 20, contract.PROFILES['vector-testnet']['network_magic']
    with socket.socket(socket.AF_INET6) as sock:
        sock.settimeout(4)
        sock.connect(('::1', port))
        proposal = n2c.encode([0, {version: [magic, False]}])
        try:
            sock.sendall(struct.pack('>IHH', 0, 0, len(proposal)) + proposal)
            first = sock.recv(8, socket.MSG_WAITALL)
        except (BrokenPipeError, ConnectionResetError):
            first = b''
        if refused:
            assert not first, f'accepted one too many connections on [::1]:{port}'
        else:
            if not first:
                raise ConnectionRefusedError(f'no slot on [::1]:{port}')
            assert len(first) == 8 and first[4:6] == b'\x80\x00', first
            reply = n2c.decode(sock.recv(int.from_bytes(first[6:8]), socket.MSG_WAITALL))
            assert reply[:2] == [1, version], reply
        yield sock


def get(host, port, path):
    connection = http.client.HTTPConnection(host, port, timeout=5)
    try:
        connection.request('GET', path)
        return connection.getresponse().status
    finally:
        connection.close()


def serve(lab, host, listen):
    """`host` for every bind setting: each listener takes `listen` only, and the private one shares
    the two trusted slots of the Unix socket, not the single slot of `--max-ntc-conns`."""
    held = held_ipv6 if ':' in listen else held_connection
    launch = lab.dingo('vector-testnet', '--bind-addr', host, '--private-bind-addr', host,
                       '--metrics-bind-addr', host, '--private-port', str(PRIVATE_PORT),
                       '--max-ntc-conns', '1', '--max-trusted-local-ntc-conns', '2')
    process = lab.start(launch)
    socket_ready(process, launch)
    ports = (RELAY_PORT, HEALTH_PORT, METRICS_PORT, PRIVATE_PORT)
    process.wait_for(lambda: set(ports) <= set(listeners()), 'the listeners')
    found = listeners()
    assert found == {port: {listen} for port in ports}, f'--bind-addr {host} listens on {found}'
    assert get(listen, HEALTH_PORT, '/health') == 200 and get(listen, METRICS_PORT, '/metrics') == 200
    with held(PRIVATE_PORT), held(PRIVATE_PORT):
        with held(PRIVATE_PORT, refused=True), held_connection(launch.socket, refused=True):
            assert process.alive()

    def released():
        with held(PRIVATE_PORT):
            return True
    process.wait_for(released, 'a released trusted slot')
    check_exit(process, launch)


for _label, _host, _listen in (('name', 'localhost', '127.0.0.1'), ('name-in-capitals', 'LocalHost', '127.0.0.1'),
                               ('ipv6', '::1', '::1'), ('ipv4-mapped', '::ffff:127.0.0.1', '127.0.0.1')):
    check(f'localhost:serve:{_label}', _host, _listen, stock=True)(serve)


@check('localhost:serve:names-that-are-not-resolved')
def unresolved(lab):
    # Go reads "localhost." with a DNS query, and Dingo does not take brackets.
    for flag, host in (('--bind-addr', 'relay.invalid'), ('--private-bind-addr', 'ip6-localhost'),
                       ('--metrics-bind-addr', 'localhost.'), ('--metrics-bind-addr', '[::1]')):
        launch = lab.dingo('vector-testnet', flag, host, '--private-port', str(PRIVATE_PORT))
        contract.refused(lab, launch, 2, flag, 'does not resolve host names')


if __name__ == '__main__':
    sys.exit(contract.main())
