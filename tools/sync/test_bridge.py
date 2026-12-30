"""bridge.py on loopback with synthetic routes: no test uses a real link or listens on an
address other than 127.x. python3 -m unittest discover -s tools/sync"""

import os
import socket
import stat
import subprocess
import tempfile
import threading
import traceback
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import bridge

SOURCE, CANDIDATE, STRANGER = "127.0.0.1", "127.0.0.2", "127.0.0.3"
BIND, PEER = "10.9.0.1", "10.9.0.2"  # in synthetic route data only


def fake_ip(bind, peer, owner="wg0", route="wg0", kind="wireguard", flags=("UP",)):
    """The answers of `ip -j` on a host that holds `bind` on `owner`."""

    def answer(*arguments):
        if "get" in arguments:
            return [{"dst": peer, "from": bind, "dev": route}]
        if "link" in arguments:
            details = {"linkinfo": {"info_kind": kind}} if kind else {}
            return [{"ifname": arguments[-1], "flags": list(flags), **details}]
        return [{"type": "broadcast", "dst": "10.9.0.255", "dev": owner},
                {"type": "local", "dst": bind, "dev": owner}]

    return answer


class Secrets(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.token = self.secret("token", os.urandom(32))

    def secret(self, name, data, mode=0o600):
        path = self.folder / name
        path.write_bytes(data)
        path.chmod(mode)
        return path


class Checks(Secrets):
    def open(self, bind=BIND, peer=PEER, port=24800, token=None, **link):
        """A candidate bridge; it sends nothing before a connect()."""
        with mock.patch.object(bridge, "ip_json", fake_ip(bind, peer, **link)):
            with bridge.client(bind, peer, port, token or self.token):
                pass

    def test_requires_the_wireguard_interface_of_the_bind_address(self):
        self.open()
        for link in ({"owner": "eth0"}, {"route": "eth0"}, {"kind": "tun"}, {"kind": None},
                     {"flags": ()}):
            with self.subTest(**link), self.assertRaises(bridge.Error):
                self.open(**link)

    def test_refuses_other_addresses_and_ports(self):
        for address in ("127.0.0.1", "8.8.8.8", "100.64.0.1", "169.254.1.1", "0.0.0.0",
                        "10.9.0.01", "10.9.0.1/32", "fd00::1", "wg-peer", 168361985):
            for side in ("bind", "peer"):
                with self.subTest(address=address, side=side), self.assertRaises(bridge.Error):
                    self.open(**{side: address})
        for port in (0, 80, 65536, "24800"):
            with self.subTest(port=port), self.assertRaises(bridge.Error):
                self.open(port=port)
        with self.assertRaises(bridge.Error):
            self.open(peer=BIND)

    def test_refuses_a_token_that_is_not_32_private_bytes(self):
        (self.folder / "link").symlink_to(self.token)
        for token in (self.secret("short", bytes(31)), self.secret("long", bytes(33)),
                      self.secret("group", bytes(32), 0o640), self.folder / "link"):
            with self.subTest(token=token.name), self.assertRaises(OSError):
                self.open(token=token)

    def test_a_failed_ip_command_names_no_address(self):
        failure = subprocess.CalledProcessError(2, ["ip", "route", "get", PEER, "from", BIND])
        with mock.patch.object(bridge.subprocess, "run", side_effect=failure):
            with self.assertRaises(bridge.Error) as raised:
                with bridge.client(BIND, PEER, 24800, self.token):
                    pass
        shown = "".join(traceback.format_exception(raised.exception))
        self.assertNotIn(BIND, shown)
        self.assertNotIn(PEER, shown)


class Loopback(Secrets):
    """The source on 127.0.0.1 and the candidate on 127.0.0.2, both on lo."""

    def setUp(self):
        super().setUp()
        interface = mock.patch.object(bridge, "wireguard", return_value="lo")  # refuses 127.x
        interface.start()
        self.addCleanup(interface.stop)
        with socket.socket() as free:
            free.bind((SOURCE, 0))
            self.port = free.getsockname()[1]
        self.pool = ThreadPoolExecutor(8)
        self.addCleanup(self.pool.shutdown)

    def source(self):
        return bridge.source(SOURCE, CANDIDATE, self.port, self.token)

    def client(self, token=None):
        return bridge.client(CANDIDATE, SOURCE, self.port, token or self.token)

    def pair(self, server, dialer):
        accepted = self.pool.submit(bridge.accept, server, 5)
        dialled = bridge.connect(dialer, 5)
        return accepted.result(), dialled

    def test_channels_outlive_the_bridge_and_nothing_else_remains(self):
        before = len(os.listdir("/proc/self/fd")), threading.active_count()
        with self.source() as server, self.client() as dialer:
            folder = Path(server).parent
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
            pairs = [self.pair(server, dialer) for _ in range(3)]
        self.assertFalse(folder.exists())
        for accepted, dialled in pairs:
            with accepted, dialled:
                for channel in (accepted, dialled):
                    self.assertTrue(channel.getblocking())
                    self.assertFalse(channel.get_inheritable())
                    self.assertEqual(channel.getsockopt(
                        socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16), b"lo\0")
                self.assertEqual(accepted.getsockname(), (SOURCE, self.port))
                self.assertEqual(accepted.getpeername()[0], CANDIDATE)
                dialled.sendall(b"ping")
                self.assertEqual(accepted.recv(4, socket.MSG_WAITALL), b"ping")
                accepted.sendall(b"pong")
                self.assertEqual(dialled.recv(4, socket.MSG_WAITALL), b"pong")
                dialled.close()
                accepted.settimeout(5)
                self.assertEqual(accepted.recv(1), b"")  # no copy of it stayed open
        self.pool.shutdown()
        self.assertEqual((len(os.listdir("/proc/self/fd")), threading.active_count()), before)

    def test_sets_up_four_channels_at_once(self):
        with self.source() as server, self.client() as dialer:
            accepted = [self.pool.submit(bridge.accept, server, 5) for _ in range(4)]
            dialled = [self.pool.submit(bridge.connect, dialer, 5) for _ in range(4)]
            accepted = [future.result() for future in accepted]
            dialled = [future.result() for future in dialled]
        for index, channel in enumerate(dialled):
            with channel:
                channel.sendall(bytes([index]))
        received = []
        for channel in accepted:
            with channel:
                received.append(channel.recv(1)[0])
        self.assertEqual(sorted(received), [0, 1, 2, 3])

    def test_refuses_a_fifth_request_and_closing_cancels_the_others(self):
        def pending(server):
            while True:
                try:
                    return bridge.accept(server, 30)
                except bridge.Error as error:
                    if "too many" not in str(error):  # the probe below held a place
                        raise

        with self.source() as server:
            waiting = [self.pool.submit(pending, server) for _ in range(4)]
            for _ in range(200):
                try:
                    bridge.accept(server, 0.05)
                except TimeoutError:
                    continue
                except bridge.Error as error:
                    self.assertIn("too many", str(error))
                    break
            else:
                self.fail("a fifth request was not refused")
        for future in waiting:
            with self.assertRaisesRegex(bridge.Error, "bridge: closed"):
                future.result(5)

    def test_closing_cancels_a_dial_in_its_handshake(self):
        with socket.create_server((SOURCE, self.port)) as silent:
            silent.settimeout(5)
            with self.client() as dialer:
                dialled = self.pool.submit(bridge.connect, dialer, 30)
                connection, _ = silent.accept()
            with connection, self.assertRaisesRegex(bridge.Error, "bridge: closed"):
                dialled.result(5)

    def test_a_requester_that_left_takes_no_channel(self):
        with self.source() as server, self.client() as dialer:
            for _ in range(3):
                with socket.socket(socket.AF_UNIX) as left:
                    left.connect(server)
                    left.sendall(bridge.REQUEST.pack(b"A", 30))
            accepted, dialled = self.pair(server, dialer)
            accepted.close()
            dialled.close()

    def test_greets_only_the_designated_peer(self):
        with self.source() as server, self.client() as dialer:
            accepted = self.pool.submit(bridge.accept, server, 5)
            with socket.create_connection((SOURCE, self.port), 5, (STRANGER, 0)) as stranger:
                self.assertEqual(stranger.recv(1), b"")
            with bridge.connect(dialer, 5), accepted.result() as channel:
                self.assertEqual(channel.getpeername()[0], CANDIDATE)

    def test_a_candidate_with_another_token_gets_no_channel(self):
        other = self.secret("other", os.urandom(32))
        with self.source() as server, self.client(other) as wrong, self.client() as dialer:
            accepted = self.pool.submit(bridge.accept, server, 5)
            with self.assertRaisesRegex(bridge.Error, "peer closed"):
                bridge.connect(wrong, 5)
            with bridge.connect(dialer, 5) as dialled, accepted.result() as channel:
                self.assertEqual(channel.getpeername(), dialled.getsockname())

    def test_a_source_without_the_token_is_refused(self):
        with socket.create_server((SOURCE, self.port)) as impostor, self.client() as dialer:
            impostor.settimeout(5)
            dialled = self.pool.submit(bridge.connect, dialer, 5)
            connection, _ = impostor.accept()
            with connection:
                connection.sendall(os.urandom(32))
                answer = connection.recv(64, socket.MSG_WAITALL)
                connection.sendall(answer[32:])  # the candidate's own proof, reflected
                with self.assertRaisesRegex(bridge.Error, "authentication failed"):
                    dialled.result(5)

    def test_reports_a_missing_peer(self):
        with self.client() as dialer:
            with self.assertRaisesRegex(bridge.Error, "Connection refused"):
                bridge.connect(dialer, 5)
            with socket.create_server((SOURCE, self.port)):  # listens, never greets
                with self.assertRaises(TimeoutError):
                    bridge.connect(dialer, 0.2)
        with self.source() as server, self.assertRaises(TimeoutError):
            bridge.accept(server, 0.2)

    def test_each_bridge_serves_only_its_own_request(self):
        with self.client() as dialer, self.assertRaisesRegex(bridge.Error, "refused request"):
            bridge.accept(dialer, 1)
        with self.assertRaises(ValueError):
            bridge.connect("unused", 0)


if __name__ == "__main__":
    unittest.main()
