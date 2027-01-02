"""The pure parts of crowd.py: the layout and the timetable of a crowd, the reading of captured
segments and the measurements. `python3 -m unittest discover -s tools/cluster -p test_crowd.py`."""

import socket
import struct
import threading
import types
import unittest
from pathlib import Path

import crowd
import peers


def array(*items):
    return peers.prefix(4, len(items)) + b"".join(items)


def tagged(data):
    return b"\xd8\x18" + peers.encode(data)


def sdu(protocol, payload, server=False):
    return struct.pack(">IHH", 0, protocol | (0x8000 if server else 0), len(payload)) + payload


class Layout(unittest.TestCase):
    def test_crowd_of_fifty(self):
        specs = crowd.layout(50, 6, 1, 4, 300)
        kinds = {}
        for spec in specs:
            if spec.role not in ("producer", "joiner"):
                kinds[spec.kind] = kinds.get(spec.kind, 0) + 1
        self.assertEqual(kinds, {"marrow-run": 18, "marrow-serve": 18, "stock-10.1.4": 3,
                                 "stock-10.5.3": 5, "stock-11.2.4": 3, "dingo": 3})
        self.assertEqual(len({s.ip for s in specs}), len(specs))
        by_name = {s.name: s for s in specs}
        producers = [s for s in specs if s.role == "producer"]
        for pool, producer in enumerate(producers):
            relays = [s for s in specs if s.role == "pool" and s.pool == pool]
            self.assertIn(len(relays), (1, 2))
            self.assertEqual({n for n, _ in producer.local}, {r.name for r in relays})
            self.assertEqual({r.side for r in relays}, {producer.side})
        stake = {side: sum(crowd.WEIGHTS[p.pool] for p in producers if p.side == side)
                 for side in (1, 2)}
        self.assertEqual(stake, {1: 70, 2: 30})
        for side in (1, 2):
            self.assertTrue(any(s.role == "backbone" and s.side == side for s in specs))
        # Each relay can reach a producer through the topologies, and legacy files only on the
        # nodes that read them.
        for spec in specs:
            names = [n for n, _ in spec.local] + spec.public + spec.bootstrap
            self.assertTrue(names, spec.name)
            self.assertNotIn(spec.name, names)
            self.assertTrue(set(names) <= set(by_name))
            if spec.style == "vector":
                self.assertIn(spec.kind, ("marrow-run", "stock-10.1.4"))
                self.assertEqual(list(crowd.topology_of(spec, by_name)), ["Producers"])
        self.assertEqual(sorted(s.kind.split("-")[0] for s in specs if s.slow), ["marrow", "stock"])

    def test_small_crowd_has_every_kind(self):
        specs = crowd.layout(12, 5, 1, 1, 150)
        relays = [s for s in specs if s.role not in ("producer", "joiner")]
        self.assertEqual(len(relays), 12)
        self.assertEqual({s.kind for s in relays}, set(crowd.KINDS))


class Timetable(unittest.TestCase):
    def test_a_stop_leaves_the_producers_able_to_forge_and_a_split_heals(self):
        for small, cycles in ((True, 1), (False, 1), (False, 6)):
            k, epoch, events = crowd.schedule(small, cycles)
            times = [t for t, _ in events]
            self.assertEqual(times, sorted(times))
            window = 3 * k / crowd.F
            self.assertGreaterEqual(epoch, window)
            self.assertGreater(epoch, 4 * k / crowd.F)  # Dingo refuses a shorter one
            stops = [(a, b) for (a, x), (b, y) in zip(events, events[1:]) if x == "stop"]
            splits = [(a, b) for (a, x), (b, y) in zip(events, events[1:]) if x == "split"]
            self.assertEqual(len(stops), cycles)
            for start, end in stops:
                self.assertGreaterEqual(window - (end - start), 100)  # a gap before and a restart
            for start, end in splits:
                self.assertLess(2 * (end - start) * crowd.F * 0.3, k)  # blocks of the small side


class Capture(unittest.TestCase):
    """Segments of a connection from 11.1.1.7 to 11.2.1.8:3001."""

    def setUp(self):
        self.events, self.cut = [], False
        self.dissector = crowd.Dissector(self.events.append,
                                         lambda t, src, dst: self.cut and src != dst)
        self.client, self.server = ("11.1.1.7", 40000), ("11.2.1.8", 3001)
        self.seq = {self.client: 0xFFFFFF00, self.server: 500}
        self.send(self.client, b"", 0x02)
        self.send(self.server, b"", 0x12)

    def segment(self, side, data, flags=0x18):
        """A segment at the current sequence number of `side`, which advances."""
        other = self.server if side == self.client else self.client
        seq = self.seq[side]
        self.seq[side] = (seq + len(data) + bool(flags & 0x02)) & 0xFFFFFFFF
        return (1.0, *side, *other, seq, flags, data)

    def send(self, side, data, flags=0x18):
        self.dissector.packet(*self.segment(side, data, flags))

    def of(self, kind):
        return [e for e in self.events if e[0] == kind]

    def test_headers_and_bodies_of_segments_out_of_order(self):
        header = peers.encode([[5, 77, bytes(32), b"k" * 32], b"s" * 64])
        digest = peers.blake2b(header).hex()
        bodies = [peers.encode({2: 5}), peers.encode({2: 6})]
        block = array(peers.encode(6), array(header, array(*bodies), array(), peers.encode({}),
                                             array()))
        announce = array(peers.encode(2), array(peers.encode(6), tagged(header)),
                         peers.encode([[77, bytes(32)], 5]))
        body = array(peers.encode(4), tagged(block))
        data = sdu(2, announce, True) + sdu(3, body[:100], True) + sdu(3, body[100:], True)
        first, second, third = (self.segment(self.server, data[a:b])
                                for a, b in ((0, 30), (30, 90), (90, len(data))))
        for packet in (first, third, first, second, third):  # a gap and retransmissions
            self.dissector.packet(*packet)
        self.assertEqual(self.of("a"), [["a", 1.0, "11.2.1.8", digest]])
        self.assertEqual(self.of("H"), [["H", digest, 77, 5, peers.blake2b(b"k" * 32, 28).hex()]])
        self.assertEqual(self.of("b"), [["b", 1.0, "11.1.1.7", "11.2.1.8", digest]])
        self.assertEqual(self.of("B"), [["B", digest, 77, 5,
                                         [peers.blake2b(b).hex() for b in bodies]]])

    def test_transactions_and_shared_addresses(self):
        body = peers.encode({2: 7})
        tx = array(body, peers.encode({}), peers.encode(True), b"\xf6")
        replies = b"\x82\x03\x9f" + array(peers.encode(6), tagged(tx)) + b"\xff"
        self.send(self.client, sdu(4, replies))
        word = int.from_bytes(socket.inet_aton("11.1.1.9"), "little")
        self.send(self.server, sdu(10, peers.encode([1, [[0, word, 3001]]]), True))
        self.assertEqual(self.of("x"), [["x", 1.0, 1, "11.1.1.7", "11.2.1.8",
                                         [peers.blake2b(body).hex()]]])
        self.assertEqual(self.of("s")[0][4], [["11.1.1.9", "9.1.1.11", 3001]])

    def test_hot_sessions_end_with_done_or_the_connection(self):
        self.send(self.client, sdu(2, peers.encode([0])))
        self.send(self.client, sdu(2, peers.encode([0])))
        self.send(self.client, sdu(2, peers.encode([7])))
        self.send(self.client, sdu(2, peers.encode([4, [[]]])))
        self.send(self.client, b"", 0x04)
        self.assertEqual([e[5] for e in self.of("h")], [1, 0, 1, 0])

    def test_the_split_drops_segments_until_they_are_sent_again(self):
        data = sdu(2, peers.encode([0]))
        packet = self.segment(self.client, data)
        self.cut = True
        self.dissector.packet(*packet)
        self.assertEqual(self.of("h"), [])
        self.cut = False
        self.dissector.packet(*packet)
        self.assertEqual(len(self.of("h")), 1)


class Measures(unittest.TestCase):
    def test_delays_from_the_first_sending_to_each_relay_at_the_tip(self):
        trace = crowd.Trace([["a", 10.0, "P", "h"], ["a", 10.5, "R", "h"], ["a", 11.0, "P2", "h"],
                             ["b", 10.3, "R", "P", "h"], ["b", 10.4, "R", "Q", "h"]])
        synced = {"R": [[0, None]], "S": [[0, None]], "T": [[10.2, None]]}
        delays = {"P": 0.01, "P2": 0.0, "R": 0.02, "S": 0.0, "T": 0.0}
        out = crowd.propagation(trace, ["h"], synced, delays, ["P", "P2"])
        (born, delay, copies), = out["R"]
        self.assertAlmostEqual(born, 9.99)
        self.assertAlmostEqual(delay, 10.48 - 9.99)
        self.assertEqual(copies, 2)
        self.assertEqual(out["S"], [(born, None, 0)])
        self.assertEqual(out["T"], [])

    def test_a_transaction_sent_again(self):
        txs = [(1.0, 1, "A", "B", ["t", "u"]), (2.0, 1, "A", "B", ["t"]),
               (3.0, 2, "A", "B", ["u"]), (4.0, 3, "A", "C", ["t"])]
        same, rolled, across = crowd.repeated(txs)
        self.assertEqual((same, rolled, across), ({(1, "A", "t"): 2}, 0, 1))
        same, rolled, _ = crowd.repeated(txs, {"t"})  # it came back after a rollback
        self.assertEqual((same, rolled), ({}, 1))

    def test_an_address_that_nobody_can_dial(self):
        shares = [(1.0, "A", "B", [["11.1.1.9", "9.1.1.11", 3001], ["11.1.1.9", "-", 40000],
                                   ["9.1.1.11", "11.1.1.9", 3001]])]
        total, bad, ports, examples = crowd.undialable(shares, {"11.1.1.9"})
        self.assertEqual((total["A"], bad["A"], dict(ports)), (3, 2, {"11.1.1.9": 1}))
        self.assertEqual([e["why"] for e in examples], ["random port", "reversed bytes"])


class DeadPeers(unittest.TestCase):
    def test_the_time_that_each_peer_takes_to_close_a_node_that_vanished(self):
        links = {1: [0, 10, "A", "B"], 2: [0, None, "B", "C"], 3: [6, 8, "D", "B"],
                 4: [0, 3, "E", "B"]}
        active = {ip: [(0, None)] for ip in "ABCDE"}
        self.assertEqual(dict(crowd.dead_drops(links, [(5, "B")], active)), {"A": [5], "C": [None]})
        active["A"] = [(0, 5.1)]
        self.assertEqual(dict(crowd.dead_drops(links, [(5, "B")], active)), {"C": [None]})


class Recovery(unittest.TestCase):
    def test_a_restarted_relay_needs_new_chain_data_even_if_it_kept_the_tip(self):
        lab = object.__new__(crowd.Crowd)
        lab.start, lab.pending, lab.reached, lab.next_progress = 0, {}, [], float("inf")
        point = {"block": 4, "hash": "old", "slot": 0}
        lab.reference_tip = lambda: point
        member = crowd.Member(types.SimpleNamespace(name="r01"), 1, Path("."))
        member.follower = types.SimpleNamespace(tip=lambda: point, caught_up=True)
        lab.members = {"r01": member}
        lab.start_member = lambda m: setattr(m, "up", True)
        member.node = types.SimpleNamespace(process=types.SimpleNamespace(poll=lambda: None))
        lab.event_back([member])
        lab.tick()
        self.assertEqual(lab.reached, [])
        point.update(block=5, hash="new", slot=lab.pending["r01"][2] + 1)
        lab.tick()
        self.assertEqual([(event, name) for event, _, name, _ in lab.reached], [("restart", "r01")])

    def test_a_planned_departure_cannot_erase_an_unfinished_recovery(self):
        lab = object.__new__(crowd.Crowd)
        lab.start, lab.pending, lab.reached = 100, {"r": ("restart", 104, None)}, []
        member = crowd.Member(types.SimpleNamespace(name="r"), 1, Path("."))
        member.up = True
        member.follower = types.SimpleNamespace(stop=lambda: None)
        member.node = types.SimpleNamespace(process=types.SimpleNamespace(
            send_signal=lambda _: None, wait=lambda timeout: 0))
        lab.stop_members([member])
        self.assertEqual(lab.reached, [["restart", 4, "r", None]])


class PeerFaults(unittest.TestCase):
    def test_relays_of_the_silent_upstream_and_stock_controls_of_the_lone_producer(self):
        specs = crowd.layout(50, 6, 1, 4, 300)
        silent = [s for s in specs if s.silent]
        self.assertEqual({s.kind for s in silent}, set(crowd.KINDS))
        self.assertFalse(any(s.style == "vector" or s.slow or s.role != "community"
                             for s in silent))
        lone = specs[crowd.LONE].name
        rooted = [s for s in specs if s.role != "producer" and (lone, False) in s.local]
        self.assertTrue(any(s.kind.startswith("stock") and s.bootstrap for s in rooted))
        self.assertTrue(any(s.silent for s in crowd.layout(12, 5, 1, 1, 150)))
        self.assertTrue(any(s.kind.startswith("stock") and s.style == "cardano" and not s.slow
                            and s.role == "community" for s in specs))

    def test_the_silent_upstream_stops_after_it_told_the_client_to_wait(self):
        client, server = socket.socketpair()
        entry = ["11.1.1.9", 1.0, None, None]
        thread = threading.Thread(target=crowd.answer, args=(server, entry, lambda: 7))
        thread.start()
        point = array(peers.encode(5), peers.encode(b"h" * 32))
        versions = peers.prefix(5, 1) + peers.encode(14) + peers.encode(0)
        next_request = sdu(2, array(peers.encode(0)))
        client.sendall(sdu(0, array(peers.encode(0), versions))
                       + sdu(2, array(peers.encode(4), array(point, array())))
                       + next_request * 3 + sdu(8, array(peers.encode(0), peers.encode(99))))
        tip = array(point, peers.encode(7))
        expected = b"".join(sdu(protocol, payload, True) for protocol, payload in (
            (0, array(peers.encode(1), peers.encode(14),
                      peers.prefix(4, 4) + peers.encode(crowd.MAGIC) + b"\xf4\x00\xf4")),
            (2, array(peers.encode(5), point, tip)), (2, array(peers.encode(3), point, tip)),
            (2, array(peers.encode(1))), (8, array(peers.encode(1), peers.encode(99)))))
        got = b""
        client.settimeout(5)
        while len(got) < len(expected):
            got += client.recv(4096)
        self.assertEqual(got, expected)
        client.close()
        thread.join(5)
        self.assertLessEqual(entry[2], entry[3])

    def test_waits_for_the_silent_upstream_and_the_lone_producer(self):
        links = [["R", 0, 10.0, 145.0], ["R", 150, 160.0, None], ["R", 0, 10.0, 1200.0]]
        got = crowd.silent_waits(links, {"R": "marrow-run"}, [(1190, 1300)], 2000.0)
        self.assertEqual(got["marrow-run"], {"connections": 3, "waits": [135.0], "open": [1840.0]})
        nodes = {"p": {"ip": "P", "local": [], "role": "producer"},
                 "r": {"ip": "R", "local": [["p", False]], "role": "community",
                       "kind": "stock-10.5.3", "bootstrap": ["b"]}}
        rows = {"r": [{"t": t, "peers": seen} for t, seen in
                      ((900, ["P"]), (1210, []), (1300, ["P"]), (1400, ["P"]))]}
        self.assertEqual(crowd.lone_relays(nodes, rows, "p", [(0, 1500)], 0)["r"], {
            "kind": "stock-10.5.3", "trustable": False, "bootstrap": True,
            "connected_late_in_a_stop": 1.0, "first_without_it_s": 1210})

    def test_connections_by_the_relay_that_opened_them(self):
        trace = crowd.Trace([["o", 10.0, 1, "R", 40000, "P", 3001],
                             ["o", 10.0, 2, "R", 3001, "Q", 3001], ["c", 105.0, 2],
                             ["o", 11.0, 3, "H", 5, "R", 3001]])
        self.assertEqual(crowd.dialed(trace, {"R": "marrow-run"}, [100.0]), {"marrow-run": {
            "opened": 2, "from_another_port": 1, "closed_in_the_minute_after_a_stop": 1}})


class Report(unittest.TestCase):
    def test_a_run_of_one_producer_and_one_relay(self):
        def node(name, kind, role, ip, local):
            return {"name": name, "kind": kind, "role": role, "style": "cardano", "side": 1,
                    "ip": ip, "pool": 0, "slow": False, "delay": 0.0, "local": local,
                    "ran": [[1000, None]], "synced": [[1000, None]]}

        record = {
            "args": {"seed": 1, "relays": 1, "producers": 1, "k": 6, "epoch": 560, "cycles": 1,
                     "small": True, "slow_rate": "256kbit"},
            "start": 1000.0, "settle": 10, "targets": {"cardano": {}},
            "nodes": [node("producer1", "stock-10.5.3", "producer", "P", []),
                      node("r01", "marrow-run", "pool", "R", [["producer1", 1]])],
            "timeline": [[0, "start"]], "reached": [["start", 0, "r01", 4.0]], "unplugs": [],
            "agreements": [{"after": "the end", "behind": [], "equal": True}], "crashes": [],
            "payments": [{"id": tx, "t": 10, "status": "accepted", "node": "r01",
                          "kind": "marrow-run"} for tx in ("t1", "t2")],
            "chain": [{"hash": "h1", "slot": 30}, {"hash": "h2", "slot": 40}],
        }
        samples = [{"t": t, "node": "r01", "incarnation": 1, "rss": 25.0, "cpu": 1.0, "fds": 40,
                    "peers": ["P"], "metrics": {"hot": 1}} for t in (1030, 1100, 1200)]
        events = [["a", 1030.0, "P", "h1"], ["a", 1030.25, "R", "h1"], ["a", 1040.0, "P", "h2"],
                  ["B", "h1", 30, 1, ["t1"]], ["H", "h2", 40, 2, "x"]]
        report, checks = crowd.report_of(record, samples, crowd.Trace(events))
        kind = report["kinds"]["marrow-run"]
        self.assertEqual(kind["blocks_missed"], 1)
        self.assertEqual(kind["delay_ms"]["p50"], 250)
        self.assertEqual(kind["local_roots_held"], 1.0)
        self.assertEqual(report["payments"]["on_chain"], 1)
        self.assertEqual(report["payments"]["in_no_block"], 1)
        self.assertFalse(checks["every accepted payment reached a block"])
        self.assertTrue(checks["marrow-run: every relay reached the tip after each event"])
        self.assertIn("marrow-run", crowd.table(report))

        # A slow link is not a sample of a normal link. Only the first
        # relay was up for both blocks. The second was still catching up.
        slow = node("r02", "marrow-run", "community", "S", [["producer1", True]])
        slow.update(slow=True, ran=[[1035, None]], synced=[[1036, None]])
        record["nodes"].append(slow)
        record["reached"].append(["heal", 35, "r02", None])
        record["payments"] = []
        events.extend([["a", 1047, "S", "h2"], ["a", 1046, "R", "h2"],
                       ["n", 1045, [["R", "rx", 3, 2048], ["S", "rx", 3, 2048]]]])
        samples.append({**samples[0], "node": "r02", "t": 1035.5, "peers": []})
        report, checks = crowd.report_of(record, samples, crowd.Trace(events))
        kind = report["kinds"]["marrow-run"]
        self.assertFalse(checks["at least one payment was accepted"])
        self.assertFalse(checks["marrow-run: every relay reached the tip after each event"])
        self.assertIn("r02", kind["local_roots_lost"])
        self.assertEqual(kind["delay_ms"]["max"], 6000)
        self.assertEqual(kind["delay_ms_slow"]["max"], 7000)
        self.assertEqual(kind["late_steady_normal"], ["r01"])
        self.assertEqual(kind["kb_per_block_slow"]["p50"], 2)


if __name__ == "__main__":
    unittest.main()
