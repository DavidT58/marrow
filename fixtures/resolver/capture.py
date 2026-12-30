#!/usr/bin/env python3
"""Records the replies of BIND 9 to the queries of pkg/resolver, for its loopback tests.

The queries match the resolver's bytes (recursion desired, one question, EDNS0 with 1232 bytes).
Run it only in an isolated network namespace; `named` comes from an unpacked bind9 package:

    unshare --user --map-current-user --keep-caps --net bash -c \\
      'ip link set lo up; python3 fixtures/resolver/capture.py --named .../usr/sbin/named'
"""
import argparse
import pathlib
import socket
import struct
import subprocess
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
PORT = 5353
TYPES = {"A": 1, "AAAA": 28, "SRV": 33}
NAMES = [
    "relay.lab.test",
    "v4only.lab.test",
    "v6only.lab.test",
    "chain.lab.test",
    "outside.lab.test",
    "relay.other.test",
    "dangling.lab.test",
    "loop.lab.test",
    "missing.lab.test",
    "empty.lab.test",
    "big.lab.test",
    "refused.invalid",
]
QUESTIONS = [(name, qtype) for name in NAMES for qtype in ("A", "AAAA")] + [
    ("_cardano._tcp.lab.test", "SRV"),
    ("_none._tcp.lab.test", "SRV"),
]


def query(name, qtype):
    wire = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"
    header = struct.pack(">6H", 0x1234, 0x0100, 1, 0, 0, 1)
    opt = b"\0" + struct.pack(">HHIH", 41, 1232, 0, 0)
    return header + wire + struct.pack(">HH", TYPES[qtype], 1) + opt


def over_udp(message):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        s.sendto(message, ("127.0.0.1", PORT))
        return s.recv(65535)


def over_tcp(message):
    with socket.create_connection(("127.0.0.1", PORT), timeout=2) as s:
        s.sendall(struct.pack(">H", len(message)) + message)
        data = b""
        while len(data) < 2 or len(data) < 2 + struct.unpack(">H", data[:2])[0]:
            chunk = s.recv(65537)
            if not chunk:
                raise EOFError("closed")
            data += chunk
        return data[2:]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--named", required=True)
    args = parser.parse_args()
    out = HERE / "replies"
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        work = pathlib.Path(work)
        zones = "".join(
            f'zone "{zone}" {{ type master; file "{HERE / (zone + ".zone")}"; }};\n'
            for zone in ("lab.test", "other.test")
        )
        (work / "named.conf").write_text(
            f'options {{ directory "{work}"; listen-on port {PORT} {{ 127.0.0.1; }};\n'
            "listen-on-v6 { none; }; recursion no; dnssec-validation no; pid-file none;\n"
            f'session-keyfile "{work}/session.key"; }};\ncontrols {{ }};\n' + zones
        )
        log = open(work / "named.log", "w")
        named = subprocess.Popen([args.named, "-g", "-n", "1", "-c", str(work / "named.conf")], stderr=log)
        try:
            for _ in range(100):
                try:
                    over_udp(query("lab.test", "A"))
                    break
                except (ConnectionRefusedError, socket.timeout):
                    time.sleep(0.05)
            for name, qtype in QUESTIONS:
                message = query(name, qtype)
                reply = over_udp(message)
                (out / f"{name}-{qtype}.udp").write_bytes(reply)
                rcode, truncated = reply[3] & 15, bool(reply[2] & 2)
                counts = struct.unpack(">3H", reply[6:12])
                line = f"{name} {qtype}: rcode {rcode} truncated {int(truncated)} counts {counts} {len(reply)} bytes"
                if truncated:
                    full = over_tcp(message)
                    (out / f"{name}-{qtype}.tcp").write_bytes(full)
                    line += f"; tcp counts {struct.unpack('>3H', full[6:12])} {len(full)} bytes"
                print(line)
        finally:
            named.terminate()
            named.wait()
            log.close()
            errors = [l for l in (work / "named.log").read_text().splitlines() if "error" in l.lower()]
            print("\n".join(errors[:10]))


if __name__ == "__main__":
    main()
