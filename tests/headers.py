#!/usr/bin/env python3
"""Check the built header proof executable (pkg/headercheck) against real mainnet headers.

    python3 tests/headers.py <headercheck-binary>
"""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "headers"
NAMES = ("mainnet-conway-10882991", "mainnet-babbage-10558501")

# Payload offsets and the CBOR heads before them, identical in both vectors.
BODY_HASH = (268, b"\x58\x20")
VRF_PROOF = (183, b"\x58\x50")
OPCERT_SIGNATURE = (341, b"\x58\x40")
KES_SIGNATURE = (411, b"\x59\x01\xc0")

# Definite arrays (start, end, head) in both vectors.
HEADER_BODY = (1, 408, 0x8A)
VRF_CERTIFICATE = (114, 263, 0x82)
OPERATIONAL_CERTIFICATE = (300, 405, 0x84)
PROTOCOL_VERSION = (405, 408, 0x82)


def flip(header, field):
    offset, head = field
    assert header[offset - len(head):offset] == head, "the vector layout changed"
    return header[:offset] + bytes([header[offset] ^ 1]) + header[offset + 1:]


def indefinite(header, span):
    start, end, head = span
    assert header[start] == head, "the vector layout changed"
    return header[:start] + b"\x9f" + header[start + 1:end] + b"\xff" + header[end:]


def accepted(context, block_hash):
    return (
        f"accepted block={context['block_number']} slot={context['slot']} "
        f"protocol={context['protocol_version']} opcert_counter={context['opcert_counter']} "
        f"kes_evolution={context['kes_evolution']} hash={block_hash}\n"
    )


class Harness:
    def __init__(self, binary, directory):
        self.binary = binary
        self.directory = Path(directory)
        self.passed = 0

    def run(self, label, header, context, status, output):
        header_path = self.directory / "header.cbor"
        context_path = self.directory / "context.json"
        header_path.write_bytes(header)
        context_path.write_text(context if isinstance(context, str) else json.dumps(context))
        return self.check(label, [header_path, context_path], status, output)

    def check(self, label, arguments, status, output):
        done = subprocess.run(
            [self.binary, *arguments], capture_output=True, text=True, timeout=30, check=False
        )
        text = done.stdout if status == 0 else done.stderr
        if done.returncode != status or not text.startswith(output):
            raise SystemExit(
                f"FAIL {label}: expected status {status} and '{output}', got status "
                f"{done.returncode}, stdout {done.stdout!r}, stderr {done.stderr!r}"
            )
        self.passed += 1
        print(f"ok {label}: {text.strip()}")
        return text


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 tests/headers.py <headercheck-binary>")
    vectors = {
        name: ((FIXTURES / f"{name}.cbor").read_bytes(), json.loads((FIXTURES / f"{name}.json").read_text()))
        for name in NAMES
    }
    with tempfile.TemporaryDirectory(prefix="marrow-headers-") as directory:
        harness = Harness(sys.argv[1], directory)
        for name, (header, context) in vectors.items():
            other = vectors[NAMES[1] if name == NAMES[0] else NAMES[0]][1]
            harness.run(f"{name}: the accepted mainnet header", header, context, 0, accepted(context, context["header_hash"]))
            # The reference reads these two arrays with its record decoder, so it also accepts an
            # indefinite length. The signature covers the canonical body, the hash these bytes.
            for label, changed in (
                ("indefinite operational certificate", indefinite(header, OPERATIONAL_CERTIFICATE)),
                ("indefinite protocol version", indefinite(header, PROTOCOL_VERSION)),
            ):
                block_hash = hashlib.blake2b(changed, digest_size=32).hexdigest()
                harness.run(f"{name}: {label}", changed, context, 0, accepted(context, block_hash))
            for label, changed, refusal in (
                ("changed signed message", flip(header, BODY_HASH), "BadKesSignature"),
                ("changed VRF proof in the signed body", flip(header, VRF_PROOF), "BadKesSignature"),
                ("changed KES signature", flip(header, KES_SIGNATURE), "BadKesSignature"),
                ("changed certificate signature", flip(header, OPCERT_SIGNATURE), "BadOperationalCertificate"),
                # Node 10 reads a minor version above 32 bits: only the signature refuses the change.
                ("minor protocol version above 32 bits", header[:407] + b"\x1b" + (1 << 32).to_bytes(8) + header[408:],
                 "BadKesSignature"),
            ):
                harness.run(f"{name}: {label}", changed, context, 1, f"refused Refusal.{refusal}\n")
            evolution = context["kes_evolution"]
            for label, changes, refusal in (
                ("wrong epoch nonce", {"epoch_nonce": other["epoch_nonce"]}, "BadVrfProof"),
                ("another pool", {"pool_id": other["pool_id"]}, "WrongIssuer"),
                ("another registered VRF key", {"vrf_key_hash": other["vrf_key_hash"]}, "WrongVrfKey"),
                ("expired certificate", {"max_kes_evolutions": evolution}, "KesPeriodOutOfRange"),
                ("slot before the certificate", {"slots_per_kes_period": 200_000}, "KesPeriodOutOfRange"),
                ("wrong KES period length", {"slots_per_kes_period": 129_000}, "BadKesSignature"),
            ):
                harness.run(f"{name}: {label}", header, context | changes, 1, f"refused Refusal.{refusal}\n")
            certificate = indefinite(header, OPERATIONAL_CERTIFICATE)
            for label, malformed in (
                ("truncated", header[:-1]),
                ("trailing byte", header + b"\x00"),
                ("outer array of three", b"\x83" + header[1:]),
                ("indefinite outer array", b"\x9f" + header[1:] + b"\xff"),
                ("unknown protocol major", header[:406] + b"\x0e" + header[407:]),
                ("negative protocol minor", header[:407] + b"\x20" + header[408:]),
                ("indefinite header body", indefinite(header, HEADER_BODY)),
                ("indefinite VRF certificate", indefinite(header, VRF_CERTIFICATE)),
                ("indefinite certificate without a break", header[:300] + b"\x9f" + header[301:]),
                ("indefinite certificate with five items", certificate[:405] + b"\x00" + certificate[405:]),
                ("447-byte KES signature", header[:408] + b"\x59\x01\xbf" + header[411:-1]),
                ("not CBOR for a header", b"marrow"),
                ("empty", b""),
                ("oversized", header + bytes(65_536)),
            ):
                harness.run(f"{name}: {label}", malformed, context, 1, "refused Malformed at byte ")

        header, context = vectors[NAMES[0]]
        harness.run("context that is not JSON", header, "{", 2, "bad context: ")
        harness.run("context without a nonce", header, {k: v for k, v in context.items() if k != "epoch_nonce"}, 2, "bad context: ")
        harness.run("context nonce that is not hex", header, context | {"epoch_nonce": "z" * 64}, 2, "bad context: epoch_nonce is not hex\n")
        harness.run("context with a zero KES period", header, context | {"slots_per_kes_period": 0}, 2, "bad context: slots_per_kes_period is 0\n")
        missing = Path(directory) / "missing.cbor"
        harness.check("missing header file", [missing, FIXTURES / f"{NAMES[0]}.json"], 2, "cannot use ")
        harness.check("missing argument", [FIXTURES / f"{NAMES[0]}.cbor"], 2, "usage: ")
    print(f"PASS: {harness.passed} header checks")


if __name__ == "__main__":
    main()
