#!/usr/bin/env python3
"""Rebuild the header vectors from their pinned source and compare the recorded context with
public chain data. Needs network access. Run from the repository root:

    python3 fixtures/headers/fetch.py
"""
import json
import re
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
# gouroboros v0.229.0 test vectors (Apache-2.0).
SOURCE = (
    "https://raw.githubusercontent.com/blinklabs-io/gouroboros/"
    "e184662b54ee9da98c0ee7ca961c5594c01928a0/ledger/verify_block_test.go"
)
KOIOS = "https://api.koios.rest/api/v1"
GENESIS = "https://book.play.dev.cardano.org/environments/mainnet/shelley-genesis.json"
CASES = {
    "mainnet-conway-10882991": "TestVerifyBlockBody success, 34 items",
    "mainnet-babbage-10558501": "TestVerifyBlockBody success, Babbage protocol major 8",
}


def fetch(url, body=None):
    headers = {"user-agent": "marrow-fixtures", "accept": "application/json"}
    data = None
    if body is not None:
        headers["content-type"] = "application/json"
        data = json.dumps(body).encode()
    with urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=60) as response:
        return response.read()


def check(name, field, recorded, found):
    if recorded != found:
        raise SystemExit(f"{name}: {field} is {found!r}, the context records {recorded!r}")


def main():
    source = fetch(SOURCE).decode()
    genesis = json.loads(fetch(GENESIS))
    for name, case in CASES.items():
        context = json.loads((HERE / f"{name}.json").read_text())
        vector = re.search(
            re.escape(f'"{case}"') + r'.*?HeaderCbor:\s+"([0-9a-f]+)".*?Eta0:\s+"([0-9a-f]+)"',
            source,
            re.S,
        )
        if vector is None:
            raise SystemExit(f"{name}: test case not found in {SOURCE}")
        header = bytes.fromhex(vector[1])
        check(name, "epoch_nonce (source)", context["epoch_nonce"], vector[2])
        check(name, "slots_per_kes_period", context["slots_per_kes_period"], genesis["slotsPerKESPeriod"])
        check(name, "max_kes_evolutions", context["max_kes_evolutions"], genesis["maxKESEvolutions"])

        block = json.loads(fetch(f"{KOIOS}/blocks?block_height=eq.{context['block_number']}"))[0]
        check(name, "header_hash", context["header_hash"], block["hash"])
        check(name, "slot", context["slot"], block["abs_slot"])
        check(name, "epoch", context["epoch"], block["epoch_no"])
        check(name, "opcert_counter", context["opcert_counter"], block["op_cert_counter"])

        params = json.loads(fetch(f"{KOIOS}/epoch_params?_epoch_no={context['epoch']}"))[0]
        check(name, "epoch_nonce (Koios)", context["epoch_nonce"], params["nonce"])

        pool = json.loads(fetch(f"{KOIOS}/pool_info", {"_pool_bech32_ids": [block["pool"]]}))[0]
        check(name, "pool_id", context["pool_id"], pool["pool_id_hex"])

        updates = json.loads(fetch(f"{KOIOS}/pool_updates?_pool_bech32={block['pool']}"))
        registrations = [
            update for update in updates
            if update["update_type"] == "registration" and update["active_epoch_no"] <= context["epoch"]
        ]
        latest = max(registrations, key=lambda update: update["block_time"])
        check(name, "vrf_key_hash", context["vrf_key_hash"], latest["vrf_key_hash"])

        path = HERE / f"{name}.cbor"
        if path.exists():
            check(name, "header bytes", path.read_bytes().hex(), header.hex())
        else:
            path.write_bytes(header)
        print(f"{name}: {len(header)} header bytes and context match the public sources")


if __name__ == "__main__":
    main()
