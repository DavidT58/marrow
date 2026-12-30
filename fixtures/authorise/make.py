#!/usr/bin/env python3
"""Recompute the expected witnesses of fixtures/authorise/cases.json from the raw bytes of each
case, without the Blood package. Run from the repository root:

    python3 fixtures/authorise/make.py

Each case is one transaction of a public Vector chain, named by network, slot and position: its
body and witness set, the outputs that its inputs and collateral spend (block kind and bytes, as
the chain holds them; a Byron genesis output holds only its address) and, where the body has an
update proposal, the genesis delegations of the network's Shelley genesis file. For each case
this script writes `keys`, the key hashes and Byron address roots that must sign, and `scripts`,
the (purpose, index, hash) of each script that must run, in redeemer tag order. It reads the
rules of `getShelleyWitsVKeyNeededNoGov`, `getConwayWitsVKeyNeeded` and `getConwayScriptsNeeded`,
and checks that every redeemer of the witness set stands at a needed script.
"""
import hashlib
import json
from pathlib import Path

CASES = Path(__file__).resolve().parent / "cases.json"


def decode(b, at=0):
    """The CBOR item at `at` as (value, end). Maps are lists of pairs; a tag is (tag, value)."""
    ib = b[at]
    major, ai = ib >> 5, ib & 31
    at += 1
    if ai < 24:
        n = ai
    elif ai == 31:
        n = None
    else:
        size = 1 << (ai - 24)
        n = int.from_bytes(b[at:at + size], "big")
        at += size
    if major == 0:
        return n, at
    if major == 1:
        return -1 - n, at
    if major in (2, 3):
        if n is None:
            parts = []
            while b[at] != 0xFF:
                part, at = decode(b, at)
                parts.append(part)
            return b"".join(parts), at + 1
        return b[at:at + n], at + n
    if major in (4, 5):
        items = []
        count = None if n is None else n * (2 if major == 5 else 1)
        while (count is None and b[at] != 0xFF) or (count is not None and len(items) < count):
            item, at = decode(b, at)
            items.append(item)
        if count is None:
            at += 1
        if major == 5:
            return list(zip(items[0::2], items[1::2])), at
        return items, at
    if major == 6:
        value, at = decode(b, at)
        return ("tag", n, value), at
    return {20: False, 21: True, 22: None}.get(n, n), at


def untag(value):
    return value[2] if isinstance(value, tuple) and value[0] == "tag" else value


def payment(kind, raw):
    """The payment credential (is_script, hash) of a stored output."""
    if kind == 1:
        address = raw
    else:
        output, _ = decode(raw)
        address = output[0] if not isinstance(output[0], tuple) else dict(output)[0]
    if address[0] == 0x82:  # Byron: [#6.24(bytes [root, attributes, type]), crc]
        (envelope, _) = decode(address)
        body, _ = decode(envelope[0][2])
        return False, body[0]
    return bool(address[0] & 0x10), address[1:29]


def credential(value):
    tag, key_hash = value
    return tag == 1, key_hash


def certificate(value):
    """The credentials that must witness one certificate."""
    tag = value[0]
    if tag == 0 or tag == 6:
        return []
    if tag == 3:
        operator, owners = value[1], untag(value[7])
        return [(False, operator)] + [(False, owner) for owner in owners]
    if tag == 4:
        return [(False, value[1])]
    if tag == 5:
        return [(False, value[1])]
    return [credential(value[1])]


def reward_order(account):
    """The ledger order of reward accounts: network, then scripts before keys, then hash."""
    header = account[0]
    return header & 1, 0 if header & 0x10 else 1, account[1:]


def voter_order(voter):
    tag, key_hash = voter
    kind = {0: 0, 1: 0, 2: 1, 3: 1, 4: 2}[tag]
    script = tag in (1, 3)
    return kind, 0 if script else 1, key_hash


def expected(case):
    body = bytes.fromhex(case["body"])
    fields, _ = decode(body)
    fields = dict(fields)
    witnesses = dict(decode(bytes.fromhex(case["witnesses"]))[0])
    outputs = {name: [(o["kind"], bytes.fromhex(o["output"])) for o in case[name]]
               for name in ("spent", "collateral")}
    keys, scripts = set(), []

    def need(cred, purpose, index):
        script, key_hash = cred
        if script:
            scripts.append([purpose, index, key_hash.hex()])
        else:
            keys.add(key_hash)

    for index, (kind, raw) in enumerate(outputs["spent"]):
        need(payment(kind, raw), 0, index)
    for kind, raw in outputs["collateral"]:
        script, key_hash = payment(kind, raw)
        if not script:
            keys.add(key_hash)
    for index, (policy, _) in enumerate(sorted(fields.get(9, []))):
        scripts.append([1, index, policy.hex()])
    certificates = untag(fields.get(4, []))
    for index, value in enumerate(certificates):
        for cred in certificate(value):
            need(cred, 2, index)
    for index, (account, _) in enumerate(sorted(fields.get(5, []), key=lambda w: reward_order(w[0]))):
        need((bool(account[0] & 0x10), account[1:]), 3, index)
    voters = sorted((tuple(voter) for voter, _ in fields.get(19, [])), key=voter_order)
    for index, (tag, key_hash) in enumerate(voters):
        need((tag in (1, 3), key_hash), 4, index)
    for index, proposal in enumerate(untag(fields.get(20, []))):
        action = proposal[2]
        policy = action[3] if action[0] == 0 else action[2] if action[0] == 2 else None
        if policy is not None:
            scripts.append([5, index, policy.hex()])
    if 6 in fields:
        delegates = {bytes.fromhex(d["genesis"]): bytes.fromhex(d["delegate"]) for d in case["delegates"]}
        for genesis, _ in fields[6][0]:
            if genesis in delegates:
                keys.add(delegates[genesis])
    keys.update(untag(fields.get(14, [])))
    scripts.sort(key=lambda s: (s[0], s[1]))

    # Every redeemer stands at a needed script.
    redeemers = witnesses.get(5, [])
    if redeemers and isinstance(redeemers[0], list):
        pointers = {(r[0], r[1]) for r in redeemers}
    else:
        pointers = {tuple(key) for key, _ in redeemers}
    missing = pointers - {(purpose, index) for purpose, index, _ in scripts}
    assert not missing, (case["name"], missing)
    return sorted(k.hex() for k in keys), [dict(zip(("purpose", "index", "hash"), s)) for s in scripts]


def main():
    cases = json.loads(CASES.read_text())
    for case in cases:
        case["keys"], case["scripts"] = expected(case)
        print(case["name"], len(case["keys"]), "keys", len(case["scripts"]), "scripts")
    CASES.write_text(json.dumps(cases, indent=1) + "\n")


if __name__ == "__main__":
    main()
