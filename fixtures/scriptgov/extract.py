#!/usr/bin/env python3
"""Writes translations.cbor, the reference vectors of pkg/scriptgov.

The source is the translation goldens of cardano-ledger 526942ec923cff341ade0560740e5f2834e582ee,
eras/{alonzo,babbage,conway}/impl/golden/translations.cbor. The Haskell ledger wrote them: each
instance holds [protVer, language, utxo, tx, purpose, versionedTxInfo], and the expected TxInfo is
the Generic-derived Serialise form of the plutus-ledger-api record (constructor = [index, field...],
Maybe = [] or [x], newtype = [0, x], AssocMap = [0, [[k, v]...]]). This script turns the certificate,
vote and proposal parts of that form into Plutus Data, encoded as `encodeData` of plutus-core does,
with the constructor indexes of the `makeIsDataIndexed` splices of plutus-ledger-api
261766ad1d582bce8c86bad1af7a3b0e5355b21c (V1/DCert.hs, V3/Contexts.hs, V1/Credential.hs).

It takes few single certificates, proposals and voters that together cover every certificate,
voter kind, vote, governance action and changed parameter that the goldens have, and writes one
CBOR array of entries [section, kind, language, protocol major, body field, expected Data], where
section 0 is the certificates field (body key 4), 1 the voting procedures (key 19) and 2 the
proposal procedures (key 20); kind 5, 6, 7 is Alonzo, Babbage, Conway. An entry holds the chosen
certificates of one kind, language and (where it changes the data) protocol major, the chosen
proposals, or the chosen voters of one instance, in the ledger's order.

Usage: extract.py DIR, where DIR holds alonzo.cbor, babbage.cbor and conway.cbor (the three
translations.cbor files), writes translations.cbor beside this script.
"""
import pathlib
import sys

# --- CBOR reading ---------------------------------------------------------------------------------


class Item:
    __slots__ = ("major", "value", "start", "end", "data")

    def __init__(self, major, value, start, end, data):
        self.major, self.value, self.start, self.end, self.data = major, value, start, end, data

    def raw(self):
        return self.data[self.start:self.end]


def head(b, p):
    major, info = b[p] >> 5, b[p] & 31
    p += 1
    if info < 24:
        return major, info, p
    if info < 28:
        n = 1 << (info - 24)
        return major, int.from_bytes(b[p:p + n], "big"), p + n
    assert info == 31, "reserved CBOR head"
    return major, None, p


def read(b, p=0):
    start = p
    major, arg, p = head(b, p)
    if major == 0:
        value = arg
    elif major == 1:
        value = -1 - arg
    elif major in (2, 3):
        if arg is None:
            parts = []
            while b[p] != 0xFF:
                chunk = read(b, p)
                parts.append(chunk.value)
                p = chunk.end
            p += 1
            value = b"".join(parts)
        else:
            value, p = b[p:p + arg], p + arg
    elif major in (4, 5):
        value = []
        count = 0
        while (arg is None and b[p] != 0xFF) or (arg is not None and count < arg):
            if major == 4:
                child = read(b, p)
                p = child.end
            else:
                key = read(b, p)
                val = read(b, key.end)
                child, p = (key, val), val.end
            value.append(child)
            count += 1
        if arg is None:
            p += 1
    elif major == 6:
        child = read(b, p)
        p = child.end
        if arg in (2, 3):
            n = int.from_bytes(child.value, "big")
            return Item(0, n if arg == 2 else -1 - n, start, p, b)
        value = (arg, child)
    else:
        value = arg
    return Item(major, value, start, p, b)


def items(x):
    assert x.major == 4, "expected an array"
    return x.value


def untag_set(x):
    return x.value[1] if x.major == 6 and x.value[0] == 258 else x


# --- Plutus Data: (kind, ...) trees and encodeData ------------------------------------------------


def c(index, *fields):
    return ("constr", index, list(fields))


def enc_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    raise ValueError("argument too large")


def enc_bytes(v):
    if len(v) <= 64:
        return enc_head(2, len(v)) + v
    out = b"\x5f"
    for i in range(0, len(v), 64):
        chunk = v[i:i + 64]
        out += enc_head(2, len(chunk)) + chunk
    return out + b"\xff"


def enc_list(xs):
    return b"\x80" if not xs else b"\x9f" + b"".join(xs) + b"\xff"


def encode(d):
    kind = d[0]
    if kind == "int":
        n = d[1]
        if -(1 << 64) <= n < 1 << 64:
            return enc_head(0, n) if n >= 0 else enc_head(1, -1 - n)
        tag, m = (2, n) if n >= 0 else (3, -1 - n)
        return enc_head(6, tag) + enc_bytes(m.to_bytes((m.bit_length() + 7) // 8, "big"))
    if kind == "bytes":
        return enc_bytes(d[1])
    if kind == "list":
        return enc_list([encode(x) for x in d[1]])
    if kind == "map":
        return enc_head(5, len(d[1])) + b"".join(encode(k) + encode(v) for k, v in d[1])
    index, fields = d[1], d[2]
    body = enc_list([encode(x) for x in fields])
    if index < 7:
        return enc_head(6, 121 + index) + body
    if index < 128:
        return enc_head(6, 1280 + index - 7) + body
    return enc_head(6, 102) + enc_head(4, 2) + enc_head(0, index) + body


def data(x):
    """A Plutus Data item as the ledger's own Serialise instance writes it."""
    if x.major in (0, 1):
        return ("int", x.value)
    if x.major == 2:
        return ("bytes", x.value)
    if x.major == 4:
        return ("list", [data(y) for y in x.value])
    if x.major == 5:
        return ("map", [(data(k), data(v)) for k, v in x.value])
    tag, inner = x.value
    fields = [data(y) for y in items(inner)]
    if 121 <= tag < 128:
        return ("constr", tag - 121, fields)
    if 1280 <= tag < 1401:
        return ("constr", tag - 1280 + 7, fields)
    assert tag == 102
    index, rest = items(inner)
    return ("constr", index.value, [data(y) for y in items(rest)])


# --- The Generic-serialised TxInfo to Plutus Data -------------------------------------------------


def rsum(*alts):
    def conv(x):
        xs = items(x)
        tag = xs[0].value
        assert len(xs) - 1 == len(alts[tag]), "field count"
        return c(tag, *[f(y) for f, y in zip(alts[tag], xs[1:])])
    return conv


def record(*fields):
    return rsum(fields)


def newtype(inner):
    def conv(x):
        tag, value = items(x)
        assert tag.value == 0
        return inner(value)
    return conv


def maybe(inner):
    def conv(x):
        xs = items(x)
        return c(1) if not xs else c(0, inner(xs[0]))
    return conv


def rlist(inner):
    return lambda x: ("list", [inner(y) for y in items(x)])


def assoc(key, value):
    def pairs(x):
        return ("map", [(key(k), value(v)) for k, v in (items(p) for p in items(x))])
    return newtype(pairs)


def integer(x):
    assert x.major in (0, 1)
    return ("int", x.value)


def bytestring(x):
    assert x.major == 2
    return ("bytes", x.value)


def builtin_data(x):
    tag, value = items(x)
    assert tag.value == 0
    d = data(value)
    assert encode(d) == value.raw(), "ledger Data bytes differ from encodeData"
    return d


HASH = newtype(bytestring)
CREDENTIAL = rsum((HASH,), (HASH,))
STAKING = rsum((CREDENTIAL,), (integer, integer, integer))
LOVELACE = newtype(integer)
ROLE_CREDENTIAL = newtype(CREDENTIAL)
DREP = rsum((ROLE_CREDENTIAL,), (), ())
DELEGATEE = rsum((HASH,), (DREP,), (HASH, DREP))
DCERT = rsum((STAKING,), (STAKING,), (STAKING, HASH), (HASH, HASH), (HASH, integer), (), ())
TXCERT = rsum(
    (CREDENTIAL, maybe(LOVELACE)),
    (CREDENTIAL, maybe(LOVELACE)),
    (CREDENTIAL, DELEGATEE),
    (CREDENTIAL, DELEGATEE, LOVELACE),
    (ROLE_CREDENTIAL, LOVELACE),
    (ROLE_CREDENTIAL,),
    (ROLE_CREDENTIAL, LOVELACE),
    (HASH, HASH),
    (HASH, integer),
    (ROLE_CREDENTIAL, ROLE_CREDENTIAL),
    (ROLE_CREDENTIAL,),
)
TXID = newtype(bytestring)
ACTION_ID = record(TXID, integer)
RATIONAL = record(integer, integer)
VOTER = rsum((ROLE_CREDENTIAL,), (ROLE_CREDENTIAL,), (HASH,))
VOTE = rsum((), (), ())
GOV_ACTION = rsum(
    (maybe(ACTION_ID), newtype(builtin_data), maybe(HASH)),
    (maybe(ACTION_ID), record(integer, integer)),
    (assoc(CREDENTIAL, LOVELACE), maybe(HASH)),
    (maybe(ACTION_ID),),
    (maybe(ACTION_ID), rlist(ROLE_CREDENTIAL), assoc(ROLE_CREDENTIAL, integer), RATIONAL),
    (maybe(ACTION_ID), record(maybe(HASH))),
    (),
)
PROPOSAL = record(LOVELACE, CREDENTIAL, GOV_ACTION)
CERTS = {1: rlist(DCERT), 2: rlist(DCERT), 3: rlist(TXCERT)}
CERTS_AT = {1: 4, 2: 5, 3: 5}
VOTES = assoc(VOTER, assoc(ACTION_ID, VOTE))
PROPOSALS = rlist(PROPOSAL)


# --- Selection ------------------------------------------------------------------------------------


def cert_features(kind, lang, pv, cert):
    xs = items(cert)
    tag = xs[0].value
    yield ("cert", kind, lang, tag, lang == 3 and tag in (7, 8) and pv == 9)
    if len(xs) > 1 and xs[1].major == 4:
        yield ("credential", lang, tag, items(xs[1])[0].value)
    if tag in (9, 10, 12, 13):
        yield ("drep", items(xs[3 if tag in (10, 13) else 2])[0].value)


def check_voter(voter, key):
    """The tx order of the voters is the ledger's, so the chosen voters keep it."""
    tag, hash_ = items(voter)
    _, index, (inner,) = key
    if index < 2:
        inner = inner[2][0]
    assert (index, inner) == ({0: 0, 1: 0, 2: 1, 3: 1, 4: 2}[tag.value], ("bytes", hash_.value))


def vote_features(voter, ballots):
    yield ("voter", items(voter)[0].value)
    yield ("ballots", min(len(ballots.value), 2))
    for action, procedure in ballots.value:
        vote, anchor = items(procedure)
        yield ("vote", vote.value)
        yield ("anchor", anchor.major != 7)
        yield ("action-index", items(action)[1].value > 23)


def proposal_features(proposal):
    _, account, action, _ = items(proposal)
    yield ("account", account.value[0] >> 4)
    xs = items(action)
    tag = xs[0].value
    yield ("action", tag)
    if tag in (0, 1, 3, 4, 5):
        yield ("previous", tag, xs[1].major != 7)
    if tag in (0, 2):
        yield ("policy", tag, xs[-1].major != 7)
    if tag == 0:
        for key, _ in xs[2].value:
            yield ("param", key.value)
    if tag == 2:
        yield ("withdrawals", min(len(xs[1].value), 2))
    if tag == 4:
        yield ("removed", min(len(items(untag_set(xs[2]))), 2))
        yield ("added", min(len(xs[3].value), 2))
    if tag == 5:
        yield ("constitution-policy", items(xs[2])[1].major != 7)


def too_new(proposal):
    """A hard fork beyond the protocol versions that the pinned ledger decodes."""
    action = items(items(proposal)[2])
    return action[0].value == 1 and items(action[2])[0].value > 12


def candidates(source):
    """Yields (group, field item, expected bytes, features): one for each certificate and proposal,
    and one for each whole voting field, whose entries are in the ledger's order."""
    for name, kind in (("alonzo", 5), ("babbage", 6), ("conway", 7)):
        b = (source / f"{name}.cbor").read_bytes()
        for number, instance in enumerate(items(read(b))):
            protver, lang, _, tx, _, info = items(instance)
            pv = items(protver)[0].value
            version, record_item = items(info)
            language = version.value + 1
            assert language == lang.value + 1
            fields = items(record_item)[1:]
            body = {k.value: v for k, v in items(tx)[0].value}
            if 4 in body:
                certs = items(untag_set(body[4]))
                expected = items(fields[CERTS_AT[language]])
                assert len(certs) == len(expected)
                convert = DCERT if language < 3 else TXCERT
                for cert, translated in zip(certs, expected):
                    tag = items(cert)[0].value
                    group = (0, kind, language, pv if language == 3 and tag in (7, 8) else 0)
                    yield group, pv, cert.raw(), encode(convert(translated)), set(
                        cert_features(kind, language, pv, cert)
                    )
            if language == 3 and 19 in body and body[19].value:
                expected = VOTES(fields[12])[1]
                assert len(expected) == len(body[19].value)
                for (voter, ballots), (key, value) in zip(body[19].value, expected):
                    check_voter(voter, key)
                    pair = encode(key) + encode(value)
                    raw = voter.raw() + ballots.raw()
                    yield (1, kind, language, number), pv, raw, pair, set(vote_features(voter, ballots))
            if language == 3 and 20 in body:
                proposals = items(untag_set(body[20]))
                expected = items(fields[13])
                assert len(proposals) == len(expected)
                for proposal, translated in zip(proposals, expected):
                    if too_new(proposal):
                        continue
                    yield (2, kind, language, 0), pv, proposal.raw(), encode(PROPOSAL(translated)), set(
                        proposal_features(proposal)
                    )


def select(found):
    """A greedy cover of every feature, the smallest elements first, in candidate order."""
    wanted = set().union(*(element[4] for element in found))
    chosen, covered = [], set()
    while covered != wanted:
        best = max(
            (e for e in found if e[4] - covered),
            key=lambda e: len(e[4] - covered) / (100 + len(e[2]) + len(e[3])),
        )
        chosen.append(best)
        covered |= best[4]
    order = {id(e): i for i, e in enumerate(found)}
    chosen.sort(key=lambda e: order[id(e)])
    return chosen, wanted


def entry(group, pv, field, expected):
    section, kind, language, _ = group
    out = enc_head(4, 6)
    for n in (section, kind, language, pv):
        out += enc_head(0, n)
    return out + enc_bytes_definite(field) + enc_bytes_definite(expected)


def compose(chosen):
    """One entry for each group: the certificates or proposals in an array and their expected items
    in a Data list, or the voters of one instance in a map, in the ledger's order."""
    groups = {}
    for group, pv, raw, expected, _ in chosen:
        groups.setdefault(group, []).append((pv, raw, expected))
    entries = []
    for group, members in sorted(groups.items()):
        section = group[0]
        raws = b"".join(m[1] for m in members)
        if section == 1:
            field = enc_head(5, len(members)) + raws
            expected = enc_head(5, len(members)) + b"".join(m[2] for m in members)
        else:
            field = enc_head(4, len(members)) + raws
            expected = enc_list([m[2] for m in members])
        pv = group[3] if section == 0 and group[3] else members[0][0]
        entries.append(entry(group, pv, field, expected))
    return entries


def enc_bytes_definite(v):
    return enc_head(2, len(v)) + v


def main():
    source = pathlib.Path(sys.argv[1])
    found = list(candidates(source))
    chosen, wanted = select(found)
    entries = compose(chosen)
    out = enc_head(4, len(entries)) + b"".join(entries)
    pathlib.Path(__file__).with_name("translations.cbor").write_bytes(out)
    print(len(found), "candidates", len(wanted), "features", len(chosen), "chosen")
    print(len(entries), "entries", len(out), "bytes")


if __name__ == "__main__":
    main()
