#!/usr/bin/env python3
"""Rebuild the ScriptContext samples of pkg/scriptctx from public upstream reference vectors.
Run from the repository root:

    python3 fixtures/scriptctx/fetch.py [--all DIR] [SOURCE_DIR]

Sources, at pinned revisions, downloaded or read from SOURCE_DIR (their SHA-256 is checked):

- cardano-ledger 526942ec923cff341ade0560740e5f2834e582ee,
  eras/{alonzo,babbage,conway}/impl/golden/translations.cbor: the TxInfo that the ledger builds for
  generated transactions, recorded by Test.Cardano.Ledger.Alonzo.Translation.Golden.
- aiken v1.1.21 crates/uplc/src/tx: full V3 ScriptContexts that its authors recorded from the
  Haskell ledger.
- amaru, crates/amaru-plutus/tests/data/script-context-fixtures.json: full V1 and V3 contexts.

Outputs in fixtures/scriptctx (a missing file is written, an existing one must match):

- ledger.cbor: [[kind, major, language, utxo, tx, TxInfo], ...], a small subset of the ledger
  goldens that covers every feature they exercise.
- contexts.cbor: [[name, kind, major, language, system_start_ms, tx, utxo, context], ...].

The expected values are converted from the Haskell records (the goldens), from the debug form of
aiken's snapshots, or copied (amaru) into the canonical Plutus Data bytes of `encodeData`. With
--all DIR, every golden instance is written to DIR/ledger-<era>.cbor for a local full run.
"""
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent

LEDGER = "https://raw.githubusercontent.com/IntersectMBO/cardano-ledger/526942ec923cff341ade0560740e5f2834e582ee"
AIKEN = "https://raw.githubusercontent.com/aiken-lang/aiken/v1.1.21/crates/uplc/src/tx"
AMARU = "https://raw.githubusercontent.com/pragma-org/amaru/dbabe17b739de0e548d2193f05ffd9309face4a6"

# name: (url, sha256)
SOURCES = {
    "alonzo-translations.cbor": (LEDGER + "/eras/alonzo/impl/golden/translations.cbor",
                                 "d0404ef2958820749be94e57b5bc8832d26961014819d5db9d680edf1ba88b69"),
    "babbage-translations.cbor": (LEDGER + "/eras/babbage/impl/golden/translations.cbor",
                                  "4b1dcd226499ca7466d27f64ccca5f0888a2b3eb542a13c744993127f546216b"),
    "conway-translations.cbor": (LEDGER + "/eras/conway/impl/golden/translations.cbor",
                                 "38b88a3973872bb6890e24304d641ceb075c4fa364651473defec9a7b062a2de"),
    "aiken-script_context.rs": (AIKEN + "/script_context.rs",
                                "4e65b70cd6c5b83977e456925bef3a973333174f5f56e670a3ce5c09556c25be"),
    "amaru-contexts.json": (AMARU + "/crates/amaru-plutus/tests/data/script-context-fixtures.json",
                            "c68f9dcb1ed41e6f5505c9520ce35bbf28afbf3eb587ba9bdb91749d87ca1179"),
}
AIKEN_SNAPS = {
    "certificates": "a9d1bcc252a33680950466960c9f925f90c524dff9dca2ded07748fe4a336243",
    "mint": "1cc8655720790495b2687501b333f30483fad4314081978d0a4b83ae8206ba10",
    "propose_all_but_pparams": "4feee91923e9f2b7ebd9630d862b9bf61cfca1ec2b031b054dc74d6331aec6f7",
    "propose_pparams_no_cost_models": "aba7d2b7f7eda644d395d5916bae8ed817cc16278d09ee9f0223765fc59f7d70",
    "simple_send": "a57f70b99697e06109d3650d8379eb0cfe1dce9e02e91a12b2a50e2c5d579cf9",
    "voting": "130f55d6849174a449ef1a1aedc150b422f7e5e3dfc2613d421c31825f211989",
    "withdraw": "35794de4d38ff8f249e9738de49c59194c74531b6538af63104374962fbb626a",
}
for n, sha in AIKEN_SNAPS.items():
    SOURCES[f"aiken-{n}.snap"] = (AIKEN + f"/snapshots/uplc__tx__script_context__tests__script_context_{n}.snap", sha)

ERA_KIND = {"alonzo": 5, "babbage": 6, "conway": 7}


# ---- CBOR ----

def head(b, at):
    """(major, argument, position after the head); argument is None for an indefinite length."""
    first = b[at]
    major, info = first >> 5, first & 0x1f
    at += 1
    if info < 24:
        return major, info, at
    if info == 31:
        return major, None, at
    size = 1 << (info - 24)
    return major, int.from_bytes(b[at:at + size], "big"), at + size


def skip(b, at):
    major, value, at = head(b, at)
    if major in (0, 1, 7):
        return at
    if major in (2, 3):
        if value is not None:
            return at + value
        while b[at] != 0xff:
            at = skip(b, at)
        return at + 1
    if major == 6:
        return skip(b, at)
    count = None if value is None else value * (2 if major == 5 else 1)
    done = 0
    while (count is None and b[at] != 0xff) or (count is not None and done < count):
        at = skip(b, at)
        done += 1
    return at + 1 if count is None else at


def items(b, at):
    """The (start, end) spans of the items of the array or map at `at` (keys and values in turn),
    with or without a set tag, and the end."""
    major, value, at = head(b, at)
    if major == 6:
        assert value == 258
        major, value, at = head(b, at)
    assert major in (4, 5), major
    count = None if value is None else value * (2 if major == 5 else 1)
    spans = []
    while (count is None and b[at] != 0xff) or (count is not None and len(spans) < count):
        end = skip(b, at)
        spans.append((at, end))
        at = end
    return spans, at + 1 if count is None else at


def span_list(b, at=0):
    return [b[s:e] for s, e in items(b, at)[0]]


def decode(b, at=0):
    """A Python value: int, bytes, str, list, Map (a list of pairs), Tag, bool or None."""
    major, value, after = head(b, at)
    if major == 0:
        return value, after
    if major == 1:
        return -1 - value, after
    if major in (2, 3):
        if value is None:
            chunks = []
            while b[after] != 0xff:
                chunk, after = decode(b, after)
                chunks.append(chunk)
            joined = (b"" if major == 2 else "").join(chunks)
            return joined, after + 1
        raw = b[after:after + value]
        return (raw if major == 2 else raw.decode()), after + value
    if major == 4 or major == 5:
        spans, end = items(b, at)
        values = [decode(b, s)[0] for s, _ in spans]
        if major == 5:
            return Map(list(zip(values[::2], values[1::2]))), end
        return values, end
    if major == 6:
        inner, end = decode(b, after)
        return Tag(value, inner), end
    assert value in (20, 21, 22), value
    return {20: False, 21: True, 22: None}[value], after


class Map(list):
    pass


class Tag:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value


def enc_head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | info]) + value.to_bytes(size, "big")
    raise ValueError(value)


def enc_int(v):
    major, mag = (0, v) if v >= 0 else (1, -1 - v)
    if mag < 1 << 64:
        return enc_head(major, mag)
    raw = mag.to_bytes((mag.bit_length() + 7) // 8, "big")
    return bytes([0xc2 + major]) + enc_bytes(raw)


def enc_bytes(v):
    if len(v) <= 64:
        return enc_head(2, len(v)) + v
    out = b"\x5f"
    for i in range(0, len(v), 64):
        out += enc_head(2, len(v[i:i + 64])) + v[i:i + 64]
    return out + b"\xff"


def enc_list(parts):
    return b"\x80" if not parts else b"\x9f" + b"".join(parts) + b"\xff"


def enc_constr(index, fields):
    if index < 7:
        tag = enc_head(6, 121 + index)
    elif index < 128:
        tag = enc_head(6, 1280 + index - 7)
    else:
        return enc_head(6, 102) + enc_head(4, 2) + enc_int(index) + enc_list(fields)
    return tag + enc_list(fields)


def enc_map(pairs):
    return enc_head(5, len(pairs)) + b"".join(k + v for k, v in pairs)


def canonical(value):
    """The `encodeData` bytes of decoded Plutus Data."""
    if isinstance(value, bool) or value is None:
        raise ValueError("not Plutus data")
    if isinstance(value, int):
        return enc_int(value)
    if isinstance(value, bytes):
        return enc_bytes(value)
    if isinstance(value, Map):
        return enc_map([(canonical(k), canonical(v)) for k, v in value])
    if isinstance(value, list):
        return enc_list([canonical(v) for v in value])
    tag = value.tag
    if tag in (2, 3):
        n = int.from_bytes(value.value, "big")
        return enc_int(n if tag == 2 else -1 - n)
    if 121 <= tag <= 127:
        index, fields = tag - 121, value.value
    elif 1280 <= tag <= 1400:
        index, fields = tag - 1280 + 7, value.value
    else:
        assert tag == 102
        index, fields = value.value
    return enc_constr(index, [canonical(v) for v in fields])


# ---- the Haskell records of the ledger goldens, after makeIsData ----
# Each converter takes a decoded Serialise value and returns Data bytes. A constructor of a sum is
# [index, field...], a Maybe is [] or [x], a list is an array, an AssocMap is [0, [[k, v]...]] and a
# newtype is [0, x]. The layouts follow PlutusLedgerApi V1-V3 Contexts, Tx, DCert, Interval,
# Credential and Value at plutus 261766ad1d582bce8c86bad1af7a3b0e5355b21c.

def c_int(v):
    assert isinstance(v, int) and not isinstance(v, bool)
    return enc_int(v)


def c_bytes(v):
    assert isinstance(v, bytes)
    return enc_bytes(v)


def c_bool(v):
    return enc_constr(1 if v else 0, [])


def c_data(v):
    return canonical(v)


def fields(values, convs):
    assert len(values) == len(convs), (len(values), len(convs))
    return [conv(v) for conv, v in zip(convs, values)]


def c_sum(*alternatives):
    def conv(v):
        index = v[0]
        return enc_constr(index, fields(v[1:], alternatives[index]))
    return conv


def c_record(*convs):
    return c_sum(list(convs))


def c_newtype(inner):
    def conv(v):
        assert v[0] == 0 and len(v) == 2, v
        return inner(v[1])
    return conv


def c_maybe(inner):
    def conv(v):
        assert len(v) <= 1
        return enc_constr(1, []) if not v else enc_constr(0, [inner(v[0])])
    return conv


def c_list(inner):
    return lambda v: enc_list([inner(x) for x in v])


def c_assoc(key, value):
    return c_newtype(lambda v: enc_map([(key(k), value(x)) for k, x in v]))


def c_tuples(key, value):
    return lambda v: enc_list([enc_constr(0, [key(k), value(x)]) for k, x in v])


c_hash = c_newtype(c_bytes)
c_credential = c_sum([c_hash], [c_hash])
c_staking = c_sum([c_credential], [c_int, c_int, c_int])
c_address = c_record(c_credential, c_maybe(c_staking))
c_value = c_newtype(c_assoc(c_hash, c_assoc(c_hash, c_int)))
c_txid_v1 = c_record(c_bytes)
c_txid_v3 = c_newtype(c_bytes)
c_outref_v1 = c_record(c_txid_v1, c_int)
c_outref_v3 = c_record(c_txid_v3, c_int)
c_txout_v1 = c_record(c_address, c_value, c_maybe(c_hash))
c_output_datum = c_sum([], [c_hash], [c_data])
c_txout_v2 = c_record(c_address, c_value, c_output_datum, c_maybe(c_hash))
c_time = c_newtype(c_int)
c_extended = c_sum([], [c_time], [])
c_bound = c_record(c_extended, c_bool)
c_interval = c_record(c_bound, c_bound)
c_dcert = c_sum([c_staking], [c_staking], [c_staking, c_hash], [c_hash, c_hash], [c_hash, c_int], [], [])
c_purpose_v1 = c_sum([c_hash], [c_outref_v1], [c_staking], [c_dcert])
c_lovelace = c_newtype(c_int)
c_cred_newtype = c_newtype(c_credential)
c_drep = c_sum([c_cred_newtype], [], [])
c_delegatee = c_sum([c_hash], [c_drep], [c_hash, c_drep])
c_txcert = c_sum(
    [c_credential, c_maybe(c_lovelace)], [c_credential, c_maybe(c_lovelace)],
    [c_credential, c_delegatee], [c_credential, c_delegatee, c_lovelace],
    [c_cred_newtype, c_lovelace], [c_cred_newtype], [c_cred_newtype, c_lovelace],
    [c_hash, c_hash], [c_hash, c_int], [c_cred_newtype, c_cred_newtype], [c_cred_newtype])
c_voter = c_sum([c_cred_newtype], [c_cred_newtype], [c_hash])
c_vote = c_sum([], [], [])
c_action_id = c_record(c_txid_v3, c_int)
c_builtin = c_newtype(c_data)
c_govaction = c_sum(
    [c_maybe(c_action_id), c_newtype(c_builtin), c_maybe(c_hash)],
    [c_maybe(c_action_id), c_record(c_int, c_int)],
    [c_assoc(c_credential, c_lovelace), c_maybe(c_hash)],
    [c_maybe(c_action_id)],
    [c_maybe(c_action_id), c_list(c_cred_newtype), c_assoc(c_cred_newtype, c_int), c_record(c_int, c_int)],
    [c_maybe(c_action_id), c_record(c_maybe(c_hash))],
    [])
c_proposal = c_record(c_lovelace, c_credential, c_govaction)
c_purpose_v3 = c_sum(
    [c_hash], [c_outref_v3], [c_credential], [c_int, c_txcert], [c_voter], [c_int, c_proposal])

c_txinfo_v1 = c_record(
    c_list(c_record(c_outref_v1, c_txout_v1)), c_list(c_txout_v1), c_value, c_value, c_list(c_dcert),
    c_tuples(c_staking, c_int), c_interval, c_list(c_hash), c_tuples(c_hash, c_data), c_txid_v1)
c_txinfo_v2 = c_record(
    c_list(c_record(c_outref_v1, c_txout_v2)), c_list(c_record(c_outref_v1, c_txout_v2)),
    c_list(c_txout_v2), c_value, c_value, c_list(c_dcert), c_assoc(c_staking, c_int), c_interval,
    c_list(c_hash), c_assoc(c_purpose_v1, c_data), c_assoc(c_hash, c_data), c_txid_v1)
c_txinfo_v3 = c_record(
    c_list(c_record(c_outref_v3, c_txout_v2)), c_list(c_record(c_outref_v3, c_txout_v2)),
    c_list(c_txout_v2), c_lovelace, c_value, c_list(c_txcert), c_assoc(c_credential, c_lovelace),
    c_interval, c_list(c_hash), c_assoc(c_purpose_v3, c_data), c_assoc(c_hash, c_data), c_txid_v3,
    c_assoc(c_voter, c_assoc(c_action_id, c_vote)), c_list(c_proposal), c_maybe(c_lovelace),
    c_maybe(c_lovelace))
TXINFO = {0: c_txinfo_v1, 1: c_txinfo_v2, 2: c_txinfo_v3}

# The generator of the goldens uses one-second slots from system start 1684445839000 seconds
# (Test.Cardano.Ledger.Alonzo.Translation.TranslatableGen), which the loader also uses.


def ledger_instances(era, raw):
    """[kind, major, language 1-3, utxo, tx, TxInfo] of each golden instance."""
    out = []
    for record in span_list(raw):
        parts = span_list(record)
        # Older goldens lack the purpose, the TxInfo is always last.
        assert len(parts) in (5, 6)
        major = decode(parts[0])[0][0]
        language = decode(parts[1])[0]
        version = decode(parts[-1])[0]
        assert version[0] == language
        out.append([ERA_KIND[era], major, language + 1, parts[2], parts[3], TXINFO[language](version[1])])
    return out


def features(instance):
    """What an instance exercises, from its transaction, outputs and expected TxInfo."""
    kind, major, language, utxo, tx, expected = instance
    found = {("era", kind, language), ("major", kind, major)}
    body_bytes, witness_bytes = span_list(tx)[:2]
    fields_ = body_fields(body_bytes)
    for key, value_bytes in fields_.items():
        found.add(("field", kind, language, key))
        value = decode(value_bytes)[0]
        entries = value.value if isinstance(value, Tag) else value
        if key == 4:
            found.update(("cert", language, c[0]) for c in entries)
        if key == 20:
            found.update(("action", language, p[2][0]) for p in entries)
        if key == 19:
            found.update(("voter", language, k[0]) for k, _ in value)
    for key, _ in decode(witness_bytes)[0]:
        found.add(("witness", kind, language, key))
    outputs = span_list(fields_[1]) if 1 in fields_ else []
    for output in span_list(utxo)[1::2] + outputs:
        value = decode(output)[0]
        if isinstance(value, Map):
            entry = dict(value)
            if 2 in entry:
                found.add(("datum", language, entry[2][0]))
            if 3 in entry:
                found.add(("refscript", language, decode(entry[3].value)[0][0]))
            address = entry[0]
        else:
            address = value[0]
            if len(value) == 3:
                found.add(("datumhash", language))
        found.add(("address", language, address[0] >> 4))
    if language > 1:
        redeemers = decode(expected)[0].value[9]
        found.update(("purpose", language, k.tag - 121) for k, _ in redeemers)
    return found


def body_fields(body_bytes):
    """The value bytes of each field of a transaction body."""
    spans = items(body_bytes, 0)[0]
    return {decode(body_bytes, k)[0]: body_bytes[s:e] for (k, _), (s, e) in zip(spans[::2], spans[1::2])}


def select(instances, limit):
    """One instance of each era and language, then a greedy cover of the remaining features, the
    most features per byte first, within `limit` bytes."""
    info = [(features(i), sum(len(x) for x in i[3:]), n) for n, i in enumerate(instances)]
    uncovered = set().union(*(f for f, _, _ in info))
    chosen, size = [], 0

    def density(x):
        return len(x[0] & uncovered) / (x[1] + 2000)

    def take(x):
        nonlocal size
        chosen.append(x[2])
        size += x[1]
        uncovered.difference_update(x[0])

    for pair in sorted({(i[0], i[2]) for i in instances}):
        take(max((x for x in info if (instances[x[2]][0], instances[x[2]][2]) == pair), key=density))
    while True:
        fitting = [x for x in info if size + x[1] <= limit and x[0] & uncovered]
        if not fitting:
            break
        take(max(fitting, key=density))
    return [instances[n] for n in sorted(chosen)], uncovered


def cbor_instance(instance):
    kind, major, language, utxo, tx, expected = instance
    return enc_head(4, 6) + enc_int(kind) + enc_int(major) + enc_int(language) + utxo + tx + expected


# ---- the aiken snapshots and test transactions ----

def parse_debug(text):
    """A Rust debug dump of pallas PlutusData, as Python values."""
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*|\d+|[(){}\[\],:]", text)
    at = 0

    def peek():
        return tokens[at] if at < len(tokens) else None

    def take(expected=None):
        nonlocal at
        token = tokens[at]
        assert expected is None or token == expected, (token, expected, tokens[at - 5:at + 5])
        at += 1
        return token

    def node():
        token = take()
        if token.isdigit():
            return int(token)
        if token == "(":
            pair = []
            while peek() != ")":
                pair.append(node())
                if peek() == ",":
                    take()
            take(")")
            return ("tuple", pair)
        if token in ("true", "false"):
            return token == "true"
        if token == "None":
            return None
        if token == "[":
            out = []
            while peek() != "]":
                out.append(node())
                if peek() == ",":
                    take()
            take("]")
            return out
        if peek() == "(":
            take()
            args = []
            while peek() != ")":
                args.append(node())
                if peek() == ",":
                    take()
            take(")")
            if token == "Some":
                return args[0]
            return (token, args)
        if peek() == "{":
            take()
            out = {}
            while peek() != "}":
                name = take()
                take(":")
                out[name] = node()
                if peek() == ",":
                    take()
            take("}")
            return (token, out)
        return (token, [])

    def data(n):
        kind, args = n
        if kind == "Constr":
            inner = args[0][1] if isinstance(args, list) else args
            tag = inner["tag"]
            items_ = data_items(inner["fields"])
            if tag == 102:
                return Tag(102, [inner["any_constructor"], items_])
            return Tag(tag, items_)
        if kind == "Map":
            pairs = args[0][1][0]
            return Map([(data(k), data(v)) for _, (k, v) in pairs])
        if kind == "Array":
            return data_items(args[0])
        if kind == "BigInt":
            return big(args[0])
        if kind == "BoundedBytes":
            return bytes_of(args[0])
        raise ValueError(kind)

    def data_items(n):
        # Indef([..]) or Def([..])
        _, args = n
        return [data(x) for x in args[0]]

    def big(n):
        kind, args = n
        if kind == "Int":
            inner = args[0]
            while inner[0] == "Int":
                payload = inner[1]
                if isinstance(payload, dict):
                    return -1 - payload["val"] if payload["neg"] else payload["val"]
                inner = payload[0]
        raise ValueError(n)

    def bytes_of(n):
        while isinstance(n, tuple):
            n = n[1][0]
        return bytes(n)

    return data(node())


def aiken_vectors(src):
    code = src["aiken-script_context.rs"].decode()
    code = code[code.index("mod tests {"):]
    vectors = []
    for name in AIKEN_SNAPS:
        start = code.index(f"fn script_context_{name}()")
        end = code.find("\n    #[test]", start)
        block = code[start:end if end > 0 else len(code)]
        literals = re.findall(r'"([0-9a-f\\\s]+)"', block)
        tx, inputs, outputs = [bytes.fromhex(re.sub(r"\\\s+|\s+", "", s)) for s in literals[:3]]
        snap = src[f"aiken-{name}.snap"].decode().split("---", 2)[2]
        context = canonical(parse_debug(snap))
        utxo = b"".join(i + o for i, o in zip(span_list(inputs), span_list(outputs)))
        utxo = enc_head(5, len(span_list(inputs))) + utxo
        # aiken: SlotConfig::default() is mainnet, slot 4492800 at 1596059091000 ms. Its
        # translation leaves out the deposits of certificates 7 and 8 as protocol version 9 does.
        vectors.append((f"aiken-{name}", 7, 9, 3, 1596059091000 - 4492800 * 1000, tx, utxo, context))
    return vectors


def amaru_value(v):
    coin = v["ada"]["lovelace"]
    assets = {k: x for k, x in v.items() if k != "ada"}
    if not assets:
        return enc_int(coin)
    policies = [(enc_bytes(bytes.fromhex(p)),
                 enc_map([(enc_bytes(bytes.fromhex(n)), enc_int(q)) for n, q in sorted(a.items())]))
                for p, a in sorted(assets.items())]
    return enc_head(4, 2) + enc_int(coin) + enc_map(policies)


def amaru_output(u):
    entry = [(0, enc_bytes(bytes.fromhex(u["address"]))), (1, amaru_value(u["value"]))]
    if "datum" in u:
        datum = bytes.fromhex(u["datum"])
        entry.append((2, enc_head(4, 2) + enc_int(1) + enc_head(6, 24) + enc_head(2, len(datum)) + datum))
    elif "datum_hash" in u:
        entry.append((2, enc_head(4, 2) + enc_int(0) + enc_bytes(bytes.fromhex(u["datum_hash"]))))
    assert "script" not in u, "script reference"
    assert set(u) <= {"transaction", "index", "address", "value", "datum", "datum_hash"}, set(u)
    return enc_map([(enc_int(k), v) for k, v in entry])


def amaru_vectors(src):
    vectors = []
    for case in json.loads(src["amaru-contexts.json"]):
        meta = case["meta"]
        language = meta["plutus_version"]
        name = meta["title"]
        # amaru's own test skips this case: its expected context keeps the deposits of
        # certificates 7 and 8, which the ledger leaves out at protocol version 9.
        if name == "certificates_v9":
            continue
        tx = bytes.fromhex(case["input"]["transaction"])
        utxo = [(enc_head(4, 2) + enc_bytes(bytes.fromhex(u["transaction"]["id"])) + enc_int(u["index"]),
                 amaru_output(u)) for u in case["input"]["utxo"]]
        utxo = enc_head(5, len(utxo)) + b"".join(k + v for k, v in utxo)
        expected = bytes.fromhex(case["expectations"]["script_context"])
        # The preprod history: Shelley slot 86400 starts at 1655769600000 ms.
        vectors.append((f"amaru-{name}-v{language}", 7, 10, language, 1655769600000 - 86400 * 1000,
                        tx, utxo, canonical(decode(expected)[0])))
    return vectors


def cbor_vector(v):
    name, kind, major, language, start, tx, utxo, context = v
    text = name.encode()
    return (enc_head(4, 8) + enc_head(3, len(text)) + text + enc_int(kind) + enc_int(major) + enc_int(language)
            + enc_int(start) + tx + utxo + context)


# ---- files ----

def sources(directory):
    out = {}
    for name, (url, sha) in SOURCES.items():
        path = Path(directory) / name if directory else None
        if path and path.exists():
            raw = path.read_bytes()
        else:
            with urllib.request.urlopen(url, timeout=120) as response:
                raw = response.read()
            if path:
                path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        assert not sha or digest == sha, f"{name}: {digest}"
        out[name] = raw
    return out


def emit(name, records):
    body = enc_head(4, len(records)) + b"".join(records)
    target = HERE / name
    if target.exists():
        assert target.read_bytes() == body, f"{name} differs"
    else:
        target.write_bytes(body)
    print(f"{name}: {len(records)} records, {len(body)} bytes")


def main(argv):
    everything = None
    if argv and argv[0] == "--all":
        everything, argv = Path(argv[1]), argv[2:]
    src = sources(argv[0] if argv else None)
    instances = []
    for era in ERA_KIND:
        found = ledger_instances(era, src[f"{era}-translations.cbor"])
        if everything:
            out = enc_head(4, len(found)) + b"".join(cbor_instance(i) for i in found)
            (everything / f"ledger-{era}.cbor").write_bytes(out)
        instances += found
    chosen, missed = select(instances, 200_000)
    print(f"ledger: {len(chosen)} of {len(instances)} instances, uncovered features: {sorted(missed)}")
    emit("ledger.cbor", [cbor_instance(i) for i in chosen])
    emit("contexts.cbor", [cbor_vector(v) for v in aiken_vectors(src) + amaru_vectors(src)])


if __name__ == "__main__":
    main(sys.argv[1:])
