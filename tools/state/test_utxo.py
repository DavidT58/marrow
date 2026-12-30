"""Tests of utxo.py on public vectors: python3 -m unittest discover -s tools/state"""

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import utxo

ROOT = Path(__file__).resolve().parents[2]

# CIP-19 test vectors, cardano-foundation/CIPs at 86b89208d3b2aabb5dcc5b778dfbe09096b4e114.
PAYMENT_KEY = "addr_vk1w0l2sr2zgfm26ztc6nl9xy8ghsk5sh6ldwemlpmp9xylzy4dtf7st80zhd"
STAKE_KEY = "stake_vk1px4j0r2fk7ux5p23shz8f3y5y2qam7s954rgf3lg5merqcj6aetsft99wu"
SCRIPT = "script1cda3khwqv60360rp5m7akt50m6ttapacs8rqhn5w342z7r35m37"
TESTNET = (  # address types 0 to 7
    "addr_test1qz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgs68faae",
    "addr_test1zrphkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gten0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgsxj90mg",
    "addr_test1yz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzerkr0vd4msrxnuwnccdxlhdjar77j6lg0wypcc9uar5d2shsf5r8qx",
    "addr_test1xrphkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gt7r0vd4msrxnuwnccdxlhdjar77j6lg0wypcc9uar5d2shs4p04xh",
    "addr_test1gz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer5pnz75xxcrdw5vky",
    "addr_test12rphkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtupnz75xxcryqrvmw",
    "addr_test1vz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzerspjrlsz",
    "addr_test1wrphkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtcl6szpr",
)
MAINNET_TYPE_0 = ("addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3s"
                  "q835lu7drv2xwl2wywfgse35a3x")
BYRON = ("37btjrVyb4KDXBNC4haBVPCrro8AQPHwvCMp3RFhhSVWwfFmZ6wwzSK6JK1hY6wHNmtrpTf1kdbva8TCneM2"
         "YsiXT7mrzT21EacHnPpz5YyUdj64na")


def hash224(data):
    return hashlib.blake2b(data, digest_size=28).digest()


def varint(number):
    """A base-128 pointer number, high digits first."""
    digits = [number & 0x7F]
    while number := number >> 7:
        digits.append(number & 0x7F | 0x80)
    return bytes(reversed(digits))


def head(major, number):
    if number < 24:
        return bytes([major << 5 | number])
    size = next(size for size in (1, 2, 4, 8) if number < 1 << 8 * size)
    return bytes([major << 5 | (23 + size.bit_length())]) + number.to_bytes(size, "big")


def bstr(data):
    return head(2, len(data)) + data


def query_answer(outputs):
    """A CBOR map of [txid, index] to TxOut, in the given order."""
    body = b"".join(head(4, 2) + bstr(bytes.fromhex(txid)) + head(0, index) + output
                    for (txid, index), output in outputs)
    return head(5, len(outputs)) + body


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        status = utxo.main([str(arg) for arg in argv])
    return status, out.getvalue(), err.getvalue()


class Addresses(unittest.TestCase):
    def test_cip19_payment_addresses(self):
        payment = hash224(utxo.bech32(PAYMENT_KEY)[1])
        stake = hash224(utxo.bech32(STAKE_KEY)[1])
        script = utxo.bech32(SCRIPT)[1]
        pointer = varint(2498243) + varint(27) + varint(3)
        payloads = (payment + stake, script + stake, payment + script, script + script,
                    payment + pointer, script + pointer, payment, script)
        for kind, (text, payload) in enumerate(zip(TESTNET, payloads)):
            self.assertEqual(utxo.address_bytes(text), bytes([kind << 4]) + payload, text)
        self.assertEqual(utxo.address_bytes(MAINNET_TYPE_0), b"\x01" + payment + stake)

    def test_refuses_damaged_addresses(self):
        self.assertEqual(utxo.address_bytes(BYRON)[0], 0x82)
        for text in (BYRON[:-1] + "b", TESTNET[0][:-1] + "q", "stake" + TESTNET[0][4:]):
            with self.assertRaises(utxo.Bad, msg=text):
                utxo.address_bytes(text)


class Outputs(unittest.TestCase):
    def test_ledger_output_vectors(self):
        """The outputs of real blocks in every era, read independently by fixtures/outputs."""
        vectors = json.loads((ROOT / "fixtures/outputs/vectors.json").read_bytes())["outputs"]
        for vector in vectors:
            datum, script = "-", "-"
            if vector["datum_hash"]:
                datum = "hash:" + vector["datum_hash"]
            if vector["inline_datum"] is not None:
                datum = "inline:" + utxo.blake2b(bytes.fromhex(vector["inline_datum"]))
            if (language := vector["script_language"]) is not None:
                body = bytes([language]) + bytes.fromhex(vector["script"])
                script = f"{language}:{hash224(body).hex()}"
            assets = utxo.assets_column({
                (bytes.fromhex(a["policy"]), bytes.fromhex(a["name"])): a["quantity"]
                for a in vector["assets"]})
            self.assertEqual(utxo.tx_out(bytes.fromhex(vector["cbor"])),
                             (vector["address"], vector["coin"], assets, datum, script),
                             vector["name"])

    def test_block_transactions_name_the_recorded_ids(self):
        for facts_file in sorted((ROOT / "fixtures/txseq").glob("*.json")):
            facts = json.loads(facts_file.read_bytes())
            block = facts_file.with_suffix(".cbor").read_bytes()
            found = [txid for txid, _, _ in utxo.block_transactions(block)]
            self.assertEqual(found, facts["tx_ids"], facts_file.name)


class Answers(unittest.TestCase):
    ADDRESS = TESTNET[0]
    POLICY = "ab" * 28

    def output(self, coin, assets=()):
        value = head(0, coin)
        if assets:
            names = b"".join(bstr(name) + head(0, quantity) for name, quantity in assets)
            multiasset = head(5, 1) + bstr(bytes.fromhex(self.POLICY))
            value = head(4, 2) + value + multiasset + head(5, len(assets)) + names
        return head(4, 2) + bstr(utxo.address_bytes(self.ADDRESS)) + value

    def test_cbor_and_json_give_the_same_rows(self):
        txid = "11" * 32
        answer = query_answer([((txid, 10), self.output(5)),
                               ((txid, 2), self.output(7, [(b"b", 2), (b"", 1)]))])
        document = {f"{txid}#10": {"address": self.ADDRESS, "value": {"lovelace": 5}},
                    f"{txid}#2": {"address": self.ADDRESS, "datumhash": None,
                                  "value": {"lovelace": 7, self.POLICY: {"62": 2, "": 1}}}}
        rows = utxo.from_cbor(answer)
        self.assertEqual([row[1] for row in rows], [2, 10])
        self.assertEqual(rows[0][4], f"{self.POLICY}.=1,{self.POLICY}.62=2")
        self.assertEqual(utxo.from_json(json.dumps(document)), rows)
        text = json.dumps(document, indent=2)
        for size in (1, 7, 64, 257):
            pairs = utxo.json_outputs(io.StringIO(text), chunk_size=size)
            self.assertEqual(list(pairs), list(document.items()))
        utxo.check_json(io.StringIO(text), rows)

    def test_cross_check_keeps_unmatched_keys_and_refuses_duplicate_outputs(self):
        a, b, c = (letter * 64 for letter in "abc")
        rows = utxo.from_cbor(query_answer([((a, 0), self.output(5)), ((c, 0), self.output(7))]))
        output = {"address": self.ADDRESS, "value": {"lovelace": 5}}
        document = {f"{c}#0": output, f"{b}#0": output}
        with self.assertRaises(utxo.Bad) as failure:
            utxo.check_json(io.StringIO(json.dumps(document)), rows)
        self.assertIn("'different': 1, 'only in A': 1, 'only in B': 1", str(failure.exception))
        self.assertIn(f"first (('{a}', 0", str(failure.exception))
        for txid in (a, b):
            entry = f'"{txid}#0": {json.dumps(output)}'
            with self.assertRaisesRegex(utxo.Bad, "twice"):
                utxo.check_json(io.StringIO("{" + entry + "," + entry + "}"), rows)

    def test_cross_check_refuses_incomplete_documents_and_does_not_infer_plutus_bytes(self):
        key = "ab" * 32
        output = {"address": self.ADDRESS, "value": {"lovelace": 5},
                  "referenceScript": {"script": {"type": "all", "scripts": []}}}
        text = json.dumps({f"{key}#0": output})
        row = (key, 0, utxo.address_bytes(self.ADDRESS).hex(), 5, "-", "-")
        native = [(*row, "0:" + "ab" * 28)]
        utxo.check_json(io.StringIO(text), native)
        with self.assertRaisesRegex(utxo.Bad, "differ"):
            utxo.check_json(io.StringIO(text), [(*row, "1:" + "ab" * 28)])
        for bad in (text[:-1], text[:-2], text[:-1] + ",}", text + "{}",
                    text.replace('"lovelace": 5', '"lovelace": 5, "lovelace": 5')):
            with self.assertRaises(utxo.Bad):
                utxo.check_json(io.StringIO(bad), native)

    def test_json_datum_and_script_evidence(self):
        """A real inline datum and Plutus V2 script, as CBOR and as cardano-cli writes them."""
        vectors = json.loads((ROOT / "fixtures/outputs/vectors.json").read_bytes())["outputs"]
        named = {vector["name"]: vector for vector in vectors}
        datum = bytes.fromhex(named["babbage-inline-datum"]["inline_datum"])
        program = bytes.fromhex(named["babbage-plutus-v2-script"]["script"])
        txid, datum_hash = "22" * 32, "33" * 32
        address = utxo.address_bytes(self.ADDRESS)
        inline = head(4, 2) + head(0, 1) + head(6, 24) + bstr(datum)
        script = head(6, 24) + bstr(head(4, 2) + head(0, 2) + bstr(program))
        answer = query_answer([
            ((txid, 0), head(5, 4) + head(0, 0) + bstr(address) + head(0, 1) + head(0, 9)
             + head(0, 2) + inline + head(0, 3) + script),
            ((txid, 1), head(4, 3) + bstr(address) + head(0, 9)
             + bstr(bytes.fromhex(datum_hash)))])
        plain = {"address": self.ADDRESS, "value": {"lovelace": 9}, "datum": None}
        document = {
            f"{txid}#0": plain | {
                "inlineDatum": {}, "inlineDatumRaw": datum.hex(),
                "inlineDatumhash": utxo.blake2b(datum),
                "referenceScript": {"script": {"type": "PlutusScriptV2",
                                               "cborHex": program.hex()}}},
            f"{txid}#1": plain | {"datumhash": datum_hash}}
        self.assertEqual(utxo.from_json(json.dumps(document)), utxo.from_cbor(answer))
        envelope = document[f"{txid}#0"]["referenceScript"]["script"]
        envelope["cborHex"] = bstr(program).hex()
        legacy = json.dumps(document)
        self.assertEqual(utxo.from_json(legacy, wrapped_plutus=True), utxo.from_cbor(answer))
        self.assertNotEqual(utxo.from_json(legacy), utxo.from_cbor(answer))
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory, "query.json")
            source.write_text(legacy)
            status, text, error = run("normalize", source, "--wrapped-plutus")
            self.assertEqual((status, error), (0, ""))
            _, rows = utxo.read_canonical(io.BytesIO(text.encode()))
            self.assertEqual(list(rows), utxo.from_cbor(answer))
        document[f"{txid}#0"]["referenceScript"] = {"script": {"type": "all", "scripts": []}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "native.json")
            path.write_text(json.dumps(document))
            status, _, err = run("normalize", path)
        self.assertEqual(status, 2)
        self.assertIn("native script", err)

    def test_native_script_envelope_keeps_the_original_item(self):
        program = "8201818200581c83ffcc26a977eb2cb7238334b91ec94de72fba2e8b58dda4d2afea6f"
        script = {"type": "SimpleScript", "cborHex": program}
        output = {"referenceScript": {"script": script, "scriptLanguage": "SimpleScriptLanguage"}}
        ref = head(6, 24) + bstr(bytes.fromhex("8200" + program))
        self.assertEqual(utxo.json_script(output, False), utxo.script_ref(ref))
        for damaged in (program + "00", "820380", "820680", "80", ""):
            script["cborHex"] = damaged
            with self.assertRaises(utxo.Bad):
                utxo.json_script(output, False)

    def test_exact_scientific_asset_quantity(self):
        key = "aa" * 32 + "#0"
        output = {"address": self.ADDRESS, "value": {"lovelace": 5, self.POLICY: {"": "AMOUNT"}}}

        def with_amount(text):
            return utxo.from_json(json.dumps({key: output}).replace('"AMOUNT"', text))

        rows = with_amount("1.8446744073709551615e19")
        self.assertEqual(rows[0][4], f"{self.POLICY}.={2**64 - 1}")
        for invalid in ("1.8446744073709551616e19", "1.01e1", "1e100000", "-1e1"):
            with self.assertRaises(utxo.Bad):
                with_amount(invalid)

    def test_refuses_what_it_cannot_keep_exactly(self):
        txid = "11" * 32
        good = query_answer([((txid, 0), self.output(1))])
        twice = query_answer([((txid, 0), self.output(1))] * 2)
        damaged = {
            "truncated": good[:-1],
            "trailing": good + b"\x00",
            "repeated output": twice,
            "repeated asset": query_answer(
                [((txid, 0), self.output(1, [(b"a", 1), (b"a", 2)]))]),
            "zero quantity": query_answer([((txid, 0), self.output(1, [(b"a", 0)]))]),
            "unknown TxOut key": query_answer([((txid, 0), head(5, 1) + head(0, 4) + head(0, 0))]),
        }
        for name, data in damaged.items():
            with self.assertRaises(utxo.Bad, msg=name):
                utxo.from_cbor(data)
        output = {"address": self.ADDRESS, "value": {"lovelace": 1}}
        for name, change in {"inline datum": {"inlineDatum": {"int": 1}},
                             "reference script": {"referenceScript": {}},
                             "unknown key": {"stake": None},
                             "float amount": {"value": {"lovelace": 1.0}}}.items():
            with self.assertRaises(utxo.Bad, msg=name):
                utxo.from_json(json.dumps({f"{txid}#0": output | change}))
        with self.assertRaises(utxo.Bad, msg="repeated key"):
            utxo.from_json('{"%s#0": 1, "%s#0": 1}' % (txid, txid))


class Comparison(unittest.TestCase):
    def files(self, directory, *documents):
        for number, (point, rows) in enumerate(documents):
            path = Path(directory, str(number))
            path.write_text(utxo.canonical({"point": point}, rows))
            yield path

    def test_counts_and_first_difference(self):
        row = ("00" * 32, 0, "00", 1, "-", "-", "-")
        a = [row, ("11" * 32, 2, "00", 5, "-", "-", "-"), ("22" * 32, 0, "00", 3, "-", "-", "-")]
        b = [row, ("11" * 32, 2, "00", 6, "-", "-", "-"), ("11" * 32, 10, "00", 1, "-", "-", "-")]
        with tempfile.TemporaryDirectory() as directory:
            first, second = self.files(directory, ("9 aa", a), ("9 aa", b))
            status, out, _ = run("compare", first, second)
            self.assertEqual(status, 1)
            self.assertIn("same 1, different 1, only in A 1, only in B 1\n", out)
            self.assertIn("different columns: coin 1\n", out)
            self.assertIn(f"first difference {'11' * 32}#2: coin\n", out)
            self.assertEqual(run("compare", first, first)[0], 0)

    def test_different_points_and_disorder_are_errors(self):
        rows = [("00" * 32, 2, "00", 1, "-", "-", "-"), ("00" * 32, 10, "00", 1, "-", "-", "-")]
        with tempfile.TemporaryDirectory() as directory:
            first, second, third = self.files(
                directory, ("9 aa", rows), ("10 bb", rows), ("9 aa", rows[::-1]))
            status, _, err = run("compare", first, second)
            self.assertEqual(status, 2)
            self.assertIn("different point", err)
            self.assertEqual(run("compare", "--any-point", first, second)[0], 0)
            status, _, err = run("compare", first, third)
            self.assertEqual(status, 2)
            self.assertIn("out of order", err)

    def test_bad_tail_overrides_an_earlier_difference(self):
        row = ("00" * 32, 0, "00", 1, "-", "-", "-")
        with tempfile.TemporaryDirectory() as directory:
            empty, full = self.files(directory, ("9 aa", []), ("9 aa", [row]))
            first = full.read_bytes()
            status, out, _ = run("compare", empty, full)
            self.assertEqual(status, 1)
            self.assertIn("same 0, different 0, only in A 0, only in B 1\n", out)
            self.assertIn(f"B digest {utxo.blake2b(first.splitlines(keepends=True)[-1])}\n", out)
            for data, reason in ((first[:-1], "LF"), (first + first.splitlines(keepends=True)[-1], "repeated"),
                                 (first + b"# extra header\n", "not a canonical row"),
                                 (empty.read_bytes() + b"# point 9 aa\n", "appears twice")):
                full.write_bytes(data)
                for paths in ((empty, full), (full, empty)):
                    status, out, error = run("compare", *paths)
                    self.assertEqual((status, out), (2, ""))
                    self.assertIn(reason, error)


class Controls(unittest.TestCase):
    """The public Vector testnet blocks: the block at slot 43,352 spends a genesis output, and
    the block at slot 43,876 spends its new output."""

    GENESIS = ROOT / "fixtures/byroncert/vector-testnet-byron-genesis.json"

    def setUp(self):
        block = ROOT / "fixtures/txseq/vector-testnet-shelley-43352.cbor"
        [(txid, inputs, [output])] = utxo.block_transactions(block.read_bytes())
        self.created = (txid, 0, *output)
        balances = json.loads(self.GENESIS.read_bytes())["nonAvvmBalances"]
        genesis = []
        for text, amount in balances.items():
            address = utxo.address_bytes(text)
            genesis.append((utxo.blake2b(address), 0, address.hex(), int(amount), "-", "-", "-"))
        self.consumed = [row for row in genesis if row[:2] in inputs]
        self.genesis = [row for row in genesis if row[:2] not in inputs]
        self.assertEqual(len(self.consumed), 1)

    def check(self, tip, rows):
        return utxo.controls(rows, "vector-testnet", tip, self.GENESIS)

    def test_accepts_the_known_fate(self):
        self.check(43352, self.genesis + [self.created])
        self.check(64796, self.genesis)

    def test_recent_control_checks_the_block_when_all_genesis_balances_are_spent(self):
        import binascii
        import struct
        path = ROOT / "fixtures/txseq/vector-testnet-shelley-43352.cbor"
        raw = path.read_bytes()
        _, block = utxo.array(raw, 2)
        header = bytes(utxo.array(block, 4)[0])
        digest = json.loads(path.with_suffix(".json").read_bytes())["block_hash"]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "00002.chunk").write_bytes(raw)
            (folder / "00002.secondary").write_bytes(struct.pack(
                ">QHHI32sQ", 0, raw.index(header), len(header), binascii.crc32(raw), bytes.fromhex(digest), 43352))
            args = "vector-testnet", 43352, self.GENESIS, folder
            result = utxo.controls([self.created], *args, archive=folder, tip_hash=digest)
            self.assertIn("1 recent outputs", result[-1])
            with self.assertRaisesRegex(utxo.Bad, "recent output differs"):
                utxo.controls([], *args, archive=folder, tip_hash=digest)
            with self.assertRaisesRegex(utxo.Bad, "reference tip"):
                utxo.controls([self.created], *args, archive=folder, tip_hash="ab" * 32)

    def test_rejects_a_wrong_set(self):
        changed = (*self.created[:3], self.created[3] + 1, *self.created[4:])
        for name, tip, rows in (
                ("consumed input unspent", 64796, self.genesis + self.consumed),
                ("spent output unspent", 64796, self.genesis + [self.created]),
                ("output missing before its spend", 43352, self.genesis),
                ("output changed", 43352, self.genesis + [changed]),
                ("output before its block", 43200, self.genesis + [self.created]),
                ("nothing known", 64796, [])):
            with self.assertRaises(utxo.Bad, msg=name):
                self.check(tip, rows)


if __name__ == "__main__":
    unittest.main()
