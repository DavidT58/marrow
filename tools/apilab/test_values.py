"""values.py turns chain bytes and the recorded stock state into exact expectations:
python3 -m unittest discover -s tools/apilab -p test_values.py"""
import binascii
import contextlib
from decimal import Decimal
import functools
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import NamedTuple
from unittest import mock

import values  # first: it puts tools/state and tools/reference on the path
import contracts
import epoch
import n2c
import sample
import test_ledgerstate
import utxo
import workload

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / "fixtures"
PARAMETERS = FIXTURES / "epoch/preprod-babbage/protocol-parameters.json"
START = 1704067200  # 2024-01-01T00:00:00Z
POOL_KEYS = (b"\1" * 32, b"\2" * 32)
VRF, KES = b"\3" * 32, b"\4" * 32
POLICY, TOKEN = b"P" * 28, b"TOK"
UNUSED = "60" + hashlib.blake2b(b"marrow api lab: unused address", digest_size=28).hexdigest()


def h256(data):
    return hashlib.blake2b(data, digest_size=32).digest()


def h224(data):
    return hashlib.blake2b(data, digest_size=28).digest()


class Tag(NamedTuple):
    number: int
    content: object


class Raw(NamedTuple):
    data: bytes


def cbor(item):
    if isinstance(item, Raw):
        return item.data
    if isinstance(item, Tag):
        return n2c.head(6, item.number) + cbor(item.content)
    if item is None:
        return b"\xf6"
    if isinstance(item, int):
        return n2c.head(0, item)
    if isinstance(item, (bytes, str)):
        data = item if isinstance(item, bytes) else item.encode()
        return n2c.head(2 if isinstance(item, bytes) else 3, len(data)) + data
    if isinstance(item, list):
        return n2c.head(4, len(item)) + b"".join(map(cbor, item))
    return n2c.head(5, len(item)) + b"".join(cbor(k) + cbor(v) for k, v in item.items())


def write_chunk(folder, number, blocks):
    """A chunk of (stored block, slot or EBB epoch) with its secondary index."""
    data, index = bytearray(), bytearray()
    for block, slot in blocks:
        era, inner = utxo.array(block, 2)
        header = bytes(utxo.array(inner, 3, 4, 5)[0])
        hashed = h256(header if utxo.uint(era) >= 2 else b"\x82" + bytes(era) + header)
        index += utxo.SECONDARY.pack(len(data), block.index(header), len(header),
                                     binascii.crc32(block), hashed, slot)
        data += block
    (folder / f"{number:05}.chunk").write_bytes(data)
    (folder / f"{number:05}.secondary").write_bytes(index)


class RealBlocks(unittest.TestCase):
    def test_transactions_and_hashes_match_their_facts(self):
        for facts_file in sorted((FIXTURES / "txseq").glob("*.json")):
            facts = json.loads(facts_file.read_bytes())
            raw = facts_file.with_suffix(".cbor").read_bytes()
            with self.subTest(facts_file.stem), tempfile.TemporaryDirectory() as folder:
                write_chunk(Path(folder), 0, [(raw, facts["slot"])])
                block, = values.blocks_back(Path(folder), 1)
                self.assertEqual((block.number, block.slot, block.hash, [tx.id for tx in block.txs]),
                                 (facts["block_number"], facts["slot"], facts["block_hash"],
                                  facts["tx_ids"]))
                self.assertEqual([tx.index for tx in block.txs if tx.aux is not None],
                                 facts["aux_txs"])
                self.assertEqual([tx.index for tx in block.txs if not tx.valid],
                                 facts["invalid_txs"])

    def test_byron_blocks_link_and_their_addresses_decode(self):
        ebb, main = (FIXTURES / f"blocks/golden-byron-{name}.block" for name in ("ebb", "main"))
        with tempfile.TemporaryDirectory() as folder:
            write_chunk(Path(folder), 0, [(ebb.read_bytes(), 0), (main.read_bytes(), 1)])
            block, boundary = values.blocks_back(Path(folder), 1)
        self.assertEqual((boundary.era, block.previous), (0, boundary.hash))
        tx, = block.txs
        self.assertEqual(len(tx.spends), 1)
        self.assertEqual(tx.spends[0][1], 47)  # the golden input
        row = values.columns(tx.creates[0], block.era)
        self.assertEqual(row[1], 47)
        # utxo.address_bytes checks the Byron checksum of the base58 form.
        self.assertEqual(utxo.address_bytes(values.address_text(row[0])).hex(), row[0])

    def test_byron_epochs_set_the_slot_times(self):
        """Vector mainnet: the last Byron block of epoch 3 and the Shelley block after it."""
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            for chunk in range(3):
                write_chunk(folder, chunk, [])
            byron = (FIXTURES / "blocks/vector-mainnet-byron-last.block").read_bytes()
            shelley = (FIXTURES / "blocks/vector-mainnet-shelley.block").read_bytes()
            write_chunk(folder, 3, [(byron, 85717)])
            write_chunk(folder, 4, [(shelley, 86412)])
            after, before = values.blocks_back(folder, 5)
            epochs = values.byron_epochs(folder, 5)
        self.assertEqual((after.previous, before.slot, after.slot, epochs),
                         (before.hash, 85717, 86412, 4))
        chain = values.Chain({"systemStart": "2024-01-01T00:00:00Z", "epochLength": 86400,
                              "slotLength": 1, "securityParam": 2160},
                             {"protocolConsts": {"k": 2160},
                              "blockVersionData": {"slotDuration": "20000"}}, epochs)
        self.assertEqual((chain.epoch(before.slot), chain.epoch(after.slot), chain.first_slot(4)),
                         (3, 4, 86400))
        self.assertEqual(chain.time(after.slot), START + 86400 * 20 + 12)

    def test_metadata_labels_of_real_transactions(self):
        for found in json.loads((FIXTURES / "auxiliary/facts.json").read_bytes())["samples"]:
            sample_file = FIXTURES / f"auxiliary/{found['name']}.cbor"
            _, _, auxiliary = utxo.items(sample_file.read_bytes(), 4)
            with self.subTest(found["name"]):
                self.assertEqual(sorted(values.metadata(auxiliary)), sorted(found["labels"]))


class Translations(unittest.TestCase):
    def test_parameters_of_a_recorded_cli_answer(self):
        found = values.ogmios_parameters(json.loads(PARAMETERS.read_bytes(), parse_float=Decimal))
        expected = {
            "stakePoolPledgeInfluence": "3/10", "monetaryExpansion": "3/1000",
            "treasuryExpansion": "1/5", "maxTransactionSize": {"bytes": 16384},
            "scriptExecutionPrices": {"memory": "577/10000", "cpu": "721/10000000"},
            "minStakePoolCost": {"ada": {"lovelace": 340000000}},
            "maxExecutionUnitsPerTransaction": {"memory": 10000000, "cpu": 10000000000},
            "minUtxoDepositCoefficient": 4310, "version": {"major": 7, "minor": 0}}
        self.assertEqual({key: found[key] for key in expected}, expected)
        self.assertEqual(list(found["plutusCostModels"]), ["plutus:v1"])  # preprod epoch 12
        self.assertEqual(found["plutusCostModels"]["plutus:v1"][0], 197209)

    def test_native_scripts_and_metadata_json(self):
        key = b"k" * 28
        script = [3, 1, [[0, key], [1, []], [2, []], [4, 10], [5, 20]]]
        self.assertEqual(values.timelock(script), {"clause": "some", "atLeast": 1, "from": [
            {"clause": "signature", "from": key.hex()}, {"clause": "all", "from": []},
            {"clause": "any", "from": []}, {"clause": "after", "slot": 10},
            {"clause": "before", "slot": 20}]})
        self.assertEqual(values.metadata_json({1: b"\xab", b"\1": [-2, "x"], "s": {}}),
                         {"1": "0xab", "0x01": [-2, "x"], "s": {}})
        with self.assertRaises(utxo.Bad):
            values.metadata_json({1: 2, "1": 3})

    def test_nonces_of_the_tpraos_state(self):
        nonces = {"epoch": "11" * 32, "evolving": None, "candidate": "22" * 32, "lab": "44" * 32,
                  "previousHash": None}
        self.assertEqual(values.ogmios_nonces(nonces, "Alonzo"), {
            "epochNonce": "11" * 32, "candidateNonce": "22" * 32, "evolvingNonce": "neutral",
            "lastEpochLastAncestor": "neutral"})


def praos_block(kind, number, slot, previous, issuer, txs):
    """A stored block of era `kind` (6 Babbage, 7 Conway) of (body, witness set, auxiliary data or
    None) items."""
    parts = (cbor([Raw(body) for body, _, _ in txs]), cbor([Raw(w) for _, w, _ in txs]),
             cbor({n: Raw(aux) for n, (_, _, aux) in enumerate(txs) if aux is not None}),
             cbor([]))
    header = cbor([[number, slot, previous, issuer, VRF, [bytes(64), bytes(80)],
                    sum(map(len, parts)), h256(b"".join(map(h256, parts))),
                    [KES, 5, 0, bytes(64)], [7, 0]], bytes(448)])
    return cbor([kind, Raw(n2c.head(4, 5) + header + b"".join(parts))]), h256(header)


def conway_parameters():
    """The recorded preprod parameters and the Conway ones of a real Conway genesis, which has
    the ledger's JSON names."""
    genesis = json.loads((FIXTURES / "epochpulse/conway-genesis.json").read_bytes())
    found = json.loads(PARAMETERS.read_bytes())
    found |= {key: genesis[key] for key in (
        "poolVotingThresholds", "dRepVotingThresholds", "committeeMinSize",
        "committeeMaxTermLength", "govActionLifetime", "govActionDeposit", "dRepDeposit",
        "dRepActivity", "minFeeRefScriptCostPerByte")}
    found["costModels"] |= {"PlutusV3": genesis["plutusV3CostModel"]}
    return found


class Lab:
    """A chain of 120 blocks in one chunk, three transactions, and the state at its tip.

    Block 0 funds A and B (B with a token), block 5 moves A's coin to the busy address and a
    script address with an inline datum and a reference script, block 110 pays from the busy
    address to a base address with metadata, a witness datum and a native script. Epochs have
    1000 slots, so the tip's epoch starts with block 100. In Conway the state also has accounts
    that delegate only to a DRep, to a pool and a DRep, and to nothing."""

    def __init__(self, folder, era="Babbage"):
        with mock.patch.object(epoch, "project", functools.partial(epoch.project, detail=True)):
            document, _ = test_ledgerstate.dump("preprod-babbage")  # the real preprod state
        line = next(line for line in document["rows"]["accounts"] if line.split()[3] != "-")
        self.account = line.split()
        kind, _, hashed = self.account[0].partition(":")
        header = 0x20 if kind == "script" else 0x00
        self.a = bytes([header]) + b"A" * 28 + bytes.fromhex(hashed)
        self.stake = bytes([0xF0 if kind == "script" else 0xE0]) + bytes.fromhex(hashed)
        parameters = conway_parameters() if era == "Conway" else json.loads(PARAMETERS.read_bytes())
        self.parameters = folder / "parameters.json"
        self.parameters.write_text(json.dumps(parameters))
        if era == "Conway":
            self.voter_pool = next(iter(document["pools"]))
            self.drep_only, self.idle = "key:" + "0a" * 28, "key:" + "00" * 28
            self.voter = "script:" + "cc" * 28
            document["rows"]["accounts"] += [
                f"{self.drep_only} 5 2000000 - key:{'dd' * 28} -",
                f"{self.idle} 9 2000000 - - -",
                f"{self.voter} 7 2000000 {self.voter_pool} abstain -"]
        document["era"] = era
        self.busy, self.b = b"\x60" + b"B" * 28, b"\x60" + b"C" * 28
        script_address = b"\x70" + b"D" * 28
        self.datum = cbor(Tag(121, [1]))
        self.plutus, self.witness_datum = b"\x46\x01\x00\x00\x22", cbor([1, 2, 3])
        self.native = cbor([0, b"K" * 28])

        def out(address, value):
            return {0: address, 1: value}

        def body(spends, outputs, fee, extra=()):
            return cbor({0: spends, 1: outputs, 2: fee, **dict(extra)})

        funding = body([[bytes(32), 0]], [[self.a, 10_000_000],
                                           [self.b, [20_000_000, {POLICY: {TOKEN: 1000}}]]], 0)
        self.g = h256(funding)
        moved = body(Tag(258, [[self.g, 0]]), [
            out(self.busy, 1_000_000), out(self.busy, 1_100_000), out(self.busy, 1_200_000),
            {0: script_address, 1: 6_530_000, 2: [1, Tag(24, self.datum)],
             3: Tag(24, cbor([2, self.plutus]))}], 170_000)
        self.t1 = h256(moved)
        self.auxiliary = cbor(Tag(259, {0: {674: {"msg": ["hi"]}}}))
        self.body = body([[self.t1, 0]], [out(self.a, 600_000), out(self.busy, 230_000)], 170_000,
                         {3: 2000, 7: h256(self.auxiliary)}.items())
        self.witness = cbor({1: [Raw(self.native)], 4: [Raw(self.witness_datum)]})
        self.t2 = h256(self.body)
        txs = {0: [(funding, cbor({}), None)], 5: [(moved, cbor({}), None)],
               110: [(self.body, self.witness, self.auxiliary)]}
        blocks, previous, self.hashes = [], None, []
        for i in range(120):
            issuer = POOL_KEYS[0] if i % 3 else POOL_KEYS[1]
            stored, previous = praos_block(6 if era == "Babbage" else 7, 1000 + i, 10 * i + 5,
                                           previous, issuer, txs.get(i, []))
            blocks.append((stored, 10 * i + 5))
            self.hashes.append(previous.hex())
        self.immutable = folder / "immutable"
        self.immutable.mkdir()
        write_chunk(self.immutable, 0, blocks)
        outputs = {(self.g, 1): [self.b, [20_000_000, {POLICY: {TOKEN: 1000}}]]}
        for txid, tx_body in ((self.t1, moved), (self.t2, self.body)):
            listed = utxo.items(utxo.fields(tx_body)[1], 4)
            outputs |= {(txid, n): Raw(bytes(item)) for n, item in enumerate(listed)
                        if (txid, n) != (self.t1, 0)}
        self.utxo = outputs
        tip = {"block": 1119, "epoch": 1, "era": era, "hash": self.hashes[-1], "slot": 1195,
               "slotInEpoch": 195, "slotsToEpochEnd": 805, "syncProgress": "100.00"}
        self.pools = [h224(key).hex() for key in POOL_KEYS]
        template = next(iter(document["pools"].values()))
        document["pools"] |= dict.fromkeys(self.pools, template)
        document |= {"network": "prime-testnet", "epoch": 1,
                     "point": {"slot": 1195, "hash": self.hashes[-1]}}
        # The stake state of this chain: blocks 100 to 119 are of epoch 1, 14 of them of pool 0,
        # and block 99 (number 1099) is the last of epoch 0.
        stake = {self.pools[0]: 3_000_000, self.pools[1]: 1_000_000, "ee" * 28: 0}
        document["snapshots"]["set"] = {
            "stakers": 2, "stake": 4_000_000, "delegators": 3, "digest": "00" * 32,
            "pools": {pool: {"stake": coin, "delegators": 1, "params": "00" * 32}
                      for pool, coin in stake.items()}}
        document["distribution"] = {"total": 4_000_000, "pools": {
            pool: {"share": share, "vrf": h256(VRF).hex()}
            for pool, share in zip(self.pools, ("3/4", "1/4"))}}
        document["nonces"] = {"epoch": "11" * 32, "candidate": "22" * 32, "evolving": "33" * 32,
                              "lab": self.hashes[-2], "lastEpochBlock": self.hashes[98]}
        document["rewardUpdate"] = None  # the synthetic clock differs from preprod's
        self.document = document
        self.state = self.record(folder, tip)

    def record(self, folder, tip):
        """`values.py record` with a cardano-cli that serves this chain's answers."""
        inputs = folder / "lab"
        (inputs / "genesis").mkdir(parents=True)
        (inputs / "tip.json").write_text(json.dumps(tip))
        (inputs / "utxo.cbor").write_bytes(
            cbor({Raw(cbor([txid, n])): output for (txid, n), output in self.utxo.items()}))
        (inputs / "genesis/shelley.json").write_text(json.dumps({
            "systemStart": "2024-01-01T00:00:00Z", "epochLength": 1000, "slotLength": 1,
            "securityParam": 2160, "networkId": "Testnet", "networkMagic": 3311,
            "maxLovelaceSupply": 45_000_000_000_000_000, "activeSlotsCoeff": 0.05,
            "updateQuorum": 1, "slotsPerKESPeriod": 129600, "maxKESEvolutions": 62}))
        (inputs / "genesis/byron.json").write_text(json.dumps({
            "startTime": START, "protocolConsts": {"k": 2160},
            "blockVersionData": {"slotDuration": "20000"}, "nonAvvmBalances": {}, "avvmDistr": {}}))
        config = inputs / "config.yaml"
        config.write_text("ShelleyGenesisFile: genesis/shelley.json\n"
                          "ByronGenesisFile: genesis/byron.json\n")
        cli = inputs / "cardano-cli"
        cli.write_text(f"""#!{sys.executable}
import shutil, sys
args = sys.argv[1:]
if args == ["--version"]:
    print("cardano-cli 11.7.0.0 - linux-x86_64")
elif args[:2] == ["query", "tip"]:
    sys.stdout.write(open({str(inputs / "tip.json")!r}).read())
elif args[:2] == ["query", "protocol-parameters"]:
    sys.stdout.write(open({str(self.parameters)!r}).read())
elif args[:2] == ["query", "utxo"] and "--output-cbor-bin" in args:
    shutil.copyfile({str(inputs / "utxo.cbor")!r}, args[args.index("--out-file") + 1])
else:
    sys.exit(f"unexpected {{args}}")
""")
        cli.chmod(0o755)

        def epoch_dump(argv):
            Path(argv[argv.index("--out") + 1]).write_text(json.dumps(self.document))
            return 0

        env = {"REFERENCE_PROFILE": "prime-testnet", "REFERENCE_CONFIG": str(config),
               "REFERENCE_IMMUTABLE": str(self.immutable), "REFERENCE_CLI": str(cli),
               "REFERENCE_SOCKET": str(inputs / "node.socket"), "REFERENCE_MAGIC": "3311",
               "REFERENCE_TIP_HASH": tip["hash"], "REFERENCE_NODE_RELEASE": "10.1.4"}
        out = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(epoch, "main", epoch_dump), \
                contextlib.redirect_stdout(out):
            status = values.main(["record", "--out", str(folder / "state")])
        assert status == 0, out.getvalue()
        return folder / "state"


def build(state, immutable, out, *args):
    return subprocess.run([sys.executable, HERE / "values.py", "build", "--state", state,
                           "--immutable", immutable, "--out", out,
                           "--cache", out.parent / "no-names", *args],
                          capture_output=True, text=True, timeout=120)


def param_module(names):
    """A plutus ParamName module of these names, written as the ledger writes them."""
    constructors = [name[0].upper() + name[1:].replace("-", "'") for name in names]
    return ("{- | The names, in the ledger's order. -}\ndata ParamName\n  = "
            + "\n  | -- Plomin\n    ".join(constructors)
            + "\n  deriving stock (Eq, Ord, Enum, Bounded, Generic)\n").encode()


def read(path):
    return json.loads(Path(path).read_bytes())


class Built(unittest.TestCase):
    """A Lab of one era, recorded and built once."""

    era = "Babbage"

    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.scratch.cleanup)
        cls.folder = Path(cls.scratch.name)
        cls.lab = Lab(cls.folder, cls.era)
        cls.out = cls.folder / "files"
        result = build(cls.lab.state, cls.lab.immutable, cls.out)
        assert result.returncode == 0, result.stdout + result.stderr
        cls.drafts = {api: read(cls.out / f"{api}.draft.json") for api in ("ogmios", "blockfrost")}

    def expected(self, api, name):
        entry = self.drafts[api]["requests"][name]
        if "body_file" in entry["expect"]:
            return read(self.out / entry["expect"]["body_file"])
        return entry["expect"]["value"]

    def address(self, data):
        return epoch.bech32_encode("addr_test", data)


class Files(Built):

    def test_values_of_the_newest_transaction_with_unspent_outputs(self):
        lab = self.lab
        found = read(self.out / "values.json")
        self.assertEqual(found, {
            "block_hash": lab.hashes[110], "block_number": 1110, "slot": 1105, "epoch": 1,
            "epoch_slot": 105, "tx_hash": lab.t2.hex(), "output_index": 0,
            "address": self.address(lab.a),
            "unused_address": self.address(bytes.fromhex(UNUSED)),
            "asset": (POLICY + TOKEN).hex(), "policy_id": POLICY.hex(),
            "stake_address": epoch.bech32_encode("stake_test", lab.stake),
            "pool_id": epoch.bech32_encode("pool", bytes.fromhex(lab.pools[0])),
            "metadata_label": "674",
            "script_hash": h224(b"\0" + lab.native).hex(),
            "datum_hash": h256(lab.witness_datum).hex()})
        types = contracts.VALUE_TYPES | sample.EXTRA_TYPES
        for name, value in found.items():
            self.assertIs(type(value), types[name], name)
        proof = read(self.out / "expect.json")
        self.assertEqual(proof["utxo"], {f"{lab.t2.hex()}#0": {
            "address": self.address(lab.a), "value": {"lovelace": 600000}}})
        self.assertEqual((proof["systemStart"], proof["block"]["block"], proof["tip"]["block"]),
                         ("2024-01-01T00:00:00Z", 1110, 1119))

    def test_drafts_freeze_to_the_point_with_every_request_in_a_mix(self):
        point = {"slot": 1195, "id": self.lab.hashes[-1], "height": 1119}
        for api in ("ogmios", "blockfrost"):
            manifest = read(self.out / f"{api}.manifest.json")
            workload.validate(manifest, frozen=True)
            self.assertEqual((manifest["point"], manifest["network"]), (point, "prime-testnet"))
            self.assertEqual(set(manifest["workloads"]), {"common", "large"})
        self.assertIsNone(self.drafts["blockfrost"]["requests"]["address-unused"]["expect"]
                          .get("value"))
        self.assertEqual(self.drafts["blockfrost"]["requests"]["tx-unknown"]["expect"],
                         {"status": 404})

    def test_ogmios_answers(self):
        lab = self.lab
        a = {"transaction": {"id": lab.t2.hex()}, "index": 0, "address": self.address(lab.a),
             "value": {"ada": {"lovelace": 600000}}}
        self.assertEqual(self.expected("ogmios", "utxo-reference"), [a])
        self.assertEqual(self.expected("ogmios", "utxo-address"), [a])
        self.assertEqual(self.expected("ogmios", "utxo-unused"), [])
        whole = {(e["transaction"]["id"], e["index"]): e
                 for e in self.expected("ogmios", "utxo-whole")}
        self.assertEqual(len(whole), 6)
        self.assertEqual(whole[lab.g.hex(), 1]["value"],
                         {"ada": {"lovelace": 20000000}, POLICY.hex(): {TOKEN.hex(): 1000}})
        held = whole[lab.t1.hex(), 3]
        self.assertEqual((held["datum"], held["script"]),
                         (lab.datum.hex(), {"language": "plutus:v2", "cbor": lab.plutus.hex()}))
        busy = self.expected("ogmios", "utxo-busy")
        self.assertEqual(sum(e["value"]["ada"]["lovelace"] for e in busy), 2_530_000)
        name, reward, deposit, pool, _, _ = lab.account
        item, = self.expected("ogmios", "reward-account")
        self.assertEqual((item["credential"], item["rewards"], item["deposit"],
                          item["stakePool"]["id"]),
                         (name.partition(":")[2], {"ada": {"lovelace": int(reward)}},
                          {"ada": {"lovelace": int(deposit)}},
                          epoch.bech32_encode("pool", bytes.fromhex(pool))))
        pool_id = epoch.bech32_encode("pool", bytes.fromhex(lab.pools[0]))
        self.assertEqual(self.expected("ogmios", "stake-pool")[pool_id]["id"], pool_id)
        self.assertEqual(self.expected("ogmios", "tip"), {"slot": 1195, "id": lab.hashes[-1]})
        self.assertEqual(self.expected("ogmios", "epoch"), 1)

    def test_blockfrost_block_and_transaction_answers(self):
        lab = self.lab
        pool = epoch.bech32_encode("pool", bytes.fromhex(lab.pools[0]))
        block = self.expected("blockfrost", "block")
        self.assertEqual(block, block | {
            "time": START + 1105, "height": 1110, "hash": lab.hashes[110], "slot": 1105,
            "epoch": 1, "epoch_slot": 105, "slot_leader": pool, "tx_count": 1, "output": "830000",
            "fees": "170000", "block_vrf": epoch.bech32_encode("vrf_vk", VRF), "op_cert": KES.hex(),
            "op_cert_counter": "5", "previous_block": lab.hashes[109],
            "next_block": lab.hashes[111], "confirmations": 9})
        latest = self.expected("blockfrost", "latest-block")
        self.assertEqual((latest["output"], latest["fees"], latest["next_block"],
                          latest["confirmations"]), (None, None, None, 0))
        tx = self.expected("blockfrost", "tx")
        self.assertEqual(tx, tx | {
            "block": lab.hashes[110], "index": 0, "fees": "170000", "deposit": "0",
            "output_amount": [{"unit": "lovelace", "quantity": "830000"}],
            "size": 1 + len(lab.body) + len(lab.witness) + len(lab.auxiliary),
            "invalid_before": None, "invalid_hereafter": "2000", "utxo_count": 3,
            "redeemer_count": 0, "asset_mint_or_burn_count": 0, "valid_contract": True})
        utxos = self.expected("blockfrost", "tx-utxos")
        self.assertEqual([(i["tx_hash"], i["output_index"], i["address"],
                           i["amount"][0]["quantity"]) for i in utxos["inputs"]],
                         [(lab.t1.hex(), 0, self.address(lab.busy), "1000000")])
        self.assertEqual([o["consumed_by_tx"] for o in utxos["outputs"]], [None, None])
        self.assertEqual(self.expected("blockfrost", "block-txs"), [lab.t2.hex()])

    def test_blockfrost_address_history_and_content_answers(self):
        lab = self.lab
        address = self.expected("blockfrost", "address")
        self.assertEqual((address["amount"], address["stake_address"], address["type"],
                          address["script"]),
                         ([{"unit": "lovelace", "quantity": "600000"}],
                          epoch.bech32_encode("stake_test", lab.stake), "shelley", False))
        self.assertEqual(self.drafts["blockfrost"]["requests"]["address-utxos"]["path"],
                         f"/addresses/{self.address(lab.a)}/utxos")
        busy = self.drafts["blockfrost"]["requests"]["busy-utxos"]
        self.assertEqual(busy["path"],
                         f"/addresses/{self.address(lab.busy)}/utxos?order=desc&count=3")
        self.assertEqual([(u["tx_hash"], u["output_index"], u["block"])
                          for u in self.expected("blockfrost", "busy-utxos")],
                         [(lab.t2.hex(), 1, lab.hashes[110]), (lab.t1.hex(), 2, lab.hashes[5]),
                          (lab.t1.hex(), 1, lab.hashes[5])])
        following = self.expected("blockfrost", "blocks-next")
        self.assertEqual([b["height"] for b in following], list(range(1020, 1120)))
        self.assertEqual(self.drafts["blockfrost"]["requests"]["blocks-next"]["path"],
                         f"/blocks/{lab.hashes[19]}/next?count=100")
        preceding = self.expected("blockfrost", "blocks-previous")
        self.assertEqual([b["height"] for b in preceding], list(range(1019, 1119)))
        made = self.expected("blockfrost", "pool-blocks")
        self.assertEqual(made, [lab.hashes[i] for i in range(119, -1, -1) if i % 3][:100])
        epoch_ = self.expected("blockfrost", "epoch")
        self.assertEqual(epoch_, epoch_ | {
            "epoch": 1, "start_time": START + 1000, "end_time": START + 2000,
            "first_block_time": START + 1005, "last_block_time": START + 1195,
            "block_count": 20, "tx_count": 1, "output": "830000", "fees": "170000"})
        self.assertEqual(self.expected("blockfrost", "asset-addresses"),
                         [{"address": self.address(lab.b), "quantity": "1000"}])
        self.assertEqual(self.expected("blockfrost", "label-txs"),
                         [{"tx_hash": lab.t2.hex(), "json_metadata": {"msg": ["hi"]}}])
        self.assertEqual(self.expected("blockfrost", "tx-metadata"),
                         [{"label": "674", "json_metadata": {"msg": ["hi"]}}])
        self.assertEqual(self.expected("blockfrost", "script")["type"], "timelock")
        self.assertEqual(self.expected("blockfrost", "script-cbor"), {"cbor": None})
        self.assertEqual(self.expected("blockfrost", "datum-cbor"),
                         {"cbor": lab.witness_datum.hex()})
        parameters = self.expected("blockfrost", "parameters")
        self.assertEqual((parameters["a0"], parameters["price_step"], parameters["key_deposit"],
                          parameters["pvt_committee_normal"]), (0.3, 7.21e-05, "2000000", None))
        self.assertEqual(parameters["cost_models_raw"],
                         json.loads(PARAMETERS.read_bytes())["costModels"])

    def test_probes_of_the_nonces_and_the_leader_distribution(self):
        lab = self.lab
        manifest = read(self.out / "ogmios-probes.manifest.json")
        workload.validate(manifest, frozen=True)
        self.assertEqual(manifest["workloads"]["common"]["mix"],
                         ["nonces", "live-stake-distribution"])
        self.assertEqual(self.drafts["ogmios"]["requests"].keys()
                         & {"nonces", "live-stake-distribution"}, set())
        requests = read(self.out / "ogmios-probes.draft.json")["requests"]
        self.assertEqual(requests["nonces"]["method"], "queryLedgerState/nonces")
        self.assertEqual(requests["nonces"]["expect"]["value"], {
            "epochNonce": "11" * 32, "candidateNonce": "22" * 32, "evolvingNonce": "33" * 32,
            "lastEpochLastAncestor": lab.hashes[98]})

        def pool(hashed):
            return epoch.bech32_encode("pool", bytes.fromhex(hashed))

        listed = {pool(lab.pools[0]): {"stake": "3/4", "vrf": h256(VRF).hex()},
                  pool(lab.pools[1]): {"stake": "1/4", "vrf": h256(VRF).hex()}}
        stake = requests["live-stake-distribution"]
        self.assertEqual(stake["method"], "queryLedgerState/liveStakeDistribution")
        self.assertEqual(stake["expect"]["value"], listed)
        # A server may list the pool without stake or omit it.
        entry = manifest["requests"]["live-stake-distribution"]
        for answer in (listed, listed | {pool("ee" * 28): {"stake": "0/1", "vrf": "0" * 64}}):
            body = json.dumps({"jsonrpc": "2.0", "id": "x", "result": answer}).encode()
            self.assertEqual(workload.judge("ogmios", "x", entry, 200, body)[0], "ok")
        sources = read(self.out / "sources.json")["ogmios-probes"]
        self.assertIn("match 20 blocks", sources["live-stake-distribution"])
        self.assertIn("against block 1099", sources["nonces"])

    def changed_epoch(self, name, change):
        """A copy of the lab's state whose epoch.json `change` edited."""
        state = self.folder / f"{name}-state"
        shutil.copytree(self.lab.state, state)
        document = read(state / "epoch.json")
        change(document)
        (state / "epoch.json").write_text(json.dumps(document))
        return state

    def test_leaves_out_the_distribution_of_a_genesis_staking(self):
        def seeded(document):
            document["snapshots"]["set"] |= {"stake": 0, "pools": {}}

        out = self.folder / "seeded"
        result = build(self.changed_epoch("seeded", seeded), self.lab.immutable, out)
        self.assertEqual(result.returncode, 0, result.stderr)
        requests = read(out / "ogmios-probes.draft.json")["requests"]
        self.assertIn("nonces", requests)
        self.assertNotIn("live-stake-distribution", requests)
        self.assertIn("ogmios live-stake-distribution",
                      [entry["item"] for entry in read(out / "sources.json")["left_out"]])

    def test_reward_provenance_uses_the_network_supply_and_only_the_go_pool(self):
        pool, key, script = "ab" * 28, "12" * 28, "ef" * 28
        genesis = {"maxLovelaceSupply": 3000, "activeSlotsCoeff": 0.25, "epochLength": 100}
        params = {"owners": [key], "pledge": 400, "cost": 8, "margin": "1/2", "vrf": "11" * 32,
                  "rewardAccount": f"testnet:key:{key}"}
        go, rows = epoch.snapshot({f"key:{key}": 400, f"script:{script}": 600},
                                  {f"key:{key}": pool, f"script:{script}": pool}, {pool: params})
        document = {"pots": {"reserves": 1000, "feeSnapshot": -5}, "blocks": {"previous": {pool: 25}},
                    "parameters": {"previous": {"rho": "1/10", "tau": "1/5", "a0": "0/1", "nOpt": 1}},
                    "pools": {pool: params}, "snapshots": {"go": go}, "rows": {"go": rows},
                    "rewardUpdate": {"treasury": 19, "pot": 76, "fees": -5}}
        found = values.reward_provenance(document, genesis)
        ada = values.lovelace
        self.assertEqual((found["totalStake"], found["incentives"], found["totalRewards"]),
                         (ada(2000), ada(100), ada(95)))
        self.assertEqual(found["stakePools"][epoch.bech32_encode("pool", bytes.fromhex(pool))], {
            "relativeStake": "1/2", "blocksMade": 25, "totalRewards": ada(38), "leaderReward": ada(29),
            "delegators": [{"from": "script", "credential": script, "stake": ada(600)},
                           {"from": "verificationKey", "credential": key, "stake": ada(400)}]})
        historical = {pool: params.copy()}
        params["margin"] = "1/1"
        self.assertIsNone(values.reward_provenance(document, genesis))
        self.assertEqual(values.reward_provenance(document, genesis, historical), found)
        document["pools"] = {}
        self.assertEqual(values.reward_provenance(document, genesis, historical), found)
        for mismatched in ({}, {pool: params}):
            with self.assertRaisesRegex(utxo.Bad, "go snapshot"):
                values.reward_provenance(document, genesis, mismatched)
        document["rewardUpdate"]["pot"] += 1
        with self.assertRaisesRegex(utxo.Bad, "stock reward update"):
            values.reward_provenance(document, genesis)

    def test_refuses_stake_and_nonces_that_the_chain_does_not_have(self):
        def lab_nonce(document):
            document["nonces"]["lab"] = self.lab.hashes[-1]

        def last_ancestor(document):
            document["nonces"]["lastEpochBlock"] = self.lab.hashes[99]

        def shares(document):
            for item in document["distribution"]["pools"].values():
                item["share"] = "1/2"

        def vrf_key(document):
            next(iter(document["distribution"]["pools"].values()))["vrf"] = "0" * 64

        for change, message in ((lab_nonce, "the previous hash of the tip"),
                                (last_ancestor, "the last one before the tip's epoch"),
                                (shares, "distribution and the set snapshot"),
                                (vrf_key, "VRF key are not in the leader distribution")):
            with self.subTest(change.__name__):
                result = build(self.changed_epoch(change.__name__, change), self.lab.immutable,
                               self.folder / f"out-{change.__name__}")
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn(message, result.stderr)

    def test_a_bounded_window_leaves_out_what_it_cannot_determine(self):
        out = self.folder / "narrow"
        result = build(self.lab.state, self.lab.immutable, out, "--window", "3")
        self.assertEqual(result.returncode, 0, result.stderr)
        sources = read(out / "sources.json")
        self.assertEqual(sources["blocks_read"], 10)  # back to the transaction of block 110
        left_out = {entry["item"] for entry in sources["left_out"]}
        self.assertLessEqual({"blockfrost tx-utxos", "blockfrost epoch"}, left_out)
        requests = read(out / "blockfrost.draft.json")["requests"]
        self.assertEqual(requests["blocks-next"]["path"],
                         f"/blocks/{self.lab.hashes[110]}/next?count=9")
        self.assertEqual(read(out / "values.json")["tx_hash"], self.lab.t2.hex())

    def test_refuses_inputs_that_do_not_agree(self):
        def copy(name):
            state, immutable = self.folder / f"{name}-state", self.folder / f"{name}-immutable"
            shutil.copytree(self.lab.state, state)
            shutil.copytree(self.lab.immutable, immutable)
            return state, immutable

        def changed_output():
            state, immutable = copy("changed")
            data = (state / "utxo.cbor").read_bytes()
            coin = n2c.head(0, 600_000)
            self.assertEqual(data.count(coin), 1)
            (state / "utxo.cbor").write_bytes(data.replace(coin, n2c.head(0, 600_001)))
            return state, immutable, "the blocks and utxo.cbor differ"

        def shorter_chain():
            state, immutable = copy("shorter")
            table = (immutable / "00000.secondary").read_bytes()
            last = utxo.SECONDARY.unpack(table[-utxo.SECONDARY.size:])[0]
            (immutable / "00000.secondary").write_bytes(table[:-utxo.SECONDARY.size])
            os.truncate(immutable / "00000.chunk", last)
            return state, immutable, "the 1 chunks end at"

        def damaged_block():
            state, immutable = copy("damaged")
            data = bytearray((immutable / "00000.chunk").read_bytes())
            data[-1] ^= 1
            (immutable / "00000.chunk").write_bytes(data)
            return state, immutable, "does not match its index"

        for change in (changed_output, shorter_chain, damaged_block):
            with self.subTest(change.__name__):
                state, immutable, message = change()
                result = build(state, immutable, self.folder / f"out-{change.__name__}")
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn(message, result.stderr)


class ConwayFiles(Built):
    era = "Conway"

    def test_parameters_of_both_apis(self):
        found = self.expected("ogmios", "parameters")
        ada = values.lovelace
        expected = {
            "stakePoolVotingThresholds": {
                "noConfidence": "51/100",
                "constitutionalCommittee": {"default": "51/100",
                                            "stateOfNoConfidence": "51/100"},
                "hardForkInitiation": "51/100",
                "protocolParametersUpdate": {"security": "51/100"}},
            "delegateRepresentativeVotingThresholds": {
                "noConfidence": "67/100",
                "constitutionalCommittee": {"default": "67/100", "stateOfNoConfidence": "3/5"},
                "constitution": "3/4", "hardForkInitiation": "3/5",
                "protocolParametersUpdate": {"network": "67/100", "economic": "67/100",
                                             "technical": "67/100", "governance": "3/4"},
                "treasuryWithdrawals": "67/100"},
            "constitutionalCommitteeMinSize": 7, "constitutionalCommitteeMaxTermLength": 146,
            "governanceActionLifetime": 6, "governanceActionDeposit": ada(100_000_000_000),
            "delegateRepresentativeDeposit": ada(500_000_000),
            "delegateRepresentativeMaxIdleTime": 20,
            "minFeeReferenceScripts": {"base": 15.0, "range": 25600, "multiplier": 1.2},
            "maxReferenceScriptsSizePerTransaction": {"bytes": 204800},
            "stakePoolPledgeInfluence": "3/10"}
        self.assertEqual({key: found[key] for key in expected}, expected)
        self.assertEqual(sorted(found["plutusCostModels"]), ["plutus:v1", "plutus:v3"])
        served = self.expected("blockfrost", "parameters")
        expected = {
            "pvt_motion_no_confidence": 0.51, "pvtpp_security_group": 0.51,
            "pvt_p_p_security_group": 0.51, "dvt_motion_no_confidence": 0.67,
            "dvt_committee_no_confidence": 0.6, "dvt_update_to_constitution": 0.75,
            "dvt_p_p_gov_group": 0.75, "committee_min_size": "7",
            "committee_max_term_length": "146", "gov_action_lifetime": "6",
            "gov_action_deposit": "100000000000", "drep_deposit": "500000000",
            "drep_activity": "20", "min_fee_ref_script_cost_per_byte": 15.0, "a0": 0.3}
        self.assertEqual({key: served[key] for key in expected}, expected)
        self.assertEqual([key for key in values.CONWAY_PARAMETERS if served[key] is None], [])
        self.assertEqual(sorted(served["cost_models_raw"]), ["PlutusV1", "PlutusV3"])
        # Without the fetched ledger names the named models are left out, not guessed.
        self.assertEqual(self.drafts["blockfrost"]["requests"]["parameters"]["ignore"],
                         ["/cost_models"])
        self.assertNotIn("cost_models", served)
        self.assertIn("blockfrost cost_models", [entry["item"] for entry in
                                                 read(self.out / "sources.json")["left_out"]])

    def test_named_cost_models_take_the_ledgers_names_and_record_backend_ryo(self):
        # 14 names before the ones that backend-ryo lists otherwise, so that the V3 values there
        # differ from each other. V1 has more names than the model has values.
        third = [f"v3-{i}" for i in range(14)] + [
            "quotientInteger-memory-arguments-minimum", "quotientInteger-memory-arguments-slope",
            "remainderInteger-memory-arguments-intercept",
            "remainderInteger-memory-arguments-slope"]
        lists = {"V1": [f"v1-{i}" for i in range(167)], "V2": ["v2-0"], "V3": third}
        modules = {values.NAME_FILE.format(v): param_module(n) for v, n in lists.items()}
        pins = {"sources": {"plutus": {
            "repository": "r", "commit": "0" * 40,
            "files": {file: contracts.sha256(module) for file, module in modules.items()}}}}
        cache, out = self.folder / "names", self.folder / "named"
        with mock.patch.object(values, "NAME_PINS", pins), \
                mock.patch.object(contracts, "download",
                                  lambda url: modules[url.partition("0" * 40 + "/")[2]]), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(values.main(["fetch", "--cache", str(cache)]), 0)
            self.assertEqual(values.main([
                "build", "--state", str(self.lab.state), "--immutable", str(self.lab.immutable),
                "--out", str(out), "--cache", str(cache)]), 0)
        request = read(out / "blockfrost.draft.json")["requests"]["parameters"]
        self.assertNotIn("ignore", request)
        served = request["expect"]["value"]
        raw = served["cost_models_raw"]
        self.assertEqual(raw, conway_parameters()["costModels"])
        costs = raw["PlutusV3"]
        self.assertEqual(served["cost_models"], {
            "PlutusV1": {f"v1-{i}": cost for i, cost in enumerate(raw["PlutusV1"])},
            "PlutusV3": dict(zip(third, costs[:18]))})  # the V3 values past the names have none
        self.assertEqual(read(out / "sources.json")["cost_models"]["backend_ryo_97ed267"], {
            "PlutusV3": {
                "expected": {"quotientInteger-memory-arguments-minimum": costs[14],
                             "quotientInteger-memory-arguments-slope": costs[15],
                             "remainderInteger-memory-arguments-intercept": costs[16]},
                "backend_ryo": {"quotientInteger-memory-arguments-slope": costs[14],
                                "remainderInteger-memory-arguments-intercept": costs[15],
                                "remainderInteger-memory-arguments-minimum": costs[16]}}})

    def test_reward_accounts_follow_the_pinned_ogmios(self):
        lab = self.lab
        deposit = {"ada": {"lovelace": 2_000_000}}
        voting, = self.expected("ogmios", "reward-account-voting")
        self.assertEqual(voting, {
            "from": "script", "credential": "cc" * 28,
            "stakePool": {"id": epoch.bech32_encode("pool", bytes.fromhex(lab.voter_pool))},
            "delegateRepresentative": {"type": "abstain"},
            "rewards": {"ada": {"lovelace": 7}}, "deposit": deposit})
        drep_only, = self.expected("ogmios", "reward-account-drep")
        self.assertEqual(drep_only, {
            "from": "verificationKey", "credential": "0a" * 28,
            "delegateRepresentative": {"type": "registered", "from": "verificationKey",
                                       "id": "dd" * 28},
            "rewards": {"ada": {"lovelace": 0}}, "deposit": deposit})  # not the 5 it holds
        requests = self.drafts["ogmios"]["requests"]
        self.assertEqual(requests["reward-account-undelegated"]["params"], {"keys": ["00" * 28]})
        self.assertEqual(self.expected("ogmios", "reward-account-undelegated"), [])
        listed = {entry["credential"] for entry in self.expected("ogmios", "reward-accounts")}
        self.assertLessEqual({"cc" * 28, "0a" * 28, lab.account[0].partition(":")[2]}, listed)
        self.assertIn("00" * 28, requests["reward-accounts"]["params"]["keys"])
        self.assertNotIn("00" * 28, listed)


if __name__ == "__main__":
    unittest.main()
