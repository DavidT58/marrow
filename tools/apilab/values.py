#!/usr/bin/env python3
"""Lab inputs of the API comparison at one chain point, from the chain's own blocks and the stock
node's ledger state, never from Marrow or Dingo.

    values.py fetch [--cache DIR]               once, with network: the ledger's names
    values.py record --out STATE                 inside tools/reference/reference.py
    values.py build --state STATE --out DIR [--immutable DIR] [--chunks N] [--window BLOCKS]
                    [--cache DIR]

fetch puts the ledger's cost model parameter names (NAME_PINS) into the cache of contracts.py.
record writes the stock node's ledger state at the tip of the lab into the new folder STATE:
point.json, tip.json and protocol-parameters.json (cardano-cli), utxo.cbor (the node's whole UTxO
set in its own encoding), epoch.json (tools/state/epoch.py dump --detail), go-pools.json,
shelley-genesis.json and byron-genesis.json. The tip must be Shelley or later.

build reads only STATE and the ImmutableDB chunks that end at its point (default:
$REFERENCE_IMMUTABLE, all its chunks; --chunks N takes the first N of a longer database). It reads
the newest --window blocks, and further back only while no transaction with an unspent output is
found. The new folder DIR gets:

    values.json                              sample.py --values
    expect.json                              tools/apilab/client/proof.mjs --expect
    ogmios.draft.json, blockfrost.draft.json workload.py drafts: a common and a large workload
    ogmios.manifest.json, blockfrost.manifest.json
                                             the drafts, frozen (paired.py --manifest)
    ogmios-probes.draft.json, ogmios-probes.manifest.json
                                             nonces, liveStakeDistribution and rewardsProvenance,
                                             separate from the speed tests (--probe)
    expected/*.json                          expected answers of the large reads
    sources.json                             the source of each expected value, and what is left
                                             out and why

What the point has no fact for, or what the blocks read cannot determine exactly, is left out;
nothing is made up. expect.json needs a recent transaction: its block must be within k of the tip.
Expected answers follow the Ogmios v7.0.0 encoders and Blockfrost openapi v0.1.93 with the db-sync
definitions that its server queries. The parameter requests need a Babbage or Conway tip. Their
named cost_models take the ledger's names; without the fetched names they are left out, never
guessed. sources.json records where backend-ryo 97ed267 would name them otherwise. Reward
account answers follow the pinned Ogmios: it omits an account without a delegation and gives no
rewards to one that delegates only to a DRep.

liveStakeDistribution follows the query that the pinned Ogmios asks, GetPoolDistr2: the share of
each pool in the active stake of the set snapshot, the stake that elects the leaders, as the node
reports it (with the stake of pointer addresses before Conway only). The Ogmios schema says
"relative to the total stake"; that is GetStakeDistribution, which v7.0.0 does not ask. The shares
are checked against the set snapshot, the VRF keys against the blocks of the epoch. nonces come
from the node's chain-dependent state; the lab nonce and lastEpochLastAncestor are also checked
against the blocks. The three other nonces fold the VRF outputs of whole epochs, which a window of
blocks cannot rebuild.
rewardsProvenance uses the go snapshot and the previous parameters. It uses the maximum supply
of this chain. Ogmios v7.0.0 hard-codes Cardano's supply, which is wrong on Apex. Older recordings
have only pool parameter hashes. Use current terms there only if they match the snapshot.

Both steps of one prefix, in one lab:

    python3 tools/reference/reference.py --network vector-mainnet --source DB --chunks 89 -- \\
        sh -c 'python3 tools/apilab/values.py record --out OUT/state &&
               python3 tools/apilab/values.py build --state OUT/state --out OUT/files'
"""
import argparse
import binascii
import collections
import datetime
from fractions import Fraction
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import types
from dataclasses import dataclass
from decimal import Decimal

sys.dont_write_bytecode = True  # leave the shared worktree unchanged
TOOLS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TOOLS / "state"), str(TOOLS / "reference"), str(TOOLS.parent)]
import contracts  # noqa: E402  its fetch and SHA-256 check serve NAME_PINS
import epoch  # noqa: E402  it imports tools/state/n2c before workload adds tools/clients
import n2c  # noqa: E402
import reference  # noqa: E402
import utxo  # noqa: E402
import workload  # noqa: E402
from utxo import Bad  # noqa: E402
from fixtures.rewards import oracle as rewards  # noqa: E402

SCHEMA = "marrow-api-values/1"
STATE_FILES = ("point.json", "tip.json", "protocol-parameters.json", "utxo.cbor", "epoch.json",
               "shelley-genesis.json", "byron-genesis.json")
WINDOW = 30_000  # blocks: more than an epoch of the Vector networks and of Prime testnet
PAGE = 100  # a full Blockfrost page
BABBAGE = 6  # era numbers of the block encoding; 0 and 1 are Byron
UNUSED = b"marrow api lab: unused address"  # hashed into the key of the unused address
SCRIPT_TYPES = ("timelock", "plutusV1", "plutusV2", "plutusV3")
PARAMETER_ERAS = ("Babbage", "Conway")  # the eras whose protocol parameters are translated
TPRAOS_ERAS = ("Shelley", "Allegra", "Mary", "Alonzo")  # their chain state is that of TPraos
# Conway parameters: (cardano-cli name, db-sync column).
POOL_THRESHOLDS = (
    ("motionNoConfidence", "pvt_motion_no_confidence"),
    ("committeeNormal", "pvt_committee_normal"),
    ("committeeNoConfidence", "pvt_committee_no_confidence"),
    ("hardForkInitiation", "pvt_hard_fork_initiation"),
    ("ppSecurityGroup", "pvtpp_security_group"))
DREP_THRESHOLDS = (
    ("motionNoConfidence", "dvt_motion_no_confidence"),
    ("committeeNormal", "dvt_committee_normal"),
    ("committeeNoConfidence", "dvt_committee_no_confidence"),
    ("updateToConstitution", "dvt_update_to_constitution"),
    ("hardForkInitiation", "dvt_hard_fork_initiation"),
    ("ppNetworkGroup", "dvt_p_p_network_group"),
    ("ppEconomicGroup", "dvt_p_p_economic_group"),
    ("ppTechnicalGroup", "dvt_p_p_technical_group"),
    ("ppGovGroup", "dvt_p_p_gov_group"),
    ("treasuryWithdrawal", "dvt_treasury_withdrawal"))
CONWAY_STRINGS = (  # amounts, sizes and periods that db-sync gives as strings
    ("committeeMinSize", "committee_min_size"),
    ("committeeMaxTermLength", "committee_max_term_length"),
    ("govActionLifetime", "gov_action_lifetime"), ("govActionDeposit", "gov_action_deposit"),
    ("dRepDeposit", "drep_deposit"), ("dRepActivity", "drep_activity"))
CONWAY_PARAMETERS = (  # null before Conway
    "pvt_motion_no_confidence", "pvt_committee_normal", "pvt_committee_no_confidence",
    "pvt_hard_fork_initiation", "dvt_motion_no_confidence", "dvt_committee_normal",
    "dvt_committee_no_confidence", "dvt_update_to_constitution", "dvt_hard_fork_initiation",
    "dvt_p_p_network_group", "dvt_p_p_economic_group", "dvt_p_p_technical_group",
    "dvt_p_p_gov_group", "dvt_treasury_withdrawal", "committee_min_size",
    "committee_max_term_length", "gov_action_lifetime", "gov_action_deposit", "drep_deposit",
    "drep_activity", "pvtpp_security_group", "pvt_p_p_security_group",
    "min_fee_ref_script_cost_per_byte")
# Blockfrost names the values of cost_models. The ledger's names are the constructors of the
# ParamName types of plutus-ledger-api in their order, shown as IsParamName shows them.
NAME_FILE = "plutus-ledger-api/src/PlutusLedgerApi/{}/ParamName.hs"  # of each version
NAME_PINS = {"sources": {"plutus": {
    "repository": "IntersectMBO/plutus",
    "commit": "261766ad1d582bce8c86bad1af7a3b0e5355b21c",  # as fixtures/plutus pins it
    "files": {NAME_FILE.format(version): digest for version, digest in (
        ("V1", "df29c06856672fa769cb7b0ef2d4f47c3ea6d33c772e3dc03078545c2de5eb4f"),
        ("V2", "5512dfd5ade6c39d6f54800937aaa2cf3241b3fe80e5035d170fbf071a9f7fa7"),
        ("V3", "5421695ba45f597aec4c29150ebcfd35342259f503745975434aed814d2a1092"))}}}}
# backend-ryo 97ed267 (v7.0.1, src/utils/cost-models-map.ts) has its own copy of these lists: it
# ends after 332 (PlutusV1, PlutusV2) and 350 (PlutusV3) names, and its PlutusV3 list lacks
# quotientInteger-memory-arguments-minimum but has remainderInteger-memory-arguments-minimum, so
# the ledger's positions 139 to 149 get other names. The expected values keep the ledger's names.
RYO_LENGTHS = {"PlutusV1": 332, "PlutusV2": 332, "PlutusV3": 350}
RYO_MISSING = "quotientInteger-memory-arguments-minimum"
RYO_EXTRA, RYO_BEFORE = ("remainderInteger-memory-arguments-minimum",
                         "remainderInteger-memory-arguments-slope")
# Draft load; the parent may change it before it freezes a copy of a draft again.
LOAD = {"transport": "http", "persistent": True, "concurrency": 4, "timeout_ms": 30000,
        "rounds": 4}
WORKLOADS = {
    "common": {"rate": 200, "duration_s": 5, "warmup": 100,
               "ladder": [200, 400, 800, 1600, 3200, 6400, 12800],
               "limits": {"p95_ms": 50, "p99_ms": 200}},
    "large": {"rate": 10, "duration_s": 10, "warmup": 10,
              "ladder": [10, 20, 40, 80, 160, 320, 640],
              "limits": {"p95_ms": 1000, "p99_ms": 3000}},
}


def key_hash(data):
    return hashlib.blake2b(data, digest_size=28).hexdigest()


# Blocks of the ImmutableDB

@dataclass
class Tx:
    id: str
    index: int
    valid: bool
    body: memoryview
    witness: memoryview | None
    aux: memoryview | None
    fields: dict  # the body map; empty in Byron
    spends: list  # (txid, index) that it consumes
    creates: dict  # index: TxOut bytes of each output that it adds


@dataclass
class Block:
    hash: str
    era: int
    number: int
    slot: int
    previous: str | None
    txs: list
    issuer: bytes = b""
    vrf: bytes = b""
    kes: bytes = b""  # the KES verification key of the operational certificate
    counter: int = 0
    size: int = 0  # the body size that the header states


def shelley_tx(body, witness, aux, index, valid):
    fields = utxo.fields(body)
    outputs = utxo.items(fields[1], 4)
    if valid:
        spends, creates = list(utxo.input_keys(fields[0])), dict(enumerate(outputs))
    else:  # a failed script: only the collateral moves
        spends = list(utxo.input_keys(fields[13])) if 13 in fields else []
        creates = {len(outputs): fields[16]} if 16 in fields else {}
    return Tx(utxo.blake2b(body), index, valid, body, witness, aux, fields, spends, creates)


def byron_tx(tx, index):
    inputs, outputs, _ = utxo.array(tx, 3)
    spends = []
    for item in utxo.items(inputs, 4):
        kind, wrapped = utxo.array(item, 2)
        if utxo.uint(kind):
            raise Bad("an unknown kind of Byron input")
        txid, position = utxo.array(utxo.bytestring(utxo.untag(wrapped, 24)), 2)
        spends.append((utxo.bytestring(txid, 32).hex(), utxo.uint(position)))
    return Tx(utxo.blake2b(tx), index, True, tx, None, None, {}, spends,
              dict(enumerate(utxo.items(outputs, 4))))


def byron_block(era, block, header_hash):
    header, body, _ = utxo.array(block, 3)
    _, previous, _, consensus, _ = utxo.array(header, 5)
    if era == 0:  # an epoch boundary block: [epoch, [difficulty]]
        day, difficulty = utxo.array(consensus, 2)
        slot, txs = utxo.uint(day) * reference.CHUNK_SLOTS, []
    else:
        slot_id, _, difficulty, _ = utxo.array(consensus, 4)
        day, within = utxo.array(slot_id, 2)
        slot = utxo.uint(day) * reference.CHUNK_SLOTS + utxo.uint(within)
        payload = utxo.array(body, 4)[0]
        txs = [byron_tx(utxo.array(entry, 2)[0], index)
               for index, entry in enumerate(utxo.items(payload, 4))]
    number = utxo.uint(utxo.array(difficulty, 1)[0])
    return Block(header_hash, era, number, slot, utxo.bytestring(previous, 32).hex(), txs)


def parse_block(raw, header_hash):
    """A block [era, block] as the ImmutableDB holds it."""
    era, block = utxo.array(raw, 2)
    era = utxo.uint(era)
    if era < 2:
        return byron_block(era, block, header_hash)
    parts = utxo.array(block, 4, 5)  # header, bodies, witnesses, auxiliary data, failed txs
    header = utxo.items(utxo.array(parts[0], 2)[0], 4)
    if len(header) == 10:  # Praos: Babbage on
        size, (kes, counter) = header[6], utxo.array(header[8], 4)[:2]
    elif len(header) == 15:  # TPraos: Shelley to Alonzo
        size, kes, counter = header[7], header[9], header[10]
    else:
        raise Bad(f"block {header_hash}: a header body of {len(header)} items")
    auxiliary = {utxo.uint(index): item for index, item in utxo.entries(parts[3])}
    failed = {utxo.uint(index) for index in utxo.items(parts[4], 4)} if len(parts) == 5 else set()
    pairs = zip(utxo.items(parts[1], 4), utxo.items(parts[2], 4), strict=True)
    txs = [shelley_tx(body, witness, auxiliary.get(index), index, index not in failed)
           for index, (body, witness) in enumerate(pairs)]
    return Block(header_hash, era, utxo.uint(header[0]), utxo.uint(header[1]),
                 None if header[2] == b"\xf6" else utxo.bytestring(header[2], 32).hex(), txs,
                 bytes(utxo.bytestring(header[3], 32)), bytes(utxo.bytestring(header[4], 32)),
                 bytes(utxo.bytestring(kes, 32)), utxo.uint(counter), utxo.uint(size))


def blocks_back(immutable, chunks):
    """Each block of the first `chunks` chunks from the newest back, checked against the secondary
    index and against the previous hash that its successor names."""
    expected = None
    for chunk in reversed(range(chunks)):
        table = (immutable / f"{chunk:05}.secondary").read_bytes()
        if len(table) % utxo.SECONDARY.size:
            raise Bad(f"chunk {chunk}: a partial secondary index")
        data = memoryview((immutable / f"{chunk:05}.chunk").read_bytes())
        end = len(data)
        for at in range(len(table) - utxo.SECONDARY.size, -1, -utxo.SECONDARY.size):
            start, header_at, header_size, crc, digest, _ = utxo.SECONDARY.unpack_from(table, at)
            if not 0 <= start < end:
                raise Bad(f"chunk {chunk}: the index offsets are out of order")
            raw, end, header_hash = data[start:end], start, digest.hex()
            if binascii.crc32(raw) != crc or expected not in (None, header_hash):
                raise Bad(f"chunk {chunk}: block {header_hash} does not match its index or the "
                          "block after it")
            block = parse_block(raw, header_hash)
            if block.era >= 2 and utxo.blake2b(raw[header_at:header_at + header_size]) \
                    != header_hash:
                raise Bad(f"chunk {chunk}: the header of block {header_hash} has another hash")
            expected = block.previous
            yield block


def byron_epochs(immutable, chunks):
    """The epochs before the first block of a later era; a Byron epoch is one chunk."""
    epochs = 0
    for chunk in range(chunks):
        entries = reference.index_entries(immutable, chunk)
        if not entries:
            continue
        with open(immutable / f"{chunk:05}.chunk", "rb") as file:
            first = file.read(entries[1][0] if len(entries) > 1 else -1)
        if utxo.uint(utxo.array(first, 2)[0]) >= 2:
            break
        epochs = chunk + 1
    return epochs


class Chain:
    """Slot arithmetic: Byron epochs of 10 k slots first, then the epochs of the Shelley genesis."""

    def __init__(self, shelley, byron, epochs):
        start = datetime.datetime.fromisoformat(shelley["systemStart"])
        self.start = int(start.timestamp())
        self.start_text = start.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.byron_epoch = 10 * byron["protocolConsts"]["k"]
        self.byron_seconds = int(byron["blockVersionData"]["slotDuration"]) // 1000
        self.byron_epochs, self.byron_slots = epochs, epochs * self.byron_epoch
        self.epoch_length = shelley["epochLength"]
        self.slot_seconds = shelley["slotLength"]
        self.k = shelley["securityParam"]

    def time(self, slot):
        if slot < self.byron_slots:
            return self.start + slot * self.byron_seconds
        return int(self.start + self.byron_slots * self.byron_seconds
                   + (slot - self.byron_slots) * self.slot_seconds)

    def epoch(self, slot):
        if slot < self.byron_slots:
            return slot // self.byron_epoch
        return self.byron_epochs + (slot - self.byron_slots) // self.epoch_length

    def first_slot(self, number):
        if number < self.byron_epochs:
            return number * self.byron_epoch
        return self.byron_slots + (number - self.byron_epochs) * self.epoch_length


# Outputs, addresses and auxiliary data

def columns(raw, era):
    """The canonical columns (tools/state/utxo.py) of a TxOut of a block of era `era`."""
    if era < 2:
        address, coin = utxo.array(raw, 2)
        return bytes(address).hex(), utxo.uint(coin), "-", "-", "-"
    return utxo.tx_out(raw)


def output_detail(raw):
    """(inline datum bytes, (language, script bytes) of the reference script) of a TxOut."""
    datum = script = None
    if raw[0] >> 5 == 5:
        fields = utxo.fields(raw)
        if 2 in fields:
            kind, item = utxo.array(fields[2], 2)
            if utxo.uint(kind) == 1:
                datum = bytes(utxo.bytestring(utxo.untag(item, 24)))
        if 3 in fields:
            language, program = utxo.array(utxo.bytestring(utxo.untag(fields[3], 24)), 2)
            language = utxo.uint(language)
            script = language, bytes(utxo.bytestring(program) if language else program)
    return datum, script


def assets(column):
    """(policy, name, quantity) of a canonical assets column, in byte order."""
    if column != "-":
        for part in column.split(","):
            unit, _, quantity = part.partition("=")
            policy, _, name = unit.partition(".")
            yield policy, name, int(quantity)


def base58(data):
    number, text = int.from_bytes(data), ""
    while number:
        number, digit = divmod(number, 58)
        text = utxo.BASE58[digit] + text
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + text


def address_text(address):
    """The bech32 or, for Byron, base58 form of the ledger's address bytes (hex)."""
    data = bytes.fromhex(address)
    if data[0] >> 4 == 8:  # Byron addresses are CBOR arrays
        return base58(data)
    return epoch.bech32_encode("addr" if data[0] & 15 else "addr_test", data)


def members(data):
    """The items of a CBOR set, tagged 258 or not."""
    return utxo.items(utxo.untag(data, 258) if data[0] >> 5 == 6 else data, 4)


def scripts_of(tx):
    """(language, script bytes) of the witness and reference scripts of a transaction."""
    if tx.witness is not None:
        witness = utxo.fields(tx.witness)
        for key, language in ((1, 0), (3, 1), (6, 2), (7, 3)):
            for item in members(witness[key]) if key in witness else ():
                yield language, bytes(utxo.bytestring(item) if language else item)
    for raw in tx.creates.values():
        if script := output_detail(raw)[1]:
            yield script


def datums_of(tx):
    """The bytes of the witness and inline datums of a transaction."""
    if tx.witness is not None:
        witness = utxo.fields(tx.witness)
        for item in members(witness[4]) if 4 in witness else ():
            yield bytes(item)
    for raw in tx.creates.values():
        if (datum := output_detail(raw)[0]) is not None:
            yield datum


def metadata(data):
    """The metadata map of auxiliary data: a Shelley map, an Allegra array or Alonzo tag 259."""
    if data[0] >> 5 == 6:
        fields = utxo.fields(utxo.untag(data, 259))
        return n2c.decode(fields[0]) if 0 in fields else {}
    if data[0] >> 5 == 4:
        data = utxo.items(data, 4)[0]
    return n2c.decode(data)


def metadata_json(value):
    """db-sync's JSON of a metadatum (metadataValueToJsonNoSchema); Bad where it is ambiguous."""
    if isinstance(value, bytes):
        return "0x" + value.hex()
    if isinstance(value, list):
        return [metadata_json(item) for item in value]
    if isinstance(value, dict):
        found = {}
        for key, item in value.items():
            if isinstance(key, bytes):
                key = "0x" + key.hex()
            elif isinstance(key, int):
                key = str(key)
            if not isinstance(key, str) or key in found:
                raise Bad("metadata keys without one JSON name each")
            found[key] = metadata_json(item)
        return found
    return value


def tx_metadata(tx):
    """{label: JSON} of a transaction, or None where its JSON form is not certain."""
    if tx.aux is None:
        return {}
    try:
        return {label: metadata_json(value) for label, value in sorted(metadata(tx.aux).items())}
    except (Bad, TypeError, ValueError):
        return None


# Ogmios v7.0.0 answers

def lovelace(coin):
    return {"ada": {"lovelace": coin}}


def value(coin, column):
    found = {"ada": {"lovelace": coin}}
    for policy, name, quantity in assets(column):
        found.setdefault(policy, {})[name] = quantity
    return found


def timelock(script):
    kind, *rest = script
    if kind == 0:
        return {"clause": "signature", "from": rest[0].hex()}
    if kind in (1, 2):
        return {"clause": "all" if kind == 1 else "any", "from": [timelock(s) for s in rest[0]]}
    if kind == 3:
        return {"clause": "some", "atLeast": rest[0], "from": [timelock(s) for s in rest[1]]}
    if kind in (4, 5):
        return {"clause": "after" if kind == 4 else "before", "slot": rest[0]}
    raise Bad(f"an unknown native script {kind}")


def ogmios_script(language, program):
    if language == 0:
        return {"language": "native", "json": timelock(n2c.decode(program)), "cbor": program.hex()}
    return {"language": f"plutus:v{language}", "cbor": program.hex()}


def ogmios_output(key, row, raw):
    """One entry of queryLedgerState/utxo."""
    address, coin, column, datum, _ = row
    entry = {"transaction": {"id": key[0]}, "index": key[1], "address": address_text(address),
             "value": value(coin, column)}
    inline, script = output_detail(raw)
    if datum.startswith("hash:"):
        entry["datumHash"] = datum[5:]
    elif inline is not None:
        entry["datum"] = inline.hex()
    if script:
        entry["script"] = ogmios_script(*script)
    return entry


def double(number):
    """A cardano-cli ratio as the double that db-sync, and the Ogmios fee base, keep."""
    return float(Fraction(epoch.ratio(number)))


def ogmios_conway(cli):
    """The Conway members of the parameters, as Ogmios v7.0.0 Data/Json/Conway.hs encodes them."""
    pool, drep = cli["poolVotingThresholds"], cli["dRepVotingThresholds"]

    def committee(thresholds):
        return {"default": epoch.ratio(thresholds["committeeNormal"]),
                "stateOfNoConfidence": epoch.ratio(thresholds["committeeNoConfidence"])}

    return {
        # 25600, 1.2 and 204800 are constants of Conway that the encoder writes itself.
        "minFeeReferenceScripts": {"base": double(cli["minFeeRefScriptCostPerByte"]),
                                   "range": 25600, "multiplier": 1.2},
        "maxReferenceScriptsSizePerTransaction": {"bytes": 204800},
        "stakePoolVotingThresholds": {
            "noConfidence": epoch.ratio(pool["motionNoConfidence"]),
            "constitutionalCommittee": committee(pool),
            "hardForkInitiation": epoch.ratio(pool["hardForkInitiation"]),
            "protocolParametersUpdate": {"security": epoch.ratio(pool["ppSecurityGroup"])}},
        "delegateRepresentativeVotingThresholds": {
            "noConfidence": epoch.ratio(drep["motionNoConfidence"]),
            "constitutionalCommittee": committee(drep),
            "constitution": epoch.ratio(drep["updateToConstitution"]),
            "hardForkInitiation": epoch.ratio(drep["hardForkInitiation"]),
            "protocolParametersUpdate": {
                "network": epoch.ratio(drep["ppNetworkGroup"]),
                "economic": epoch.ratio(drep["ppEconomicGroup"]),
                "technical": epoch.ratio(drep["ppTechnicalGroup"]),
                "governance": epoch.ratio(drep["ppGovGroup"])},
            "treasuryWithdrawals": epoch.ratio(drep["treasuryWithdrawal"])},
        "constitutionalCommitteeMinSize": cli["committeeMinSize"],
        "constitutionalCommitteeMaxTermLength": cli["committeeMaxTermLength"],
        "governanceActionLifetime": cli["govActionLifetime"],
        "governanceActionDeposit": lovelace(cli["govActionDeposit"]),
        "delegateRepresentativeDeposit": lovelace(cli["dRepDeposit"]),
        "delegateRepresentativeMaxIdleTime": cli["dRepActivity"],
    }


def ogmios_parameters(cli, conway=False):
    """queryLedgerState/protocolParameters of Babbage or Conway from cardano-cli's JSON."""
    def units(item):
        return {"memory": item["memory"], "cpu": item["steps"]}

    prices = cli["executionUnitPrices"]
    found = {
        "minFeeCoefficient": cli["txFeePerByte"],
        "minFeeConstant": lovelace(cli["txFeeFixed"]),
        "maxBlockBodySize": {"bytes": cli["maxBlockBodySize"]},
        "maxBlockHeaderSize": {"bytes": cli["maxBlockHeaderSize"]},
        "maxTransactionSize": {"bytes": cli["maxTxSize"]},
        "stakeCredentialDeposit": lovelace(cli["stakeAddressDeposit"]),
        "stakePoolDeposit": lovelace(cli["stakePoolDeposit"]),
        "stakePoolRetirementEpochBound": cli["poolRetireMaxEpoch"],
        "desiredNumberOfStakePools": cli["stakePoolTargetNum"],
        "stakePoolPledgeInfluence": epoch.ratio(cli["poolPledgeInfluence"]),
        "monetaryExpansion": epoch.ratio(cli["monetaryExpansion"]),
        "treasuryExpansion": epoch.ratio(cli["treasuryCut"]),
        "minStakePoolCost": lovelace(cli["minPoolCost"]),
        "minUtxoDepositConstant": lovelace(0),
        "minUtxoDepositCoefficient": cli["utxoCostPerByte"],
        "plutusCostModels": {f"plutus:v{language[-1]}": costs
                             for language, costs in cli["costModels"].items()},
        "scriptExecutionPrices": {"memory": epoch.ratio(prices["priceMemory"]),
                                  "cpu": epoch.ratio(prices["priceSteps"])},
        "maxExecutionUnitsPerTransaction": units(cli["maxTxExecutionUnits"]),
        "maxExecutionUnitsPerBlock": units(cli["maxBlockExecutionUnits"]),
        "maxValueSize": {"bytes": cli["maxValueSize"]},
        "collateralPercentage": cli["collateralPercentage"],
        "maxCollateralInputs": cli["maxCollateralInputs"],
        "version": {"major": cli["protocolVersion"]["major"],
                    "minor": cli["protocolVersion"]["minor"]},
    }
    return found | ogmios_conway(cli) if conway else found


def ogmios_pool(pool, params):
    """One pool of queryLedgerState/stakePools, without its relays and metadata."""
    network, _, credential = params["rewardAccount"].partition(":")
    return {"id": epoch.bech32_encode("pool", bytes.fromhex(pool)),
            "vrfVerificationKeyHash": params["vrf"], "pledge": lovelace(params["pledge"]),
            "cost": lovelace(params["cost"]), "margin": params["margin"],
            "rewardAccount": epoch.stake_address(credential, network == "mainnet"),
            "owners": params["owners"]}


def ogmios_drep(drep):
    """The delegate representative of an epoch.py vote delegation, as the Conway encoder has it."""
    if drep in ("abstain", "noConfidence"):
        return {"type": drep}
    kind, _, hashed = drep.partition(":")
    return {"type": "registered", "from": "verificationKey" if kind == "key" else "script",
            "id": hashed}


def ogmios_account(name, account):
    """One entry of queryLedgerState/rewardAccountSummaries, or None; `account` is (reward,
    deposit, pool, DRep).

    Ogmios v7.0.0 (Data/Json/Query.hs, mergeAll) omits an account without a delegation, and gives
    no rewards to one that delegates only to a DRep."""
    kind, _, hashed = name.partition(":")
    reward, deposit, pool, drep = account
    if not (pool or drep):
        return None
    entry = {"from": "verificationKey" if kind == "key" else "script", "credential": hashed}
    if pool:
        entry["stakePool"] = {"id": epoch.bech32_encode("pool", bytes.fromhex(pool))}
    else:
        reward = 0
    if drep:
        entry["delegateRepresentative"] = ogmios_drep(drep)
    return entry | {"rewards": lovelace(reward), "deposit": lovelace(deposit)}


def account_params(names):
    """rewardAccountSummaries parameters for "key:H" and "script:H" credentials."""
    split = {"keys": [], "scripts": []}
    for name in names:
        kind, _, hashed = name.partition(":")
        split["keys" if kind == "key" else "scripts"].append(hashed)
    return {key: hashes for key, hashes in split.items() if hashes}


def ogmios_nonces(nonces, era):
    """queryLedgerState/nonces from the chain-dependent state of epoch.py, as Ogmios v7.0.0
    Data/Json/Query.hs encodes it: up to Alonzo the TPraos state, whose last ancestor is its
    previous hash nonce, from Babbage on the Praos state. The neutral nonce is "neutral"."""
    ancestor = "previousHash" if era in TPRAOS_ERAS else "lastEpochBlock"
    return {name: nonces[key] or "neutral" for name, key in (
        ("epochNonce", "epoch"), ("candidateNonce", "candidate"),
        ("evolvingNonce", "evolving"), ("lastEpochLastAncestor", ancestor))}


def amounts(coin, column):
    """A Blockfrost amount list: lovelace, then the assets in byte order."""
    return [{"unit": "lovelace", "quantity": str(coin)}] + [
        {"unit": policy + name, "quantity": str(quantity)}
        for policy, name, quantity in assets(column)]


# Cost model names

def param_names(source):
    """The names of the constructors of a plutus ParamName module, in their order, as IsParamName
    shows them: the first letter lower case and - for '."""
    code = re.sub(r"\{-.*?-\}|--[^\n]*", "", source, flags=re.S)
    body = code.partition("data ParamName")[2].partition("deriving")[0]
    return [name[0].lower() + name[1:].replace("'", "-")
            for name in re.findall(r"[=|]\s*([A-Z][\w']*)", body)]


def ledger_names(cache):
    """{language: parameter names} of the fetched NAME_PINS files, or {} without them."""
    folder = contracts.source_folder(cache, NAME_PINS, "plutus")
    files = NAME_PINS["sources"]["plutus"]["files"]
    if not all((folder / file).is_file() for file in files):
        return {}
    return {"Plutus" + file.split("/")[-2]:
            param_names(contracts.pinned(cache, NAME_PINS, "plutus", file).decode())
            for file in files}


def named_models(models, names):
    """cost_models of the raw lists: each value under the name at its position. As the ledger's
    tagWithParamNames and backend-ryo do, a model ends with the shorter of the two."""
    return {language: dict(zip(names[language], costs)) for language, costs in models.items()}


def ryo_differences(models, names):
    """{language: {"expected": entries, "backend_ryo": entries}}: the entries of the raw lists
    that backend-ryo 97ed267 would name otherwise than the ledger."""
    third = [name for name in names["PlutusV3"] if name != RYO_MISSING]
    third.insert(third.index(RYO_BEFORE), RYO_EXTRA)
    copies = {language: found[:RYO_LENGTHS[language]]
              for language, found in (names | {"PlutusV3": third}).items()}
    served, differences = named_models(models, copies), {}
    for language, model in named_models(models, names).items():
        other = served[language]
        changed = [name for name in model | other if model.get(name) != other.get(name)]
        if changed:
            differences[language] = {
                "expected": {name: model[name] for name in changed if name in model},
                "backend_ryo": {name: other[name] for name in changed if name in other}}
    return differences


# The point and its facts

@dataclass
class State:
    point: dict  # {network, node, slot, hash, block, era}
    tip: dict  # cardano-cli query tip
    parameters: dict  # cardano-cli query protocol-parameters, with exact decimals
    document: dict  # epoch.py dump --detail
    shelley: dict
    byron: dict
    utxos: dict  # (txid, index): TxOut bytes of the node
    sha256: dict  # of each state file
    go_pools: dict | None = None


def load_state(folder):
    data = {name: (folder / name).read_bytes() for name in STATE_FILES}
    utxos = {}
    for key, output in utxo.entries(data["utxo.cbor"]):
        txid, index = utxo.array(key, 2)
        utxos[utxo.bytestring(txid, 32).hex(), utxo.uint(index, 0xFFFF)] = output
    state = State(json.loads(data["point.json"]), json.loads(data["tip.json"]),
                  json.loads(data["protocol-parameters.json"], parse_float=Decimal),
                  json.loads(data["epoch.json"]), json.loads(data["shelley-genesis.json"]),
                  json.loads(data["byron-genesis.json"]), utxos,
                  {name: hashlib.sha256(content).hexdigest() for name, content in data.items()})
    point, document = state.point, state.document
    if (document.get("format") != epoch.FORMAT or document["network"] != point["network"]
            or document["point"] != {"slot": point["slot"], "hash": point["hash"]}
            or (state.tip["slot"], state.tip["hash"]) != (point["slot"], point["hash"])):
        raise Bad(f"{folder}: tip.json and epoch.json are not at the point of point.json")
    history = folder / "go-pools.json"
    if history.is_file():
        raw = history.read_bytes()
        saved = epoch.read_json(raw)
        if saved["network"] != document["network"] or saved["point"] != document["point"]:
            raise Bad(f"{history}: pool parameters at another point")
        state.go_pools = saved["pools"]
        state.sha256[history.name] = hashlib.sha256(raw).hexdigest()
    if point["era"] in PARAMETER_ERAS:
        current = document["parameters"]["current"]
        for name, key in epoch.PARAMETERS.items():
            given = state.parameters[key]
            if current[name] != (epoch.ratio(given) if name in epoch.RATIOS else given):
                raise Bad(f"protocol-parameters.json and epoch.json differ in {key}")
    return state


def simple(tx):
    """A valid transaction whose answers need no certificate, proposal, donation or collateral."""
    return tx.valid and not tx.fields.keys() & {4, 13, 16, 17, 18, 19, 20, 22}


class Facts:
    """What the newest blocks and the recorded state say about the point."""

    def __init__(self, state, chain, window, whole):
        self.state, self.chain, self.window, self.whole = state, chain, window, whole
        self.tip = window[0]
        self.position = {block.hash: n for n, block in enumerate(window)}
        self.utxos = state.utxos
        self.rows = {key: utxo.tx_out(output) for key, output in state.utxos.items()}
        self.by_address = collections.defaultdict(list)
        for key in sorted(self.rows):
            self.by_address[self.rows[key][0]].append(key)
        self.created = {tx.id: (block, tx) for block in window for tx in block.txs}
        self.spent = {key: tx.id for block in window for tx in block.txs for key in tx.spends}
        self.newest = []  # (block, key) of the unspent outputs of the window, newest first
        for block, tx in self.transactions():
            for index in reversed(tx.creates):
                key = tx.id, index
                if key in self.utxos:
                    if key in self.spent or columns(tx.creates[index], block.era) != self.rows[key]:
                        raise Bad(f"{tx.id}#{index}: the blocks and utxo.cbor differ")
                    self.newest.append((block, key))
                elif key not in self.spent:
                    raise Bad(f"{tx.id}#{index} is neither unspent in utxo.cbor nor spent in the "
                              "blocks")
        self.pools = state.document["pools"]
        self.accounts = {}  # credential: (reward, deposit, pool, DRep)
        for line in state.document["rows"]["accounts"]:
            name, reward, deposit, pool, drep, _ = line.split(" ")
            self.accounts[name] = (int(reward), int(deposit), None if pool == "-" else pool,
                                   None if drep == "-" else drep)
        self.mainnet = state.shelley["networkId"] == "Mainnet"
        self.era = state.point["era"]
        self.choose()

    def transactions(self):
        """(block, tx) from the newest back."""
        return ((block, tx) for block in self.window for tx in reversed(block.txs))

    def recent(self, block):
        """Whether the ledger state at the block can still be acquired."""
        return self.tip.number - block.number < self.chain.k

    def choose(self):
        candidates = [(block, tx) for block, tx in self.transactions()
                      if block.era >= 2 and tx.valid
                      and any((tx.id, index) in self.utxos for index in tx.creates)]
        self.block, self.tx = max(candidates, key=lambda found: (
            self.recent(found[0]), simple(found[1]),
            all(txid in self.created for txid, _ in found[1].spends),
            found[0].number, found[1].index))
        self.output = min((index for index in self.tx.creates if (self.tx.id, index) in self.utxos),
                          key=lambda index: (len(self.by_address[self.rows[self.tx.id, index][0]]),
                                             index))
        self.address = self.rows[self.tx.id, self.output][0]
        self.busy = max(self.by_address, key=lambda a: (len(self.by_address[a]), a))
        self.unused = bytes([0x60 | self.mainnet]).hex() + key_hash(UNUSED)
        if self.unused in self.by_address:
            raise Bad("the unused address holds outputs")
        self.pool = next((hashed for block in self.window
                          if block.issuer and (hashed := key_hash(block.issuer)) in self.pools), None)
        self.credential = epoch.stake_reference(self.address)
        if not self.accounts.get(self.credential, (0, 0, None, None))[2]:
            names = sorted(self.accounts)
            self.credential = (next((n for n in names if self.accounts[n][2]), None)  # a pool
                               or (self.credential if self.credential in self.accounts
                                   else next(iter(names), None)))
        self.asset = next((asset for _, key in self.newest for asset in assets(self.rows[key][2])),
                          None) or next((asset for key in sorted(self.rows)
                                         for asset in assets(self.rows[key][2])), None)
        self.script = next((script for _, tx in self.transactions() for script in scripts_of(tx)),
                           None) or next((script for key in sorted(self.utxos)
                                          if (script := output_detail(self.utxos[key])[1])), None)
        self.datum = next((datum for _, tx in self.transactions() for datum in datums_of(tx)), None)
        if self.datum is None:
            self.datum = next((datum for key in sorted(self.utxos)
                               if (datum := output_detail(self.utxos[key])[0]) is not None), None)
        self.labelled, self.label = next(((tx, min(found)) for _, tx in self.transactions()
                                          if tx.valid and (found := tx_metadata(tx))), (None, None))

    def script_hash(self):
        return utxo.script_column(*self.script).partition(":")[2]

    def values(self):
        """The values of sample.py; a fact that the point lacks is absent."""
        block = self.block if self.recent(self.block) else self.tip
        number = self.chain.epoch(block.slot)
        found = {"block_hash": block.hash, "block_number": block.number, "slot": block.slot,
                 "epoch": number, "epoch_slot": block.slot - self.chain.first_slot(number),
                 "tx_hash": self.tx.id, "output_index": self.output,
                 "address": address_text(self.address), "unused_address": address_text(self.unused)}
        if self.asset:
            found |= {"asset": self.asset[0] + self.asset[1], "policy_id": self.asset[0]}
        if self.credential:
            found["stake_address"] = epoch.stake_address(self.credential, self.mainnet)
        if self.pool:
            found["pool_id"] = epoch.bech32_encode("pool", bytes.fromhex(self.pool))
        if self.label is not None:
            found["metadata_label"] = str(self.label)
        if self.script:
            found["script_hash"] = self.script_hash()
        if self.datum is not None:
            found["datum_hash"] = utxo.blake2b(self.datum)
        return found

    def expect(self):
        """proof.mjs --expect, or None when its block cannot be acquired."""
        if not self.recent(self.block):
            return None
        key = self.tx.id, self.output
        address, coin, column, _, _ = self.rows[key]
        held = value(coin, column)
        held = {"lovelace": held.pop("ada")["lovelace"]} | held
        return {"systemStart": self.chain.start_text, "tip": self.state.tip,
                "block": {"slot": self.block.slot, "hash": self.block.hash,
                          "block": self.block.number, "epoch": self.chain.epoch(self.block.slot)},
                "utxo": {f"{key[0]}#{key[1]}": {"address": address_text(address), "value": held}},
                "protocolParameters": self.state.parameters}

    # Blockfrost answers

    def bf_block(self, position):
        """A BlockContent of window[position], or None where it cannot be determined."""
        block = self.window[position]
        if block.era < 2 or any(not tx.valid and 17 not in tx.fields for tx in block.txs):
            return None  # the fees would need the spent outputs
        output = fees = None
        if block.txs:
            output = str(sum(columns(raw, block.era)[1]
                             for tx in block.txs for raw in tx.creates.values()))
            fees = str(sum(utxo.uint(tx.fields[2 if tx.valid else 17]) for tx in block.txs))
        pool = key_hash(block.issuer)
        leader = (epoch.bech32_encode("pool", bytes.fromhex(pool))
                  if block.era >= BABBAGE or pool in self.pools else None)  # else a genesis key
        number = self.chain.epoch(block.slot)
        return {"time": self.chain.time(block.slot), "height": block.number, "hash": block.hash,
                "slot": block.slot, "epoch": number,
                "epoch_slot": block.slot - self.chain.first_slot(number), "slot_leader": leader,
                "size": block.size, "tx_count": len(block.txs), "output": output, "fees": fees,
                "block_vrf": epoch.bech32_encode("vrf_vk", block.vrf), "op_cert": block.kes.hex(),
                "op_cert_counter": str(block.counter), "previous_block": block.previous,
                "next_block": self.window[position - 1].hash if position else None,
                "confirmations": self.tip.number - block.number}

    def bf_tx(self):
        """TxContent of the chosen transaction, or None where db-sync and the ledger could differ."""
        tx, block = self.tx, self.block
        outputs = [columns(raw, block.era) for raw in tx.creates.values()]
        units = [asset for _, _, column, _, _ in outputs for asset in assets(column)]
        if not simple(tx) or len({(p, n) for p, n, _ in units}) != len(units):
            return None  # its server query lists an asset once for each output that holds it
        fields, witness = tx.fields, utxo.fields(tx.witness)

        def optional(key):
            return str(utxo.uint(fields[key])) if key in fields else None

        redeemers = 0
        if 5 in witness:
            redeemers = (len(utxo.items(witness[5], 4)) if witness[5][0] >> 5 == 4
                         else len(list(utxo.entries(witness[5]))))
        mint = (sum(len(list(utxo.entries(names))) for _, names in utxo.entries(fields[9]))
                if 9 in fields else 0)
        return {
            "hash": tx.id, "block": block.hash, "block_height": block.number,
            "block_time": self.chain.time(block.slot), "slot": block.slot, "index": tx.index,
            "output_amount": [{"unit": "lovelace", "quantity": str(sum(o[1] for o in outputs))}]
            + [{"unit": p + n, "quantity": str(q)} for p, n, q in sorted(units)],
            "fees": str(utxo.uint(fields[2])), "deposit": "0",
            # The size of the ledger: [body, witnesses, auxiliary data] without the valid flag.
            "size": 1 + len(tx.body) + len(tx.witness) + (1 if tx.aux is None else len(tx.aux)),
            "invalid_before": optional(8), "invalid_hereafter": optional(3),
            "utxo_count": len(tx.spends) + len(tx.creates),
            "withdrawal_count": len(list(utxo.entries(fields[5]))) if 5 in fields else 0,
            "mir_cert_count": 0, "delegation_count": 0, "stake_cert_count": 0,
            "pool_update_count": 0, "pool_retire_count": 0, "asset_mint_or_burn_count": mint,
            "redeemer_count": redeemers, "valid_contract": True, "treasury_donation": "0"}

    def bf_tx_utxos(self):
        """(TxContentUtxo, whether a spent output carries a script), or None."""
        tx = self.tx
        if not simple(tx) or any(txid not in self.created for txid, _ in tx.spends):
            return None
        inputs, scripted = [], False
        for txid, index in tx.spends:
            block, source = self.created[txid]
            raw = source.creates[index]
            address, coin, column, datum, script = columns(raw, block.era)
            inline = output_detail(raw)[0]
            scripted |= script != "-"
            inputs.append({
                "address": address_text(address), "amount": amounts(coin, column),
                "tx_hash": txid, "output_index": index,
                "data_hash": None if datum == "-" else datum.partition(":")[2],
                "inline_datum": None if inline is None else inline.hex(),
                "reference_script_hash": None, "collateral": False, "reference": False})
        outputs = []
        for index, raw in tx.creates.items():
            address, coin, column, datum, script = columns(raw, self.block.era)
            inline = output_detail(raw)[0]
            outputs.append({
                "address": address_text(address), "amount": amounts(coin, column),
                "output_index": index,
                "data_hash": None if datum == "-" else datum.partition(":")[2],
                "inline_datum": None if inline is None else inline.hex(),
                "reference_script_hash": None if script == "-" else script.partition(":")[2],
                "collateral": False, "consumed_by_tx": self.spent.get((tx.id, index))})
        return {"hash": tx.id, "inputs": inputs, "outputs": outputs}, scripted

    def bf_address(self, address):
        data = bytes.fromhex(address)
        byron = data[0] >> 4 == 8
        coin, totals = 0, collections.Counter()
        for key in self.by_address[address]:
            coin += self.rows[key][1]
            for policy, name, quantity in assets(self.rows[key][2]):
                totals[policy, name] += quantity
        stake = epoch.stake_reference(address)
        return {"address": address_text(address),
                "amount": [{"unit": "lovelace", "quantity": str(coin)}]
                + [{"unit": p + n, "quantity": str(q)} for (p, n), q in sorted(totals.items())],
                "stake_address": (epoch.stake_address(stake, self.mainnet)
                                  if isinstance(stake, str) else None),
                "type": "byron" if byron else "shelley",
                "script": not byron and bool(data[0] >> 4 & 1)}

    def bf_address_utxos(self, address, ascending):
        """(query, UTxOs) of one page that the window determines, or None.

        The oldest-first page needs every output of the address; newest first, the outputs found
        in the window are exactly its newest ones."""
        found = [(block, key) for block, key in self.newest if self.rows[key][0] == address]
        if not found:
            return None
        if ascending and len(found) == len(self.by_address[address]) <= PAGE:
            query, found = "", found[::-1]
        else:
            found = found[:PAGE]
            query = f"?order=desc&count={len(found)}"
        entries = []
        for block, key in found:
            _, coin, column, datum, script = self.rows[key]
            inline = output_detail(self.utxos[key])[0]
            entries.append({
                "address": address_text(address), "tx_hash": key[0], "tx_index": key[1],
                "output_index": key[1], "amount": amounts(coin, column), "block": block.hash,
                "data_hash": None if datum == "-" else datum.partition(":")[2],
                "inline_datum": None if inline is None else inline.hex(),
                "reference_script_hash": None if script == "-" else script.partition(":")[2]})
        return query, entries

    def bf_genesis(self):
        shelley = self.state.shelley
        return {"active_slots_coefficient": shelley["activeSlotsCoeff"],
                "update_quorum": shelley["updateQuorum"],
                "max_lovelace_supply": str(shelley["maxLovelaceSupply"]),
                "network_magic": shelley["networkMagic"], "epoch_length": shelley["epochLength"],
                "system_start": self.chain.start,
                "slots_per_kes_period": shelley["slotsPerKESPeriod"],
                "slot_length": shelley["slotLength"],
                "max_kes_evolutions": shelley["maxKESEvolutions"],
                "security_param": shelley["securityParam"]}

    def bf_parameters(self):
        cli = self.state.parameters
        prices, tx_units = cli["executionUnitPrices"], cli["maxTxExecutionUnits"]
        block_units, version = cli["maxBlockExecutionUnits"], cli["protocolVersion"]
        cost = str(cli["utxoCostPerByte"])
        found = {
            "epoch": self.chain.epoch(self.tip.slot), "min_fee_a": cli["txFeePerByte"],
            "min_fee_b": cli["txFeeFixed"], "max_block_size": cli["maxBlockBodySize"],
            "max_tx_size": cli["maxTxSize"], "max_block_header_size": cli["maxBlockHeaderSize"],
            "key_deposit": str(cli["stakeAddressDeposit"]),
            "pool_deposit": str(cli["stakePoolDeposit"]), "e_max": cli["poolRetireMaxEpoch"],
            "n_opt": cli["stakePoolTargetNum"], "a0": cli["poolPledgeInfluence"],
            "rho": cli["monetaryExpansion"], "tau": cli["treasuryCut"],
            "decentralisation_param": 0, "extra_entropy": None,
            "protocol_major_ver": version["major"], "protocol_minor_ver": version["minor"],
            "min_utxo": cost, "min_pool_cost": str(cli["minPoolCost"]),
            "nonce": self.state.document["nonces"]["epoch"], "price_mem": prices["priceMemory"],
            "price_step": prices["priceSteps"], "max_tx_ex_mem": str(tx_units["memory"]),
            "max_tx_ex_steps": str(tx_units["steps"]),
            "max_block_ex_mem": str(block_units["memory"]),
            "max_block_ex_steps": str(block_units["steps"]),
            "max_val_size": str(cli["maxValueSize"]),
            "collateral_percent": cli["collateralPercentage"],
            "max_collateral_inputs": cli["maxCollateralInputs"], "coins_per_utxo_size": cost,
            "coins_per_utxo_word": cost, "cost_models_raw": cli["costModels"]}
        if self.era != "Conway":
            return found | dict.fromkeys(CONWAY_PARAMETERS)
        pool, drep = cli["poolVotingThresholds"], cli["dRepVotingThresholds"]
        found |= {column: double(pool[name]) for name, column in POOL_THRESHOLDS}
        found |= {column: double(drep[name]) for name, column in DREP_THRESHOLDS}
        found |= {column: str(cli[name]) for name, column in CONWAY_STRINGS}
        return found | {
            "pvt_p_p_security_group": found["pvtpp_security_group"],
            "min_fee_ref_script_cost_per_byte": double(cli["minFeeRefScriptCostPerByte"])}

    def bf_epoch(self):
        """EpochContent of the tip's epoch, or None where the window does not hold all of it."""
        number = self.chain.epoch(self.tip.slot)
        first = self.chain.first_slot(number)
        blocks = [block for block in self.window if block.slot >= first]
        if len(blocks) == len(self.window) and not self.whole:
            return None
        document = self.state.document
        stake = document["distribution"]["total"]
        described = [self.bf_block(self.position[block.hash]) for block in blocks]
        if None in described or (number and stake != document["snapshots"]["set"]["stake"]):
            return None
        return {"epoch": number, "start_time": self.chain.time(first),
                "end_time": self.chain.time(self.chain.first_slot(number + 1)),
                "first_block_time": described[-1]["time"], "last_block_time": described[0]["time"],
                "block_count": len(blocks), "tx_count": sum(len(b.txs) for b in blocks),
                "output": str(sum(int(b["output"] or 0) for b in described)),
                "fees": str(sum(int(b["fees"] or 0) for b in described)),
                # No previous epoch exists to populate db-sync's epoch_stake at genesis.
                "active_stake": str(stake) if number else None}

    def labelled_txs(self):
        """The newest transactions with the chosen label, at most five."""
        found = []
        for _, tx in self.transactions():
            metadata_ = tx_metadata(tx)
            if metadata_ is None or not tx.valid and metadata_:
                break  # what follows is not certain
            if self.label in metadata_:
                found.append({"tx_hash": tx.id, "json_metadata": metadata_[self.label]})
                if len(found) == 5:
                    break
        return found


# Drafts

class Draft:
    """The requests of one API and their sources."""

    def __init__(self, api, stem=None):
        self.api, self.stem = api, stem or api  # `stem` names the files of the draft
        self.requests, self.sources, self.large = {}, {}, {}
        self.mixes = {name: [] for name in workload.CLASSES}

    def add(self, kind, name, source, request, expected=None, *, unordered=(), ignore=()):
        """A request of the `kind` workload; a Blockfrost one without `expected` expects 404."""
        expect = {"status": 404 if expected is None else 200} if self.api == "blockfrost" else {}
        if kind == "large":
            self.large[name] = expected
        elif expected is not None:
            expect["value"] = expected
        entry = {**request, "expect": expect}
        if unordered:
            entry["unordered"] = list(unordered)
        if ignore:
            entry["ignore"] = list(ignore)
        self.requests[name] = entry
        self.mixes[kind].append(name)
        self.sources[name] = source

    def write(self, folder, network, point, source):
        for name, expected in self.large.items():
            relative = f"expected/{self.stem}-{name}.json"
            write(folder / relative, expected)
            self.requests[name]["expect"]["body_file"] = relative
        path = folder / f"{self.stem}.draft.json"
        write(path, {"schema": workload.DRAFT_SCHEMA, "api": self.api, "network": network,
                     "point": point, "source": source, "requests": self.requests,
                     "workloads": {name: {**WORKLOADS[name], "mix": mix}
                                   for name, mix in self.mixes.items() if mix},
                     "load": LOAD})
        workload.freeze(path, folder / f"{self.stem}.manifest.json")


def ogmios_draft(facts, leave):
    draft, tip, state = Draft("ogmios"), facts.tip, facts.state
    utxo_method = "queryLedgerState/utxo"

    def utxos(keys):
        return [ogmios_output(key, facts.rows[key], facts.utxos[key]) for key in keys]

    def query(method, **params):
        return {"method": method} | ({"params": params} if params else {})

    point = {"slot": tip.slot, "id": tip.hash}
    draft.add("common", "tip", "the last block of the chunks", query("queryNetwork/tip"), point)
    draft.add("common", "ledger-tip", "the last block of the chunks",
              query("queryLedgerState/tip"), point)
    draft.add("common", "height", "the number of the tip block",
              query("queryNetwork/blockHeight"), tip.number)
    draft.add("common", "epoch", "genesis slot arithmetic, checked against epoch.json",
              query("queryLedgerState/epoch"), facts.chain.epoch(tip.slot))
    draft.add("common", "start-time", "shelley-genesis.json systemStart",
              query("queryNetwork/startTime"), facts.chain.start_text)
    draft.add("common", "utxo-reference", "utxo.cbor",
              query(utxo_method, outputReferences=[{"transaction": {"id": facts.tx.id},
                                                    "index": facts.output}]),
              utxos([(facts.tx.id, facts.output)]), unordered=[""])
    draft.add("common", "utxo-address", "utxo.cbor",
              query(utxo_method, addresses=[address_text(facts.address)]),
              utxos(facts.by_address[facts.address]), unordered=[""])
    draft.add("common", "utxo-unused", "utxo.cbor holds nothing at the unused address",
              query(utxo_method, addresses=[address_text(facts.unused)]), [], unordered=[""])
    if facts.era in PARAMETER_ERAS:
        draft.add("common", "parameters", "protocol-parameters.json",
                  query("queryLedgerState/protocolParameters"),
                  ogmios_parameters(state.parameters, facts.era == "Conway"))
    else:
        leave("ogmios parameters", "the translation covers Babbage and Conway")
    single_rewards(draft, facts, leave)
    stake_pools = "queryLedgerState/stakePools"
    ignored = ["/*/relays", "/*/metadata"]  # epoch.json does not keep them
    if facts.pool:
        pool = epoch.bech32_encode("pool", bytes.fromhex(facts.pool))
        draft.add("common", "stake-pool", "epoch.json pools",
                  query(stake_pools, stakePools=[{"id": pool}]),
                  {pool: ogmios_pool(facts.pool, facts.pools[facts.pool])}, ignore=ignored)
    else:
        leave("ogmios stake-pool", "no registered pool made a block of the window")

    draft.add("large", "utxo-whole", "utxo.cbor", query(utxo_method),
              (ogmios_output(key, facts.rows[key], facts.utxos[key]) for key in sorted(facts.utxos)),
              unordered=[""])
    draft.add("large", "utxo-busy", "utxo.cbor, the address with the most outputs",
              query(utxo_method, addresses=[address_text(facts.busy)]),
              utxos(facts.by_address[facts.busy]), unordered=[""])
    if len(mixed := mixed_accounts(facts.accounts)) > 1:
        add_rewards(draft, facts, "large", "reward-accounts",
                    "epoch.json accounts of each kind of delegation", mixed)
    if len(facts.pools) > 1:
        described = [ogmios_pool(pool, params) for pool, params in sorted(facts.pools.items())]
        draft.add("large", "stake-pools", "epoch.json pools", query(stake_pools),
                  {pool["id"]: pool for pool in described}, ignore=ignored)
    return draft


def add_rewards(draft, facts, kind, name, source, credentials):
    """A rewardAccountSummaries request for "key:H" and "script:H" credentials."""
    entries = [ogmios_account(c, facts.accounts[c]) for c in credentials]
    draft.add(kind, name, source, {"method": "queryLedgerState/rewardAccountSummaries",
                                   "params": account_params(credentials)},
              [entry for entry in entries if entry], unordered=[""])


def single_rewards(draft, facts, leave):
    """An account of each kind of delegation, asked about alone."""
    accounts = facts.accounts

    def first(wanted):
        return next((n for n in sorted(accounts) if wanted(*accounts[n][2:])), None)

    chosen = facts.credential if facts.credential and accounts[facts.credential][2] else None
    if chosen:
        add_rewards(draft, facts, "common", "reward-account",
                    "epoch.json: an account with a pool delegation", [chosen])
    else:
        leave("ogmios reward-account", "no account has a pool delegation")
    voting = first(lambda pool, drep: pool and drep)
    if voting and not (chosen and accounts[chosen][3]):
        add_rewards(draft, facts, "common", "reward-account-voting",
                    "epoch.json: a pool delegator that votes through a DRep", [voting])
    if drep_only := first(lambda pool, drep: drep and not pool):
        add_rewards(draft, facts, "common", "reward-account-drep",
                    "epoch.json: an account that delegates only to a DRep; it holds "
                    f"{accounts[drep_only][0]} lovelace of rewards, stock Ogmios gives none",
                    [drep_only])
    if idle := first(lambda pool, drep: not (pool or drep)):
        add_rewards(draft, facts, "common", "reward-account-undelegated",
                    "epoch.json: an account without a delegation, which stock Ogmios omits", [idle])


def mixed_accounts(accounts):
    """Up to a page of accounts, each kind of delegation in turn."""
    groups = collections.defaultdict(list)
    for name in sorted(accounts):
        _, _, pool, drep = accounts[name]
        groups[f"{bool(pool)} {drep and drep.partition(':')[0]}"].append(name)
    turns = itertools.zip_longest(*(groups[key] for key in sorted(groups)))
    return [name for turn in turns for name in turn if name][:PAGE]


def nonce_probe(draft, facts, before):
    """queryLedgerState/nonces; `before` is the newest block before the tip's epoch, or None."""
    nonces = facts.state.document["nonces"]
    answer = ogmios_nonces(nonces, facts.era)
    if nonces["lab"] != facts.tip.previous:
        raise Bad("the lab nonce of epoch.json is not the previous hash of the tip")
    checked = "the lab nonce against the tip"
    if before and before.era >= 2:  # the first Shelley epoch starts from neutral nonces
        if answer["lastEpochLastAncestor"] != (before.previous or "neutral"):
            raise Bad("lastEpochLastAncestor of epoch.json is not the previous hash of block "
                      f"{before.number}, the last one before the tip's epoch")
        checked += (f" and lastEpochLastAncestor against block {before.number}, the last one "
                    "before the epoch")
    draft.add("common", "nonces", "epoch.json, the node's chain-dependent state; checked "
              f"{checked}; the epoch, candidate and evolving nonces come from the node alone",
              {"method": "queryLedgerState/nonces"}, answer)


def stake_probe(draft, facts, blocks, leave):
    """queryLedgerState/liveStakeDistribution; `blocks` are those of the tip's epoch."""
    document = facts.state.document
    pools, held = document["distribution"]["pools"], document["snapshots"]["set"]
    if pools and not held["pools"]:
        leave("ogmios live-stake-distribution", "the leader distribution is the genesis staking "
              "and the set snapshot is empty: releases answer GetPoolDistr2 from one or the other")
        return
    active = held["stake"]
    staked = {pool: item["stake"] for pool, item in held["pools"].items() if item["stake"]}
    shares = {pool: Fraction(item["share"]) * active for pool, item in pools.items()}
    if (document["distribution"]["total"] != active
            or {pool: share for pool, share in shares.items() if share} != staked):
        raise Bad("the leader distribution and the set snapshot of epoch.json differ")
    made = collections.Counter()
    for block in blocks:
        pool = key_hash(block.issuer)
        if pool not in pools and block.era < BABBAGE:
            continue  # a genesis delegate made it, in an overlay slot
        if pool not in pools or pools[pool]["vrf"] != utxo.blake2b(block.vrf):
            raise Bad(f"block {block.number}: its pool and VRF key are not in the leader "
                      "distribution")
        made[pool] += 1

    def pool_id(pool):
        return epoch.bech32_encode("pool", bytes.fromhex(pool))

    answer = {pool_id(pool): {"stake": item["share"], "vrf": item["vrf"]}
              for pool, item in pools.items()}
    # Releases list or omit a pool whose delegators hold no stake: its entry is not compared.
    open_pools = [f"/{pool_id(pool)}" for pool, item in held["pools"].items()
                  if item["delegators"] and not item["stake"]]
    draft.add("common", "live-stake-distribution", "epoch.json leader distribution, equal to its "
              f"set snapshot: each pool's share of the {active} lovelace of active stake "
              f"(GetPoolDistr2); the VRF keys of {len(made)} of {len(pools)} pools match "
              f"{sum(made.values())} blocks of the epoch",
              {"method": "queryLedgerState/liveStakeDistribution"}, answer, ignore=open_pools)


def reward_provenance(document, genesis, go_pools=None):
    """Ogmios Data/Ledger/Rewards.hs, with the supply of the observed network.

    A pool that retired or changed its parameters after the go snapshot can
    make the per-pool calculation indeterminate. Never use its new margin.
    """
    def ratio(value):
        return f"{value.numerator}/{value.denominator}"

    old = document["parameters"]["previous"]
    reserves, fees = (document["pots"][key] for key in ("reserves", "feeSnapshot"))
    blocks = document["blocks"]["previous"]
    total = genesis["maxLovelaceSupply"] - reserves
    made = sum(blocks.values())
    d = Fraction(old.get("d", 0))
    expected = int((1 - d) * Fraction(str(genesis["activeSlotsCoeff"])) * genesis["epochLength"])
    efficiency = Fraction(1) if d >= Fraction(4, 5) else Fraction(made, expected)
    incentives = int(min(1, efficiency) * Fraction(old["rho"]) * reserves)
    pot = incentives + fees
    if pot < 0:
        raise Bad("the reward pot is negative")
    tax = int(Fraction(old["tau"]) * pot)
    update = document["rewardUpdate"]
    if isinstance(update, dict) and (update["treasury"], update["pot"], update["fees"]) != (
            tax, pot - tax, fees):
        raise Bad("the fee snapshot and the reward pots disagree with the stock reward update")

    go, rows = document["snapshots"]["go"], document["rows"]["go"]
    if epoch.digest(rows) != go["digest"]:
        raise Bad("the go snapshot does not match its stake rows")
    members = collections.defaultdict(dict)
    for line in rows:
        credential, amount, pool = line.split()
        members[pool][credential] = int(amount)
    active = max(1, go["stake"])
    pools = {}
    parameters = document["pools"] if go_pools is None else go_pools
    for pool in blocks.keys() & go["pools"].keys():
        params = parameters.get(pool)
        if params is None:
            if go_pools is not None:
                raise Bad(f"{pool}: missing parameters in the go snapshot")
            return None
        stakers = members[pool]
        owners = [key for key in params["owners"] if f"key:{key}" in stakers]
        snapshot = go["pools"][pool]
        if epoch.digest([epoch.params_line(params | {"owners": owners})]) != snapshot["params"]:
            if go_pools is not None:
                raise Bad(f"{pool}: the pool terms differ from the go snapshot")
            return None
        stake = sum(stakers.values())
        if stake != snapshot["stake"]:
            raise Bad(f"{pool}: the go snapshot and its pool total disagree")
        owned = sum(stakers[f"key:{key}"] for key in owners)
        share = Fraction(stake, total)
        maximum = (rewards.max_pool(Fraction(old["a0"]), old["nOpt"], pot - tax, share,
                                    Fraction(params["pledge"], total))
                   if owned >= params["pledge"] else 0)
        performance = rewards.apparent_performance(d, Fraction(stake, active), blocks[pool], made)
        reward = int(performance * maximum)
        leader = rewards.leader_reward(reward, params["cost"], Fraction(params["margin"]),
                                       Fraction(owned, total), share)
        # The ledger orders script credentials before key credentials.
        delegators = []
        for credential in sorted(stakers, key=lambda c: (c.startswith("key:"), c)):
            kind, digest = credential.split(":")
            delegators.append({"from": "script" if kind == "script" else "verificationKey",
                               "credential": digest, "stake": lovelace(stakers[credential])})
        pools[epoch.bech32_encode("pool", bytes.fromhex(pool))] = {
            "relativeStake": ratio(share), "blocksMade": blocks[pool], "delegators": delegators,
            "totalRewards": lovelace(reward), "leaderReward": lovelace(leader)}
    return {"totalStake": lovelace(total), "activeStake": lovelace(active), "fees": lovelace(fees),
            "incentives": lovelace(incentives), "treasuryTax": lovelace(tax),
            "totalRewards": lovelace(pot), "efficiency": ratio(efficiency), "stakePools": pools}


def ogmios_probes(facts, leave):
    """Independent checks of queries that the v7 executable can refuse on node 10."""
    draft = Draft("ogmios", "ogmios-probes")
    first = facts.chain.first_slot(facts.chain.epoch(facts.tip.slot))
    nonce_probe(draft, facts, next((block for block in facts.window if block.slot < first), None))
    stake_probe(draft, facts, [block for block in facts.window if block.slot >= first], leave)
    if facts.era in PARAMETER_ERAS:
        reward = reward_provenance(facts.state.document, facts.state.shelley, facts.state.go_pools)
        if reward is None:
            leave("ogmios rewards-provenance", "a pool of the go snapshot changed or retired")
        else:
            draft.add("large", "rewards-provenance", "epoch.json previous parameters, go stake "
                      "rows, pool commitments and previous block counts; genesis supply and clock",
                      {"method": "queryLedgerState/rewardsProvenance"}, reward)
    return draft


def blockfrost_draft(facts, leave, names, notes):
    draft, tip, window = Draft("blockfrost"), facts.tip, facts.window

    def get(path):
        return {"path": path}

    def block_request(kind, name, source, path, position):
        described = facts.bf_block(position)
        if described is None:
            leave(f"blockfrost {name}", "a failed transaction without total collateral, or Byron")
            return
        draft.add(kind, name, source, get(path), described,
                  ignore=["/slot_leader"] if described["slot_leader"] is None else [])

    def blocks_request(name, path, positions):
        described = [facts.bf_block(position) for position in positions]
        if None in described:
            leave(f"blockfrost {name}", "a failed transaction without total collateral, or Byron")
            return
        unknown = any(block["slot_leader"] is None for block in described)
        draft.add("large", name, "the blocks of the window", get(path), described,
                  ignore=["/*/slot_leader"] if unknown else [])

    focus = facts.position[facts.block.hash]
    block = facts.block
    block_request("common", "latest-block", "the tip block", "/blocks/latest", 0)
    block_request("common", "block", "the block of the chosen transaction",
                  f"/blocks/{block.hash}", focus)
    block_request("common", "block-by-height", "the block of the chosen transaction",
                  f"/blocks/{block.number}", focus)
    block_request("common", "block-by-slot", "the block of the chosen transaction",
                  f"/blocks/slot/{block.slot}", focus)
    draft.add("common", "block-txs", "the block of the chosen transaction",
              get(f"/blocks/{block.hash}/txs"), [tx.id for tx in block.txs[:PAGE]])
    if content := facts.bf_tx():
        draft.add("common", "tx", "the chosen transaction in its block", get(f"/txs/{facts.tx.id}"),
                  content)
    else:
        leave("blockfrost tx", "the chosen transaction has certificates, collateral, reference "
              "inputs, governance or one asset in several outputs")
    if found := facts.bf_tx_utxos():
        utxos, scripted = found
        draft.add("common", "tx-utxos", "the chosen transaction and the blocks that made its inputs",
                  get(f"/txs/{facts.tx.id}/utxos"), utxos,
                  unordered=["/inputs", "/inputs/*/amount", "/outputs/*/amount"],
                  # db-sync's query gives null for the script of a spent output.
                  ignore=["/inputs/*/reference_script_hash"] if scripted else [])
    else:
        leave("blockfrost tx-utxos", "a complex transaction, or inputs older than the window")
    address = address_text(facts.address)
    draft.add("common", "address", "utxo.cbor", get(f"/addresses/{address}"),
              facts.bf_address(facts.address), unordered=["/amount"])
    if found := facts.bf_address_utxos(facts.address, ascending=True):
        query, entries = found
        draft.add("common", "address-utxos", "utxo.cbor and the blocks that made the outputs",
                  get(f"/addresses/{address}/utxos{query}"), entries, unordered=["/*/amount"])
    draft.add("common", "address-unused", "an address that never received anything",
              get(f"/addresses/{address_text(facts.unused)}"))
    draft.add("common", "tx-unknown", "no transaction has this hash", get(f"/txs/{'0' * 64}"))
    draft.add("common", "genesis", "shelley-genesis.json", get("/genesis"), facts.bf_genesis())
    if facts.era in PARAMETER_ERAS:
        parameters = facts.bf_parameters()
        models, ignored = parameters["cost_models_raw"], []
        if names.keys() >= models.keys():
            parameters["cost_models"] = named_models(models, names)
            ledger = NAME_PINS["sources"]["plutus"]
            notes["cost_models"] = {
                "names": f"plutus-ledger-api ParamName, {ledger['repository']} {ledger['commit']}",
                "backend_ryo_97ed267": ryo_differences(models, names)}
        else:
            ignored = ["/cost_models"]
            leave("blockfrost cost_models", "no ledger names of "
                  f"{', '.join(sorted(models.keys() - names.keys()))} (values.py fetch)")
        draft.add("common", "parameters", "protocol-parameters.json and the epoch nonce",
                  get("/epochs/latest/parameters"), parameters, ignore=ignored)
    else:
        leave("blockfrost parameters", "the translation covers Babbage and Conway")
    if facts.labelled:
        found = tx_metadata(facts.labelled)
        draft.add("common", "tx-metadata", "the newest transaction with metadata",
                  get(f"/txs/{facts.labelled.id}/metadata"),
                  [{"label": str(label), "json_metadata": item} for label, item in found.items()])
    else:
        leave("blockfrost tx-metadata", "no transaction of the window has metadata")
    if facts.script:
        language, program = facts.script
        hashed = facts.script_hash()
        draft.add("common", "script", "a witness or reference script of a block or an unspent "
                  "output", get(f"/scripts/{hashed}"),
                  {"script_hash": hashed, "type": SCRIPT_TYPES[language],
                   "serialised_size": len(program) if language else None})
        draft.add("common", "script-cbor", "the same script", get(f"/scripts/{hashed}/cbor"),
                  {"cbor": program.hex() if language else None})
    else:
        leave("blockfrost script", "no script in the window or in unspent outputs")
    if facts.datum is not None:
        draft.add("common", "datum-cbor", "a witness or inline datum of a block or an unspent "
                  "output", get(f"/scripts/datum/{utxo.blake2b(facts.datum)}/cbor"),
                  {"cbor": facts.datum.hex()})
    else:
        leave("blockfrost datum", "no datum in the window or in unspent outputs")

    count = min(PAGE, len(window) - 1)
    if count:
        blocks_request("blocks-next", f"/blocks/{window[count].hash}/next?count={count}",
                       range(count - 1, -1, -1))
        blocks_request("blocks-previous", f"/blocks/{tip.hash}/previous?count={count}",
                       range(count, 0, -1))
    if facts.pool:
        made = [b.hash for b in window if b.issuer and key_hash(b.issuer) == facts.pool][:PAGE]
        draft.add("large", "pool-blocks", "the headers of the window",
                  get(f"/pools/{epoch.bech32_encode('pool', bytes.fromhex(facts.pool))}"
                      f"/blocks?order=desc&count={len(made)}"), made)
    else:
        leave("blockfrost pool-blocks", "no registered pool made a block of the window")
    if found := facts.bf_address_utxos(facts.busy, ascending=False):
        query, entries = found
        draft.add("large", "busy-utxos", "utxo.cbor, the address with the most outputs",
                  get(f"/addresses/{address_text(facts.busy)}/utxos{query}"), entries,
                  unordered=["/*/amount"])
    else:
        leave("blockfrost busy-utxos", "no output of the busiest address is in the window")
    busiest = max(window, key=lambda b: len(b.txs))
    if len(busiest.txs) > 1:
        draft.add("large", "busiest-block-txs", "the block of the window with the most "
                  "transactions", get(f"/blocks/{busiest.hash}/txs"),
                  [tx.id for tx in busiest.txs[:PAGE]])
    if described := facts.bf_epoch():
        draft.add("large", "epoch", "all blocks of the tip's epoch and epoch.json",
                  get("/epochs/latest"), described)
    else:
        leave("blockfrost epoch", "the window does not hold the whole epoch, or its figures are "
              "not certain")
    if facts.asset:
        unit = facts.asset[0] + facts.asset[1]
        holders = collections.Counter()
        for row in facts.rows.values():
            for policy, name, quantity in assets(row[2]):
                if policy + name == unit:
                    holders[row[0]] += quantity
        if len(holders) <= PAGE:
            draft.add("large", "asset-addresses", "utxo.cbor", get(f"/assets/{unit}/addresses"),
                      [{"address": address_text(a), "quantity": str(q)}
                       for a, q in sorted(holders.items())], unordered=[""])
        else:
            leave("blockfrost asset-addresses", "more holders than one page")
    else:
        leave("blockfrost asset-addresses", "no unspent output holds an asset")
    if facts.labelled and (found := facts.labelled_txs()):
        draft.add("large", "label-txs", "the transactions of the window",
                  get(f"/metadata/txs/labels/{facts.label}?order=desc&count={len(found)}"), found)
    return draft


def write(path, content):
    """One JSON file; a generator is written as an array, one item at a time."""
    with path.open("x") as out:
        if isinstance(content, types.GeneratorType):
            out.write("[")
            for n, item in enumerate(content):
                out.write("," * bool(n) + json.dumps(item, default=float))
            out.write("]\n")
        else:
            json.dump(content, out, indent=1, default=float)
            out.write("\n")


def build(args):
    state = load_state(args.state)
    names = ledger_names(contracts.cache_root(args.cache))
    immutable = args.immutable or os.environ.get("REFERENCE_IMMUTABLE")
    if not immutable:
        raise Bad("give --immutable, or run inside tools/reference/reference.py")
    immutable = Path(immutable)
    if (immutable / "immutable").is_dir():
        immutable /= "immutable"
    chunks = args.chunks or sum(1 for _ in immutable.glob("*.secondary"))
    if chunks < 1:
        raise Bad(f"{immutable} holds no chunk")
    slot, header_hash = reference.expected_tip(immutable, chunks)
    point = {"slot": slot, "id": header_hash.hex(), "height": state.point["block"]}
    if (slot, point["id"]) != (state.point["slot"], state.point["hash"]):
        raise Bad(f"the {chunks} chunks end at slot {slot} {point['id']}, the state is at slot "
                  f"{state.point['slot']} {state.point['hash']}")

    window, whole, found = [], True, False
    for block in blocks_back(immutable, chunks):
        if found and len(window) >= args.window:
            whole = False
            break
        window.append(block)
        found = found or block.era >= 2 and any(
            tx.valid and any((tx.id, index) in state.utxos for index in tx.creates)
            for tx in block.txs)
    if not found:
        raise Bad("no Shelley or later transaction of these chunks has an unspent output")
    if window[0].number != point["height"]:
        raise Bad(f"the tip block has number {window[0].number}, point.json {point['height']}")

    chain = Chain(state.shelley, state.byron, byron_epochs(immutable, chunks))
    if chain.epoch(slot) != state.document["epoch"]:
        raise Bad(f"the genesis files put slot {slot} in epoch {chain.epoch(slot)}, epoch.json in "
                  f"{state.document['epoch']}")
    facts = Facts(state, chain, window, whole)

    args.out.mkdir(parents=True)
    (args.out / "expected").mkdir()
    left_out = []

    def leave(item, reason):
        left_out.append({"item": item, "reason": reason})

    write(args.out / "values.json", facts.values())
    if expected := facts.expect():
        write(args.out / "expect.json", expected)
    else:
        leave("expect.json", f"the newest usable transaction is {facts.tip.number - facts.block.number}"
              f" blocks back; the ledger state at it cannot be acquired (k = {chain.k})")
    for name, present in (("asset", facts.asset), ("stake address", facts.credential),
                          ("producing pool", facts.pool), ("script", facts.script),
                          ("datum", facts.datum), ("metadata", facts.labelled)):
        if present is None:
            leave(name, "no such fact in the window or the recorded state")
    source = (f"tools/apilab/values.py: {state.point['network']} blocks of {chunks} chunks to slot "
              f"{slot} {point['id']}, and the ledger state of cardano-node {state.point['node']} "
              "there (sources.json); never Marrow or Dingo")
    notes = {}  # further entries of sources.json
    drafts = [ogmios_draft(facts, leave), blockfrost_draft(facts, leave, names, notes),
              ogmios_probes(facts, leave)]
    for draft in drafts:
        draft.write(args.out, state.point["network"], point, source)
    oldest = window[-1]
    write(args.out / "sources.json", {
        "schema": SCHEMA, "network": state.point["network"], "point": point, "chunks": chunks,
        "blocks_read": len(window), "oldest_block": {"slot": oldest.slot, "number": oldest.number},
        "chosen": {"tx": facts.tx.id, "output": facts.output, "block": facts.block.number},
        "state_sha256": state.sha256, **{draft.stem: draft.sources for draft in drafts}, **notes,
        "left_out": left_out})
    print(f"point slot {slot} {point['id']} block {point['height']}; {len(window)} blocks read; "
          f"transaction {facts.tx.id} of block {facts.block.number}")
    print(", ".join(f"{len(draft.requests)} {draft.stem} requests" for draft in drafts)
          + f"; files in {args.out}")
    for entry in left_out:
        print(f"left out {entry['item']}: {entry['reason']}")
    return 0


def whole_utxo(query, era, timeout):
    """The node's own CBOR of its whole UTxO set, asked as tools/state/utxo.py dump asks it."""
    cli = os.environ["REFERENCE_CLI"]
    version = subprocess.check_output([cli, "--version"], timeout=timeout, text=True).split()[1]
    if version.startswith("10.1."):
        with n2c.Client(os.environ["REFERENCE_SOCKET"], int(os.environ["REFERENCE_MAGIC"]),
                        timeout, version=18) as node:
            return node.current_cbor(era, [7])  # GetUTxOWhole
    with tempfile.TemporaryDirectory(prefix="values.") as scratch:
        path = Path(scratch, "utxo")
        if version.startswith("10.8."):
            query("utxo", "--whole-utxo", "--output-cbor", "--out-file", str(path))
            return binascii.unhexlify(path.read_bytes().strip())
        query("utxo", "--whole-utxo", "--output-cbor-bin", "--out-file", str(path))
        return path.read_bytes()


def genesis_file(config, key):
    """The genesis file that the node configuration names (JSON or YAML)."""
    found = re.search(rf"^\s*\"?{key}\"?\s*:\s*\"?([^\"\s,]+)", config.read_text(), re.M)
    if not found:
        raise Bad(f"no {key} in {config}")
    return config.parent / found[1]


def fetch(args):
    contracts.fetch(contracts.cache_root(args.cache), NAME_PINS)
    return 0


def record(args):
    network, config, immutable = (os.environ.get(name) for name in
                                  ("REFERENCE_PROFILE", "REFERENCE_CONFIG", "REFERENCE_IMMUTABLE"))
    if not (network and config and immutable):
        raise Bad("record runs inside tools/reference/reference.py")
    query = utxo.node_query(argparse.Namespace(cli=None, socket=None, magic=None,
                                               timeout=args.timeout))
    tip = utxo.lab_tip(query)
    if tip["era"] == "Byron":
        raise Bad("the tip is Byron: serve a longer prefix")
    args.out.mkdir(parents=True)
    write(args.out / "tip.json", tip)
    (args.out / "protocol-parameters.json").write_bytes(query("protocol-parameters"))
    cbor = whole_utxo(query, tip["era"], args.timeout)
    (args.out / "utxo.cbor").write_bytes(cbor)
    byron = genesis_file(Path(config), "ByronGenesisFile")
    shutil.copyfile(byron, args.out / "byron-genesis.json")
    shutil.copyfile(genesis_file(Path(config), "ShelleyGenesisFile"),
                    args.out / "shelley-genesis.json")
    if epoch.main(["dump", "--out", str(args.out / "epoch.json"), "--detail",
                   "--go-pools", str(args.out / "go-pools.json"), "--timeout", str(args.timeout)]):
        raise Bad("epoch.py dump failed")
    if utxo.lab_tip(query)["hash"] != tip["hash"]:
        raise Bad("the tip moved during the queries")
    controls = utxo.controls(utxo.from_cbor(cbor), network, tip["slot"], byron,
                             archive=immutable, tip_hash=tip["hash"])
    write(args.out / "point.json", {
        "network": network, "node": os.environ.get("REFERENCE_NODE_RELEASE"), "slot": tip["slot"],
        "hash": tip["hash"], "block": tip["block"], "era": tip["era"]})
    print("\n".join(controls))
    print(f"recorded slot {tip['slot']} {tip['hash']} block {tip['block']} in {args.out}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True, metavar="COMMAND")
    fetcher = commands.add_parser("fetch", help="get the ledger's cost model names, with network")
    fetcher.set_defaults(run=fetch)
    command = commands.add_parser("record", help="record the stock ledger state of the lab")
    command.add_argument("--out", type=Path, required=True, help="the new state folder")
    command.add_argument("--timeout", type=float, default=600, help="seconds per query")
    command.set_defaults(run=record)
    command = commands.add_parser("build", help="write the values, expectations and drafts")
    command.add_argument("--state", type=Path, required=True, help="a folder that record wrote")
    command.add_argument("--out", type=Path, required=True, help="the new folder of the files")
    command.add_argument("--immutable", help="default: $REFERENCE_IMMUTABLE")
    command.add_argument("--chunks", type=int, help="chunks of --immutable (default: all)")
    command.add_argument("--window", type=int, default=WINDOW,
                         help=f"blocks to read back from the tip (default: {WINDOW})")
    command.set_defaults(run=build)
    for named in (fetcher, command):
        named.add_argument("--cache", help="cache of contracts.py (default: $MARROW_CACHE/apilab)")
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (Bad, contracts.Failure, reference.Failure, workload.Refused, OSError, ValueError,
            KeyError, subprocess.SubprocessError) as error:
        print(f"values: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
