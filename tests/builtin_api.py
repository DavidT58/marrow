#!/usr/bin/env python3
"""The built-in Ogmios 7 and Blockfrost v0 APIs of one `serve` relay in the private reference
network. The relay syncs from the stock node only, in storage mode api, with both APIs on
loopback. Every expected value comes from the stock node (node-to-client) or from the blocks of
its ImmutableDB, never from Marrow. Nothing is submitted. Run it in tools/reference/reference.py:

    reference.py --network prime-testnet --source DIR --chunks 65 -- \\
        python3 tests/builtin_api.py .build/bin/marrow
    reference.py --network vector-mainnet --source DIR --chunks 128 --timeout 900 -- \\
        python3 tests/builtin_api.py .build/bin/marrow
    reference.py --network cardano-preprod --chunks 5 -- \\
        python3 tests/builtin_api.py .build/bin/marrow

The prefixes hold transactions: fewer chunks of the Apex networks can have none.
Add --inputs DIR for the matching files from tools/apilab/values.py. Use --samples NEW_DIR
to record and grade the read-only cases, or --sdk PATH to run the installed client/proof.mjs,
or both. The external checks run on the same frozen node as the built-in checks.

Response shapes and error codes follow Ogmios v7.0.0 (commit b3a830a1) and the Blockfrost
OpenAPI v0.1.93; values follow cardano-db-sync where the OpenAPI text leaves them open. The
Blockfrost history index may follow the ledger: only its routes wait for it. Every check runs;
the exit status is 1 if one failed.
"""
import argparse
import calendar
import contextlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from fractions import Fraction
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools' / part) for part in ('reference', 'state', 'clients')]
from chain import address_text, base58_decode, bech32, blake256, indexed_blocks
import minicbor
import n2c
import ogmios
import reference
import relay
import utxo

OGMIOS_PORT = 24661
BLOCKFROST_PORT = 24662
# Byron is 0 and 1 (EBB and main); block era tags 2..7, and the era indexes of queries 1..6.
BLOCK_ERAS = ('byron', 'byron', 'shelley', 'allegra', 'mary', 'alonzo', 'babbage', 'conway')
PLUTUS = ('native', 'plutus:v1', 'plutus:v2', 'plutus:v3')
ERRORS = {400: 'Bad Request', 404: 'Not Found'}
BLOCK_FIELDS = ('time', 'height', 'hash', 'slot', 'epoch', 'epoch_slot', 'slot_leader', 'size', 'tx_count',
                'output', 'fees', 'block_vrf', 'op_cert', 'op_cert_counter', 'previous_block', 'next_block',
                'confirmations')
UNKNOWN = blake256(b'marrow builtin_api: no such block or transaction').hex()
INITIAL_STAKING = b'Shelley Genesis Staking Tx Hash '.hex()
# What a malformed or missing response raises in a check.
FAILURES = (AssertionError, AttributeError, KeyError, TypeError, ValueError, IndexError, OSError,
            http.client.HTTPException, ogmios.ClientError, subprocess.SubprocessError)


def blake224(data):
    return hashlib.blake2b(data, digest_size=28).digest()


def text(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def expect(label, got, wanted):
    """Equal as JSON: 1, 1.0 and true differ."""
    if text(got) != text(wanted):
        raise AssertionError(f'{label}\n    got    {text(got)[:1500]}\n    wanted {text(wanted)[:1500]}')


def need(condition, label):
    if not condition:
        raise AssertionError(label)


# The stock chain: blocks and outputs from the ImmutableDB that the stock node serves.

@dataclass(frozen=True)
class Output:
    address: bytes
    coin: int
    assets: tuple  # ((policy, name), quantity), sorted
    datum_hash: str | None = None
    datum: bytes | None = None  # inline datum CBOR
    script: tuple | None = None  # (language, script bytes)


@dataclass
class Tx:
    id: str
    block: int  # index into Chain.blocks
    index: int  # position in the block
    valid: bool = True
    size: int = 0
    inputs: list = field(default_factory=list)
    collateral: list = field(default_factory=list)
    references: list = field(default_factory=list)
    outputs: list = field(default_factory=list)
    collateral_return: Output | None = None
    fee: int = 0
    start: int | None = None
    ttl: int | None = None
    withdrawals: int = 0  # their number
    withdrawn: int = 0  # their lovelace
    certificates: list = field(default_factory=list)  # their type numbers
    mint: int = 0  # minted or burned assets
    donation: int = 0
    redeemers: int = 0
    metadata: bool = False


@dataclass(slots=True)
class Block:
    slot: int
    hash: str
    era: int
    number: int
    data: memoryview  # [era, [header, ...]] as stored
    txs: list = field(default_factory=list)


def header_fields(block):
    """(body size, issuer key, VRF key, hot KES key, certificate counter) of a Shelley or later header."""
    body = utxo.items(utxo.items(utxo.Cbor(block.data[3:]).raw(), 4)[0], 4)
    praos = block.era >= 6
    hot, counter = utxo.items(body[8], 4)[:2] if praos else (body[9], body[10])
    return (utxo.uint(body[6 if praos else 7]), bytes(utxo.bytestring(body[3], 32)),
            bytes(utxo.bytestring(body[4], 32)), bytes(utxo.bytestring(hot, 32)), utxo.uint(counter))


def elements(data):
    """The elements of an array, or of a set with tag 258."""
    return utxo.items(utxo.untag(data, 258) if data[0] >> 5 == 6 else data, 4)


def outref(data):
    transaction, index = utxo.array(data, 2)
    return bytes(utxo.bytestring(transaction, 32)).hex(), utxo.uint(index)


def decode_value(data):
    if data[0] >> 5 == 0:
        return utxo.uint(data), ()
    coin, bundle = utxo.array(data, 2)
    assets = {}
    for policy, names in utxo.entries(bundle):
        policy = bytes(utxo.bytestring(policy, 28))
        for name, quantity in utxo.entries(names):
            if quantity := utxo.uint(quantity):  # the ledger keeps no zero quantity
                assets[policy, bytes(utxo.bytestring(name))] = quantity
    return utxo.uint(coin), tuple(sorted(assets.items()))


def decode_output(data):
    """A TxOut of a Shelley or later block, or of a UTxO answer of the node."""
    datum_hash = datum = script = None
    if data[0] >> 5 == 4:
        parts = utxo.array(data, 2, 3)
        address, value = parts[:2]
        if len(parts) == 3:
            datum_hash = utxo.bytestring(parts[2], 32).hex()
    else:
        found = utxo.fields(data)
        address, value = found[0], found[1]
        if 2 in found:
            kind, item = utxo.array(found[2], 2)
            if utxo.uint(kind) == 0:
                datum_hash = utxo.bytestring(item, 32).hex()
            else:
                datum = bytes(utxo.bytestring(utxo.untag(item, 24)))
        if 3 in found:
            language, program = utxo.array(utxo.bytestring(utxo.untag(found[3], 24)), 2)
            language = utxo.uint(language, 3)
            script = language, bytes(utxo.bytestring(program) if language else program)
    coin, assets = decode_value(value)
    return Output(bytes(utxo.bytestring(address)), coin, assets, datum_hash, datum, script)


class Chain:
    """The blocks and the outputs of the stock prefix."""

    def __init__(self, immutable, chunks, byron, shelley):
        self.blocks = []
        self.outputs = {}  # (tx id, index) -> (Output, (block, tx, index), or None from genesis)
        self.spent = {}  # (tx id, index) -> (block, spending tx id)
        # Byron AVVM outputs are not modelled; the chosen addresses must not have any.
        funds = [(base58_decode(a), int(n)) for a, n in byron.get('nonAvvmBalances', {}).items()]
        funds += [(bytes.fromhex(a), n) for a, n in shelley.get('initialFunds', {}).items()]
        for address, coin in funds:
            self.outputs[blake256(address).hex(), 0] = Output(address, coin, ()), None
        for chunk in range(chunks):
            for (slot, digest), data, end in indexed_blocks(immutable, chunk):
                self.add(slot, digest.hex(), data, end)

    def add(self, slot, digest, data, end):
        """A block [era, [header, ...]] whose header ends at `end`. Most blocks are empty, so
        only the transactions are parsed, and the header fields when a check needs them."""
        era, index = data[1], len(self.blocks)
        if era >= 2:  # header [[block number, ...], signature]
            reader = utxo.Cbor(data[3:])
            reader.head()
            reader.head()
            self.blocks.append(Block(slot, digest, era, reader.head()[1], data))
            if data[end] != 0x80 and data[end:end + 2] != b'\x9f\xff':  # transaction bodies
                self.shelley(index, utxo.items(data[2:], 4)[1:])
        else:  # Byron [header, body, extra], header [magic, previous, proof, consensus data, extra]
            header, body, _ = utxo.items(data[2:], 4)
            difficulty = utxo.items(utxo.items(header, 4)[3], 4)[1 if era == 0 else 2]
            self.blocks.append(Block(slot, digest, era, utxo.uint(utxo.items(difficulty, 4)[0]), data))
            if era == 1:
                self.byron(index, body)

    def byron(self, index, body):
        for number, pair in enumerate(utxo.items(utxo.items(body, 4)[0], 4)):  # the transaction payload
            data = utxo.items(pair, 4)[0]  # [[inputs, outputs, attributes], witnesses]
            inputs, outputs, _ = utxo.items(data, 4)
            tx = Tx(blake256(data).hex(), index, number)
            for item in utxo.items(inputs, 4):  # [0, #6.24(cbor [tx id, index])]
                tx.inputs.append(outref(utxo.bytestring(utxo.untag(utxo.items(item, 4)[1], 24))))
            for item in utxo.items(outputs, 4):
                address, amount = utxo.items(item, 4)
                tx.outputs.append(Output(bytes(address), utxo.uint(amount), ()))
            if all(ref in self.outputs for ref in tx.inputs):
                tx.fee = sum(self.outputs[ref][0].coin for ref in tx.inputs) - sum(o.coin for o in tx.outputs)
            self.apply(tx)

    def shelley(self, index, rest):
        bodies, witnesses, auxiliary, *invalid = rest
        auxiliary = {utxo.uint(key): item for key, item in utxo.entries(auxiliary)}
        invalid = {utxo.uint(i) for i in utxo.items(invalid[0], 4)} if invalid else set()
        pairs = zip(utxo.items(bodies, 4), utxo.items(witnesses, 4), strict=True)
        for number, (body, witness) in enumerate(pairs):
            found = utxo.fields(body)
            tx = Tx(blake256(body).hex(), index, number, valid=number not in invalid)
            aux = auxiliary.get(number)
            tx.metadata = aux is not None
            # The ledger's transaction size: [body, witnesses, auxiliary data or null].
            tx.size = 1 + len(body) + len(witness) + (len(aux) if aux is not None else 1)
            tx.inputs = [outref(item) for item in elements(found[0])]
            tx.collateral = [outref(item) for item in elements(found[13])] if 13 in found else []
            tx.references = [outref(item) for item in elements(found[18])] if 18 in found else []
            tx.outputs = [decode_output(item) for item in utxo.items(found[1], 4)]
            tx.collateral_return = decode_output(found[16]) if 16 in found else None
            tx.fee = utxo.uint(found[2])
            tx.ttl = utxo.uint(found[3]) if 3 in found else None
            tx.start = utxo.uint(found[8]) if 8 in found else None
            tx.donation = utxo.uint(found[22]) if 22 in found else 0
            if 4 in found:
                tx.certificates = [utxo.uint(utxo.items(c, 4)[0]) for c in elements(found[4])]
            if 5 in found:
                amounts = [utxo.uint(amount) for _, amount in utxo.entries(found[5])]
                tx.withdrawals, tx.withdrawn = len(amounts), sum(amounts)
            if 9 in found:
                tx.mint = sum(len(utxo.items(names, 5)) // 2 for _, names in utxo.entries(found[9]))
            redeemers = utxo.fields(witness).get(5)
            if redeemers is not None:  # a list, or from Conway a map
                tx.redeemers = (len(utxo.items(redeemers, 4)) if redeemers[0] >> 5 == 4
                                else len(utxo.items(redeemers, 5)) // 2)
            self.apply(tx)

    def apply(self, tx):
        self.blocks[tx.block].txs.append(tx)
        for ref in tx.inputs if tx.valid else tx.collateral:
            self.spent[ref] = tx.block, tx.id
        created = enumerate(tx.outputs)
        if not tx.valid:  # only the collateral return, after the omitted outputs
            created = [(len(tx.outputs), tx.collateral_return)] if tx.collateral_return else []
        for number, output in created:
            self.outputs[tx.id, number] = output, (tx.block, tx.index, number)

    def unspent(self, at):
        """(tx id, index) -> (Output, place) after block `at`."""
        return {ref: (output, place) for ref, (output, place) in self.outputs.items()
                if (place is None or place[0] <= at) and not (ref in self.spent and self.spent[ref][0] <= at)}


# The stock node, at its tip.

def decode_utxo(data):
    return {outref(key): decode_output(output) for key, output in utxo.entries(data)}


class Stock:
    def __init__(self, info, version, addresses, refs):
        with n2c.Client(info['socket'], info['magic'], version=version) as node:
            self.point = n2c.decode(node.query([3]))  # GetChainPoint
            self.height = n2c.decode(node.query([2]))[1]  # GetChainBlockNo
            year, day, picos = n2c.decode(node.query([1]))  # GetSystemStart
            self.start = (calendar.timegm((year, 1, 1, 0, 0, 0)) + (day - 1) * 86400) * 10**12 + picos
            self.history = n2c.decode(node.query([0, [2, [0]]]))  # GetInterpreter
            self.era = n2c.decode(node.query([0, [2, [1]]]))  # GetCurrentEra
            era = n2c.ERAS[self.era]
            self.epoch = node.current(era, [1])  # GetEpochNo
            self.parameters = minicbor.value(node.current_cbor(era, [3]))  # GetCurrentPParams
            # Before Conway the node reads the sets of these queries without tag 258.
            as_set = frozenset if self.era >= 6 else sorted
            self.utxo = decode_utxo(node.current_cbor(era, [6, as_set(addresses)]))  # by address
            inputs = [(bytes.fromhex(t), i) for t, i in refs]
            self.by_reference = decode_utxo(node.current_cbor(era, [15, as_set(inputs)]))  # by TxIn

    def summary(self, slot):
        return next(row for row in reversed(self.history) if row[0][1] <= slot)

    def time(self, slot):
        start, _, params = self.summary(slot)
        return (self.start + start[0] + (slot - start[1]) * params[1] * 10**9) // 10**12

    def epoch_of(self, slot):
        start, _, params = self.summary(slot)
        epochs, slots = divmod(slot - start[1], params[0])
        return start[2] + epochs, slots


# Ogmios v7 JSON.

def coin(amount):
    return {'ada': {'lovelace': amount}}


def ratio(value):
    value = Fraction(*value) if isinstance(value, list) else Fraction(value)
    return f'{value.numerator}/{value.denominator}'


def ogmios_value(output):
    value = coin(output.coin)
    for (policy, name), quantity in output.assets:
        value.setdefault(policy.hex(), {})[name.hex()] = quantity
    return value


def native_script(item):
    kind = item[0]
    if kind == 0:
        return {'clause': 'signature', 'from': item[1].hex()}
    if kind in (1, 2):
        return {'clause': ('all', 'any')[kind - 1], 'from': [native_script(s) for s in item[1]]}
    if kind == 3:
        return {'clause': 'some', 'atLeast': item[1], 'from': [native_script(s) for s in item[2]]}
    return {'clause': {4: 'after', 5: 'before'}[kind], 'slot': item[1]}


def ogmios_entry(ref, output):
    entry = {'transaction': {'id': ref[0]}, 'index': ref[1], 'address': address_text(output.address),
             'value': ogmios_value(output)}
    if output.datum_hash:
        entry['datumHash'] = output.datum_hash
    if output.datum is not None:
        entry['datum'] = output.datum.hex()
    if output.script:
        language, program = output.script
        entry['script'] = {'language': PLUTUS[language]}
        if language:
            entry['script']['cbor'] = program.hex()
        else:
            entry['script']['json'] = native_script(minicbor.value(program))
    return entry


def ogmios_utxo(outputs):
    return sorted((ogmios_entry(ref, output) for ref, output in outputs.items()),
                  key=lambda e: (e['transaction']['id'], e['index']))


def bound(value):
    return {'time': {'seconds': value[0] // 10**12}, 'slot': value[1], 'epoch': value[2]}


def era_summary(row):
    start, end, params = row
    safe_zone = None if params[2][0] == 1 else params[2][1]  # [0, slots, [0]] or [1]
    summary = {'start': bound(start), 'parameters': {
        'epochLength': params[0], 'slotLength': {'milliseconds': params[1]}, 'safeZone': safe_zone}}
    if end is not None:
        summary['end'] = bound(end)
    return summary


def protocol_parameters(era, p):
    """Ogmios's parameters object of the node's CBOR array of era index `era`."""
    # Node 11 encodes the protocol version as a pair in every era. With
    # node 10 the two fields are separate until Conway.
    paired = isinstance(p[14 if era <= 4 else 12], list)
    sizes = {1: 17, 2: 17, 3: 17, 4: 24, 5: 22, 6: 31}
    need(len(p) == sizes[era] + (not paired and era < 6), f'oracle: {len(p)} protocol parameters in era {era}')
    a, b, body, tx, header, key, pool, retire, desired, pledge, rho, tau = p[:12]
    found = {
        'minFeeCoefficient': a, 'minFeeConstant': coin(b), 'maxBlockBodySize': {'bytes': body},
        'maxBlockHeaderSize': {'bytes': header}, 'maxTransactionSize': {'bytes': tx},
        'stakeCredentialDeposit': coin(key), 'stakePoolDeposit': coin(pool),
        'stakePoolRetirementEpochBound': retire, 'desiredNumberOfStakePools': desired,
        'stakePoolPledgeInfluence': ratio(pledge), 'monetaryExpansion': ratio(rho),
        'treasuryExpansion': ratio(tau)}
    rest = p[12:]
    if era <= 4:  # d and the extra entropy, gone from Babbage on
        d, entropy, *rest = rest
        found['federatedBlockProductionRatio'] = ratio(d)
        found['extraEntropy'] = 'neutral' if entropy[0] == 0 else entropy[1].hex()
    if paired:
        version, rest = rest[0], rest[1:]
        need(len(version) == 2, 'oracle: expected a protocol version pair')
    else:
        version, rest = rest[:2], rest[2:]
    found['version'] = {'major': version[0], 'minor': version[1]}
    if era <= 3:
        minimum, floor = rest
        found.update(minStakePoolCost=coin(floor), minUtxoDepositConstant=coin(minimum),
                     minUtxoDepositCoefficient=0)
        return found
    floor, per_unit, costs, prices, tx_units, block_units, value, percent, inputs, *conway = rest
    found.update(
        minStakePoolCost=coin(floor), minUtxoDepositConstant=coin(0),
        minUtxoDepositCoefficient=per_unit // 8 if era == 4 else per_unit,
        plutusCostModels={PLUTUS[language + 1]: model for language, model in costs.items()},
        scriptExecutionPrices={'memory': ratio(prices[0]), 'cpu': ratio(prices[1])},
        maxExecutionUnitsPerTransaction={'memory': tx_units[0], 'cpu': tx_units[1]},
        maxExecutionUnitsPerBlock={'memory': block_units[0], 'cpu': block_units[1]},
        maxValueSize={'bytes': value}, collateralPercentage=percent, maxCollateralInputs=inputs)
    if era == 6:
        pools, dreps, members, term, lifetime, deposit, drep_deposit, activity, script_cost = conway
        pools = [ratio(r) for r in pools]
        dreps = [ratio(r) for r in dreps]
        found.update(
            stakePoolVotingThresholds={
                'noConfidence': pools[0],
                'constitutionalCommittee': {'default': pools[1], 'stateOfNoConfidence': pools[2]},
                'hardForkInitiation': pools[3], 'protocolParametersUpdate': {'security': pools[4]}},
            delegateRepresentativeVotingThresholds={
                'noConfidence': dreps[0],
                'constitutionalCommittee': {'default': dreps[1], 'stateOfNoConfidence': dreps[2]},
                'constitution': dreps[3], 'hardForkInitiation': dreps[4],
                'protocolParametersUpdate': {'network': dreps[5], 'economic': dreps[6],
                                             'technical': dreps[7], 'governance': dreps[8]},
                'treasuryWithdrawals': dreps[9]},
            constitutionalCommitteeMinSize=members, constitutionalCommitteeMaxTermLength=term,
            governanceActionLifetime=lifetime, governanceActionDeposit=coin(deposit),
            delegateRepresentativeDeposit=coin(drep_deposit), delegateRepresentativeMaxIdleTime=activity,
            minFeeReferenceScripts={'base': float(Fraction(*script_cost)), 'range': 25600, 'multiplier': 1.2},
            maxReferenceScriptsSizePerTransaction={'bytes': 204800})
    return found


# Ogmios transports.

def post(body):
    connection = http.client.HTTPConnection('127.0.0.1', OGMIOS_PORT, timeout=60)
    try:
        connection.request('POST', '/', body, {'Content-Type': 'application/json'})
        response = connection.getresponse()
        data = response.read()
        kind = response.getheader('Content-Type') or ''
        need(kind.startswith('application/json'), f'HTTP {response.status} content type {kind!r}: {data[:300]}')
        return response.status, json.loads(data)
    finally:
        connection.close()


def request(method, identifier, params=None):
    message = {'jsonrpc': '2.0', 'method': method, 'id': identifier}
    if params is not None:
        message['params'] = params
    return message


def result_of(label, reply, method, identifier):
    if 'result' not in reply:
        raise AssertionError(f'{label}: {text(reply)[:600]}')
    expect(f'{label}: envelope', [reply.get('jsonrpc'), reply.get('method'), reply.get('id')],
           ['2.0', method, identifier])
    return reply['result']


def http_result(method, params=None, identifier=1):
    status, reply = post(json.dumps(request(method, identifier, params)).encode())
    expect(f'HTTP {method}: status', status, 200)
    return result_of(f'HTTP {method}', reply, method, identifier)


def http_error(label, body, code, identifier):
    status, reply = post(body)
    error = reply.get('error') or {}
    expect(f'HTTP {label}', [status, reply.get('jsonrpc'), error.get('code'), reply.get('id')],
           [400, '2.0', code, identifier])
    need(error.get('message'), f'HTTP {label}: no message')


class Session(ogmios.Session):
    """A WebSocket session on the built-in Ogmios."""

    def __init__(self):
        super().__init__(OGMIOS_PORT, timeout=60)

    def result(self, method, params=None):
        return result_of(f'WS {method}', self.call(method, params), method, self.requests)

    def error(self, method, code, params=None):
        reply = self.call(method, params)
        error = reply.get('error') or {}
        expect(f'WS {method} error', [error.get('code'), 'result' in reply], [code, False])
        return error

    def masked(self, first, payload):
        """One client frame with the first byte `first` (the FIN bit and the opcode)."""
        size = len(payload)
        head = bytes([first, 0x80 | size]) if size < 126 else bytes([first, 0xfe]) + size.to_bytes(2, 'big')
        mask = os.urandom(4)
        self.socket.sendall(head + mask + bytes(byte ^ mask[i & 3] for i, byte in enumerate(payload)))

    def control(self, opcode, payload, answer):
        self.frame(opcode, payload)
        first, second = self.read(2)
        expect(f'WebSocket frame after opcode {opcode}', [first, self.read(second & 0x7f).hex()],
               [0x80 | answer, payload.hex()])

    def send(self, method, identifier, params=None):
        """A request whose reply is read later, or never."""
        self.frame(1, json.dumps(request(method, identifier, params)).encode())

    def drop(self):
        """End the connection without a close frame."""
        with contextlib.suppress(OSError):  # keep the failure that ended a check
            self.socket.shutdown(socket.SHUT_RDWR)
        self.stream.close()
        self.socket.close()


def point_json(block):
    return {'slot': block.slot, 'id': block.hash}


def tip_json(block):
    return {'slot': block.slot, 'id': block.hash, 'height': block.number}


def initial_history(genesis, start):
    """The first rows of the pool and stake routes, in db-sync certificate order."""
    staking = genesis.get('staking') or {}
    place = {'tx_hash': INITIAL_STAKING, 'tx_slot': 0, 'block_height': 0, 'block_time': start}
    for index, key in enumerate(sorted(staking.get('pools', {}))):
        path = '/pools/' + bech32('pool', bytes.fromhex(key))
        yield path + '/updates', {'tx_hash': INITIAL_STAKING, 'cert_index': index, 'action': 'registered'}
    for key, pool in sorted(staking.get('stake', {}).items()):
        path = '/accounts/' + bech32('stake_test', b'\xe0' + bytes.fromhex(key))
        yield path + '/registrations', {**place, 'action': 'registered', 'deposit': None}
        yield path + '/delegations', {**place, 'active_epoch': 2, 'amount': '0',
                                     'pool_id': bech32('pool', bytes.fromhex(pool))}


class Run:
    def __init__(self, chain, stock, genesis, chosen, k):
        self.chain, self.stock, self.genesis, self.chosen, self.k = chain, stock, genesis, chosen, k
        self.tip = chain.blocks[-1]
        self.watched = chosen['watched']
        self.delegates = {bytes.fromhex(d['delegate']) for d in genesis.get('genDelegs', {}).values()}

    def held(self, address, at):
        return {ref: output for ref, (output, _) in self.chain.unspent(at).items() if output.address == address}

    # Ogmios

    def state_answers(self):
        """(method, params, expected result) at the tip of the chain."""
        tip, stock = self.tip, self.stock
        refs = [{'transaction': {'id': t}, 'index': i} for t, i in self.chosen['refs']]
        return [
            ('queryNetwork/tip', None, point_json(tip)),
            ('queryNetwork/blockHeight', None, tip.number),
            ('queryLedgerState/tip', None, point_json(tip)),
            ('queryLedgerState/epoch', None, stock.epoch),
            ('queryLedgerState/eraStart', None, bound(stock.history[stock.era][0])),
            ('queryLedgerState/eraSummaries', None, [era_summary(row) for row in stock.history]),
            ('queryLedgerState/utxo', {'addresses': [address_text(a) for a in self.watched]},
             ogmios_utxo(stock.utxo)),
            ('queryLedgerState/utxo', {'outputReferences': refs}, ogmios_utxo(stock.by_reference)),
        ]

    def ordered(self, method, answer):
        if method == 'queryLedgerState/utxo':
            return sorted(answer, key=lambda e: (e['transaction']['id'], e['index']))
        return answer

    def check_queries(self, ask):
        for method, params, wanted in self.state_answers():
            label = f'{method} by {next(iter(params))}' if params else method
            expect(label, self.ordered(method, ask(method, params)), wanted)

    def ogmios_http(self):
        self.check_queries(http_result)
        start = http_result('queryNetwork/startTime')
        expect('startTime', datetime.fromisoformat(start).timestamp(), self.stock.start / 10**12)
        parameters = http_result('queryLedgerState/protocolParameters')
        wanted = protocol_parameters(self.stock.era, self.stock.parameters)
        scripts = parameters.get('minFeeReferenceScripts')
        if scripts:  # JSON numbers, 15 and 15.0 alike
            parameters['minFeeReferenceScripts'] = {k: float(v) if k != 'range' else v for k, v in scripts.items()}
        for key in sorted(set(wanted) | set(parameters)):
            expect(f'protocolParameters.{key}', parameters.get(key), wanted.get(key))
        genesis = http_result('queryNetwork/genesisConfiguration', {'era': 'shelley'})
        g = self.genesis
        expect('genesis startTime', datetime.fromisoformat(genesis['startTime']).timestamp(),
               datetime.fromisoformat(g['systemStart']).timestamp())
        wanted = {'era': 'shelley', 'networkMagic': g['networkMagic'], 'network': g['networkId'].lower(),
                  'activeSlotsCoefficient': ratio(g['activeSlotsCoeff']), 'securityParameter': g['securityParam'],
                  'epochLength': g['epochLength'], 'slotsPerKesPeriod': g['slotsPerKESPeriod'],
                  'maxKesEvolutions': g['maxKESEvolutions'],
                  'slotLength': {'milliseconds': int(g['slotLength'] * 1000)},
                  'updateQuorum': g['updateQuorum'], 'maxLovelaceSupply': g['maxLovelaceSupply']}
        expect('genesisConfiguration', {k: genesis.get(k) for k in wanted}, wanted)
        unused = unused_address(g)
        expect('utxo of an unused address',
               http_result('queryLedgerState/utxo', {'addresses': [address_text(unused)]}), [])
        self.ogmios_health()

    def ogmios_health(self):
        connection = http.client.HTTPConnection('127.0.0.1', OGMIOS_PORT, timeout=60)
        try:
            connection.request('GET', '/health')
            response = connection.getresponse()
            status, health = response.status, json.loads(response.read())
        finally:
            connection.close()
        expect('GET /health status', status, 200 if health.get('networkSynchronization') == 1 else 202)
        wanted = {'connectionStatus': 'connected', 'lastKnownTip': tip_json(self.tip),
                  'currentEra': n2c.ERAS[self.stock.era].lower(), 'currentEpoch': self.stock.epoch,
                  'slotInEpoch': self.stock.epoch_of(self.tip.slot)[1]}
        expect('GET /health', {key: health.get(key) for key in wanted}, wanted)

    def ogmios_ids_and_errors(self):
        for identifier in (18446744073709551617, -7, 1.5, 'ünïcode "id"\n', None,
                           {'nested': [1, 'two', None, True]}):
            expect('echoed id', http_result('queryLedgerState/epoch', identifier=identifier), self.stock.epoch)
        unknown = request('queryLedgerState/noSuchQuery', {'x': 1})
        http_error('unknown method', json.dumps(unknown).encode(), -32600, {'x': 1})
        http_error('truncated JSON', b'{"jsonrpc":"2.0",', -32600, None)
        wrong = request('queryLedgerState/utxo', 3, {'addresses': 'not-a-list'})
        http_error('wrong parameters', json.dumps(wrong).encode(), -32600, 3)
        era = request('queryNetwork/genesisConfiguration', 'g', {'era': 'mary'})
        http_error('an era without genesis', json.dumps(era).encode(), -32600, 'g')

    def ogmios_websocket(self):
        with Session() as session:
            self.check_queries(session.result)
            # Two requests before the first reply: the replies come in the order of the requests.
            session.frame(1, json.dumps(request('queryLedgerState/epoch', 'first')).encode())
            session.frame(1, json.dumps(request('queryNetwork/blockHeight', 'second')).encode())
            expect('pipelined', [session.receive().get('id'), session.receive().get('id')], ['first', 'second'])
            message = json.dumps(request('queryLedgerState/tip', 'parts')).encode()
            for first, part in ((0x01, message[:5]), (0x00, message[5:23]), (0x80, message[23:])):
                session.masked(first, part)
            expect('fragmented request', result_of('fragmented', session.receive(), 'queryLedgerState/tip', 'parts'),
                   point_json(self.tip))
            session.control(9, b'marrow', 10)  # ping: pong
            session.error('queryLedgerState/noSuchQuery', -32600)
            session.error('acquireLedgerState', -32600)
            expect('after errors', session.result('queryLedgerState/tip'), point_json(self.tip))
            session.control(8, b'\x03\xe8', 8)

    def ogmios_acquired_state(self):
        older = self.chosen['older']
        block = self.chain.blocks[older]
        address = self.chosen['changed']
        then, now = self.held(address, older), self.held(address, len(self.chain.blocks) - 1)
        utxo_params = {'addresses': [address_text(address)]}
        epoch = self.stock.epoch_of(block.slot)[0]

        def at(session, wanted_block, outputs, wanted_epoch):
            expect('acquired ledger tip', session.result('queryLedgerState/tip'), point_json(wanted_block))
            expect('acquired network tip', session.result('queryNetwork/tip'), point_json(wanted_block))
            expect('acquired height', session.result('queryNetwork/blockHeight'), wanted_block.number)
            expect('acquired epoch', session.result('queryLedgerState/epoch'), wanted_epoch)
            expect('acquired UTxO', self.ordered('queryLedgerState/utxo',
                                                  session.result('queryLedgerState/utxo', utxo_params)),
                   ogmios_utxo(outputs))

        def acquire(session, target):
            expect('acquire', session.result('acquireLedgerState', {'point': target}),
                   {'acquired': 'ledgerState', 'point': target})

        with Session() as session, Session() as other:
            acquire(session, point_json(self.tip))
            at(session, self.tip, now, self.stock.epoch)
            acquire(session, point_json(block))  # a point of the rollback window, behind the tip
            at(session, block, then, epoch)
            expect('another session', other.result('queryLedgerState/tip'), point_json(self.tip))
            expect('HTTP beside an acquired session', http_result('queryLedgerState/tip'), point_json(self.tip))
            expect('release', session.result('releaseLedgerState'), {'released': 'ledgerState'})
            at(session, self.tip, now, self.stock.epoch)
            expect('release again', session.result('releaseLedgerState'), {'released': 'ledgerState'})
            acquire(session, point_json(block))
            error = session.error('acquireLedgerState', 2000, {'point': {'slot': self.tip.slot, 'id': '00' * 32}})
            expect('unknown point', error.get('data'), "Target doesn't or no longer exist.")
            # A failed re-acquisition releases the state that was held.
            expect('after a failed acquisition', session.result('queryLedgerState/tip'), point_json(self.tip))
            self.acquire_ends(session)

    def acquire_ends(self, session):
        height, k = self.tip.number, self.k
        if height < k - 10:  # the origin is still in the window
            expect('acquire origin', session.result('acquireLedgerState', {'point': 'origin'}),
                   {'acquired': 'ledgerState', 'point': 'origin'})
            expect('release origin', session.result('releaseLedgerState'), {'released': 'ledgerState'})
        elif height > 2 * k:
            old = self.chain.blocks[1]
            for target in ('origin', point_json(old)):
                error = session.error('acquireLedgerState', 2000, {'point': target})
                expect('an immutable point', error.get('data'), 'Target point is too old.')

    def ogmios_chain_sync(self):
        start = len(self.chain.blocks) - 4
        points = [point_json(self.chain.blocks[start]), 'origin']
        with Session() as session:
            expect('findIntersection', session.result('findIntersection', {'points': points}),
                   {'intersection': points[0], 'tip': tip_json(self.tip)})
            expect('nextBlock rollback', session.result('nextBlock'),
                   {'direction': 'backward', 'point': points[0], 'tip': tip_json(self.tip)})
            for index in range(start + 1, len(self.chain.blocks)):
                block = self.chain.blocks[index]
                reply = session.result('nextBlock')
                expect('nextBlock direction', [reply.get('direction'), reply.get('tip')],
                       ['forward', tip_json(self.tip)])
                found = reply['block']
                wanted = {'id': block.hash, 'height': block.number, 'slot': block.slot,
                          'era': BLOCK_ERAS[block.era], 'ancestor': self.chain.blocks[index - 1].hash,
                          'transactions': [tx.id for tx in block.txs]}
                if block.era >= 6:
                    size, issuer, *_ = header_fields(block)
                    wanted.update(size={'bytes': size}, issuer=issuer.hex())
                got = {key: found.get(key) for key in wanted}
                got['transactions'] = [tx['id'] for tx in found.get('transactions', [])]
                if 'issuer' in wanted:
                    got['issuer'] = found['issuer']['verificationKey']
                expect(f'block {block.number}', got, wanted)
            error = session.error('findIntersection', 1000, {'points': [{'slot': self.tip.slot, 'id': '00' * 32}]})
            expect('no intersection', error.get('data'), {'tip': tip_json(self.tip)})

    def ogmios_mempool(self):
        with Session() as session:
            session.error('nextTransaction', -32600)
            session.error('nextTransaction', 4000, {})
            held = session.result('acquireMempool')
            need(held.get('acquired') == 'mempool' and held.get('slot', -1) >= self.tip.slot, f'acquireMempool {held}')
            size = session.result('sizeOfMempool')
            expect('empty mempool', [size['currentSize'], size['transactions']], [{'bytes': 0}, {'count': 0}])
            error = session.error('nextTransaction', -32600)
            expect('missing params', error['message'], 'Invalid request: field "params" not found.')
            expect('nextTransaction', session.result('nextTransaction', {}), {'transaction': None})
            expect('hasTransaction', session.result('hasTransaction', {'id': UNKNOWN}), False)
            expect('releaseMempool', session.result('releaseMempool'), {'released': 'mempool'})
            session.error('sizeOfMempool', 4000)

    def ogmios_waits(self):
        """A nextBlock at the tip and a second acquireMempool wait for a change. They hold up no
        query of another protocol, and a disconnect frees what the connection holds."""
        tip, older = point_json(self.tip), point_json(self.chain.blocks[self.chosen['older']])
        def counted():
            time.sleep(0.2)
            return store_snapshots()

        baseline = min(counted() for _ in range(5))
        session = Session()
        try:
            expect('findIntersection', session.result('findIntersection', {'points': [tip]}),
                   {'intersection': tip, 'tip': tip_json(self.tip)})
            expect('nextBlock rollback', session.result('nextBlock'),
                   {'direction': 'backward', 'point': tip, 'tip': tip_json(self.tip)})
            session.send('nextBlock', 'await')  # no further block
            expect('a query beside a waiting nextBlock', session.result('queryLedgerState/tip'), tip)
            expect('acquireMempool', session.result('acquireMempool').get('acquired'), 'mempool')
            session.send('acquireMempool', 'again')  # the mempool does not change
            expect('a query beside a waiting acquireMempool', session.result('queryLedgerState/tip'), tip)
            expect('acquire beside both', session.result('acquireLedgerState', {'point': older}),
                   {'acquired': 'ledgerState', 'point': older})
            time.sleep(1)
            # Frames arrive in order: an answer to a waiting request would be read first.
            expect('both requests still wait', session.result('queryLedgerState/tip'), older)
            wait_snapshots(lambda n: n > baseline, 'an acquired state holds a store snapshot')
        finally:
            session.drop()
        wait_snapshots(lambda n: n <= baseline, 'a disconnect frees the store snapshots')
        expect('a query after the disconnect', http_result('queryLedgerState/tip'), tip)

    # Blockfrost

    def block_json(self, index):
        block = self.chain.blocks[index]
        epoch, epoch_slot = self.stock.epoch_of(block.slot)
        wanted = {
            'time': self.stock.time(block.slot), 'height': block.number, 'hash': block.hash, 'slot': block.slot,
            'epoch': epoch, 'epoch_slot': epoch_slot, 'tx_count': len(block.txs), 'output': None, 'fees': None,
            'previous_block': self.chain.blocks[index - 1].hash,
            'next_block': self.chain.blocks[index + 1].hash if index + 1 < len(self.chain.blocks) else None,
            'confirmations': self.tip.number - block.number, 'block_vrf': None, 'op_cert': None,
            'op_cert_counter': None}
        if any(not tx.valid for tx in block.txs):  # db-sync's totals of failed transactions: not compared
            del wanted['output'], wanted['fees']
        elif block.txs:
            wanted['output'] = str(sum(sum(o.coin for o in tx.outputs) for tx in block.txs))
            wanted['fees'] = str(sum(tx.fee for tx in block.txs))
        if block.era >= 2:
            size, _, vrf, hot, counter = header_fields(block)
            wanted.update(size=size, block_vrf=bech32('vrf_vk', vrf), op_cert=hot.hex(),
                          op_cert_counter=str(counter))
        return wanted

    def check_block(self, index, path):
        block = self.chain.blocks[index]
        got = blockfrost(path)
        expect(f'{path}: fields', sorted(set(BLOCK_FIELDS) - set(got)), [])
        wanted = self.block_json(index)
        if block.era >= 2:  # Byron sizes and leader names are not compared
            key = blake224(header_fields(block)[1])
            # Blockfrost names a genesis delegate after the first 8 bytes of its key hash.
            wanted['slot_leader'] = (f'ShelleyGenesis-{key.hex()[:16]}' if key in self.delegates
                                     else bech32('pool', key))
        expect(path, {key: got[key] for key in wanted}, wanted)

    def blockfrost_blocks(self):
        self.check_block(len(self.chain.blocks) - 1, '/blocks/latest')
        for index in self.chosen['blocks']:
            block = self.chain.blocks[index]
            self.check_block(index, f'/blocks/{block.hash}')
            self.check_block(index, f'/blocks/{block.number}')
            # The reference SQL treats an all-decimal segment as a block
            # number even when zero padding gives it the length of a hash.
            self.check_block(index, f'/blocks/{block.number:064d}')

    def blockfrost_epochs(self):
        """Group the immutable blocks by the stock era history. Include slotless boundary
        blocks, even when the next block uses the same slot. The last epoch can be partial."""
        blocks = self.chain.blocks
        first = epochs = boundaries = 0
        while first < len(blocks):
            block = blocks[first]
            number, offset = self.stock.epoch_of(block.slot)
            start = block.slot - offset
            end = start + self.stock.summary(block.slot)[2][0]
            past = first
            transactions = 0
            while past < len(blocks) and blocks[past].slot < end:
                transactions += len(blocks[past].txs)
                past += 1
            boundaries += block.era == 0
            path = f'/epochs/{number}'
            wanted = {
                'epoch': number, 'start_time': self.stock.time(start), 'end_time': self.stock.time(end),
                'first_block_time': self.stock.time(block.slot), 'last_block_time': self.stock.time(blocks[past - 1].slot),
                'block_count': past - first, 'tx_count': transactions}
            if number == 0 or block.era < 2:
                wanted['active_stake'] = None
            routes = (path, '/epochs/latest') if past == len(blocks) else (path,)
            for route in routes:
                body = blockfrost(route)
                expect(route, {key: body[key] for key in wanted}, wanted)
            for order, indices in (('asc', range(first, past)), ('desc', range(past - 1, first - 1, -1))):
                route = f'{path}/blocks?order={order}&count=3'
                expect(route, blockfrost(route), [blocks[i].hash for i in indices[:3]])
            if 2 <= block.era < 5:
                params = blockfrost(path + '/parameters')
                need(params['cost_models'] is None and 'cost_models_raw' not in params, f'{path}: pre-Alonzo models')
            epochs += 1
            first = past
        return f'{epochs} epochs, {boundaries} boundary blocks'

    def tx_json(self, tx):
        block = self.chain.blocks[tx.block]
        totals = defaultdict(int)
        for output in tx.outputs:
            for unit, quantity in output.assets:
                totals[unit] += quantity
        out = sum(o.coin for o in tx.outputs)
        spent = sum(self.chain.outputs[ref][0].coin for ref in tx.inputs)
        types = tx.certificates
        return {
            'hash': tx.id, 'block': block.hash, 'block_height': block.number,
            'block_time': self.stock.time(block.slot), 'slot': block.slot, 'index': tx.index,
            'output_amount': amount(out, tuple(sorted(totals.items()))), 'fees': str(tx.fee),
            'deposit': str(spent + tx.withdrawn - out - tx.fee - tx.donation), 'size': tx.size,
            'invalid_before': None if tx.start is None else str(tx.start),
            'invalid_hereafter': None if tx.ttl is None else str(tx.ttl),
            'utxo_count': len(tx.inputs) + len(tx.outputs), 'withdrawal_count': tx.withdrawals,
            'mir_cert_count': types.count(6), 'delegation_count': sum(types.count(n) for n in (2, 10, 11, 13)),
            'stake_cert_count': sum(types.count(n) for n in (0, 1, 7, 8, 11, 12, 13)),
            'pool_update_count': types.count(3), 'pool_retire_count': types.count(4),
            'asset_mint_or_burn_count': tx.mint, 'redeemer_count': tx.redeemers, 'valid_contract': True,
            'treasury_donation': str(tx.donation)}

    def utxo_fields(self, output):
        datum_hash = output.datum_hash
        if output.datum is not None:
            datum_hash = blake256(output.datum).hex()
        script = None
        if output.script:
            language, program = output.script
            script = blake224(bytes([language]) + program).hex()
        return {'address': address_text(output.address), 'amount': amount(output.coin, output.assets),
                'data_hash': datum_hash, 'inline_datum': None if output.datum is None else output.datum.hex(),
                'reference_script_hash': script}

    def check_tx(self, tx):
        path = f'/txs/{tx.id}'
        got = blockfrost(path)
        wanted = self.tx_json(tx)
        expect(f'{path}: fields', sorted(set(wanted) - set(got)), [])
        got['output_amount'] = units(got['output_amount'])
        expect(path, {key: got[key] for key in wanted}, wanted)
        self.check_tx_utxos(tx)

    def check_tx_utxos(self, tx):
        path = f'/txs/{tx.id}/utxos'
        got = blockfrost(path)
        expect(f'{path}: hash', got['hash'], tx.id)
        wanted = []
        for refs, collateral, reference in ((tx.inputs, False, False), (tx.collateral, True, False),
                                            (tx.references, False, True)):
            for ref in refs:
                entry = self.utxo_fields(self.chain.outputs[ref][0])
                entry.update(tx_hash=ref[0], output_index=ref[1], collateral=collateral, reference=reference)
                wanted.append(entry)

        def input_key(e):
            return e['tx_hash'], e['output_index'], e['collateral'], e['reference']

        found = [{**e, 'amount': units(e['amount']), 'reference': e.get('reference', False)} for e in got['inputs']]
        expect(f'{path}: inputs', sorted(found, key=input_key), sorted(wanted, key=input_key))
        outputs = [{**e, 'amount': units(e['amount'])} for e in got['outputs']]
        plain = [e for e in outputs if not e['collateral']]
        wanted = []
        for index, output in enumerate(tx.outputs):
            entry = self.utxo_fields(output)
            entry.update(output_index=index, collateral=False)
            if index < len(plain) and 'consumed_by_tx' in plain[index]:
                spender = self.chain.spent.get((tx.id, index))
                entry['consumed_by_tx'] = None if spender is None else spender[1]
            wanted.append(entry)
        expect(f'{path}: outputs', plain, wanted)
        for entry in (e for e in outputs if e['collateral']):  # a collateral return, if listed
            need(tx.collateral_return is not None, f'{path}: a collateral output without a return')
            expected = self.utxo_fields(tx.collateral_return)
            expected.update(output_index=len(tx.outputs), collateral=True)
            expect(f'{path}: collateral return', {key: entry[key] for key in expected}, expected)

    def blockfrost_txs(self):
        for tx in self.chosen['txs']:
            self.check_tx(tx)

    def blockfrost_genesis(self, byron_hash):
        """db-sync places these rows in artificial blocks, not in a block body."""
        shelley_hash = b'Shelley Genesis Block Hash '.ljust(32, b'\0').hex()
        initial = {bytes.fromhex(a) for a in self.genesis.get('initialFunds', {})}
        staking = self.genesis.get('staking') or {}
        pools, stake = staking.get('pools', {}), staking.get('stake', {})

        def content(tx_id, block, coin, distribution):
            path = f'/txs/{tx_id}'
            expected = {
                'hash': tx_id, 'block': block, 'block_height': 0, 'block_time': self.stock.time(0),
                'slot': 0, 'index': 0, 'output_amount': amount(coin, ()), 'fees': '0', 'deposit': '0',
                'size': 0, 'invalid_before': None, 'invalid_hereafter': None,
                'utxo_count': int(distribution), 'withdrawal_count': 0, 'mir_cert_count': 0,
                'delegation_count': 0 if distribution else len(stake),
                'stake_cert_count': 0 if distribution else len(stake),
                'pool_update_count': 0 if distribution else len(pools), 'pool_retire_count': 0,
                'asset_mint_or_burn_count': 0, 'redeemer_count': 0, 'valid_contract': True,
                'treasury_donation': '0'}
            expect(path, blockfrost(path), expected)
            expect(path + '/metadata', blockfrost(path + '/metadata'), [])
            blockfrost(path + '/cbor', 404)
            return path

        checked = 0
        for ref, (output, place) in self.chain.outputs.items():
            if place is not None:  # Chain inserts the genesis rows first
                break
            block = shelley_hash if output.address in initial else byron_hash
            path = content(ref[0], block, output.coin, True)
            spent = self.chain.spent.get(ref)
            row = self.utxo_fields(output)
            row.update(output_index=0, collateral=False, consumed_by_tx=spent[1] if spent else None)
            expect(path + '/utxos', blockfrost(path + '/utxos'), {'hash': ref[0], 'inputs': [], 'outputs': [row]})
            if not spent and output.coin:
                held = blockfrost(f'/addresses/{row["address"]}/utxos')
                expect(path + ': holding block', [r['block'] for r in held if r['tx_hash'] == ref[0]], [block])
            checked += 1

        tx_id = INITIAL_STAKING
        if pools or stake:
            path = content(tx_id, shelley_hash, 0, False)
            expect(path + '/utxos', blockfrost(path + '/utxos'), {'hash': tx_id, 'inputs': [], 'outputs': []})
            updates = blockfrost(path + '/pool_updates')
            expect(path + ': initial pools', sorted(r['pool_id'] for r in updates),
                   sorted(bech32('pool', bytes.fromhex(key)) for key in pools))
            expect(path + ': pool indexes', [r['cert_index'] for r in updates], list(range(len(pools))))
            registrations = blockfrost(path + '/stakes')
            delegated = blockfrost(path + '/delegations')
            expect(path + ': stake indexes', [r['cert_index'] for r in registrations], list(range(0, 2 * len(stake), 2)))
            expect(path + ': delegation indexes', [r['cert_index'] for r in delegated], list(range(1, 2 * len(stake), 2)))
            expect(path + ': registered addresses', [r['address'] for r in registrations],
                   [r['address'] for r in delegated])
            expected = {bech32('stake_test', b'\xe0' + bytes.fromhex(key)): bech32('pool', bytes.fromhex(pool))
                        for key, pool in stake.items()}
            expect(path + ': initial delegations', {r['address']: r['pool_id'] for r in delegated}, expected)
            for route, event in initial_history(self.genesis, self.stock.time(0)):
                expect(route, blockfrost(route + '?count=1'), [event])
                if route.endswith('/updates'):
                    pool = route.removesuffix('/updates')
                    expect(pool, blockfrost(pool)['registration'][0], tx_id)
        else:
            blockfrost(f'/txs/{tx_id}', 404)
        return f'{checked} initial outputs, {len(stake)} delegations, {len(pools)} pools'

    def blockfrost_addresses(self):
        unspent = self.chain.unspent(len(self.chain.blocks) - 1)
        for address in self.watched:
            rows = sorted(((place, ref, output) for ref, (output, place) in unspent.items()
                           if output.address == address), key=lambda row: row[0])
            wanted = []
            for (block, _, _), ref, output in rows:
                entry = self.utxo_fields(output)
                entry.update(tx_hash=ref[0], tx_index=ref[1], output_index=ref[1],
                             block=self.chain.blocks[block].hash)
                wanted.append(entry)
            path = f'/addresses/{address_text(address)}/utxos'

            def listed(query):
                return [{**e, 'amount': units(e['amount'])} for e in blockfrost(path + query)]

            found, page = [], 1
            while len(found) == 100 * (page - 1) and page <= len(wanted) // 100 + 1:
                found += listed(f'?count=100&page={page}')
                page += 1
            expect(path, found, wanted)
            expect(f'{path} desc', listed('?order=desc'), wanted[::-1][:100])
            if len(wanted) > 2:
                expect(f'{path} count=2 page=2', listed('?count=2&page=2'), wanted[2:4])
            expect(f'{path} past the end', listed(f'?page={len(wanted) // 100 + 2}'), [])

    def blockfrost_errors(self):
        unused = address_text(unused_address(self.genesis))
        for path in (f'/blocks/{UNKNOWN}', f'/blocks/{self.tip.number + 1000}', f'/txs/{UNKNOWN}',
                     f'/txs/{UNKNOWN}/utxos', f'/addresses/{unused}/utxos'):
            blockfrost(path, 404)
        blockfrost(f'/addresses/{address_text(self.watched[0])}/utxos?count=101', 400)


# Blockfrost transport.

def get(path):
    connection = http.client.HTTPConnection('127.0.0.1', BLOCKFROST_PORT, timeout=60)
    try:
        connection.request('GET', '/api/v0' + path)
        response = connection.getresponse()
        data = response.read()
        kind = response.getheader('Content-Type') or ''
        need(kind.startswith('application/json'), f'GET {path}: {response.status} {kind!r} {data[:300]}')
        return response.status, json.loads(data)
    finally:
        connection.close()


def blockfrost(path, status=200):
    code, body = get(path)
    need(code == status, f'GET {path}: status {code} {text(body)[:600]}')
    if status != 200:
        expect(f'GET {path} error', [body.get('status_code'), body.get('error')], [status, ERRORS[status]])
    return body


def store_snapshots():
    """The live store snapshots of the relay, acquired ledger states included."""
    return relay.sync_metrics()['snapshots']


def wait_snapshots(accept, label, timeout=10):
    deadline = time.monotonic() + timeout
    while not accept(found := store_snapshots()):
        need(time.monotonic() < deadline, f'{label}: {found} store snapshots after {timeout} s')
        time.sleep(0.2)


def amount(lovelace, assets):
    return [{'unit': 'lovelace', 'quantity': str(lovelace)}] + [
        {'unit': (policy + name).hex(), 'quantity': str(quantity)} for (policy, name), quantity in assets]


def units(entries):
    """A Blockfrost amount: lovelace first, each unit once; the other units in any order."""
    names = [e['unit'] for e in entries]
    need(names[:1] == ['lovelace'] and len(names) == len(set(names)), f'amount units {names[:8]}')
    return entries[:1] + sorted(entries[1:], key=lambda e: e['unit'])


def wait_for_index(process, tip, timeout):
    """Until then the indexed routes answer 503, also /blocks/latest; a 200 is already at the tip."""
    deadline, started, waited = time.monotonic() + timeout, time.monotonic(), 0
    while True:
        relay.check_running(process)
        try:
            status, body = get('/blocks/latest')
        except ConnectionRefusedError:
            status, body = None, None
        if status == 200:
            expect('the first 200 of /blocks/latest', body['hash'], tip.hash)
            return f'history index ready in {time.monotonic() - started:.1f} s, {waited} answers of 503'
        if status is not None:
            need(status == 503 and body.get('status_code') == 503,
                 f'/blocks/latest while the index catches up: {status} {text(body)[:600]}')
            waited += 1
        need(time.monotonic() < deadline, f'no history index after {timeout} s, last status {status}')
        time.sleep(0.2)


def wait_for_ogmios(process, tip, timeout):
    deadline = time.monotonic() + timeout
    while True:
        relay.check_running(process)
        try:
            found = http_result('queryNetwork/tip')
            if found == point_json(tip):
                return
        except (ConnectionRefusedError, AssertionError) as error:  # an error reply while it starts
            found = f'{type(error).__name__}: {error}'
        need(time.monotonic() < deadline, f'Ogmios did not reach the tip in {timeout} s: {found}')
        time.sleep(0.2)


def unused_address(genesis):
    """An enterprise address of this network that no test chain pays."""
    network = 1 if genesis['networkId'] == 'Mainnet' else 0
    return bytes([0x60 | network]) + blake224(b'marrow builtin_api: unused address')


def choose(chain, k):
    """The addresses, references, blocks and transactions that the checks ask about."""
    tip = len(chain.blocks) - 1
    height = chain.blocks[tip].number
    unspent = chain.unspent(tip)
    held = defaultdict(list)
    for ref, (output, _) in unspent.items():
        held[output.address].append(ref)
    # Blockfrost names the block of each output, so no genesis outputs; at most four pages.
    candidates = sorted((a for a, refs in held.items() if len(refs) <= 300 and all(unspent[r][1] for r in refs)),
                        key=lambda a: (len(held[a]), a), reverse=True)
    need(candidates, 'the prefix holds no unspent output of a transaction: use more chunks')
    watched = [candidates[0]]
    for wanted in (lambda o: o.assets, lambda o: o.datum_hash or o.datum or o.script,
                   lambda o: o.address[0] >> 4 == 8):
        found = next((a for a in candidates if any(wanted(unspent[r][0]) for r in held[a])), None)
        if found is not None and found not in watched:
            watched.append(found)

    # An older point of the rollback window: just before the newest transaction in it that
    # spends an older output, so that the address of that output holds another UTxO set there.
    def spends(tx):
        return next((ref for ref in tx.inputs if ref in chain.outputs
                     and (chain.outputs[ref][1] is None or chain.outputs[ref][1][0] < tx.block)), None)

    recent = next((tx for index in range(tip, 0, -1) if height - chain.blocks[index].number < k - 10
                   for tx in reversed(chain.blocks[index].txs) if tx.valid and spends(tx)), None)
    older, changed = ((recent.block - 1, chain.outputs[spends(recent)][0].address) if recent
                      else (tip - 5, watched[0]))
    while chain.blocks[older].era == 0:
        older -= 1

    refs = [ref for a in watched for ref in held[a][:2]]
    refs += [next(iter(chain.spent))] if chain.spent else []
    refs.append((UNKNOWN, 0))

    def features(tx):
        outputs = tx.outputs
        return {name for name, present in (
            ('any', True), ('assets', any(o.assets for o in outputs)), ('mint', tx.mint),
            ('certificates', tx.certificates), ('withdrawals', tx.withdrawals), ('redeemers', tx.redeemers),
            ('datum', any(o.datum_hash or o.datum for o in outputs)), ('script', any(o.script for o in outputs)),
            ('validity', tx.start is not None or tx.ttl is not None), ('metadata', tx.metadata),
            ('collateral', tx.collateral), ('references', tx.references)) if present}

    txs, covered = [], set()
    for block in reversed(chain.blocks):
        for tx in block.txs:
            if (block.era >= 2 and tx.valid and len(txs) < 6 and not features(tx) <= covered
                    and all(r in chain.outputs for r in tx.inputs + tx.collateral + tx.references)):
                txs.append(tx)
                covered |= features(tx)
    need(txs, 'the prefix holds no Shelley transaction: use more chunks')

    def neighbours(index):  # an EBB shares the number of the block before it
        return all(chain.blocks[i].era for i in range(index - 1, min(index + 2, tip + 1)))

    with_txs = [i for i, b in enumerate(chain.blocks) if i and b.txs and neighbours(i) and all(
        tx.valid and all(r in chain.outputs for r in tx.inputs + tx.collateral + tx.references) for tx in b.txs)]
    settled = next((i for i in reversed(with_txs) if height - chain.blocks[i].number > k),
                   with_txs[0] if with_txs else None)
    if settled is not None and chain.blocks[settled].era >= 2 and chain.blocks[settled].txs[0] not in txs:
        txs.append(chain.blocks[settled].txs[0])
    empty = next((i for i in range(tip - 1, 0, -1) if not chain.blocks[i].txs and neighbours(i)), None)
    byron = next((i for i in with_txs if chain.blocks[i].era == 1), None)
    blocks = sorted({i for i in (settled, with_txs[-1] if with_txs else None, empty, byron) if i is not None})
    return {'watched': watched, 'changed': changed, 'older': older, 'refs': refs, 'txs': txs, 'blocks': blocks}


def serve_command(binary, config, upstream, database, sock):
    return [binary, 'serve', '--cardano-config', config, '--bind-addr', '127.0.0.1', '--data-dir', database,
            '--peer-sharing=false', '--storage-mode', 'api', '--topology', upstream, '--socket-path', sock,
            '--port', str(relay.RELAY_PORT), '--ogmios-host', '127.0.0.1', '--ogmios-port', str(OGMIOS_PORT),
            '--blockfrost-host', '127.0.0.1', '--blockfrost-port', str(BLOCKFROST_PORT)]


def exercise(args, work):
    info = json.loads(Path(os.environ['REFERENCE_READY']).read_text())
    if info['host'] != '127.0.0.1' or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('run the test through tools/reference/reference.py in its isolated network')
    name, magic = info['profile'], info['magic']
    manifest = json.loads(reference.MANIFEST.read_bytes())
    files = next(p for p in manifest['profiles'] if p['name'] == name)['genesis']
    config = Path(os.environ['REFERENCE_CONFIG'])
    byron = json.loads((config.parent / files['byron']['path']).read_bytes())
    genesis = json.loads((config.parent / files['shelley']['path']).read_bytes(), parse_float=Fraction)
    started = time.monotonic()
    chain = Chain(Path(os.environ['REFERENCE_IMMUTABLE']), info['chunks'], byron, genesis)
    tip = chain.blocks[-1]
    expect('oracle: the chunks end at the stock tip', [tip.slot, tip.hash, tip.number],
           [info['tip'][key] for key in ('slot', 'hash', 'block')])
    if args.inputs:
        source = json.loads((args.inputs / 'sources.json').read_bytes())
        expect('external checks: network', source['network'], name)
        expect('external checks: frozen point', source['point'], tip_json(tip))
    k = genesis['securityParam']
    chosen = choose(chain, k)
    version = 23 if name.startswith('cardano-') else 18 if name.startswith('prime-') else 20
    stock = Stock(info, version, chosen['watched'], chosen['refs'])
    expect('oracle: stock tip', [stock.point[0], stock.point[1].hex(), stock.height],
           [tip.slot, tip.hash, tip.number])
    unspent = chain.unspent(len(chain.blocks) - 1)
    model = {ref: o for ref, (o, _) in unspent.items() if o.address in set(chosen['watched'])}
    need(model == stock.utxo, 'oracle: the chain model disagrees with the stock UTxO at the tip')
    print(f'{name}: oracle {len(chain.blocks)} blocks in {time.monotonic() - started:.1f} s; '
          f'{len(chosen["watched"])} addresses, {len(chosen["txs"])} transactions, {len(chosen["blocks"])} blocks, '
          f'older point {tip.number - chain.blocks[chosen["older"]].number} blocks back', flush=True)

    env = relay.historical_clock(info, work) if name.startswith('cardano-') else None
    if env:  # as tests/relay.py: the one upstream is a trusted local root, so no peer sharing
        folder = work / 'config'
        shutil.copytree(config.parent, folder)
        config = folder / config.name
        settings = json.loads(config.read_bytes())
        settings['Configuration'].setdefault('Network', {})['PeerSharing'] = False
        config.write_text(json.dumps(settings))
    upstream = work / 'topology.json'
    upstream.write_text(json.dumps(relay.topology(name, info['port'])))
    sock = work / 'node.socket'
    command = serve_command(args.binary, config, upstream, work / 'ledger', sock)
    run = Run(chain, stock, genesis, chosen, k)
    failures = []

    def check(label, body):
        relay.check_running(process)
        begin = time.monotonic()
        try:
            detail = body()
        except FAILURES as error:
            failures.append(label)
            print(f'{name}: FAIL {label}: {type(error).__name__}: {error}', flush=True)
        else:
            print(f'{name}: ok {label} ({time.monotonic() - begin:.1f} s){f": {detail}" if detail else ""}',
                  flush=True)

    with relay.running(command, work, 'marrow', signal.SIGTERM, env=env) as process:
        relay.wait_tip(process, sock, magic, version, [tip.slot, bytes.fromhex(tip.hash)], args.timeout)
        wait_for_ogmios(process, tip, args.timeout)
        for label, body in (('Ogmios HTTP queries', run.ogmios_http),
                            ('Ogmios ids and errors', run.ogmios_ids_and_errors),
                            ('Ogmios WebSocket', run.ogmios_websocket),
                            ('Ogmios acquired state', run.ogmios_acquired_state),
                            ('Ogmios chain sync', run.ogmios_chain_sync),
                            ('Ogmios mempool', run.ogmios_mempool)):
            check(label, body)
        check('Blockfrost index', lambda: wait_for_index(process, tip, args.index_timeout))
        for label, body in (('Blockfrost blocks', run.blockfrost_blocks),
                            ('Blockfrost epochs', run.blockfrost_epochs),
                            ('Blockfrost transactions', run.blockfrost_txs),
                            ('Blockfrost genesis', lambda: run.blockfrost_genesis(files['byron']['hash'])),
                            ('Blockfrost address UTxO', run.blockfrost_addresses),
                            ('Blockfrost errors', run.blockfrost_errors),
                            ('Ogmios waits and disconnect', run.ogmios_waits)):
            check(label, body)
        if args.sdk:
            check('published JavaScript clients', lambda: subprocess.run([
                'node', args.sdk, '--expect', args.inputs / 'expect.json',
                '--ogmios', f'http://127.0.0.1:{OGMIOS_PORT}',
                '--blockfrost', f'http://127.0.0.1:{BLOCKFROST_PORT}'],
                check=True, timeout=180).returncode)
        if args.samples:
            lab = ROOT / 'tools' / 'apilab'
            args.samples.mkdir(parents=True)
            check('capture on-chain methods', lambda: subprocess.run([
                sys.executable, lab / 'sample.py', '--values', args.inputs / 'values.json',
                '--server-binary', f'/proc/{process.pid}/exe',
                '--out', args.samples, '--ogmios-port', str(OGMIOS_PORT),
                '--blockfrost-port', str(BLOCKFROST_PORT)], check=True, timeout=600).returncode)
            check('contract of recorded answers', lambda: subprocess.run([
                sys.executable, lab / 'contracts.py', 'check', args.samples / 'samples.jsonl',
                '--cases', args.samples / 'cases.json', '--out', args.samples / 'grade.json'],
                check=True, timeout=120).returncode)
    if failures:
        log = (work / 'marrow.log').read_text(errors='replace')
        print(f'{name}: end of the relay log:\n{log[-4000:]}', file=sys.stderr)
        raise SystemExit(f'{name}: {len(failures)} checks failed: {", ".join(failures)}')
    print(f'{name}: built-in Ogmios and Blockfrost passed at block {tip.number}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', type=Path, help='the marrow binary under test')
    parser.add_argument('--timeout', type=int, default=600, help='seconds for the relay to reach the stock tip')
    parser.add_argument('--index-timeout', type=int, default=900,
                        help='seconds for the Blockfrost history index to reach the tip')
    parser.add_argument('--inputs', type=Path, help='the files folder from values.py at the same point')
    parser.add_argument('--samples', type=Path, help='new folder for read-only samples and their grade')
    parser.add_argument('--sdk', type=Path, help='path of proof.mjs next to the installed SDKs')
    args = parser.parse_args()
    if bool(args.inputs) != bool(args.samples or args.sdk):
        parser.error('use --inputs with --samples or --sdk')
    args.binary = args.binary.resolve()
    if not args.binary.is_file():
        parser.error(f'no binary at {args.binary}')
    with tempfile.TemporaryDirectory(prefix='marrow-api-') as directory:
        exercise(args, Path(directory))
