#!/usr/bin/env python3
"""Check a serve-mode relay with Ogmios 6.15.0, cardano-cli 11.7 and a raw version 23 session.

    python3 tools/clients/modern.py --fetch
    python3 tools/reference/reference.py --network NAME [--source DIR] [--chunks N] -- \\
        python3 tools/clients/modern.py --socket TARGET [--json FILE] [--only REGEX] [--ledger-dump]

TARGET is the node socket of the relay in serve mode on the reference's prefix, as
tests/relay.py --modern-clients runs it. NAME is an Apex network. Its stock node is
cardano-node 10, which offers at most local version 20, and Ogmios 6.15.0 and the cardano-cli
of node 11.2.4 offer only 23. So the check writes the stock node's answers in the form of
version 23 (Converter), by the encoding rules of ouroboros-consensus 88ae3dbc and
cardano-ledger 8af7a3a9, which cardano-node 11.2.4 links:

- each era bound of the history has a fourth element, the Peras round, 0 without Peras;
- before Conway, the protocol version in the parameters is one array of two (GetCurrentPParams,
  GetGenesisConfig, GetGovState), and the stock reads the sets of GetUTxOByAddress,
  GetFilteredDelegationsAndRewardAccounts and GetUTxOByTxIn without tag 258;
- the Praos chain state has the previous epoch nonce. It comes from the headers of the prefix,
  and only if they give the other nonces of the stock node;
- GetStakeDistribution2 has the lovelace of each fraction of the circulation, GetPoolDistr2 is
  the distribution of the epoch (nesPd), a stake snapshot total is at least 1, the pool state
  has a deposit of every pool. Both pool maps use the ledger length rule after filtering;
- an empty set in GetStakeDelegDeposits and GetFilteredVoteDelegatees means all accounts (the
  keys of the accounts in the stock's DebugNewEpochState). GetDRepDelegations is the inverse of
  the delegatees, or for registered DReps the delegators of their DRepState (peer_oracle.py);
- GetLedgerPeerSnapshot comes from nesPd and the pool state (peer_oracle.py).
- DebugEpochState and DebugNewEpochState use the node 11 layouts for the ledger state of the
  stock node (epoch_oracle.py).

DebugLedgerConfig uses recorded version 23 answers (fixtures/configanswer). Prime uses
cardano-node 11.2.4. Vector uses Dingo 0.103.3: node 11 rejects its Conway genesis files.

Probes:
- raw: every query of cardano-node 11.2.4 (matrix.py) at version 23 on TARGET, at the reference
  tip. Each answer must equal the converted stock answer byte for byte, and each GetCBOR answer
  must be TARGET's plain answer as a byte string.
- ogmios, cli: the probes of check.py, on TARGET and on a socket that offers version 23 with the
  converted stock answers (Bridge). The results must be equal. From Conway on,
  evaluateTransaction takes the newest transaction that Conway can read. With --ledger-dump
  also the ledger dumps of Ogmios and cardano-cli (see check.py).
Every connection of every client to TARGET must accept version 23.

Verdicts: PASS, DIFF (another answer), FAIL (the client or the target fails), UNCOMPARED (works,
but no independent value exists: see "message"). No transaction is submitted. Exit status: 0
without DIFF or FAIL, 1 with one, 2 when the check cannot run.
"""
import argparse
import hashlib
import json
import math
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from fractions import Fraction
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "reference")]
import check  # noqa: E402  (before matrix: its "n2c" is the tracing proxy)
import matrix  # noqa: E402
import epoch_oracle  # noqa: E402  (after matrix: it uses it)
import peer_oracle  # noqa: E402  (after matrix: it uses it)

chain, ogmios, reference, utxo = check.chain, check.ogmios, check.reference, matrix.utxo
n2c = matrix.n2c  # the LocalStateQuery client of tools/state/n2c.py
query_name = check.n2c.query_name

VERSION = 23
OGMIOS, CLI = "6.15.0", reference.CLI_RELEASE
# The newest local version of each pinned Apex release and its MaxMajorProtVer
# (cardanoProtocolVersion of its cardano-node Cardano/Node/Protocol/Cardano.hs).
STOCK = {"10.1.4": (18, 10), "10.4.1": (20, 10), "10.5.3": (20, 10)}
# A node may end an old acquisition (Marrow after ten minutes): the raw sessions start over.
SESSION_SECONDS = 60
ERAS = matrix.ERAS  # by the era index of queries: Byron 0, ..., Dijkstra 7
BABBAGE, CONWAY = map(ERAS.index, ("Babbage", "Conway"))
TAG_BABBAGE, TAG_CONWAY = 6, 7  # the era tags of blocks
# The index of the major protocol version in the flat parameters before Conway, by their number:
# Shelley to Mary, Alonzo, Babbage.
FLAT_PARAMETERS = {18: 14, 25: 14, 23: 12}
# cardano-node 10 reads the sets of these queries by the era's rules: before Conway without
# tag 258 (matrix.py arguments). It requires the tag of the other sets in every era.
ERA_SET_QUERIES = (6, 10, 15)  # GetUTxOByAddress, GetFilteredDelegations..., GetUTxOByTxIn


class Uncomparable(Exception):
    """The stock node has no independent value for the answer."""


# CBOR: items() and pairs() are strict, so an unexpected stock form fails the conversion.

def uint(value):
    return n2c.head(0, value)


def array(items):
    return n2c.head(4, len(items)) + b"".join(items)


def as_array(data, items):
    """`items` in a definite or indefinite array, as `data` is."""
    return b"\x9f" + b"".join(items) + b"\xff" if data[0] == 0x9F else array(items)


def as_map(data, entries):
    """The encoded `entries` (key and value) in a definite or indefinite map, as `data` is."""
    body = b"".join(entries)
    return b"\xbf" + body + b"\xff" if data[0] == 0xBF else n2c.head(5, len(entries)) + body


def items(data, count=None):
    found = [bytes(item) for item in utxo.items(data, 4)]
    if count is not None and len(found) != count:
        raise utxo.Bad(f"an array of {len(found)} items, expected {count}")
    return found


def pairs(data):
    found = [bytes(item) for item in utxo.items(data, 5)]
    return list(zip(found[::2], found[1::2]))


def untagged(data):
    """`data` without set tags."""
    reader = utxo.Cbor(data)
    major, value = reader.head()
    if major == 6:
        inner = untagged(data[reader.at:])
        return inner if value == 258 else bytes(data[:reader.at]) + inner
    if major not in (4, 5):
        return bytes(data)
    head, parts = bytes(data[:reader.at]), []
    count = None if value is None else value * (major - 3)
    while len(parts) < count if count is not None else not reader.brk():
        parts.append(untagged(reader.raw()))
    return head + b"".join(parts) + (b"\xff" if count is None else b"")


def era_query(era, query):
    """QueryIfCurrent of the encoded era query `query`."""
    return b"\x82\x00\x82\x00\x82" + uint(era) + query


def cbor_wrapper(value):
    """A GetCBOR result: the bytes of the result under tag 24."""
    return b"\xd8\x18" + n2c.encode(value)


# The version 23 forms of stock answers.

def era_bound(data):
    return array([*items(data, 3), uint(0)])  # [time, slot, epoch] and the Peras round


def history(data):
    eras = []
    for summary in utxo.items(data, 4):
        start, end, params = items(summary, 3)
        eras.append(array([era_bound(start), end if end == b"\xf6" else era_bound(end), params]))
    return as_array(data, eras)


def era_start(data):
    return array([era_bound(bound) for bound in items(data)])  # Maybe Bound


def parameters(data):
    found = items(data)
    at = FLAT_PARAMETERS.get(len(found))
    if at is None:
        raise utxo.Bad(f"{len(found)} protocol parameters")
    return array([*found[:at], array(found[at:at + 2]), *found[at + 2:]])


def genesis_config(data):
    found = items(data, 15)  # CompactGenesis; field 11 is protocolParams
    found[11] = parameters(found[11])
    return array(found)


def gov_state(data):
    """A ShelleyGovState: proposals, future proposals, current, previous and future parameters."""
    proposals, future, current, previous, pending = items(data, 5)
    update = items(pending)  # FuturePParams: [0], [1, parameters] or [2, Maybe parameters]
    kind = n2c.decode(update[0])
    if kind == 1:
        update[1] = parameters(update[1])
    elif kind == 2:
        update[1] = array([parameters(found) for found in items(update[1])])
    return array([proposals, future, parameters(current), parameters(previous), array(update)])


def nonce(value):
    return b"\x81\x00" if value is None else b"\x82\x01" + n2c.encode(value)


def chain_state(data, previous):
    """DebugChainDepState; previous(fields) gives the previous epoch nonce of a Praos state."""
    version, body = items(data, 2)
    if n2c.decode(version) == 0:  # Praos: slot, counters, evolving, candidate, epoch, lab, last
        found = items(body, 7)
        return array([version, array([*found[:5], previous(found), *found[5:]])])
    # TPraos: the slot by encodeWithOrigin, and more than 23 counters as an indefinite map.
    slot, state = items(body, 2)
    protocol, tickn, lab = items(state, 3)
    counters, evolving, candidate = items(protocol, 3)
    origin = n2c.decode(slot)  # [0] or [1, slot]
    entries = pairs(counters)
    if len(entries) > 23:
        counters = b"\xbf" + b"".join(key + value for key, value in entries) + b"\xff"
    body = array([array([counters, evolving, candidate]), tickn, lab])
    return array([version, array([array([uint(origin[1])] if origin[0] else []), body])])


def stake_snapshots(data):
    pools, *totals = items(data, 4)  # node 11.2.4 keeps the totals NonZero
    # Node 10 uses a definite map even for hundreds of pools. Node 11
    # applies the ledger's 23-entry cutoff to this field as well.
    pools = epoch_oracle.map_of(pairs(pools))
    return array([pools, *(uint(max(1, n2c.decode(total))) for total in totals)])


def pool_state(data, genesis_pools, deposit):
    """Node 11.2.4 lists a deposit of every pool, node 10 none of the genesis pools."""
    params, future, retiring, deposits = items(data, 4)
    known, entries = dict(pairs(deposits)), []
    for pool, _ in pairs(params):
        if pool not in known and n2c.decode(pool) not in genesis_pools:
            raise Uncomparable("the stock has no deposit of a pool that is not of the genesis")
        entries.append(pool + known.get(pool, uint(deposit)))
    return array([params, future, retiring, as_map(params, entries)])


def stake_distribution(data, circulation):
    """GetStakeDistribution {pool: [fraction of circulation, VRF]} as GetStakeDistribution2:
    [{pool: [fraction, lovelace, VRF]}, total lovelace]."""
    entries, total = [], 0
    for pool, value in pairs(data):
        fraction, vrf = items(value, 2)
        share = n2c.decode(fraction)  # [numerator, denominator], or tag 30
        stake = (share if isinstance(share, Fraction) else Fraction(*share)) * circulation
        if stake.denominator != 1:
            raise utxo.Bad(f"a stake fraction of {stake} lovelace")
        total += int(stake)
        entries.append(pool + array([fraction, uint(int(stake)), vrf]))
    return array([as_map(data, entries), uint(max(1, total))])


def drep_delegations(delegatees, wanted):
    """GetDRepDelegations of `wanted` DReps (empty: all) from {account: DRep} of every account."""
    found = {}
    for account, drep in pairs(delegatees):
        key = tuple(n2c.decode(drep))
        if not wanted or key in wanted:
            found.setdefault(key, []).append(matrix.Credential(n2c.decode(account)))
    return peer_oracle.delegations(found)


def pool_distribution(data, wanted):
    """The stock's distribution of the epoch (nesPd) as GetPoolDistr2 of `wanted` (empty: all)."""
    distribution, total = items(data, 2)
    selected = ((pool, value) for pool, value in pairs(distribution)
                if not wanted or n2c.decode(pool) in wanted)
    return array([epoch_oracle.map_of(selected), uint(max(1, n2c.decode(total)))])


class Converter:
    """The stock node's answers in the form of cardano-node 11.2.4 at local version 23."""

    def __init__(self, release, era, genesis, previous, capture=None):
        self.capture = capture  # (file, DebugLedgerConfig bytes, responding node)
        self.release = release
        self.version, self.max_major = STOCK[release]
        self.era = era
        self.shelley = genesis
        self.epoch_chain = None  # read GetInterpreter for the first ledger dump
        self.supply = genesis["maxLovelaceSupply"]
        self.genesis_pools = {bytes.fromhex(pool) for pool
                              in genesis.get("staking", {}).get("pools", {})}
        self.pool_deposit = genesis["protocolParams"]["poolDeposit"]
        self.magic = genesis.get("networkMagic")
        self.empty = set()  # queries with an empty derived answer: no positive coverage
        self.previous = previous  # fields of a Praos chain state -> previous epoch nonce
        self.kept = None  # the stock's DebugNewEpochState: it never leaves its tip

    def answer(self, query, ask):
        """(result at version 23, "converted-stock" or "derived") of the encoded `query`;
        ask(query) gives the stock's result."""
        top = items(query)
        tag = n2c.decode(top[0])
        if tag != 0:
            if tag == 4:
                if self.capture is None:
                    raise Uncomparable("no version 23 DebugLedgerConfig recording for this network")
                return self.capture[1], "derived"
            return ask(query), "converted-stock"
        block = items(top[1])
        choice = n2c.decode(block[0])
        if choice == 2:  # QueryHardFork: GetInterpreter [0], GetCurrentEra [1]
            result = ask(query)
            return (history(result) if n2c.decode(block[1]) == [0] else result), "converted-stock"
        if choice == 1:  # QueryAnytime: GetEraStart of an era
            if n2c.decode(block[2]) > CONWAY:  # no era after Conway has started
                return b"\x80", "derived"
            return era_start(ask(query)), "converted-stock"
        era_item, inner = items(block[1], 2)
        era = n2c.decode(era_item)
        if era != self.era:
            return self.mismatch(era, query, ask)
        value, how = self.ledger(era, inner, ask)
        return b"\x81" + value, how

    def mismatch(self, era, query, ask):
        if era <= CONWAY:
            return ask(query), "converted-stock"
        # The stock node has no eighth era. Another mismatch names the ledger era.
        other = CONWAY - (self.era == CONWAY)
        ledger = items(ask(era_query(other, array([uint(1)]))), 2)[1]  # GetEpochNo
        name = ERAS[era].encode()
        return array([array([uint(era), n2c.head(3, len(name)) + name]), ledger]), "derived"

    def new_epoch_state(self, stock):
        """The fields of the stock's DebugNewEpochState."""
        if self.kept is None:
            self.kept = items(stock(array([uint(12)])), 7)
        return self.kept

    def accounts(self, stock):
        """Every registered credential of the stock node: the keys of the accounts in the
        DState of its DebugNewEpochState."""
        epoch_state = items(self.new_epoch_state(stock)[3], 4)
        certificates = items(items(epoch_state[1], 2)[0], 3)
        accounts = items(items(certificates[2], 4)[0], 2)[0]  # [accounts, pointers]
        return [matrix.Credential(n2c.decode(key)) for key, _ in pairs(accounts)]

    def dump(self, tag, era, stock, query, ask):
        """DebugEpochState (8) or DebugNewEpochState (12), in the node 11 format."""
        if self.epoch_chain is None:
            history = n2c.decode(ask(n2c.encode([0, [2, [0]]])))
            self.epoch_chain = epoch_oracle.Chain.of(self.shelley, history)
        try:
            if tag == 12:
                return epoch_oracle.new_epoch_state(stock(query), era, self.epoch_chain, gov_state)
            epoch = self.new_epoch_state(stock)[0]
            return epoch_oracle.epoch_state(stock(query), epoch, era, self.epoch_chain, gov_state)
        except epoch_oracle.NotDerivable as error:
            raise Uncomparable(f"no derivable ledger dump: {error}") from None

    def ledger(self, era, query, ask):
        """(result of the encoded era query at version 23, how), without the [result] wrapper."""
        parts = items(query)
        tag = n2c.decode(parts[0])

        def stock(inner):
            if era < CONWAY and n2c.decode(items(inner)[0]) in ERA_SET_QUERIES:
                inner = untagged(inner)
            return items(ask(era_query(era, inner)), 1)[0]

        if tag == 9:  # GetCBOR
            value, how = self.ledger(era, parts[1], ask)
            return cbor_wrapper(value), how
        if tag in (8, 12):
            return self.dump(tag, era, stock, query, ask), "derived"
        if tag == 34:
            node10 = matrix.supported(matrix.RELEASES[self.release], self.version, era, tag)
            value, listed = peer_oracle.ledger_peers(stock, self.new_epoch_state(stock), self.magic,
                                                     n2c.decode(parts[1]), node10)
            if not listed:
                self.empty.add("GetLedgerPeerSnapshot (no pool has a usable relay)")
            return value, "derived"
        if tag == 39:  # new at 23
            wanted = {tuple(drep) for drep in n2c.decode(parts[1])}
            if wanted and all(drep[0] < 2 for drep in wanted):  # registered DReps only
                value = peer_oracle.registered_delegations(stock, wanted)
            else:
                everyone = n2c.encode(frozenset(self.accounts(stock)))
                value = drep_delegations(stock(array([uint(28), everyone])), wanted)
            if value == b"\xa0":
                self.empty.add("GetDRepDelegations (no delegation of the asked DReps)")
            return value, "derived"
        if tag == 36:  # GetPoolDistr2: nesPd is field 5 of DebugNewEpochState
            wanted = n2c.decode(parts[1])
            pools = set(wanted[0]) if wanted else set()
            return pool_distribution(self.new_epoch_state(stock)[5], pools), "derived"
        if tag == 37:  # GetStakeDistribution2 from [5] and the reserves of [29]
            reserves = n2c.decode(stock(array([uint(29)])))[1]
            return stake_distribution(stock(array([uint(5)])), self.supply - reserves), "derived"
        if tag == 38:  # GetMaxMajorProtocolVersion: a constant of the release
            return uint(self.max_major), "derived"
        if tag in (22, 28) and not n2c.decode(parts[1]):  # node 11.2.4: all accounts
            everyone = n2c.encode(frozenset(self.accounts(stock)))
            return stock(array([parts[0], everyone])), "derived"
        if not matrix.supported(matrix.RELEASES[self.release], self.version, era, tag):
            raise Uncomparable(f"the stock node does not answer query {tag} at {self.version}")
        value = stock(query)
        if tag == 3 and era < CONWAY:
            return parameters(value), "converted-stock"
        if tag == 11:
            return genesis_config(value), "converted-stock"
        if tag == 13:
            return chain_state(value, self.previous), ("derived" if era >= BABBAGE
                                                       else "converted-stock")
        if tag == 19:
            return pool_state(value, self.genesis_pools, self.pool_deposit), "derived"
        if tag == 20:
            return stake_snapshots(value), "converted-stock"
        if tag == 24 and era < CONWAY:
            return gov_state(value), "converted-stock"
        return value, "converted-stock"


# The previous epoch nonce, from the headers of the prefix.

class Nonces(NamedTuple):
    epoch: int
    evolving: bytes
    candidate: bytes
    epoch_nonce: bytes
    previous: bytes
    lab: bytes  # None is the neutral nonce
    last_epoch_block: bytes


def blake(data):
    return hashlib.blake2b(data, digest_size=32).digest()


def combine(a, b):
    """The ledger's a ⭒ b; None is the neutral nonce."""
    return b if a is None else a if b is None else blake(a + b)


class EpochNonces:
    """Derive the tip nonces during chain.read. Every header counts, even without transactions."""

    def __init__(self, summaries, initial, k, f):
        self.summaries = summaries  # GetInterpreter
        self.initial = initial  # Shelley genesis hash; neutral extra entropy
        self.byron_slots = 10 * k
        self.byron_epoch = 0
        self.windows = (math.ceil(3 * k / f), math.ceil(4 * k / f))
        self.next_slot = 0
        self.state = None

    def observe(self, slot, block):
        tag = block[1]
        if tag < 2:
            self.byron_epoch = slot // self.byron_slots
            return
        # The index binds the header span and hash. Only read up to the first certified
        # output: TPraos puts the nonce first, Praos has a single output.
        reader = utxo.Cbor(block)
        reader.at = 3  # [era, [header, ...]]
        reader.head()  # header
        reader.head()  # header body
        reader.head()  # block number
        if reader.head() != (0, slot):
            raise utxo.Bad(f"the header does not match the indexed slot {slot}")
        prev_hash = n2c.read(reader)
        reader.raw()  # issuer
        reader.raw()  # VRF key
        reader.head()  # certified output
        output = n2c.read(reader)

        state = self.state
        if state is None:
            seed = self.initial
            state = Nonces(self.byron_epoch, seed, seed, seed, seed, None, None)
        if slot >= self.next_slot:
            start, _, params = next(era for era in reversed(self.summaries) if era[0][1] <= slot)
            epoch = start[2] + (slot - start[1]) // params[0]
            self.next_slot = start[1] + (epoch + 1 - start[2]) * params[0]
            if epoch > state.epoch:
                state = state._replace(epoch=epoch, previous=state.epoch_nonce, last_epoch_block=state.lab,
                                       epoch_nonce=combine(state.candidate, state.last_epoch_block))
        eta = blake(output) if tag < TAG_BABBAGE else blake(blake(b"N" + output))
        evolving = combine(state.evolving, eta)
        window = self.windows[tag >= TAG_CONWAY]
        candidate = evolving if slot + window < self.next_slot else state.candidate
        self.state = state._replace(evolving=evolving, candidate=candidate, lab=prev_hash)


def recorded_config(network):
    """Use the same independent wire captures as the configanswer codec tests."""
    if network.startswith("vector-"):
        source, file = "dingo v0.103.3 (commit 1e97487)", f"dingo-{network}.json"
    elif network.startswith("prime-"):
        source, file = "cardano-node 11.2.4", f"{network}-11.2.4.json"
    else:
        return None
    path = reference.MANIFEST.parents[1] / "configanswer" / file
    recording = json.loads(path.read_bytes())
    if (recording["profile"], recording["node"]) != (network, source):
        raise ValueError(f"{path}: wrong DebugLedgerConfig profile or release")
    answer, = (a for a in recording["answers"] if VERSION in a["versions"])
    raw = bytes.fromhex(answer["result"])
    if (not raw or not answer["one_item"] or answer["end"] != "open" or len(raw) != answer["bytes"]
            or hashlib.blake2b(raw, digest_size=32).hexdigest() != answer["blake2b"]):
        raise ValueError(f"{path}: incomplete DebugLedgerConfig answer")
    return path.relative_to(reference.MANIFEST.parents[2]), raw, source


def previous_nonce(derived):
    """previous() of chain_state: the derived nonce, if the derivation gives the stock's others."""
    def previous(fields):
        mine = [nonce(v) for v in (derived.evolving, derived.candidate, derived.epoch_nonce,
                                   derived.lab, derived.last_epoch_block)]
        if mine != [fields[i] for i in (2, 3, 4, 5, 6)]:
            raise Uncomparable("the headers do not give the stock's nonces")
        return nonce(derived.previous)

    return previous


# A node socket at version 23 with the converted stock answers.

def exactly(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return bytes(data)


def read_segment(sock):
    _, protocol, size = struct.unpack(">IHH", exactly(sock, 8))
    return protocol, exactly(sock, size)


def write_segments(sock, protocol, data):
    for at in range(0, len(data), 0x8000):
        part = data[at:at + 0x8000]
        sock.sendall(struct.pack(">IHH", 0, protocol, len(part)) + part)


class Bridge:
    """A node socket that offers local version 23 only and answers LocalStateQuery with the
    converted answers of the stock node. ChainSync and the transaction monitor pass through,
    except MsgHasTx of an era after Conway (false). It refuses submissions."""

    MONITOR, SUBMISSION = 9, 6

    def __init__(self, path, stock, converter):
        self.path, self.stock, self.converter = str(path), str(stock), converter
        self.kinds, self.failures, self.errors = [], [], []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen(16)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.connection, args=(client,), daemon=True).start()

    def connection(self, client):
        with client, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as node:
            # Record a failure before the sockets close: the client then sees it.
            try:
                node.connect(self.stock)
                self.serve(client, node)
            except Uncomparable as error:
                self.failures.append(str(error))
            except (OSError, EOFError):
                pass  # a side closed the connection
            except (utxo.Bad, ValueError, KeyError, IndexError, TypeError) as error:
                self.errors.append(f"{type(error).__name__}: {error}")

    def serve(self, client, node):
        partial = {}  # the client's messages, by protocol
        while True:
            source = select.select([client, node], [], [])[0][0]
            protocol, data = read_segment(source)
            if source is node:
                write_segments(client, protocol, data)
                continue
            if protocol not in (n2c.HANDSHAKE, n2c.STATE_QUERY, self.MONITOR, self.SUBMISSION):
                write_segments(node, protocol, data)
                continue
            buffer = partial.setdefault(protocol, bytearray())
            buffer += data
            while (end := n2c.Scanner().end(buffer)) is not None:
                message = bytes(buffer[:end])
                del buffer[:end]
                self.message(client, node, protocol, message)

    def message(self, client, node, protocol, message):
        if protocol == n2c.HANDSHAKE:
            self.handshake(client, node, n2c.decode(message))
        elif protocol == n2c.STATE_QUERY and message[:2] == b"\x82\x03":  # MsgQuery
            result, how = self.converter.answer(message[2:], self.asker(client, node))
            self.kinds.append(how)
            write_segments(client, n2c.STATE_QUERY | 0x8000, b"\x82\x04" + result)
        elif protocol == self.SUBMISSION:
            raise utxo.Bad("a client tried to submit a transaction")
        elif (protocol == self.MONITOR and message[:2] == b"\x82\x07"  # MsgHasTx [era, id]
              and n2c.decode(message)[1][0] > CONWAY):
            write_segments(client, self.MONITOR | 0x8000, b"\x82\x08\xf4")
        else:
            write_segments(node, protocol, message)

    def handshake(self, client, node, offer):
        data = offer[1].get(VERSION | 0x8000) if offer[0] == 0 else None
        if data is None:
            raise utxo.Bad(f"a client does not offer version {VERSION}: {offer}")
        version = self.converter.version | 0x8000
        write_segments(node, n2c.HANDSHAKE, n2c.encode([0, {version: data}]))
        reply = n2c.decode(read_segment(node)[1])
        if reply[:2] != [1, version]:
            raise utxo.Bad(f"the stock node refused version {self.converter.version}: {reply}")
        write_segments(client, n2c.HANDSHAKE | 0x8000,
                       n2c.encode([1, VERSION | 0x8000, reply[2]]))

    def asker(self, client, node):
        def ask(query):
            write_segments(node, n2c.STATE_QUERY, b"\x82\x03" + query)
            reply, scanner = bytearray(), n2c.Scanner()
            while scanner.end(reply) is None:
                try:
                    protocol, data = read_segment(node)
                except EOFError as error:
                    raise utxo.Bad(f"the stock node refuses {name_of(query)}") from error
                if protocol == n2c.STATE_QUERY | 0x8000:
                    reply += data
                else:
                    write_segments(client, protocol, data)
            if reply[:2] != b"\x82\x04":
                raise utxo.Bad(f"no result of the stock node: {bytes(reply[:32]).hex()}")
            return bytes(reply[2:])

        return ask

    def close(self):
        self.server.close()


# The raw version 23 session.

def name_of(query):
    """query_name of the encoded `query`; the Byron query of the mismatch probes is 0."""
    item = n2c.decode(query)
    if item[0] == 0 and item[1][0] == 0 and item[1][1][0] == 0:
        return "Byron query"
    return query_name(item)


def session_ask(link):
    """ask(query) on the session of a matrix.Link; a refusal drops the session. An old one is
    opened again."""
    opened = [-SESSION_SECONDS]

    def ask(query):
        if time.monotonic() - opened[0] > SESSION_SECONDS:
            link.drop()
            opened[0] = time.monotonic()
        session = link.get()
        try:
            write_segments(session.socket, n2c.STATE_QUERY, b"\x82\x03" + query)
            reply = session.receive(n2c.STATE_QUERY)
            if reply[:2] != b"\x82\x04":
                raise utxo.Bad(f"no result: {reply[:32].hex()}")
        except (OSError, utxo.Bad):
            link.drop()
            raise
        return reply[2:]

    return ask


def record(client, probe, compared="none", stock=None, target="ok", message="",
           target_message="", trace=(), target_trace=(), verdict="PASS"):
    return {"client": client, "probe": probe, "stock": stock, "target": target,
            "compared": compared, "message": message, "target_message": target_message,
            "n2c": list(trace), "target_n2c": list(target_trace), "verdict": verdict}


def byte_difference(stock, target):
    at = matrix.differ_at(stock, target, min(len(stock), len(target)))
    at = min(len(stock), len(target)) if at is None else at
    return (f"first difference at byte {at} {matrix.locate(stock, at)}: stock {len(stock)} B "
            f"{stock[at:at + 16].hex()}, target {len(target)} B {target[at:at + 16].hex()}")


def raw_probes(converter, stock, target, chain_values, selected):
    """The records of every version 23 query of node 11.2.4 at the point."""
    answers = {}  # the target's plain answers, by query
    for probe in matrix.probes(matrix.RELEASES["11.2.4"], VERSION, converter.era,
                               chain_values, False):
        name = f"{probe.group}/{probe.name}"
        if not selected("raw", name):
            continue
        query = n2c.encode(probe.query)
        entry = record("raw", name, target_trace=[f"query {name_of(query)}"])
        try:
            answers[query] = answer = target(query)
        except (OSError, utxo.Bad, matrix.Failure) as error:
            entry.update(target="failed", target_message=check.short(str(error)), verdict="FAIL")
            yield entry
            continue
        expected = None
        if probe.name.endswith("+cbor"):
            plain = n2c.encode([0, [0, [converter.era, probe.query[1][1][1][1]]]])
            entry["compared"] = "derived"
            try:
                value = answers.get(plain) or target(plain)
                expected = b"\x81" + cbor_wrapper(items(value, 1)[0])
            except (OSError, utxo.Bad, matrix.Failure) as error:
                entry.update(verdict="FAIL", message=f"the plain query fails: {error}")
        else:
            asked = []

            def ask(stock_query):
                asked.append(f"query {name_of(stock_query)}")
                return stock(stock_query)

            try:
                expected, entry["compared"] = converter.answer(query, ask)
                entry["stock"] = "ok" if asked else None
            except Uncomparable as error:
                entry.update(verdict="UNCOMPARED", message=str(error))
            except (OSError, utxo.Bad, ValueError, IndexError, TypeError) as error:
                entry.update(verdict="FAIL", message=f"conversion: {check.short(str(error))}")
            entry["n2c"] = asked
        if probe.query == [4] and converter.capture:
            entry["message"] = f"the recorded answer of {converter.capture[2]}, {converter.capture[0]}"
        if expected is not None and answer != expected:
            entry.update(verdict="DIFF", message=byte_difference(expected, answer))
        yield entry


# The external clients.

def accepted(traces):
    """The node-to-client versions of the handshakes in the proxy's events."""
    return {int(e.split()[2]) for events in traces for e in events
            if e.startswith("handshake accept ")}


def negotiation_problem(probe, traces):
    versions = accepted(traces)
    if versions - {VERSION} or any(e == "handshake refused" for events in traces for e in events):
        return f"the client negotiated {sorted(versions) or 'no version'} on the target"
    if not versions and probe.name != "health":  # health: the running connection answers
        return "the client made no connection to the target socket"


def ogmios_error(path, start):
    """The last error line after byte `start` of an Ogmios log, without addresses or hashes."""
    with path.open("rb") as file:
        file.seek(start)
        lines = file.read().decode(errors="replace").splitlines()
    found = [line for line in lines
             if re.search(r"(?i)error|exception|failure|refused|unable|crash", line)]
    return check.short(found[-1], 400) if found else None


def client_local(probe, traces):
    """Ogmios answers the genesis configurations from its own files and asks the node only for
    the era."""
    return probe.name.startswith("queryNetwork/genesisConfiguration") and all(
        e.startswith("query HardFork:GetCurrentEra") for events in traces for e in events
        if e.startswith("query "))


def client_probe(probe, cli, target, stock, bridge, network, era, pool_limit):
    """The record of one probe on the target and on the converted stock node."""
    actual = target.run(probe, cli, network)
    local = client_local(probe, actual["trace"])
    problem = negotiation_problem(probe, actual["trace"])
    if not problem and not local and check.judge(probe, actual, era) != "PASS":
        problem = actual["message"] or "the probe does not work"
    if not problem and actual["status"] == "ok" and probe.verify:
        problem = probe.verify(actual["value"])
    kinds, failures = len(bridge.kinds), len(bridge.failures)
    expected = stock.run(probe, cli, network)
    failed = bridge.failures[failures:]
    compared = ("none" if failed else "client-local" if local else
                "derived" if "derived" in bridge.kinds[kinds:] else "converted-stock")
    entry = record(probe.client, probe.name, compared, stock=expected["status"],
                   target=actual["status"], message="; ".join(failed) or expected["message"],
                   target_message=actual["message"], trace=expected["trace"],
                   target_trace=actual["trace"])
    if not problem and not failed:
        if actual["status"] != expected["status"]:
            problem = (f"stock {expected['status']}, target {actual['status']}: "
                       f"{actual['message']}")
        else:
            value = check.expected_for_target(probe, expected["value"],
                                              pool_limit if expected["status"] == "ok" else None)
            problem = check.difference(value, actual["value"])
        if problem:
            entry.update(verdict="DIFF", message=problem)
            return entry
    if problem:
        entry.update(verdict="FAIL", message=problem)
    elif failed:
        entry["verdict"] = "UNCOMPARED"
    elif local:  # the same on both sockets, from the client's own genesis files
        note = f": {actual['message']}" if actual["message"] else ""
        entry.update(verdict="UNCOMPARED", message="the client answers without the node" + note)
    return entry


def cli_binary(root, manifest, fetch):
    pin = reference.release(manifest, CLI)
    folder = root / "reference" / f"cardano-cli-{CLI}-{pin['sha256'][:8]}"
    if not folder.is_dir() and not fetch:
        raise ogmios.ClientError(f"cardano-cli of node {CLI} is not fetched: run "
                                 "tools/clients/modern.py --fetch")
    (root / "reference").mkdir(parents=True, exist_ok=True)
    return reference.unpacked(root, f"cardano-cli-{CLI}", pin["url"], pin["sha256"],
                              ["./bin/cardano-cli"]) / "cardano-cli"


def log(message):
    print(f"modern: {message}", file=sys.stderr, flush=True)


def handshake(path, magic, versions, timeout):
    """The version that the node accepts from the offer, or None."""
    with matrix.Session(path, matrix.proposal(versions, magic), timeout) as session:
        reply = n2c.decode(session.reply)
    return reply[1] & 0x7FFF if reply[0] == 1 else None


def hold_point(link, timeout):
    """Wait until the target acquires the point of the link."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            link.get()
            return
        except matrix.Unreachable:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def run(args, root, manifest):
    env = os.environ
    if "REFERENCE_SOCKET" not in env:
        raise ogmios.ClientError("run it through tools/reference/reference.py")
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise ogmios.ClientError("run it in the private loopback network of the reference")
    network_name, release = env["REFERENCE_PROFILE"], env["REFERENCE_NODE_RELEASE"]
    if release not in STOCK:
        raise ogmios.ClientError(f"the stock node {release} is not of an Apex network")
    profile = next(p for p in manifest["profiles"] if p["name"] == network_name)
    ready = json.loads(Path(env["REFERENCE_READY"]).read_text())
    tip, magic = ready["tip"], int(env["REFERENCE_MAGIC"])
    point = [tip["slot"], bytes.fromhex(tip["hash"])]
    era = ERAS.index(tip["era"])
    if era == 0:
        raise ogmios.ClientError("the tip is a Byron block")
    version = STOCK[release][0]
    stock_path = env["REFERENCE_SOCKET"]
    config = Path(env["REFERENCE_CONFIG"])
    immutable = Path(env["REFERENCE_IMMUTABLE"])
    shelley = (config.parent / profile["genesis"]["shelley"]["path"]).read_bytes()
    genesis = json.loads(shelley)
    pattern = re.compile(args.only) if args.only else None

    def selected(client, name):
        return not pattern or pattern.search(f"{client} {name}")

    # Both clients offer only version 23, which the stock node must refuse.
    offered = handshake(stock_path, magic, [VERSION], args.timeout)
    stock_version = handshake(stock_path, magic, range(16, 24), args.timeout)
    if offered is not None or stock_version != version:
        raise ogmios.ClientError(f"the stock node {release} accepts {offered or stock_version}, "
                                 f"expected version {version} and no {VERSION}")
    matrix.wait_until(time.monotonic() + args.timeout, "the target does not answer",
                      lambda: handshake(args.socket, magic, range(16, 24), args.timeout))
    negotiated = handshake(args.socket, magic, [VERSION], args.timeout)
    target_link = matrix.Link(args.socket, magic, VERSION, args.timeout, point)
    if negotiated == VERSION:
        hold_point(target_link, args.timeout)

    stock_link = matrix.Link(stock_path, magic, version, args.timeout, point)
    stock_ask = session_ask(stock_link)

    def open_session():
        return matrix.connect(stock_path, magic, version, args.timeout, point)

    chain_values = matrix.chain_values(open_session, era)
    tracker = None
    if era >= BABBAGE:
        summaries = n2c.decode(stock_ask(n2c.encode([0, [2, [0]]])))
        tracker = EpochNonces(summaries, blake(shelley), genesis["securityParam"],
                              Fraction(str(genesis["activeSlotsCoeff"])))
    inputs = chain.read(immutable, ready["chunks"], profile, config.parent, tip["era"],
                        tracker.observe if tracker else None)
    previous = previous_nonce(tracker.state) if tracker else None
    converter = Converter(release, era, genesis, previous, recorded_config(network_name))

    cli = str(cli_binary(root, manifest, False))
    executable = ogmios.binary(root, OGMIOS, False)
    cli_version = subprocess.run([cli, "--version"], capture_output=True, text=True,
                                 check=True).stdout.split()[1]
    start = datetime.fromisoformat(genesis["systemStart"].replace("Z", "+00:00"))
    network = (["--mainnet"] if profile["network_id"] == "Mainnet"
               else ["--testnet-magic", str(magic)])
    probes = [(probe, None) for probe in check.ogmios_probes(OGMIOS, inputs, tip, args.ledger_dump)]
    commands = {(): check.cli_commands(cli, []), ("conway",): check.cli_commands(cli, ["conway"])}
    absent = []
    for probe in check.cli_probes(inputs, start, int(cli_version.split(".")[0]), args.ledger_dump):
        group = ("conway",) if probe.steps[0] == "conway" else ()
        if probe.steps[len(group) + 1] in commands[group]:
            probes.append((probe, cli))
        else:
            absent.append(f"cardano-cli {cli_version} has no {probe.name}")
    probes = [(p, c) for p, c in probes if selected(p.client, p.name)]

    print(f"# {network_name}: tip slot {tip['slot']} block {tip['block']} ({tip['era']}), "
          f"stock node {release} at version {version}, ogmios {OGMIOS}, cardano-cli "
          f"{cli_version}", flush=True)
    print(f"# sha256: ogmios {OGMIOS} {ogmios.RELEASES[OGMIOS][1]}; cardano-node {CLI} "
          f"{reference.release(manifest, CLI)['sha256']}", flush=True)

    results = []

    def add(entry):
        results.append(entry)
        note = f": {entry['message']}" if entry["message"] else ""
        trace = ("; ".join(entry["target_n2c"]) if entry["client"] == "raw"
                 else check.render(entry["target_n2c"]))
        print(f"{entry['verdict']} {entry['client']} {entry['probe']} "
              f"[{entry['compared']}{note}]: {trace}", flush=True)

    if selected("raw", "handshake"):  # the stock refused 23 above
        add(record("raw", "handshake", "derived", stock=f"accepts {version}, refuses {VERSION}",
                   target=f"accepts {negotiated}", target_trace=[f"handshake accept {negotiated}"],
                   verdict="PASS" if negotiated == VERSION else "FAIL"))
    if negotiated == VERSION:
        for entry in raw_probes(converter, stock_ask, session_ask(target_link), chain_values,
                                selected):
            add(entry)
    for link in (stock_link, target_link):
        link.drop()

    run_folder = Path(tempfile.mkdtemp(prefix="modern."))
    bridge = None
    targets, problems = [], []
    startup = set()
    try:
        if probes:
            bridge = Bridge(run_folder / "bridge.socket", stock_path, converter)
            targets.append(check.Target("stock", run_folder, bridge.path, executable, config,
                                        args.port))
            targets[0].server.wait(tip["slot"], args.timeout)
            targets.append(check.Target("target", run_folder, args.socket, executable, config,
                                        args.port + 1))
            broken = None
            try:
                targets[1].server.wait(tip["slot"], args.timeout)
            except ogmios.ClientError as error:
                broken = check.short(str(error))
            startup = accepted(targets[1].proxy.since(0))
            for probe, cli_path in probes:
                if broken and probe.client == "ogmios":
                    add(record("ogmios", probe.name, target="failed", target_message=broken,
                               message=broken, target_trace=targets[1].proxy.since(0),
                               verdict="FAIL"))
                    continue
                logs = [(t.label, run_folder / f"{t.label}.ogmios.log") for t in targets]
                sizes = [path.stat().st_size for _, path in logs]
                entry = client_probe(probe, cli_path, targets[1], targets[0], bridge, network,
                                     era, args.pool_limit)
                if probe.client == "ogmios" and entry["verdict"] == "FAIL":
                    # Why, when the client says only that it closed the connection.
                    for (label, path), size in zip(logs, sizes):
                        if error := ogmios_error(path, size):
                            entry[f"{label}_log"] = error
                            log(f"{label} ogmios: {error}")
                add(entry)
    finally:
        for target in targets:
            target.close()
            problems += [f"{target.label} proxy: {e}" for e in target.proxy.errors]
        if bridge:
            bridge.close()
            problems += [f"converting bridge: {e}" for e in bridge.errors]
        if sys.exc_info()[0]:
            for log_file in run_folder.glob("*.ogmios.log"):
                tail = log_file.read_text(errors="replace").splitlines()[-5:]
                log(f"end of {log_file.name}:\n" + "\n".join(check.short(x, 300) for x in tail))
        shutil.rmtree(run_folder, ignore_errors=True)
        for problem in problems:
            log(problem)

    negotiation = {
        "raw": sorted({negotiated} - {None}),
        "ogmios": sorted(startup.union(*(accepted(r["target_n2c"]) for r in results
                                         if r["client"] == "ogmios"))),
        "cli": sorted(set().union(*(accepted(r["target_n2c"]) for r in results
                                    if r["client"] == "cli"))),
    }
    totals = {v: sum(r["verdict"] == v for r in results)
              for v in ("PASS", "DIFF", "FAIL", "UNCOMPARED")}
    data = [text for missing, text in (
        (not inputs.unspent_outputs(1), "no unspent output: UTxO probes ask for absent entries"),
        (not inputs.stakes, "no stake credential: reward probes ask for an absent one"),
        (not inputs.pools, "no genesis stake pool: pool probes ask for an absent one"),
        (not inputs.transaction, "no Shelley-based transaction readable at this tip: no evaluateTransaction probe"),
        (era >= CONWAY and not chain_values["dreps"],
         "no registered DRep: the DRep queries ask for absent ones"),
        (era >= CONWAY and not chain_values["actions"],
         "no governance proposal: the proposal queries ask for an absent one"),
        (era >= CONWAY and not chain_values["cold"],
         "no constitutional committee member: the committee queries ask for an absent one"),
        (era < CONWAY, f"the tip is in {tip['era']}: cardano-cli {cli_version} refuses most "
                       "ledger queries itself, and Conway queries are only checked as "
                       "unavailable"),
        (converter.empty, "empty derived answers, no positive coverage: "
                          f"{', '.join(sorted(converter.empty))}"),
    ) if missing]
    uncompared = {}
    for entry in results:
        if entry["verdict"] == "UNCOMPARED":
            uncompared.setdefault(entry["message"], []).append(f"{entry['client']} {entry['probe']}")
    limitations = [
        f"the stock node offers local version {version}, not {VERSION}: its answers are "
        "converted, it is not a version 23 node",
        "only the reference tip is compared: the stock node holds only its immutable tip",
        "the mempool of both nodes is empty",
        *(f"no independent value ({reason}): {', '.join(names)}"
          for reason, names in uncompared.items()),
    ]
    print("summary: " + ", ".join(f"{n} {v}" for v, n in totals.items()))
    print("negotiation on the target: " + ", ".join(f"{k} {v}" for k, v in negotiation.items()))
    for line in absent:
        print(f"absent command: {line}")
    for line in data:
        print(f"data: {line}")
    skipped = check.not_probed(OGMIOS, tip["era"], args.ledger_dump)
    for name, why in skipped.items():
        print(f"not probed: {name} ({why})")
    for line in limitations:
        print(f"limitation: {line}")
    if args.json:
        args.json.write_text(json.dumps({
            "schema": "marrow-modern-clients/1", "profile": network_name, "tip": tip,
            "ogmios": OGMIOS, "cardano_cli": {"cli": cli_version},
            "binaries": {"cli": reference.sha256(Path(cli)), "ogmios": reference.sha256(executable)},
            "target_pool_limit": args.pool_limit, "stock_version": version,
            "negotiation": negotiation, "absent": absent, "data": data,
            "not_probed": skipped, "limitations": limitations, "probes": results,
            "totals": totals, "errors": problems,
        }, indent=1) + "\n")
    return 1 if totals["DIFF"] or totals["FAIL"] or problems else 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fetch", action="store_true",
                        help="fetch Ogmios 6.15.0 and the cardano-cli of node 11.2.4, exit")
    parser.add_argument("--socket", help="the node-to-client socket of the target under test")
    parser.add_argument("--json", "--report", type=Path, help="write the results as JSON")
    parser.add_argument("--only", help="run the probes whose 'client name' matches")
    parser.add_argument("--pool-limit", type=int,
                        help="require this target mempool byte capacity instead of the stock one")
    parser.add_argument("--port", type=int, default=1337, help="ogmios port (and the next)")
    parser.add_argument("--ledger-dump", action="store_true",
                        help="also compare the whole ledger state of Ogmios and cardano-cli; for "
                             "short prefixes only")
    parser.add_argument("--timeout", type=float, default=120,
                        help="seconds for the target and Ogmios to reach the tip, and without data")
    args = parser.parse_args(argv)
    if not args.fetch and not args.socket:
        parser.error("--socket is required")
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    try:
        if args.fetch:
            log(f"ogmios {OGMIOS}: {ogmios.binary(root, OGMIOS, True)}")
            log(f"cardano-cli of node {CLI}: {cli_binary(root, manifest, True)}")
            return 0
        return run(args, root, manifest)
    except (ogmios.ClientError, reference.Failure, matrix.Failure, utxo.Bad, OSError,
            subprocess.SubprocessError, ValueError, KeyError) as error:
        log(f"cannot run: {type(error).__name__}: {error}")
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
