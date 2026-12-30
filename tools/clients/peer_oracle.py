"""Expected version 23 answers that node 10 does not give, from node 10's own answers and the
formulas of cardano-node 11.2.4 (ouroboros-consensus 88ae3dbc, cardano-ledger 8af7a3a9,
ouroboros-network f4bf3dd0). modern.py uses them: nothing of the target under test is read.

GetLedgerPeerSnapshot (getPeers, queryStakePoolRelays, accumulateBigLedgerStake): the pools of
the epoch's stake distribution (nesPd) that have a usable relay, the largest share first, equal
shares by pool id. Their relays are those of the current parameters, then those of the pending
ones. Big ledger peers: each one's share of the listed pools' stake and the sum so far, while the
pools before it hold at most 90%. All ledger peers: each one's share of the active stake.

Node 10.4.1 and 10.5.3 have the big ledger peers only, as [34] and in another form: the slot in
place of the point and the magic, pending relays first, each side of a pool with both without
duplicates, and no SRV records. The same inputs must give that answer byte for byte first.

GetDRepDelegations of registered DReps (queryDRepDelegations): the delegators that the DRepState
of each one holds.
"""
import struct
from fractions import Fraction

import matrix

n2c, utxo = matrix.n2c, matrix.utxo
BIG_QUOTA = Fraction(9, 10)  # bigLedgerPeerQuota


def uint(value):
    return n2c.head(0, value)


def array(items):
    return n2c.head(4, len(items)) + b"".join(items)


def endless(items):
    """An indefinite array, as cardano-binary writes a list."""
    return b"\x9f" + b"".join(items) + b"\xff"


def sized(major, entries):
    """An array (major 4) or a map (5) of the encoded entries as cardano-ledger writes it:
    indefinite from 24 entries."""
    if len(entries) < 24:
        return n2c.head(major, len(entries)) + b"".join(entries)
    return bytes([major << 5 | 31]) + b"".join(entries) + b"\xff"


def pairs(data):
    found = utxo.items(data, 5)
    return zip(found[::2], found[1::2])


def access_point(relay):
    """(SRV record, encoded LedgerRelayAccessPoint) of a certificate relay, or None without one:
    an address needs a port, and an address."""
    if relay[0] == 2 or relay[0] == 1 and relay[1] is None:  # an SRV name
        return True, array([uint(3), n2c.encode(relay[-1].encode())])
    port = relay[1]
    if relay[0] == 1:
        return False, array([uint(0), uint(port), n2c.encode(relay[2].encode())])
    ipv4, ipv6 = relay[2:]
    if port is None or ipv4 is None and ipv6 is None:
        return None
    if ipv4 is not None:
        return False, array([uint(1), uint(port), endless(map(uint, ipv4))])
    # The ledger's bytes are four little-endian words: eight 16-bit groups.
    groups = [part for word in struct.unpack("<4I", ipv6) for part in (word >> 16, word & 0xFFFF)]
    return False, array([uint(2), uint(port), endless(map(uint, groups))])


def relays(params):
    """The access points of the relays of a PoolParams array."""
    return list(filter(None, map(access_point, n2c.decode(utxo.array(params, 9)[7]))))


def distribution(nes_pd):
    """{pool id: share of the active stake} of nesPd [{pool: [share, lovelace, VRF]}, total]."""
    found = {}
    for pool, value in pairs(utxo.array(nes_pd, 2)[0]):
        share = n2c.decode(utxo.array(value, 3)[0])  # tag 30, or [numerator, denominator]
        found[n2c.decode(pool)] = share if isinstance(share, Fraction) else Fraction(*share)
    return found


def listed_pools(shares, current, pending, node10=False):
    """(share of the active stake, access points) of each pool of the distribution that has a
    relay, in the order of getPeers. current and pending: {pool id: relays()}. node10: as node
    10.4.1 and 10.5.3 list the relays."""
    found = []
    for pool, share in sorted(shares.items(), key=lambda entry: (-entry[1], entry[0])):
        now, later = current.get(pool, []), pending.get(pool, [])
        if node10:  # Map.unionWith (nub (pending <> current)); a side has its own constructor
            now = [point for srv, point in now if not srv]
            later = [point for srv, point in later if not srv]
            points = [*dict.fromkeys(later), *dict.fromkeys(now)] if now and later else later + now
        else:
            points = [point for _, point in now + later]
        if points:
            found.append((share, points))
    return found


def big_pools(pools):
    """(sum of the shares so far, share, access points) of the big ledger peers of listed_pools."""
    total = sum(share for share, _ in pools)
    if pools and not total:
        raise utxo.Bad("no listed pool has stake: the reference divides by zero")
    held, found = Fraction(0), []
    for share, points in pools:
        if held > BIG_QUOTA:
            break
        held += share / total
        found.append((held, share / total, points))
    return found


def rational(value):
    """A Rational of cardano-binary: [numerator, denominator] without a tag."""
    return array([uint(value.numerator), uint(value.denominator)])


def node11_snapshot(big, tip, magic, pools):
    """The version 23 result of GetLedgerPeerSnapshot. tip: the items of the stock's
    GetLedgerTip, none at origin; pools: listed_pools()."""
    entries = ([array([rational(held), rational(share), endless(points)])
                for held, share, points in big_pools(pools)] if big else
               [array([rational(share), endless(points)]) for share, points in pools])
    point = array([uint(1), *tip]) if tip else array([uint(0)])
    return array([uint(2 if big else 3), array([point, uint(magic), endless(entries)])])


def node10_snapshot(tip, pools):
    """[34] of node 10.4.1 and 10.5.3: [1, [the slot of the tip, the big ledger peers]];
    pools: listed_pools(node10=True)."""
    slot = array([uint(1), tip[0]]) if tip else array([uint(0)])
    return array([uint(1), array([slot, endless(
        array([rational(held), array([rational(share), endless(points)])])
        for held, share, points in big_pools(pools))])])


def ledger_peers(stock, new_epoch_state, magic, kind, node10):
    """(result of GetLedgerPeerSnapshot at version 23, number of listed pools). stock(query): the
    result of node 10 for an era query; new_epoch_state: the items of its DebugNewEpochState;
    kind: 0 all ledger peers, 1 the big ones; node10: it answers [34] itself."""
    if kind not in (0, 1):
        raise utxo.Bad(f"no ledger peer kind {kind}")
    shares = distribution(new_epoch_state[5])
    current, pending = ({n2c.decode(pool): relays(params) for pool, params in pairs(entries)}
                        for entries in utxo.array(stock(n2c.encode(n2c.POOL_STATE)), 4)[:2])
    tip = utxo.items(stock(n2c.encode([0])), 4)  # GetLedgerTip: [slot, hash], [] at origin
    if node10:
        theirs = stock(n2c.encode([34]))
        ours = node10_snapshot(tip, listed_pools(shares, current, pending, node10=True))
        if theirs != ours:
            size = min(len(theirs), len(ours))
            at = matrix.differ_at(theirs, ours, size)
            raise utxo.Bad(f"not the stock's own [34]: {len(theirs)} and {len(ours)} bytes, first "
                           f"difference at byte {size if at is None else at}")
    pools = listed_pools(shares, current, pending)
    return node11_snapshot(kind == 1, tip, magic, pools), len(pools)


def delegations(found):
    """{DRep: delegator Credentials} as cardano-ledger writes Map DRep (Set (Credential Staking)):
    keys, scripts, abstain, no confidence; in each set the script hashes first."""
    return sized(5, [n2c.encode(list(drep)) + b"\xd9\x01\x02"
                     + sized(4, [n2c.encode(credential) for credential in sorted(found[drep])])
                     for drep in sorted(found)])


def registered_delegations(stock, wanted):
    """GetDRepDelegations of the DReps `wanted`, all with a credential: (0, key hash) or (1,
    script hash). The registered ones, with the delegators of their DRepState."""
    states = stock(array([uint(25), n2c.encode(frozenset(map(matrix.Credential, wanted)))]))
    return delegations({
        tuple(n2c.decode(drep)): [matrix.Credential(c) for c in n2c.decode(utxo.array(state, 4)[3])]
        for drep, state in pairs(states)})
