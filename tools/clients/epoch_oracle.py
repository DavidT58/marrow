"""The version 23 answers to DebugNewEpochState (12) and DebugEpochState (8), derived from the
answers of a node 10 to the same queries.

Node 11.2.4 keeps the same ledger state in other structures. This converts a node 10 dump (10.1.4,
10.4.1 or 10.5.3) structure by structure, as the node 11.2.4 encoders write it (cardano-ledger
8af7a3a9):

- UTxOState: an empty UTxO set (node 11 keeps the set apart; tag 7 compares it). Before Conway the
  protocol parameters of the governance state are nested; a Conway instant stake is the credential
  map only.
- CertState: no DRep state before Conway. PState holds each pool with its deposit and delegators.
  DState holds accounts in place of the unified map.
- SnapShots: the active stake of each account that has stake, and each pool with its totals; the
  mark snapshot records the epoch of its boundary (none in the first epoch after Byron: 0) and no
  Leios committee.
- The reward pulser: each delegation moves into the balance, and each pool info holds the go
  snapshot of its pool.
- The pool distribution of NewEpochState: its total is at least 1.

Node 11 has no form for a stake of 0 (in snapshots and the pulser balance) and for pointers in
Conway: these entries fall away, and the delegator counts keep every delegation. All other entries
survive. A value that node 10 does not hold comes only from a rule of node 11 on the genesis: the
deposit of a genesis pool (as for GetPoolState, tag 19) and the certificate pointer (0, 0, i) of the
i-th genesis stake key. Any other missing or unrepresentable value raises NotDerivable.
"""

from fractions import Fraction
from typing import NamedTuple

import matrix
from peer_oracle import array, sized, uint

n2c, utxo = matrix.n2c, matrix.utxo
CONWAY = 6  # the first era (as of QueryIfCurrent) with sets and rationals under their tags
SET_TAG = n2c.head(6, 258)
NIL, NULL, EMPTY_MAP = b"\x80", b"\xf6", b"\xa0"


class NotDerivable(Exception):
    """The node 10 state does not determine the node 11 answer."""


class Chain(NamedTuple):
    """What a conversion takes from the chain beside the dump."""

    pools: frozenset  # the stake pool ids of the genesis
    stakers: tuple  # the genesis stake key hashes, ascending: node 11 gives the i-th (0, 0, i)
    pool_deposit: int  # of the genesis
    shelley_epoch: int  # the first epoch after Byron: it starts without snapshots

    @classmethod
    def of(cls, shelley, summaries):
        """From a Shelley genesis and the decoded GetInterpreter era summaries."""
        staking = shelley.get("staking") or {}
        return cls(frozenset(map(bytes.fromhex, staking.get("pools", {}))),
                   tuple(sorted(map(bytes.fromhex, staking.get("stake", {})))),
                   shelley["protocolParams"]["poolDeposit"], summaries[1][0][2])


def items(data, count=None):
    found = [bytes(item) for item in utxo.items(data, 4)]
    if count is not None and len(found) != count:
        raise utxo.Bad(f"an array of {len(found)} items, expected {count}")
    return found


def entries(data):
    found = [bytes(item) for item in utxo.items(data, 5)]
    return list(zip(found[::2], found[1::2]))


def map_of(pairs):
    return sized(5, [key + value for key, value in pairs])


def set_of(members, era):
    return (SET_TAG if era >= CONWAY else b"") + sized(4, members)


def set_items(data):
    return items(data.removeprefix(SET_TAG))


def maybe(data):
    """The value of a StrictMaybe ([] or [value]), or None."""
    found = items(data)
    if len(found) > 1:
        raise utxo.Bad(f"a StrictMaybe of {len(found)} items")
    return found[0] if found else None


def account_id(reward_account):
    """The credential of a reward address (a header byte and a hash)."""
    address = n2c.decode(reward_account)
    return array([uint(address[0] >> 4 & 1), n2c.encode(address[1:])])


def snapshot(data, era):
    """(SnapShot, {pool: StakePoolSnapShot}) of a node 10 SnapShot [stake, delegations, pools]."""
    stake, delegations, params = items(data, 3)
    delegated = entries(delegations)
    pool_of = dict(delegated)
    active = [(credential, n2c.decode(coin), pool_of.get(credential))
              for credential, coin in entries(stake) if n2c.decode(coin)]
    if any(pool is None for _, _, pool in active):
        raise NotDerivable("a snapshot has the stake of an account without a delegation")
    total = sum(coin for _, coin, _ in active) or 1  # NonZero
    stake_of = {credential: coin for credential, coin, _ in active}
    delegators = {}
    for credential, pool in delegated:
        delegators.setdefault(pool, set()).add(credential)
    pools = {}
    for pool, entry in entries(params):
        _, vrf, pledge, cost, margin, account, owners, _, _ = items(entry, 9)
        mine = delegators.get(pool, set())
        own = [owner for owner in set_items(owners) if array([uint(0), owner]) in mine]
        held = sum(stake_of.get(credential, 0) for credential in mine)
        ratio = Fraction(held, total)
        ratio = array([uint(ratio.numerator), uint(ratio.denominator)])
        pools[pool] = array([
            uint(held), b"\xd8\x1e" + ratio if era >= CONWAY else ratio, set_of(own, era),
            uint(sum(stake_of.get(array([uint(0), owner]), 0) for owner in own)),
            vrf, NIL, pledge, cost, margin, uint(len(mine)), account_id(account)])
    active_stake = map_of((credential, array([uint(coin), pool])) for credential, coin, pool in active)
    return array([active_stake, map_of(pools.items())]), pools


def snapshots(data, epoch, era, chain):
    mark, set_, go, fee = items(data, 4)
    boundary = epoch if n2c.decode(epoch) > chain.shelley_epoch else uint(0)
    return array([array([snapshot(mark, era)[0], boundary, uint(0)]),  # no Leios committee
                  array([snapshot(set_, era)[0], NIL]), array([snapshot(go, era)[0]]), fee])


def reward_update(data, go, era):
    """The StrictMaybe PulsingRewUpdate: a complete one keeps its form."""
    update = maybe(data)
    if update is None or n2c.decode(items(update)[0]) == 1:
        return data
    kind, reward_snapshot, pulser = items(update, 3)
    size, free, balance, answer = items(pulser, 4)
    delegations, addresses, total, version, infos = items(free, 5)
    pools = snapshot(go, era)[1]
    go_params = dict(entries(items(go, 3)[2]))

    def info(pool, value):
        sigma, pot, params, blocks, leader = items(value, 5)
        if go_params.get(pool) != params:
            raise NotDerivable("a pool of the reward update differs from the go snapshot")
        return array([sigma, pot, pools[pool], blocks, leader])

    pool_of = dict(entries(delegations))
    remaining = [(credential, array([coin, pool_of[credential]]))
                 for credential, coin in entries(balance) if n2c.decode(coin)]
    free = array([addresses, total, version,
                  map_of((pool, info(pool, value)) for pool, value in entries(infos))])
    return array([array([kind, reward_snapshot, array([size, free, map_of(remaining), answer])])])


def pointer(credential, own, chain, pointed):
    """The one pointer of an account before Conway, which node 11 requires."""
    if len(own) == 1:
        return own[0]
    if own:
        raise NotDerivable("an account with more than one pointer")
    kind, key = items(credential, 2)
    key = n2c.decode(key)
    if n2c.decode(kind) or key not in chain.stakers:
        raise NotDerivable("an account without a pointer that is not of the genesis")
    index = chain.stakers.index(key)
    registered = array([uint(0), uint(index >> 16), uint(index & 0xFFFF)])
    pointed.setdefault(registered, credential)  # a certificate at (0, 0, i) owns it instead
    return registered


def accounts(data, chain, era):
    """(accounts, {pool: delegators}) of the unified map [elements, pointers] of node 10."""
    elements, pointers = items(data, 2)
    states, delegators, pointed = [], {}, dict(entries(pointers))
    for credential, element in entries(elements):
        pair, own, pool, drep = items(element, 4)
        pair, pool, drep = maybe(pair), maybe(pool), maybe(drep)
        if pair is None:
            raise NotDerivable("an element of the unified map without a reward and deposit")
        balance, deposit = items(pair, 2)
        if pool is not None:
            delegators.setdefault(pool, []).append(credential)
        if era >= CONWAY:
            state = [balance, deposit, pool or NULL, drep or NULL]
        else:
            if drep is not None:
                raise NotDerivable("a DRep delegation before Conway")
            state = [pointer(credential, set_items(own), chain, pointed), balance, deposit,
                     pool or NULL]
        states.append((credential, array(state)))
    if era >= CONWAY:
        return map_of(states), delegators
    ordered = sorted(pointed.items(), key=lambda entry: n2c.decode(entry[0]))
    return array([map_of(states), map_of(ordered)]), delegators


def pool_state(data, delegators, chain, era):
    params, future, retiring, deposits = items(data, 4)
    registered, paid = entries(params), dict(entries(deposits))
    if paid.keys() - {pool for pool, _ in registered}:
        raise NotDerivable("a deposit of a pool that is not registered")
    pools = []
    for pool, entry in registered:
        _, vrf, pledge, cost, margin, account, owners, relays, metadata = items(entry, 9)
        deposit = paid.get(pool)
        if deposit is None:
            if n2c.decode(pool) not in chain.pools:
                raise NotDerivable("no deposit of a pool that is not of the genesis")
            deposit = uint(chain.pool_deposit)
        pools.append((pool, array([
            vrf, NIL, pledge, cost, margin, account_id(account), owners, relays,
            NIL if metadata == NULL else array([metadata]), deposit,
            set_of(delegators.get(pool, []), era)])))
    # No VRF key is counted before protocol version 11, and node 10 has none.
    return array([EMPTY_MAP, map_of(pools), future, retiring])


def cert_state(data, chain, era):
    drep_state, pools, delegation = items(data, 3)
    unified, future_delegates, delegates, rewards = items(delegation, 4)
    converted, delegators = accounts(unified, chain, era)
    converted = array([converted, future_delegates, delegates, rewards])
    pools = pool_state(pools, delegators, chain, era)
    if era >= CONWAY:
        return array([drep_state, pools, converted])
    if drep_state != array([EMPTY_MAP, EMPTY_MAP, uint(0)]):
        raise NotDerivable("a DRep state before Conway")
    return array([pools, converted])


def utxo_state(data, era, gov_state):
    _, deposited, fees, governance, stake, donation = items(data, 6)
    if era < CONWAY:
        governance = gov_state(governance)
    elif stake[0] >> 5 == 4:  # node 10.1.4: [credentials, pointers]; Conway counts no pointer
        stake = items(stake, 2)[0]
    return array([EMPTY_MAP, deposited, fees, governance, stake, donation])


def epoch_state(data, epoch, era, chain, gov_state):
    """DebugEpochState (tag 8). `epoch` is the encoded NewEpochState epoch number, `gov_state` the
    conversion of a ShelleyGovState (as for GetGovState, tag 24)."""
    account, ledger, stake_snapshots, non_myopic = items(data, 4)
    certificates, utxos = items(ledger, 2)
    ledger = array([cert_state(certificates, chain, era), utxo_state(utxos, era, gov_state)])
    return array([account, ledger, snapshots(stake_snapshots, epoch, era, chain), non_myopic])


def new_epoch_state(data, era, chain, gov_state):
    """DebugNewEpochState (tag 12)."""
    epoch, previous, current, state, update, distribution, stash = items(data, 7)
    if stash not in (NULL, EMPTY_MAP):
        raise NotDerivable("node 11 writes the outputs of the AVVM addresses in another form")
    go = items(items(state, 4)[2], 4)[2]
    shares, total = items(distribution, 2)  # node 11 keeps the total NonZero
    return array([epoch, previous, current, epoch_state(state, epoch, era, chain, gov_state),
                  reward_update(update, go, era), array([shares, uint(max(1, n2c.decode(total)))]),
                  stash])
