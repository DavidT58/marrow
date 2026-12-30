#!/usr/bin/env python3
"""Accounts, pools, stake snapshots and pots of the stock reference node at a fixed point, for
M3 parity checks of the epoch transition.

    epoch.py dump --out FILE [--detail] [--go-pools FILE] [--sample N] [--utxo STOCK.tsv]
    epoch.py compare REF OTHER [--partial] [--any-point] status 0: same, 1: different, 2: error

The file is a JSON document "marrow-epoch/1". Amounts are integers, hashes lowercase hex,
rationals "n/d" in lowest terms. A credential is "key:H" or "script:H". The sections:

    format, network, era, point {slot, hash}, epoch
    protocol      {current: [major, minor], previous}
    parameters    {current, previous}: a0, rho, tau, nOpt, minPoolCost, keyDeposit,
                  poolDeposit, retireMaxEpoch; before Babbage also d and extraEntropy
    nonces        epoch, evolving, candidate, lab, and lastEpochBlock (Praos) or previousHash
    pots          reserves, treasury, fees, deposits, donation, feeSnapshot, rewards (all reward
                  accounts), utxo (all unspent outputs)
    blocks        {previous, current}: {pool: blocks made in the epoch}
    instantaneous {reserves, treasury, deltaReserves, deltaTreasury}: MIR not yet applied
    accounts      {registered, delegated, rewards, deposits, digest}
    pools         {pool: {vrf, pledge, cost, margin, rewardAccount, owners, deposit,
                  retiring: epoch or null, future: parameters or null}}
    snapshots     {mark, set, go, now}: {stakers, stake, delegators, digest,
                  pools: {pool: {stake, delegators, params}}}. "now" is what a snapshot of this
                  state would hold; this tool derives it, the node does not report it.
    distribution  {total, pools: {pool: {share, stake, vrf}}}: the leader election stake
    rewardUpdate  null before its time in the epoch, "pulsing" while the node computes it, else
                  {treasury: deltaT, reserves: deltaR (signed), fees: -deltaF, pot, accounts,
                  total, digest}
    governance    Conway: {dreps, drepDeposits, dormantEpochs, proposals, proposalDeposits}
    rows          with --detail: the sorted lines of the digests

A digest is BLAKE2b-256 over lines, sorted as bytes, each with its LF. "-" marks an absent
field:

    accounts      credential reward deposit pool drep pointers (slot:tx:certificate, comma)
    snapshots     credential stake pool     (stakers: delegated, with stake)
    rewardUpdate  credential Leader|Member pool amount
    params        vrf pledge cost margin rewardAccount owners (comma)     (one line); in a
                  snapshot the owners are those that delegate stake to the pool

The rewardAccount is "testnet:" or "mainnet:" and a credential. Relays and metadata are not
compared. An empty distribution has a total of 0: node releases give a placeholder of 0 or 1.

dump reads the node's ledger state, chain state and UTxO set. It fails unless other queries
agree with it: lovelace adds up to the maximum supply, the deposits add up, the node's stake of
outputs equals that of its UTxO set, the current snapshot agrees with stake-distribution, the
leader distribution with the set snapshot, and protocol-parameters with the protocol version and
parameters. From Babbage on, stake-snapshot, pool-state and stake-address-info (for a few
accounts) agree too; cardano-cli 10.11 cannot ask them before. The CLI JSON of a Conway state
leaves donations out: donation is then what the supply lacks in the other pots.

cardano-cli 11.7 (node 11.2.4, the Cardano networks) refuses these queries before Conway, and
node 11.2.4 accepts only NodeToClientV_23, which older releases do not offer. dump then asks
the node itself over node-to-client (n2c.py) and converts its answers into the CLI's JSON
(ledgerstate.py, the encodings of cardano-ledger 8af7a3a9).

compare --partial checks only the fields that OTHER has, so an implementation can emit a subset
(format and point are required); "pulsing" in REF then matches anything.

Public reference points, with tools/reference/reference.py (--chunks N): Prime testnet 2 (the
genesis staking), 80 and 81 (before and after the boundary into epoch 4, with rewards); Vector
mainnet 830 (Conway; about 15 minutes to replay once); Cardano preprod 5 (first Shelley) and
165 (first Babbage).
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from contextlib import nullcontext
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import ledgerstate
import n2c
import utxo
from utxo import Bad

FORMAT = "marrow-epoch/1"
# The order in which compare reports sections.
SECTIONS = ("format", "network", "era", "point", "epoch", "protocol", "parameters", "nonces",
            "pots", "blocks", "instantaneous", "accounts", "pools", "snapshots", "distribution",
            "rewardUpdate", "governance", "rows")
CREDENTIAL = re.compile(r"(key|script)Hash-([0-9a-f]{56})")
PARAMETERS = {"a0": "poolPledgeInfluence", "rho": "monetaryExpansion", "tau": "treasuryCut",
              "nOpt": "stakePoolTargetNum", "minPoolCost": "minPoolCost",
              "keyDeposit": "stakeAddressDeposit", "poolDeposit": "stakePoolDeposit",
              "retireMaxEpoch": "poolRetireMaxEpoch"}
RATIOS = {"a0", "rho", "tau"}
NETWORK_IDS = {"Testnet": 0, "Mainnet": 1}
CONWAY_MAJOR = 9
# The pots that hold lovelace; together they make the maximum supply.
HOLDERS = ("reserves", "treasury", "fees", "deposits", "donation", "rewards", "utxo")


def read_json(data):
    """CLI JSON with exact decimals; an object that repeats a key is refused."""
    return json.loads(data, parse_float=Decimal, object_pairs_hook=utxo.unique_keys)


def shape(item, required, optional=""):
    """`item`, a JSON object with the required keys and none but the optional ones."""
    need, more = set(required.split()), set(optional.split())
    if not isinstance(item, dict) or not need <= item.keys() <= need | more:
        found = sorted(item) if isinstance(item, dict) else repr(item)[:80]
        raise Bad(f"expected the keys {sorted(need)} (and maybe {sorted(more)}), got {found}")
    return item


amount = utxo.amount_of


def signed(item):
    if type(item) is not int or not -2**63 <= item < 2**63:
        raise Bad(f"{item!r} is not a signed amount")
    return item


def hex28(item):
    utxo.unhex(item, 28)
    return item


def nonce(item):
    return None if item is None else utxo.unhex(item, 32).hex()


def ratio(item):
    """A non-negative rational of the CLI, a decimal or {numerator, denominator}, as "n/d"."""
    if isinstance(item, dict):
        shape(item, "numerator denominator")
        value = Fraction(amount(item["numerator"]), amount(item["denominator"], 1))
    elif type(item) is int or isinstance(item, Decimal):
        value = Fraction(item)
    else:
        raise Bad(f"{item!r} is not a rational")
    if value < 0:
        raise Bad(f"{item!r} is negative")
    return f"{value.numerator}/{value.denominator}"


def credential(item):
    """The CLI forms "keyHash-H" and {"keyHash": H} as "key:H"."""
    if isinstance(item, dict) and len(item) == 1:
        (kind, value), = item.items()
        item = f"{kind}-{value}"
    if not (isinstance(item, str) and (match := CREDENTIAL.fullmatch(item))):
        raise Bad(f"not a credential: {item!r}")
    return f"{match[1]}:{match[2]}"


def pointer(item):
    shape(item, "slot txIndex certIndex")
    return tuple(amount(item[key]) for key in ("slot", "txIndex", "certIndex"))


def drep(item):
    """A vote delegation as "key:H", "script:H", "abstain" or "noConfidence"."""
    if item is None:
        return None
    named = {"drep-alwaysAbstain": "abstain", "drep-alwaysNoConfidence": "noConfidence"}
    if isinstance(item, str) and item.startswith("drep-"):
        return named.get(item) or credential(item.removeprefix("drep-"))
    raise Bad(f"not a vote delegation: {item!r}")


def mapping(item, key, value):
    if not isinstance(item, dict):
        raise Bad(f"expected a JSON object, not {repr(item)[:80]}")
    return {key(name): value(entry) for name, entry in item.items()}


def pairs(item, key, value):
    """A JSON list of [key, value] pairs, as cardano-cli writes a map with structured keys."""
    found = {}
    for entry in item:
        if not isinstance(entry, list) or len(entry) != 2 or key(entry[0]) in found:
            raise Bad(f"not a list of distinct pairs: {repr(item)[:80]}")
        found[key(entry[0])] = value(entry[1])
    return found


def digest(lines):
    return utxo.blake2b("".join(line + "\n" for line in sorted(lines)).encode())


def dash(item):
    return "-" if item is None else item


# Sections of the node's answers

def registered_pool(item, network):
    """Node 11 reconstructs the network of the reward credential from the ledger."""
    shape(item, "spsAccountId spsBlsKey spsCost spsDelegators spsDeposit spsMargin spsMetadata "
                "spsOwners spsPledge spsRelays spsVrf")
    if item["spsBlsKey"] is not None:
        raise Bad("a pool has a BLS key before its era")
    return pool_fields(item["spsVrf"], item["spsPledge"], item["spsCost"], item["spsMargin"],
                       item["spsAccountId"], ledgerstate.NETWORKS[network], item["spsOwners"])


def pool_params(item, pool=None):
    """Node 11 uses PoolParams for a pending change, not the active StakePoolState."""
    if isinstance(item, dict) and "poolId" in item:
        shape(item, "accountAddress blsKey cost margin metadata owners pledge poolId relays vrf")
        if item["blsKey"] is not None:
            raise Bad("a pending pool has a BLS key before its era")
        if hex28(item["poolId"]) != pool:
            raise Bad(f"pool {pool}: the pending registration names another pool")
        account = shape(item["accountAddress"], "credential network")
    else:
        shape(item, "cost margin metadata owners pledge publicKey relays rewardAccount vrf")
        account = shape(item["rewardAccount"], "credential network")
    network = account["network"]
    if network not in NETWORK_IDS:
        raise Bad(f"unknown network {network!r}")
    return pool_fields(item["vrf"], item["pledge"], item["cost"], item["margin"],
                       account["credential"], network, item["owners"])


def pool_fields(vrf, pledge, cost, margin, holder, network, owners):
    return {"vrf": utxo.unhex(vrf, 32).hex(), "pledge": amount(pledge),
            "cost": amount(cost), "margin": ratio(margin),
            "rewardAccount": f"{network.lower()}:{credential(holder)}",
            "owners": sorted(hex28(owner) for owner in owners)}


def params_line(params):
    return " ".join(str(params[key]) for key in
                    ("vrf", "pledge", "cost", "margin", "rewardAccount")) \
        + " " + (",".join(params["owners"]) or "-")


def parameters(item):
    """The protocol parameters that rewards, deposits and pools use."""
    out = {name: (ratio if name in RATIOS else amount)(item[key])
           for name, key in PARAMETERS.items()}
    if "decentralization" in item:
        out["d"] = ratio(item["decentralization"])
    if "extraPraosEntropy" in item:
        out["extraEntropy"] = nonce(item["extraPraosEntropy"])
    return out


def version(item):
    shape(item["protocolVersion"], "major minor")
    return [amount(item["protocolVersion"][key]) for key in ("major", "minor")]


def nonces(item):
    """The nonces of the chain dependent state, TPraos (Shelley to Alonzo) or Praos."""
    state = item.get("chainDepState", item)
    if "csTickn" in state:
        shape(state, "csLabNonce csProtocol csTickn", "lastSlot")
        tickn = shape(state["csTickn"], "ticknStateEpochNonce ticknStatePrevHashNonce")
        _, evolving, candidate = state["csProtocol"]  # opcert counters first
        found = {"epoch": tickn["ticknStateEpochNonce"], "evolving": evolving,
                 "candidate": candidate, "lab": state["csLabNonce"],
                 "previousHash": tickn["ticknStatePrevHashNonce"]}
    else:
        shape(state, "candidateNonce epochNonce evolvingNonce labNonce lastEpochBlockNonce "
                     "oCertCounters", "lastSlot")
        found = {"epoch": state["epochNonce"], "evolving": state["evolvingNonce"],
                 "candidate": state["candidateNonce"], "lab": state["labNonce"],
                 "lastEpochBlock": state["lastEpochBlockNonce"]}
    return {key: nonce(value) for key, value in found.items()}


def accounts(dstate):
    """Node 11 stores accounts directly. In Conway it no longer stores pointers."""
    modern = "accounts" in dstate
    if modern:
        source = dstate["accounts"]
    else:
        source = shape(dstate["unified"], "credentials pointers")["credentials"]
    found = {}
    for key, entry in source.items():
        shape(entry, "reward deposit spool drep " + ("balance" if modern else "ptr"))
        if modern and amount(entry["balance"]) != amount(entry["reward"]):
            raise Bad(f"{key}: reward and balance disagree")
        found[credential(key)] = {
            "reward": amount(entry["reward"]), "deposit": amount(entry["deposit"]),
            "pool": None if entry["spool"] is None else hex28(entry["spool"]),
            "drep": drep(entry["drep"]),
            "pointers": sorted(pointer(item) for item in entry.get("ptr", []))}
    return found


def account_line(name, account):
    pointers = ",".join(":".join(map(str, ptr)) for ptr in account["pointers"]) or "-"
    return (f"{name} {account['reward']} {account['deposit']} {dash(account['pool'])} "
            f"{dash(account['drep'])} {pointers}")


def snapshot(stake, delegations, pools, delegators=None):
    """The stakers of a snapshot and its totals per pool, from {credential: coin},
    {credential: pool} and {pool: parameters}. `delegators` gives the count per pool where the
    delegations of credentials without stake are not listed (node 11).

    The parameter digest of a pool takes the owners whose stake counts for its pledge, those
    that delegate stake to it: node 11 keeps no other owner in a snapshot."""
    if stray := stake.keys() - delegations.keys():
        raise Bad(f"stake of credentials without delegation: {sorted(stray)[:3]}")
    per_pool = {pool: {"stake": 0, "delegators": 0} for pool in pools}
    staked = {pool: set() for pool in pools}
    lines = []
    total = 0
    for name, pool in delegations.items():
        coin = stake.get(name, 0)
        if pool in per_pool:
            per_pool[pool]["delegators"] += 1
            per_pool[pool]["stake"] += coin
        if coin:
            lines.append(f"{name} {coin} {pool}")
            total += coin
            if pool in staked:
                staked[pool].add(name)
    for pool, params in pools.items():
        owners = [owner for owner in params["owners"] if f"key:{owner}" in staked[pool]]
        per_pool[pool]["params"] = digest([params_line(params | {"owners": owners})])
        if delegators is not None:
            per_pool[pool]["delegators"] = delegators[pool]
    summary = {"stakers": len(lines), "stake": total,
               "delegators": len(delegations) if delegators is None
               else sum(delegators.values()), "digest": digest(lines), "pools": per_pool}
    return summary, sorted(lines)


def node_snapshot(item, network):
    """The summary, its stake rows and the pool terms in effect at this snapshot."""
    if "snapShot" in item:
        wrapper = shape(item, "snapShot", "epochNo leiosCommitteeSize leiosCommittee")
        held = shape(wrapper["snapShot"], "activeStake stakePoolsSnapShot")
        stake, delegations, pools, counts = {}, {}, {}, {}
        for key, entry in held["activeStake"].items():
            shape(entry, "swdStake swdDelegation")
            name = credential(key)
            stake[name] = amount(entry["swdStake"])
            delegations[name] = hex28(entry["swdDelegation"])
        for key, entry in held["stakePoolsSnapShot"].items():
            shape(entry, "accountId blsKey cost margin numDelegators pledge selfDelegatedOwners "
                         "selfDelegatedOwnersStake stake stakeRatio vrf")
            if entry["blsKey"] is not None:
                raise Bad("a snapshot has a BLS key before its era")
            pools[hex28(key)] = pool_fields(entry["vrf"], entry["pledge"], entry["cost"],
                                           entry["margin"], entry["accountId"],
                                           ledgerstate.NETWORKS[network], entry["selfDelegatedOwners"])
            counts[key] = amount(entry["numDelegators"])
        summary, lines = snapshot(stake, delegations, pools, counts)
        for pool, entry in held["stakePoolsSnapShot"].items():
            if summary["pools"][pool]["stake"] != amount(entry["stake"]):
                raise Bad(f"{pool}: snapshot stake disagrees with its delegation records")
        return summary, lines, pools
    shape(item, "stake delegations poolParams", "delegators")
    pools = mapping(item["poolParams"], hex28, pool_params)
    summary, lines = snapshot(mapping(item["stake"], credential, amount),
                              mapping(item["delegations"], credential, hex28), pools,
                              mapping(item["delegators"], hex28, amount) if "delegators" in item else None)
    return summary, lines, pools


def reward_update(item):
    shape(item, "deltaT deltaR rs deltaF nonMyopic")
    lines = []
    total = 0
    for name, rewards in item["rs"].items():
        for entry in rewards:
            shape(entry, "rewardType rewardPool rewardAmount")
            kind = entry["rewardType"].removesuffix("Reward")
            if kind not in ("Leader", "Member"):
                raise Bad(f"unknown reward type {entry['rewardType']!r}")
            paid = amount(entry["rewardAmount"])
            total += paid
            lines.append(f"{credential(name)} {kind} {hex28(entry['rewardPool'])} {paid}")
    update = {"treasury": signed(item["deltaT"]), "reserves": signed(item["deltaR"]),
              "fees": -signed(item["deltaF"]),
              "pot": amount(item["nonMyopic"]["rewardPotNM"]), "accounts": len(item["rs"]),
              "total": total, "digest": digest(lines)}
    return update, sorted(lines)


# Outputs of the UTxO set

def pointer_number(data, at):
    value = 0
    while True:
        byte = data[at]
        value = value << 7 | byte & 0x7F
        at += 1
        if not byte & 0x80:
            return value, at


def stake_reference(address):
    """The stake part of the address bytes of an output: a credential, a pointer (tuple) or
    None."""
    data = bytes.fromhex(address)
    kind = data[0] >> 4
    if kind < 4 and len(data) >= 57:
        return f"{'script' if kind & 2 else 'key'}:{data[29:57].hex()}"
    if kind in (4, 5):
        slot, at = pointer_number(data, 29)
        tx, at = pointer_number(data, at)
        certificate, _ = pointer_number(data, at)
        # A pointer beyond the ledger's sizes is normalized to (0, 0, 0).
        if slot >= 2**32 or tx >= 2**16 or certificate >= 2**16:
            return 0, 0, 0
        return slot, tx, certificate
    if kind in (6, 7, 8):  # enterprise or Byron
        return None
    raise Bad(f"not an output address: {address}")


def output_balances(rows):
    """Total lovelace and the two stake maps, including only nonzero stake."""
    total = 0
    by_credential, by_pointer = {}, {}
    for row in rows:
        reference, coin = stake_reference(row[2]), row[3]
        total += coin
        if reference is None or not coin:
            continue
        target = by_pointer if isinstance(reference, tuple) else by_credential
        target[reference] = target.get(reference, 0) + coin
    return total, (by_credential, by_pointer)


def derived_now(registered, output_stakes, pools, protocol_major):
    """The snapshot that the SNAP rule would take of this state."""
    by_credential, by_pointer = output_stakes
    stake, delegations = {}, {}
    for name, account in registered.items():
        if account["pool"] is None:
            continue
        delegations[name] = account["pool"]
        coin = by_credential.get(name, 0) + account["reward"]
        if protocol_major < CONWAY_MAJOR:
            coin += sum(by_pointer.get(ptr, 0) for ptr in account["pointers"])
        if coin:
            stake[name] = coin
    return snapshot(stake, delegations, pools)


def governance(proposals, vstate):
    """The DReps and the proposals of a Conway state, and their deposits."""
    shape(vstate, "committeeState dreps numDormantEpochs")
    dreps = mapping(vstate["dreps"], credential, lambda item: amount(item["deposit"]))
    held = [amount(item["proposalProcedure"]["deposit"]) for item in proposals]
    return {"dreps": len(dreps), "drepDeposits": sum(dreps.values()),
            "dormantEpochs": amount(vstate["numDormantEpochs"]), "proposals": len(held),
            "proposalDeposits": sum(held)}


# The document

def project(answers, detail=False):
    """The document from the answers of the queries, and what the checks need besides it."""
    ledger, tip = answers["ledger"], answers["tip"]
    shape(ledger, "lastEpoch blocksBefore blocksCurrent stateBefore possibleRewardUpdate "
                  "stakeDistrib")
    modern = "esChainAccountState" in ledger["stateBefore"]
    account_key = "esChainAccountState" if modern else "esAccountState"
    state = shape(ledger["stateBefore"], f"{account_key} esSnapshots esLState esNonMyopic")
    account_state = shape(state[account_key], "treasury reserves")
    snapshots = shape(state["esSnapshots"], "pstakeMark pstakeSet pstakeGo feeSS")
    lstate = shape(state["esLState"], "utxoState delegationState")
    utxo_state = shape(lstate["utxoState"], "utxo deposited fees ppups stake", "donation")
    delegation = shape(lstate["delegationState"], "dstate pstate", "vstate")
    account_map = "accounts" if modern else "unified"
    dstate = shape(delegation["dstate"], f"{account_map} fGenDelegs genDelegs irwd")
    irwd = shape(dstate["irwd"], "iRReserves iRTreasury deltaReserves deltaTreasury")
    pool_keys = "stakePools vrfKeyHashes" if modern else "stakePoolParams deposits"
    pstate = shape(delegation["pstate"], f"{pool_keys} futureStakePoolParams retiring")
    ppups = utxo_state["ppups"]

    registered = accounts(dstate)
    if modern:
        pools = mapping(pstate["stakePools"], hex28,
                        lambda item: registered_pool(item, answers["mainnet"]))
        deposits = {key: amount(row["spsDeposit"]) for key, row in pstate["stakePools"].items()}
    else:
        pools = mapping(pstate["stakePoolParams"], hex28, pool_params)
        deposits = mapping(pstate["deposits"], hex28, amount)
    pending = pstate["futureStakePoolParams"]
    if not isinstance(pending, dict):
        raise Bad("expected an object of pending pool registrations")
    future = {hex28(pool): pool_params(item, pool) for pool, item in pending.items()}
    retiring = mapping(pstate["retiring"], hex28, amount)
    if stray := (future.keys() | retiring.keys() | deposits.keys()) - pools.keys():
        raise Bad(f"pool state of unregistered pools: {sorted(stray)}")
    governed = None
    if "currentPParams" in ppups:  # Conway
        shape(ppups, "committee constitution currentPParams futurePParams nextRatifyState "
                     "previousPParams proposals")
        current, previous = ppups["currentPParams"], ppups["previousPParams"]
        governed = governance(ppups["proposals"], delegation["vstate"])
    else:
        shape(ppups, "curPParams futureProposals prevPParams proposals")
        current, previous = ppups["curPParams"], ppups["prevPParams"]
    protocol = {"current": version(current), "previous": version(previous)}

    rows = {"accounts": sorted(account_line(*item) for item in registered.items())}
    stakes = {}
    for name, key in (("mark", "pstakeMark"), ("set", "pstakeSet"), ("go", "pstakeGo")):
        stakes[name], rows[name], held_pools = node_snapshot(snapshots[key], answers["mainnet"])
        if name == "go":
            go_pools = held_pools
    total, output_stakes = output_balances(answers["utxo"])
    stakes["now"], rows["now"] = derived_now(registered, output_stakes, pools, protocol["current"][0])

    update = ledger["possibleRewardUpdate"]
    if update is None:
        # The reward calculation starts after 4k/f slots of the epoch.
        rupd, rows["rewards"] = ("pulsing" if tip["slotInEpoch"] > answers["window"]
                                 else None), []
    else:
        rupd, rows["rewards"] = reward_update(update)

    distribution = shape(ledger["stakeDistrib"], "pdTotalActiveStake unPoolDistr")
    shares = {}
    for pool, entry in distribution["unPoolDistr"].items():
        shape(entry, "individualPoolStake individualPoolStakeVrf", "individualTotalPoolStake")
        share = {"share": ratio(entry["individualPoolStake"]),
                 "vrf": utxo.unhex(entry["individualPoolStakeVrf"], 32).hex()}
        if "individualTotalPoolStake" in entry:
            share["stake"] = amount(entry["individualTotalPoolStake"])
        shares[hex28(pool)] = share

    pots = {"reserves": amount(account_state["reserves"]),
            "treasury": amount(account_state["treasury"]),
            # A late first block can leave a signed balance until the next update.
            "fees": signed(utxo_state["fees"]),
            "deposits": amount(utxo_state["deposited"]),
            "feeSnapshot": signed(snapshots["feeSS"]),
            "rewards": sum(account["reward"] for account in registered.values()),
            "utxo": total}
    if "donation" in utxo_state:
        pots["donation"] = amount(utxo_state["donation"])
    elif governed is None:
        pots["donation"] = 0
    else:  # the CLI JSON of a Conway state leaves donations out
        pots["donation"] = answers["supply"] - sum(
            pots[key] for key in HOLDERS if key != "donation")

    document = {
        "format": FORMAT, "network": answers["network"], "era": tip["era"],
        "point": {"slot": tip["slot"], "hash": tip["hash"]}, "epoch": ledger["lastEpoch"],
        "protocol": protocol,
        "parameters": {"current": parameters(current), "previous": parameters(previous)},
        "nonces": nonces(answers["chain"]),
        "pots": pots,
        "blocks": {name: mapping(ledger[key], hex28, amount) for name, key in
                   (("previous", "blocksBefore"), ("current", "blocksCurrent"))},
        "instantaneous": {
            "reserves": sum(mapping(irwd["iRReserves"], credential, amount).values()),
            "treasury": sum(mapping(irwd["iRTreasury"], credential, amount).values()),
            "deltaReserves": signed(irwd["deltaReserves"]),
            "deltaTreasury": signed(irwd["deltaTreasury"])},
        "accounts": {"registered": len(registered),
                     "delegated": sum(a["pool"] is not None for a in registered.values()),
                     "rewards": sum(a["reward"] for a in registered.values()),
                     "deposits": sum(a["deposit"] for a in registered.values()),
                     "digest": digest(rows["accounts"])},
        "pools": {pool: params | {"deposit": deposits.get(pool, 0),
                                  "retiring": retiring.get(pool), "future": future.get(pool)}
                  for pool, params in pools.items()},
        "snapshots": stakes,
        # An empty distribution has no stake: releases give a placeholder divisor of 0 or 1.
        "distribution": {"total": amount(distribution["pdTotalActiveStake"]) if shares else 0,
                         "pools": shares},
        "rewardUpdate": rupd,
    }
    if governed is not None:
        document["governance"] = governed
    if detail:
        document["rows"] = rows
    internals = {"accounts": registered, "stake": utxo_state["stake"], "rows": rows, "go_pools": go_pools,
                 "output_stakes": output_stakes,
                 "implied": governed is not None and "donation" not in utxo_state}
    return document, internals


# Independent checks

def bech32_encode(prefix, data):
    values, bits, size = [], 0, 0
    for byte in data:
        bits, size = (bits << 8 | byte) & 0xFFF, size + 8
        while size >= 5:
            size -= 5
            values.append(bits >> size & 31)
    if size:
        values.append(bits << (5 - size) & 31)
    expanded = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    check = utxo.polymod(expanded + values + [0] * 6) ^ 1
    values += [check >> 5 * (5 - i) & 31 for i in range(6)]
    return prefix + "1" + "".join(utxo.BECH32[value] for value in values)


def pool_of(item):
    """The CLI gives a pool ID, or, from 11, both encodings of the ID."""
    if isinstance(item, dict):
        text = shape(item, "stakePoolBech32 stakePoolHex")["stakePoolBech32"]
    else:
        text = item
    if not isinstance(text, str):
        raise Bad(f"not a pool id: {text!r}")
    prefix, raw = utxo.bech32(text)
    if prefix != "pool" or len(raw) != 28:
        raise Bad(f"not a pool id: {text}")
    if isinstance(item, dict) and hex28(item["stakePoolHex"]) != raw.hex():
        raise Bad(f"pool id encodings disagree: {text}")
    return raw.hex()


def stake_address(name, mainnet):
    kind, value = name.split(":")
    header = (0xF0 if kind == "script" else 0xE0) | mainnet
    return bech32_encode("stake" if mainnet else "stake_test", bytes([header]) + bytes.fromhex(value))


def sample(registered, size):
    """Up to `size` accounts: those with the largest rewards, then the first ones."""
    richest = sorted(registered, key=lambda name: (-registered[name]["reward"], name))
    chosen = dict.fromkeys(richest[:size // 2] + sorted(registered))
    return list(chosen)[:size]


def require(condition, what, found, expected):
    if not condition:
        raise Bad(f"{what}: {repr(found)[:200]} against {repr(expected)[:200]}")


def checks(document, internals, answers, query, size):
    """Compare the document with other queries; returns the report lines."""
    pots, report = document["pots"], []
    total = sum(pots[key] for key in HOLDERS)
    require(total == answers["supply"] and pots["donation"] >= 0,
            "lovelace against the maximum supply", total, answers["supply"])
    note = (f", of which {pots['donation']} donations implied by this sum (not in the JSON)"
            if internals["implied"] and pots["donation"] else "")
    report.append(f"check supply: {total} lovelace in all pots{note}")

    held = document["accounts"]["deposits"] + sum(
        pool["deposit"] for pool in document["pools"].values())
    if "governance" in document:
        held += (document["governance"]["drepDeposits"]
                 + document["governance"]["proposalDeposits"])
    require(held == pots["deposits"], "deposits in the delegation state", held, pots["deposits"])
    report.append(f"check deposits: {held} lovelace")

    stake = shape(internals["stake"], "credentials", "pointers")  # no pointers in Conway
    node = ({k: v for k, v in mapping(stake["credentials"], credential, amount).items() if v},
            {k: v for k, v in pairs(stake.get("pointers", []), pointer, amount).items() if v})
    derived = internals["output_stakes"]
    if document["protocol"]["current"][0] >= CONWAY_MAJOR:
        derived = derived[0], {}  # Conway no longer tracks the stake of pointers
    require(node == derived, "stake of outputs, node against UTxO set", node, derived)
    report.append(f"check output stake: {len(derived[0])} credentials, {len(derived[1])} "
                  "pointers")

    if answers["snapshot"] is None:
        report.append("check stake-snapshot: unavailable in this era")
    else:
        for name, key in (("mark", "stakeMark"), ("set", "stakeSet"), ("go", "stakeGo")):
            held = {pool: item["stake"]
                    for pool, item in document["snapshots"][name]["pools"].items()}
            other = {hex28(pool): item[key]
                     for pool, item in answers["snapshot"]["pools"].items()}
            require(all(other.get(pool, 0) == coin for pool, coin in held.items())
                    and all(held.get(pool, 0) == coin for pool, coin in other.items()),
                    f"{name} stake per pool, ledger state against stake-snapshot", held, other)
            # Node 11 gives 1 for a total of no stake.
            total, stake = answers["snapshot"]["total"][key], document["snapshots"][name]["stake"]
            require(total == stake or (total, stake) == (1, 0), f"total {name} stake", stake, total)
        report.append(f"check stake-snapshot: mark, set and go of "
                      f"{len(answers['snapshot']['pools'])} pools")

    # stake-distribution is the current snapshot as a share of the circulating supply.
    circulation = answers["supply"] - pots["reserves"]
    held = {pool: item["stake"]
            for pool, item in document["snapshots"]["now"]["pools"].items()}
    other = {pool_of(pool): Fraction(ratio(item))
             for pool, item in answers["distribution"].items()}
    require(all(share == Fraction(held.get(pool, 0), circulation)
                for pool, share in other.items())
            and all(pool in other for pool, coin in held.items() if coin),
            "derived current stake against stake-distribution", held, other)
    report.append(f"check stake-distribution: derived current stake of {len(other)} pools")

    # The stored leader distribution is the set snapshot. In the first epoch of a chain with a
    # genesis staking, before any boundary, it comes from that staking, which is the mark.
    seeded = document["distribution"]["pools"] and not document["snapshots"]["set"]["pools"]
    name = "mark" if seeded else "set"
    total = document["distribution"]["total"]
    held = {pool: item["stake"]
            for pool, item in document["snapshots"][name]["pools"].items() if item["stake"]}
    stored = {pool: Fraction(item["share"]) * total
              for pool, item in document["distribution"]["pools"].items() if item["share"] != "0/1"}
    require(stored == held, f"leader distribution against the {name} snapshot", stored, held)
    report.append(f"check leader distribution: {name} snapshot of {len(held)} pools")

    if answers["pools"] is None:
        report.append("check pool-state: unavailable in this era")
    else:
        listed = mapping(answers["pools"], hex28, lambda item: shape(
            item, "poolParams futurePoolParams retiring"))
        for pool, item in listed.items():
            params = document["pools"].get(pool)
            raw = item["poolParams"]
            if raw is not None and "spsAccountId" in raw:
                active = registered_pool(raw, answers["mainnet"])
                require(params is not None and amount(raw["spsDeposit"]) == params["deposit"],
                        f"pool {pool} deposit", raw["spsDeposit"], params)
            else:
                active = pool_params(raw) if raw is not None else None
            require(params is not None and item["poolParams"] is not None
                    and active == {
                        k: v for k, v in params.items()
                        if k not in ("deposit", "retiring", "future")}
                    and item["retiring"] == params["retiring"]
                    and (item["futurePoolParams"] and pool_params(item["futurePoolParams"], pool))
                    == params["future"], f"pool {pool}, ledger state against pool-state",
                    params, item)
        require(listed.keys() == document["pools"].keys(), "registered pools",
                sorted(document["pools"]), sorted(listed))
        report.append(f"check pool-state: {len(listed)} pools")

    major, minor = document["protocol"]["current"]
    found = shape(answers["parameters"]["protocolVersion"], "major minor")
    require((found["major"], found["minor"]) == (major, minor), "protocol version",
            (major, minor), found)
    found = {name: (ratio if name in RATIOS else amount)(answers["parameters"].get(key))
             for name, key in PARAMETERS.items()}
    held = {name: document["parameters"]["current"][name] for name in PARAMETERS}
    require(found == held, "parameters, ledger state against protocol-parameters", held, found)
    report.append(f"check protocol-parameters: version and {len(found)} parameters")

    registered = internals["accounts"]
    chosen = sample(registered, size)
    checked = 0
    for name in chosen:
        account = registered[name]
        address = stake_address(name, answers["mainnet"])
        found = optional(query, "stake-address-info", "--address", address)
        if found is None:
            break
        [info] = found
        pool = info.get("delegation", info.get("stakeDelegation"))
        deposit = info.get("delegationDeposit", info.get("stakeRegistrationDeposit"))
        found = (info["rewardAccountBalance"], deposit, pool and pool_of(pool))
        expected = (account["reward"], account["deposit"], account["pool"])
        require(found == expected, f"account {name}, ledger state against stake-address-info",
                expected, found)
        checked += 1
    if checked < len(chosen):
        report.append("check stake-address-info: unavailable in this era")
    else:
        report.append(f"check stake-address-info: {checked} of {len(registered)} accounts")

    update = document["rewardUpdate"]
    if isinstance(update, dict):
        rest = update["treasury"] + update["reserves"] + update["total"] - update["fees"]
        require(rest == 0, "reward update moves value out of the pots", rest, 0)
        report.append(f"check reward update: pots and rewards balance ({update['total']} paid)")
    return report


# Commands

def lab_genesis(config):
    """The Shelley genesis of the node configuration."""
    found = re.search(r"^\s*\"?ShelleyGenesisFile\"?\s*:\s*\"?([^\"\s,]+)", config.read_text(),
                      re.M)
    if not found:
        raise Bad(f"no ShelleyGenesisFile in {config}")
    return read_json((config.parent / found[1]).read_bytes())


# cardano-cli 10.x asks these cross-checks of an older ledger as Babbage queries. The document
# comes from the ledger state either way.
CROSS_CHECKS = ("pool-state", "stake-snapshot", "stake-address-info")
BABBAGE_QUERY = re.compile(r"A query from Babbage era was applied to a ledger from a "
                           r"different era: (?:Shelley|Allegra|Mary|Alonzo)\b")


def optional(query, *what):
    """The JSON answer, or None if cardano-cli cannot ask this query in the node's era."""
    try:
        return read_json(query(*what))
    except Bad as error:
        refused = "Specified query era" in str(error) or (
            what[0] in CROSS_CHECKS and BABBAGE_QUERY.search(str(error)))
        if not refused:
            raise
        return None


REFUSED = "This query is not supported in the era"  # cardano-cli 11.7 before Conway


def direct(query, socket, magic, network):
    """`query`, answering from the node itself (n2c) what cardano-cli 11.7 refuses before
    Conway, in the JSON that cardano-cli writes."""
    era = None

    def answer(*what):
        nonlocal era
        try:
            return query(*what)
        except Bad as error:
            if REFUSED not in str(error):
                raise
        era = era or read_json(query("tip"))["era"]
        with n2c.Client(socket, magic) as node:
            data = json.dumps(node_answer(node, era, network, what)).encode()
        if "--out-file" not in what:
            return data
        Path(what[what.index("--out-file") + 1]).write_bytes(data)
        return b""

    return answer


def node_answer(node, era, network, what):
    """What `cardano-cli query what...` writes, from the node's own queries."""
    name = what[0]
    if name == "ledger-state":
        return ledgerstate.new_epoch_state(node.current(era, n2c.NEW_EPOCH_STATE), network)
    if name == "protocol-state":
        return ledgerstate.chain_state(node.current(era, n2c.CHAIN_DEP_STATE))
    if name == "pool-state":
        return ledgerstate.pool_state(node.current(era, n2c.POOL_STATE), network)
    if name == "stake-snapshot":
        return ledgerstate.stake_snapshot(node.current(era, n2c.STAKE_SNAPSHOTS))
    if name == "stake-distribution":
        found = ledgerstate.pool_distribution(node.current(era, n2c.STAKE_DISTRIBUTION))
        return {bech32_encode("pool", bytes.fromhex(pool)): item["individualPoolStake"]
                for pool, item in found["unPoolDistr"].items()}
    if name == "stake-address-info":
        _, raw = utxo.bech32(what[what.index("--address") + 1])
        holder = (raw[0] >> 4 & 1, raw[1:])
        listed, deposits = n2c.account_queries([holder])
        delegations, rewards = node.current(era, listed)
        if holder not in rewards:
            return []
        pool = delegations.get(holder)
        return [{"rewardAccountBalance": rewards[holder],
                 "delegationDeposit": node.current(era, deposits).get(holder),
                 "stakeDelegation": pool and bech32_encode("pool", pool)}]
    raise Bad(f"no query of the node for {name}")


def stock_utxo(stream, network, tip):
    """Reuse only a canonical reference dump for the same exact block."""
    headers, rows = utxo.read_canonical(stream)
    if headers != {"network": network, "point": f"{tip['slot']} {tip['hash']}", "era": tip["era"]}:
        raise Bad("the UTxO dump is not a stock dump at this network, point and era")
    return rows


def ask(query, rows=None):
    """The answers of the node's queries that the document and the checks use. They come from
    stdout, which holds JSON in all releases; --out-file of ledger-state and protocol-state is
    CBOR before cardano-cli 10.11, and stake-distribution prints a table without it."""
    answers = {name: read_json(query(*what)) for name, what in (
        ("ledger", ("ledger-state",)), ("chain", ("protocol-state",)),
        ("parameters", ("protocol-parameters",)))}
    answers["pools"] = optional(query, "pool-state", "--all-stake-pools")
    answers["snapshot"] = optional(query, "stake-snapshot", "--all-stake-pools")
    with tempfile.TemporaryDirectory(prefix="epoch.") as scratch:
        shares, outputs = Path(scratch, "distribution"), Path(scratch, "utxo")
        query("stake-distribution", "--out-file", str(shares))
        answers["distribution"] = read_json(shares.read_bytes())
        # JSON: cardano-cli 10.1 has no CBOR output for UTxO. Only address and coin are used.
        if rows is None:
            query("utxo", "--whole-utxo", "--output-json", "--out-file", str(outputs))
            rows = utxo.from_json(outputs.read_bytes())
        answers["utxo"] = rows
    return answers


def dump_command(args):
    network, config = os.environ.get("REFERENCE_PROFILE"), os.environ.get("REFERENCE_CONFIG")
    if not (network and config):
        raise Bad("dump needs the environment of the lab (REFERENCE_PROFILE, REFERENCE_CONFIG)")
    genesis = lab_genesis(Path(config))
    query = direct(utxo.node_query(args), args.socket or os.environ.get("REFERENCE_SOCKET"),
                   int(args.magic or os.environ.get("REFERENCE_MAGIC", 0)),
                   NETWORK_IDS[genesis["networkId"]])
    tip = utxo.lab_tip(query)
    with args.utxo.open("rb") if args.utxo else nullcontext() as saved:
        answers = ask(query, stock_utxo(saved, network, tip) if saved else None)
        window = 4 * amount(genesis["securityParam"]) / Fraction(genesis["activeSlotsCoeff"])
        answers |= {"tip": tip, "network": network, "window": window,
                    "supply": amount(genesis["maxLovelaceSupply"]),
                    "mainnet": NETWORK_IDS[genesis["networkId"]]}
        document, internals = project(answers, args.detail)
    report = checks(document, internals, answers, query, args.sample)
    if utxo.lab_tip(query)["hash"] != tip["hash"]:
        raise Bad("the tip moved during the queries")
    if args.go_pools:
        with args.go_pools.open("x") as stream:
            json.dump({"network": network, "point": document["point"], "pools": internals["go_pools"]},
                      stream, sort_keys=True)
            stream.write("\n")
    args.out.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n")
    print(f"point slot {tip['slot']} {tip['hash']} epoch {document['epoch']} ({tip['era']})")
    print("\n".join(overview(document)))
    print("\n".join(report))
    return 0


def overview(document):
    """A few lines about the document."""
    pots, stakes = document["pots"], document["snapshots"]
    update = document["rewardUpdate"]
    return [
        f"protocol {'.'.join(map(str, document['protocol']['current']))}, epoch nonce "
        f"{document['nonces']['epoch']}",
        "pots " + ", ".join(f"{key} {value}" for key, value in pots.items()),
        f"accounts {document['accounts']['registered']}, pools {len(document['pools'])}",
        "stake " + ", ".join(f"{name} {stakes[name]['stake']} of {stakes[name]['stakers']}"
                             for name in ("mark", "set", "go", "now")),
        f"reward update {update if not isinstance(update, dict) else update['total']}",
    ]


# Comparison

MISSING = object()


def differences(a, b, path, partial, omitted):
    """(path, A value, B value) of each difference; `partial` ignores what only A has and
    records it in `omitted`."""
    if partial and a == "pulsing":
        omitted.append(f"{path} (pulsing in A)")
        return
    if isinstance(a, dict) and isinstance(b, dict):
        rank = {name: i for i, name in enumerate(SECTIONS)} if not path else {}
        for key in sorted(a.keys() | b.keys(), key=lambda k: (rank.get(k, len(rank)), k)):
            inner = f"{path}.{key}" if path else key
            if key not in b:
                if partial or key == "rows":
                    omitted.append(inner)
                else:
                    yield inner, a[key], MISSING
            elif key not in a:
                if key == "rows":
                    omitted.append(inner)
                else:
                    yield inner, MISSING, b[key]
            else:
                yield from differences(a[key], b[key], inner, partial, omitted)
    elif isinstance(a, list) and isinstance(b, list):
        for i in range(max(len(a), len(b))):
            inner = f"{path}[{i}]"
            yield from differences(a[i] if i < len(a) else MISSING,
                                   b[i] if i < len(b) else MISSING, inner, partial, omitted)
    elif type(a) is not type(b) or a != b:
        yield path, a, b


def load(path):
    document = read_json(Path(path).read_bytes())
    if not isinstance(document, dict) or document.get("format") != FORMAT:
        raise Bad(f"{path} is not a {FORMAT} document")
    return document


def shown(value):
    if value is MISSING:
        return "(absent)"
    return json.dumps(value, default=str, sort_keys=True)[:200]


def compare_command(args):
    a, b = load(args.a), load(args.b)
    for key in ("network", "point"):
        if key in b and a.get(key) != b[key] and not args.any_point:
            raise Bad(f"different {key}: A {a.get(key)}, B {b[key]} (--any-point compares "
                      "anyway)")
    if "point" not in b:
        raise Bad("B names no point")
    for side, document in (("A", a), ("B", b)):
        point = document["point"]
        print(f"{side} {document.get('network', '-')} epoch {document.get('epoch', '-')} "
              f"slot {point['slot']} {point['hash']}")
    omitted = []
    found = list(differences(a, b, "", args.partial, omitted))
    if omitted:
        print(f"not compared ({len(omitted)}): {', '.join(omitted[:20])}"
              + (" ..." if len(omitted) > 20 else ""))
    if not found:
        print("same")
        return 0
    counts = {}
    for path, _, _ in found:
        section = re.split(r"[.\[]", path)[0]
        counts[section] = counts.get(section, 0) + 1
    print(f"differences {len(found)}: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    path, x, y = found[0]
    print(f"first difference {path}: A {shown(x)}, B {shown(y)}")
    for path, x, y in found[1:args.show]:
        print(f"  also {path}: A {shown(x)}, B {shown(y)}")
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    command = commands.add_parser("dump", help="query the reference node and check its answers")
    command.add_argument("--out", type=Path, required=True, help="the document to write")
    command.add_argument("--utxo", type=Path, help="reuse the stock utxo.py dump from the same point")
    command.add_argument("--detail", action="store_true", help="include the digest lines")
    command.add_argument("--go-pools", type=Path, help="also record the pool terms of the reward snapshot")
    command.add_argument("--sample", type=int, default=8,
                         help="accounts to check with stake-address-info")
    utxo.add_node_arguments(command)
    command.set_defaults(run=dump_command)

    command = commands.add_parser("compare", help="count differences, show the first ones")
    command.add_argument("a", help="the reference document")
    command.add_argument("b")
    command.add_argument("--partial", action="store_true",
                         help="check only the fields that B has")
    command.add_argument("--any-point", action="store_true",
                         help="compare documents of different points")
    command.add_argument("--show", type=int, default=5, help="differences to print")
    command.set_defaults(run=compare_command)

    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (Bad, OSError, ValueError, KeyError, IndexError, TypeError,
            subprocess.SubprocessError) as error:
        print(f"epoch: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
