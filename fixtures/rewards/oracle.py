#!/usr/bin/env python3
"""Writes cases.json: reward updates of random small ledgers, computed with exact fractions.

A transcription of the reference rules, written for comparison with pkg/rewards and independent of
its integer arithmetic: cardano-ledger 526942ec923cff341ade0560740e5f2834e582ee, PulsingReward.hs
(startStep, completeRupd), Rewards.hs (mkPoolRewardInfo, filterRewards, the reward formulas) and
State/SnapShots.hs (maxPool'). Run: python3 fixtures/rewards/oracle.py > fixtures/rewards/cases.json

Credentials are [kind, id] with kind 0 for a script hash and 1 for a key hash, so their order is the
order of the ledger. Pools and pool owners are ids; the test widens every id to a 28-byte hash.
"""

import json
import math
import random
from fractions import Fraction as F

LEADER, MEMBER = 0, 1


def max_pool(a0, n_opt, r, sigma, pledge_share):
    z0 = F(1, n_opt)
    sigma1 = min(sigma, z0)
    p1 = min(pledge_share, z0)
    factor4 = (z0 - sigma1) / z0
    factor3 = (sigma1 - p1 * factor4) / z0
    factor2 = sigma1 + p1 * a0 * factor3
    factor1 = F(r) / (1 + a0)
    return math.floor(factor1 * factor2)


def apparent_performance(d, sigma_a, blocks, total):
    if sigma_a == 0:
        return F(0)
    if d < F(4, 5):
        return F(blocks, max(1, total)) / sigma_a
    return F(1)


def leader_reward(f, cost, margin, s, sigma):
    if f <= cost:
        return f
    return cost + math.floor((f - cost) * (margin + (1 - margin) * s / sigma))


def member_reward(f, cost, margin, t, sigma):
    if f <= cost:
        return 0
    return math.floor((f - cost) * (1 - margin) * t / sigma)


def safe(a, b):
    return F(0) if b == 0 else F(a, b)


def update(case):
    p, e = case["params"], case["epoch"]
    pv = p["pv"]
    d = F(*p["d"]) if p["d"] else F(0)
    rho, tau, a0, f = F(*p["rho"]), F(*p["tau"]), F(*p["a0"]), F(*e["f"])
    blocks = {pool: n for pool, n in case["blocks"]}
    stake = {(k, i): (amount, pool) for k, i, amount, pool in case["stakers"]}
    registered = {(k, i) for k, i in case["registered"]}
    reserves = e["reserves"]

    expected = math.floor((1 - d) * f * e["slots"])
    made = sum(blocks.values())
    eta = F(1) if d >= F(4, 5) else F(made, expected)
    delta_r1 = math.floor(min(F(1), eta) * rho * reserves)
    r_pot = e["fees"] + delta_r1
    delta_t1 = math.floor(tau * r_pot)
    big_r = r_pot - delta_t1
    total = e["max_supply"] - reserves
    active = sum(amount for amount, _ in stake.values()) or 1

    info = {}
    leaders = {}
    for pool in case["pools"]:
        pid = pool["id"]
        if pid not in blocks:
            continue
        owners = set(pool["owners"])
        members = {c: a for c, (a, q) in stake.items() if q == pid}
        pool_stake = sum(members.values())
        own_delegators = {o for o in owners if (1, o) in members}
        owner_stake = sum(members[(1, o)] for o in own_delegators)
        sigma = safe(pool_stake, total)
        pledge_share = F(pool["pledge"], total)
        max_p = (max_pool(a0, p["n_opt"], big_r, sigma, pledge_share)
                 if pool["pledge"] <= owner_stake else 0)
        performance = apparent_performance(d, F(pool_stake, active), blocks[pid], made)
        pool_r = math.floor(performance * max_p)
        margin = F(*pool["margin"])
        info[pid] = (pool_r, pool["cost"], margin, sigma, own_delegators)
        account = tuple(pool["account"])
        if pv > 6 or account in registered:
            amount = leader_reward(pool_r, pool["cost"], margin, safe(owner_stake, total), sigma)
            leaders.setdefault(account, []).append((LEADER, pid, amount))

    rewards = {c: list(rs) for c, rs in leaders.items()}
    for cred, (amount, pid) in stake.items():
        if pid not in info:
            continue
        pool_r, cost, margin, sigma, own_delegators = info[pid]
        r = member_reward(pool_r, cost, margin, F(amount, total), sigma)
        prefilter = pv > 6 or cred in registered
        not_owner = not (cred[0] == 1 and cred[1] in own_delegators)
        if prefilter and not_owner and r != 0:
            rewards.setdefault(cred, []).append((MEMBER, pid, r))

    rows, credits, paid = [], [], 0
    for cred in sorted(rewards):
        rs = sorted(rewards[cred])
        rows += [[cred[0], cred[1], kind, pid, amount] for kind, pid, amount in rs]
        amount = sum(a for _, _, a in (rs if pv > 2 else rs[:1]))
        paid += amount
        if amount:
            credits.append([cred[0], cred[1], amount])
    delta_r = -delta_r1 + (big_r - paid)
    assert delta_t1 + delta_r + paid - e["fees"] == 0
    return {"treasury": delta_t1, "reserves": delta_r, "pot": big_r,
            "rewards": rows, "credits": credits}


def ratio(rng, choices):
    q = F(*rng.choice(choices))
    return [q.numerator, q.denominator]


def amount(rng, scale):
    return rng.choice([rng.randrange(1, 1000), rng.randrange(1, scale), scale // 7, scale])


def scenario(rng):
    supply = rng.choice([45 * 10**15, 3 * 10**15, 10**12, 10**7])
    scale = supply // rng.choice([20, 200, 2000])
    pools = sorted(rng.sample(range(1, 60), rng.randint(1, 5)))
    creds = sorted({(rng.choice([0, 1, 1, 1]), rng.randrange(1, 40)) for _ in range(rng.randint(0, 14))})
    stakers = [[k, i, amount(rng, scale), rng.choice(pools + pools + [61])] for k, i in creds]
    # A reward account that several pools share and that may also delegate: before protocol 3 only
    # the first of its rewards counts.
    shared = list(rng.choice(creds)) if creds and rng.random() < 0.5 else None
    specs = []
    for pid in pools:
        mine = [i for k, i, _, q in stakers if k == 1 and q == pid]
        owners = set(rng.sample(mine, rng.randint(0, len(mine)))) if mine else set()
        if rng.random() < 0.3:
            owners.add(rng.randrange(1, 40))
        owned = sum(a for k, i, a, q in stakers if k == 1 and q == pid and i in owners)
        pledge = rng.choice([0, owned, owned // 2, owned + 1, rng.randrange(0, scale)])
        cost = rng.choice([0, 5, rng.randrange(0, 10**6), 340 * 10**6, scale])
        margin = ratio(rng, [(0, 1), (1, 100), (1, 10), (1, 1), (3, 7), (999, 1000),
                             (123456789, 10**15 + 37), (10**18 - 3, 10**18 + 9)])
        account = shared or (list(rng.choice(creds + [(1, 39), (0, 39)])) if creds else [1, 39])
        specs.append({"id": pid, "pledge": pledge, "cost": cost, "margin": margin,
                      "account": account, "owners": sorted(owners)})
    active = sum(a for _, _, a, _ in stakers)
    reserves = rng.randrange(0, max(1, supply - active - 1))
    blockers = rng.sample(pools, rng.randint(0, len(pools)))
    blocks = sorted([[q, rng.randint(1, rng.choice([3, 300, 20000]))] for q in blockers])
    if rng.random() < 0.15:
        blocks = sorted(blocks + [[70, rng.randint(1, 50)]])
    pv = rng.choice([2, 2, 3, 4, 6, 7, 8, 10])
    d = [] if pv > 6 and rng.random() < 0.7 else ratio(
        rng, [(0, 1), (1, 2), (4, 5), (7, 10), (79, 100), (1, 1)])
    everyone = [list(c) for c in creds] + [[1, 39], [0, 39]]
    registered = sorted(c for c in everyone if rng.random() < 0.8)
    return {
        "params": {"rho": ratio(rng, [(3, 1000), (1, 100000), (21, 10000), (0, 1), (1, 1)]),
                   "tau": ratio(rng, [(1, 5), (1, 1000000), (0, 1), (1, 1)]),
                   "a0": ratio(rng, [(0, 1), (3, 10), (1, 2), (2, 1), (1, 1000000)]),
                   "d": d, "n_opt": rng.choice([1, 3, 100, 500]), "pv": pv},
        "epoch": {"reserves": reserves, "fees": rng.choice([0, rng.randrange(0, 10**9), scale]),
                  "max_supply": supply, "f": ratio(rng, [(1, 20), (1, 4), (9, 10), (1, 1)]),
                  "slots": rng.choice([100, 86400, 432000])},
        "pools": specs, "stakers": stakers, "blocks": blocks, "registered": registered,
    }


def main():
    rng = random.Random(20261230)
    cases = []
    idle = 0
    while len(cases) < 40:
        case = scenario(rng)
        case["want"] = update(case)
        # Keep most cases with member rewards, and a few where only operators or nobody is paid.
        if not any(r[2] == MEMBER for r in case["want"]["rewards"]):
            if idle >= 8:
                continue
            idle += 1
        cases.append(case)
    print(json.dumps(cases, separators=(",", ":")))


if __name__ == "__main__":
    main()
