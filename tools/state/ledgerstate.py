"""The ledger state and the chain dependent state of Shelley to Babbage, as cardano-node 11.2.4
answers DebugNewEpochState and DebugChainDepState (cardano-ledger 8af7a3a9 encodings), in the JSON
shapes that cardano-cli writes for ledger-state, protocol-state, pool-state and stake-snapshot.
The answers come decoded from n2c.decode; only what epoch.py reads is kept. Every record is checked
for its length, so that another encoding is refused."""

from fractions import Fraction

from utxo import Bad

NETWORKS = ("Testnet", "Mainnet")
KINDS = ("keyHash", "scriptHash")
# Positions of the parameters that epoch.py reads, by the number of parameters of the era. The
# rest are keyDeposit 5, poolDeposit 6, eMax 7, nOpt 8, a0 9, rho 10, tau 11.
PPARAMS = {17: {"d": 12, "entropy": 13, "version": 14, "minPoolCost": 16},  # Shelley to Mary
           24: {"d": 12, "entropy": 13, "version": 14, "minPoolCost": 15},  # Alonzo
           22: {"version": 12, "minPoolCost": 13}}  # Babbage


def record(item, size, what):
    if not isinstance(item, list) or len(item) != size:
        found = len(item) if isinstance(item, list) else type(item).__name__
        raise Bad(f"{what}: expected {size} fields, got {found}")
    return item


def number(item, what):
    if type(item) is not int:
        raise Bad(f"{what}: {item!r} is not an integer")
    return item


def hash_of(item, size, what):
    if not isinstance(item, bytes) or len(item) != size:
        raise Bad(f"{what}: not a hash of {size} bytes")
    return item.hex()


def credential(item):
    """A credential (kind, hash) as "keyHash-H" or "scriptHash-H"."""
    kind, value = record(list(item), 2, "credential")
    if kind not in (0, 1):
        raise Bad(f"unknown credential kind {kind!r}")
    return f"{KINDS[kind]}-{hash_of(value, 28, 'credential')}"


def ratio(item):
    """A rational, tag 30 or [numerator, denominator] (shares before Conway)."""
    if isinstance(item, list):
        item = Fraction(*(number(part, "rational") for part in record(item, 2, "rational")))
    if not isinstance(item, (Fraction, int)):
        raise Bad(f"{item!r} is not a rational")
    value = Fraction(item)
    return {"numerator": value.numerator, "denominator": value.denominator}


def maybe(item, convert):
    """A StrictMaybe: [] or [value]."""
    if item == []:
        return None
    return convert(record(item, 1, "optional value")[0])


def nonce(item):
    """NeutralNonce [0] as None, Nonce [1, hash] as hex."""
    if item == [0]:
        return None
    tag, value = record(item, 2, "nonce")
    if tag != 1:
        raise Bad(f"unknown nonce tag {tag!r}")
    return hash_of(value, 32, "nonce")


def mapped(item, key, value, what):
    if not isinstance(item, dict):
        raise Bad(f"{what}: not a map")
    return {key(name): value(entry) for name, entry in item.items()}


def pool_id(item):
    return hash_of(item, 28, "pool id")


def coin(item):
    value = number(item, "coin")
    if value < 0:
        raise Bad(f"negative coin {value}")
    return value


def pool_params(pool, vrf, pledge, cost, margin, account, network, owners):
    """cardano-cli's JSON of pool parameters; relays and metadata are not read."""
    return {"publicKey": pool, "vrf": hash_of(vrf, 32, "VRF key hash"), "pledge": coin(pledge),
            "cost": coin(cost), "margin": ratio(margin), "metadata": None, "relays": [],
            "rewardAccount": {"credential": account, "network": network},
            "owners": [hash_of(owner, 28, "pool owner") for owner in owners]}


def stake_pool_params(item, network=None):
    """An active pool reconstructs its network. A future registration keeps its address."""
    pool, vrf, pledge, cost, margin, account, owners, _, _ = record(item, 9, "pool parameters")
    if not isinstance(account, bytes) or len(account) != 29 or account[0] not in (0xE0, 0xE1, 0xF0, 0xF1):
        raise Bad(f"not a reward account: {account!r}")
    if network is not None and account[0] & 1 != network:
        raise Bad(f"not a reward account of the network: {account!r}")
    holder = (account[0] >> 4 & 1, account[1:])
    return pool_params(pool_id(pool), vrf, pledge, cost, margin, {
        KINDS[holder[0]]: holder[1].hex()}, NETWORKS[account[0] & 1], owners)


def stake_pool_state(pool, item, network):
    """(parameters, deposit) of a StakePoolState."""
    (vrf, bls, pledge, cost, margin, account, owners, _, _, deposit,
     _) = record(item, 11, "pool state")
    if bls != []:
        raise Bad(f"pool {pool}: a BLS key before its era")
    kind, value = record(list(account), 2, "pool reward credential")
    params = pool_params(pool, vrf, pledge, cost, margin,
                         {KINDS[kind]: hash_of(value, 28, "reward account")},
                         NETWORKS[network], owners)
    return params, coin(deposit)


def protocol_params(item):
    """cardano-cli's JSON names of the parameters."""
    if not isinstance(item, list) or len(item) not in PPARAMS:
        raise Bad(f"unknown protocol parameters of {len(item)} fields")
    at = PPARAMS[len(item)]
    major, minor = record(item[at["version"]], 2, "protocol version")
    out = {"protocolVersion": {"major": major, "minor": minor},
           "stakeAddressDeposit": coin(item[5]), "stakePoolDeposit": coin(item[6]),
           "poolRetireMaxEpoch": number(item[7], "eMax"),
           "stakePoolTargetNum": number(item[8], "nOpt"),
           "poolPledgeInfluence": ratio(item[9]), "monetaryExpansion": ratio(item[10]),
           "treasuryCut": ratio(item[11]), "minPoolCost": coin(item[at["minPoolCost"]])}
    if "d" in at:
        out["decentralization"] = ratio(item[at["d"]])
        out["extraPraosEntropy"] = nonce(item[at["entropy"]])
    return out


def accounts(item):
    """ShelleyAccounts [{credential: [pointer, reward, deposit, pool or null]}, pointers]."""
    states, pointers = record(item, 2, "accounts")
    held = {}
    for pointer, holder in pointers.items():
        slot, tx, certificate = record(list(pointer), 3, "pointer")
        held.setdefault(credential(holder), []).append(
            {"slot": slot, "txIndex": tx, "certIndex": certificate})
    out = {}
    for key, entry in states.items():
        _, reward, deposit, pool = record(entry, 4, "account")
        out[credential(key)] = {"reward": coin(reward), "deposit": coin(deposit),
                                "ptr": held.get(credential(key), []), "drep": None,
                                "spool": None if pool is None else pool_id(pool)}
    return {"credentials": out, "pointers": {}}


def snapshot(item, network):
    """SnapShot [{credential: [stake, pool]}, {pool: StakePoolSnapShot}]. Node 11 keeps the
    owners that delegate to the pool and the number of its delegators, not the delegations of
    credentials without stake."""
    active, pools = record(item, 2, "snapshot")
    stake, delegations = {}, {}
    for key, entry in active.items():
        amount, pool = record(entry, 2, "snapshot stake")
        stake[credential(key)] = coin(amount)
        delegations[credential(key)] = pool_id(pool)
    params, delegators = {}, {}
    for key, entry in pools.items():
        pool = pool_id(key)
        (_, _, owners, _, vrf, bls, pledge, cost, margin, count,
         account) = record(entry, 11, "pool snapshot")
        if bls != []:
            raise Bad(f"pool {pool}: a BLS key before its era")
        kind, value = record(list(account), 2, "pool reward credential")
        params[pool] = pool_params(pool, vrf, pledge, cost, margin,
                                   {KINDS[kind]: hash_of(value, 28, "reward account")},
                                   NETWORKS[network], owners)
        delegators[pool] = number(count, "delegators")
    return {"stake": stake, "delegations": delegations, "poolParams": params,
            "delegators": delegators}


def reward_update(item):
    """A StrictMaybe PulsingRewUpdate: null before it starts and while it is computed."""
    update = maybe(item, lambda pulsing: pulsing)
    if update is None or update[0] == 0:
        return None
    tag, complete = record(update, 2, "reward update")
    if tag != 1:
        raise Bad(f"unknown reward update {tag!r}")
    treasury, reserves, rewards, fees, non_myopic = record(complete, 5, "reward update")
    kinds = ("MemberReward", "LeaderReward")

    def reward(entry):
        kind, pool, amount = record(entry, 3, "reward")
        return {"rewardType": kinds[kind], "rewardPool": pool_id(pool),
                "rewardAmount": coin(amount)}

    # The encoding negates deltaR and deltaF.
    return {"deltaT": treasury, "deltaR": -reserves, "deltaF": -fees,
            "rs": mapped(rewards, credential, lambda entries: list(map(reward, entries)), "rewards"),
            "nonMyopic": {"rewardPotNM": coin(record(non_myopic, 2, "non-myopic")[1])}}


def pool_distribution(item):
    """PoolDistr [{pool: [share, stake, VRF key hash]}, total] as cardano-cli's stakeDistrib."""
    pools, total = record(item, 2, "pool distribution")
    out = {}
    for key, entry in pools.items():
        share, stake, vrf = record(entry, 3, "pool share")
        out[pool_id(key)] = {"individualPoolStake": ratio(share),
                             "individualTotalPoolStake": coin(stake),
                             "individualPoolStakeVrf": hash_of(vrf, 32, "VRF key hash")}
    return {"pdTotalActiveStake": coin(total), "unPoolDistr": out}


def new_epoch_state(item, network):
    """The ledger-state JSON of cardano-cli from a NewEpochState."""
    epoch, before, current, state, update, distribution, _ = record(item, 7, "NewEpochState")
    account_state, ledger, snapshots, _ = record(state, 4, "EpochState")
    certificates, utxo_state = record(ledger, 2, "LedgerState")
    pstate, dstate = record(certificates, 2, "CertState")
    _, pools, future, retiring = record(pstate, 4, "PState")
    unified, _, _, instantaneous = record(dstate, 4, "DState")
    utxo, deposited, fees, governance, instant_stake, donation = record(utxo_state, 6, "UTxOState")
    _, _, current_params, previous_params, _ = record(governance, 5, "ShelleyGovState")
    reserves_mir, treasury_mir, delta_reserves, delta_treasury = record(instantaneous, 4, "MIR")
    credential_stake, pointer_stake = record(instant_stake, 2, "instant stake")
    mark, stake_set, go, fee_snapshot = record(snapshots, 4, "SnapShots")
    if utxo != {}:
        raise Bad("the UTxO of the state is not empty: its tables hold it")
    registered = {pool_id(key): stake_pool_state(pool_id(key), entry, network)
                  for key, entry in pools.items()}
    treasury, reserves = record(account_state, 2, "account state")
    return {
        "lastEpoch": number(epoch, "epoch"),
        "blocksBefore": mapped(before, pool_id, coin, "blocks"),
        "blocksCurrent": mapped(current, pool_id, coin, "blocks"),
        "stateBefore": {
            "esAccountState": {"treasury": coin(treasury), "reserves": coin(reserves)},
            "esSnapshots": {
                "pstakeMark": snapshot(record(mark, 3, "mark snapshot")[0], network),
                "pstakeSet": snapshot(record(stake_set, 2, "set snapshot")[0], network),
                "pstakeGo": snapshot(record(go, 1, "go snapshot")[0], network),
                "feeSS": coin(fee_snapshot)},
            "esLState": {
                "utxoState": {
                    "utxo": {}, "deposited": coin(deposited), "fees": coin(fees),
                    "donation": coin(donation),
                    "ppups": {"curPParams": protocol_params(current_params),
                              "prevPParams": protocol_params(previous_params),
                              "proposals": {}, "futureProposals": {}},
                    "stake": {
                        "credentials": mapped(credential_stake, credential, coin, "stake"),
                        "pointers": [[dict(zip(("slot", "txIndex", "certIndex"), pointer)),
                                      coin(amount)] for pointer, amount in pointer_stake.items()]}},
                "delegationState": {
                    "dstate": {
                        "unified": accounts(unified), "fGenDelegs": {}, "genDelegs": {},
                        "irwd": {
                            "iRReserves": mapped(reserves_mir, credential, coin, "MIR"),
                            "iRTreasury": mapped(treasury_mir, credential, coin, "MIR"),
                            "deltaReserves": delta_reserves, "deltaTreasury": delta_treasury}},
                    "pstate": {
                        "stakePoolParams": {pool: params for pool, (params, _) in
                                            registered.items()},
                        "futureStakePoolParams": mapped(
                            future, pool_id, stake_pool_params,
                            "future pools"),
                        "retiring": mapped(retiring, pool_id, coin, "retiring pools"),
                        "deposits": {pool: deposit for pool, (_, deposit) in registered.items()}}}},
            "esNonMyopic": {}},
        "possibleRewardUpdate": reward_update(update),
        "stakeDistrib": pool_distribution(distribution),
    }


def chain_state(item):
    """The protocol-state JSON of cardano-cli: TPraos (version 1) or Praos (version 0)."""
    version, state = record(item, 2, "chain dependent state")
    if version == 1:
        last, chain = record(state, 2, "TPraos state")
        protocol, tick, lab = record(chain, 3, "TPraos chain state")
        counters, evolving, candidate = record(protocol, 3, "protocol state")
        epoch, previous_hash = record(tick, 2, "tickn state")
        return {"csProtocol": [{}, nonce(evolving), nonce(candidate)],
                "csTickn": {"ticknStateEpochNonce": nonce(epoch),
                            "ticknStatePrevHashNonce": nonce(previous_hash)},
                "csLabNonce": nonce(lab), "lastSlot": maybe(last, lambda slot: slot)}
    if version == 0:
        (last, _, evolving, candidate, epoch, _, lab,
         last_epoch_block) = record(state, 8, "Praos state")
        return {"epochNonce": nonce(epoch), "evolvingNonce": nonce(evolving),
                "candidateNonce": nonce(candidate), "labNonce": nonce(lab),
                "lastEpochBlockNonce": nonce(last_epoch_block), "oCertCounters": {},
                "lastSlot": None if last == [0] else record(last, 2, "last slot")[1]}
    raise Bad(f"unknown chain dependent state version {version!r}")


def pool_state(item, network):
    """The pool-state JSON from GetPoolState [parameters, future parameters, retiring,
    deposits]."""
    current, future, retiring, _ = record(item, 4, "pool state")
    listed = {pool_id(key): entry for key, entry in current.items()}
    changes = {pool_id(key): entry for key, entry in future.items()}
    ending = mapped(retiring, pool_id, coin, "retiring pools")
    return {pool: {"poolParams": stake_pool_params(entry, network),
                   "futurePoolParams": stake_pool_params(changes[pool])
                   if pool in changes else None,
                   "retiring": ending.get(pool)} for pool, entry in listed.items()}


def stake_snapshot(item):
    """The stake-snapshot JSON from GetStakeSnapshots [{pool: [mark, set, go]}, totals]."""
    pools, mark, stake_set, go = record(item, 4, "stake snapshots")
    keys = ("stakeMark", "stakeSet", "stakeGo")
    return {"pools": {pool_id(key): dict(zip(keys, map(coin, record(entry, 3, "pool stakes"))))
                      for key, entry in pools.items()},
            "total": dict(zip(keys, map(coin, (mark, stake_set, go))))}
