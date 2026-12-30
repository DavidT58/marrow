#!/usr/bin/env python3
"""Exact Ogmios v7.0.0 answers of queryLedgerState/operationalCertificates and
delegateRepresentatives at the tip of the reference lab, from the stock node only, and Marrow's
answers compared with them.

    python3 tools/reference/reference.py --network NAME [--source DIR] --chunks N -- \\
        python3 tools/apilab/special.py --out DIR [--marrow BINARY [--database DIR]]

Stock Ogmios 7.0.0 cannot give them from a node 10.5.3: it decodes a PraosState of 8 fields
(that node writes 7) and asks GetDRepDelegations, which that node does not have, and closes the
connection. The expected answers follow its encoders (server/src/Ogmios/Data/Json/Query.hs) and
the ledger's queryDRepDelegations, on the node's own answers:

- operational certificates: the counters of DebugChainDepState by pool id. The newest block
  headers of the prefix (its last 100 chunks, or back to where every pool has one) must carry the
  same counter for each of their issuers, which checks them without the node.
- delegate representatives (Conway; before, error 2002): GetDRepState (mandate, deposit, anchor,
  reverse delegations), GetDRepStakeDistr (stake) and the DRep of each account of the ledger
  state, which GetFilteredVoteDelegatees must repeat. The delegators of a DRep are the accounts
  that delegate to it, else its reverse delegations. abstain and noConfidence are always listed,
  with delegators only when the distribution holds them.

DIR (new) gets stock.json (those stock answers), ogmios.draft.json and ogmios.manifest.json
(a pack for `workload.py run MANIFEST REPORT --marrow URL --dingo URL --probe`, also as
paired.py --manifest) and, with --marrow, report.json. --marrow starts BINARY on the lab as
tools/apilab/ogmios7.py does (--database: a copy of a closed Marrow database at the point,
without peers) and compares the answers of its Ogmios. Exit status: 0 done and every answer
matches; 1 an answer differs; 2 the stock answers disagree or a query failed.
"""
import argparse
import copy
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

sys.dont_write_bytecode = True  # leave the shared worktree unchanged
sys.path.insert(0, str(Path(__file__).resolve().parent))
import values  # noqa: E402  first: it puts tools/state and tools/reference on the path
import epoch  # noqa: E402
import gov_compare  # noqa: E402  its strict decoders of the DRep queries
import ledgerstate  # noqa: E402
import n2c  # noqa: E402
import ogmios  # noqa: E402
import reference  # noqa: E402
import utxo  # noqa: E402
import workload  # noqa: E402
from utxo import Bad  # noqa: E402

SCHEMA = "marrow-api-special/1"
CERTIFICATES = "queryLedgerState/operationalCertificates"
REPRESENTATIVES = "queryLedgerState/delegateRepresentatives"
# The error of Ogmios v7.0.0 for a query that the era of the tip does not have; it has no data.
UNAVAILABLE = {"code": 2002, "message": "Query unavailable in the current era."}
PREDEFINED = ("abstain", "noConfidence")
BECH32 = {"key": "drep_vkh", "script": "drep_script"}
CONWAY = n2c.ERAS.index("Conway")
# A scan of every block of a mainnet prefix takes many minutes; pools that made no block in
# these newest chunks have their counter from the node only.
HEADER_CHUNKS = 100


def counters(chain_state):
    """{pool key hash: opcert counter} of a decoded DebugChainDepState."""
    version, state = ledgerstate.record(chain_state, 2, "chain dependent state")
    if version == 0 and len(state) in (7, 8):  # Praos; node 11 adds the previous epoch nonce
        found = state[1]
    elif version == 1:  # TPraos, Shelley to Alonzo
        chain = ledgerstate.record(state, 2, "TPraos state")[1]
        protocol = ledgerstate.record(chain, 3, "TPraos chain state")[0]
        found = ledgerstate.record(protocol, 3, "TPraos protocol state")[0]
    else:
        raise Bad(f"unknown chain dependent state, version {version!r}")
    return ledgerstate.mapped(found, ledgerstate.pool_id,
                              lambda issue: ledgerstate.number(issue, "counter"), "counters")


def header_issue(block):
    """(cold key, opcert counter) of the header of a stored block [era, block]; None in Byron."""
    cursor = utxo.Cbor(block)
    cursor.head()  # [era, block]
    if cursor.head()[1] < 2:
        return None
    for _ in range(2):  # the block [header, ...] and the header [body, signature]
        cursor.head()
    size = cursor.head()[1]
    if size not in (10, 15):
        raise Bad(f"a header body of {size} items")
    for _ in range(3):  # block number, slot and previous hash
        cursor.raw()
    key = bytes(utxo.bytestring(cursor.raw(), 32))
    # Praos: VRF key and result, body size and hash, then [hot key, counter, KES period, sigma].
    # TPraos: VRF key, two VRF results, size, hash and hot key, then the counter.
    for _ in range(4 if size == 10 else 6):
        cursor.raw()
    item = cursor.raw()
    return key, utxo.uint(utxo.array(item, 4)[1] if size == 10 else item)


def issued(immutable, chunks, pools):
    """{pool key hash: counter of its newest block}, from the newest of the first `chunks` chunks
    back until each of `pools` has a block, over at most HEADER_CHUNKS chunks."""
    found = {}
    for chunk in reversed(range(max(chunks - HEADER_CHUNKS, 0), chunks)):
        newest = {}
        for _, block in reference.chunk_blocks(immutable, chunk):
            if header := header_issue(block):
                newest[header[0]] = header[1]
        for key, issue in newest.items():
            found.setdefault(values.key_hash(key), issue)
        if pools <= found.keys():
            break
    return found


def delegator(credential):
    found = values.ogmios_drep(credential)
    return {"from": found["from"], "credential": found["id"]}


def representatives(states, distribution, accounts, named=frozenset()):
    """The result of delegateRepresentatives, as Ogmios v7.0.0 merges the node's answers:
    `states` of GetDRepState and `distribution` of GetDRepStakeDistr as gov_compare.py decodes
    them, `accounts` {credential: DRep} of the delegated accounts and `named` the DRep
    credentials of the keys and scripts of the request (none: every DRep)."""
    delegated = {}
    for credential, drep in accounts.items():
        delegated.setdefault(drep, []).append(credential)
    answer = []
    for drep, state in states.items():
        if named and drep not in named:
            continue
        entry = values.ogmios_drep(drep) | {
            "mandate": {"epoch": state["expiry"]},
            "deposit": values.lovelace(state["deposit"]),
            "stake": values.lovelace(distribution.get(drep, 0)),
            "delegators": list(map(delegator, delegated.get(drep) or state["delegators"]))}
        if state["anchor"]:
            entry["metadata"] = state["anchor"]
        answer.append(entry)
    for drep in PREDEFINED:
        listed = delegated.get(drep, []) if drep in distribution else []
        answer.append(values.ogmios_drep(drep) | {
            "stake": values.lovelace(distribution.get(drep, 0)),
            "delegators": list(map(delegator, listed))})
    return answer


def named_filter(states, accounts):
    """(params, named DReps) of a filter that names a DRep with and one without delegators of
    each kind, one of them twice; None without DReps. The first is bech32 in "keys", where its
    prefix gives its kind."""
    delegated, chosen = set(accounts.values()), []
    for kind in ("key", "script"):
        for busy in (True, False):
            found = next((drep for drep in sorted(states) if drep.startswith(f"{kind}:")
                          and (drep in delegated) == busy), None)
            if found:
                chosen.append(found)
    if not chosen:
        return None
    kind, _, hashed = chosen[0].partition(":")
    params = {"keys": [epoch.bech32_encode(BECH32[kind], bytes.fromhex(hashed))], "scripts": []}
    for drep in chosen[1:] + chosen[-1:]:
        kind, _, hashed = drep.partition(":")
        params[f"{kind}s"].append(hashed)
    return params, set(chosen)


def cases(era, stock):
    """(name, method, params, the result of Ogmios v7.0.0 or None for its era error)."""
    counted = {epoch.bech32_encode("pool", bytes.fromhex(pool)): issue
               for pool, issue in stock["counters"].items()}
    found = [("operationalCertificates", CERTIFICATES, None, counted),
             ("operationalCertificates-empty", CERTIFICATES, {}, counted)]
    unknown = "00" * 28
    if era < CONWAY:
        return found + [("delegateRepresentatives", REPRESENTATIVES, None, None),
                        ("delegateRepresentatives-unknown", REPRESENTATIVES,
                         {"keys": [unknown]}, None)]
    states, accounts = stock["drepState"], stock["accounts"]
    filters = [("", None, set()), ("-empty", {"keys": [], "scripts": []}, set()),
               ("-unknown", {"keys": [unknown]}, {f"key:{unknown}"})]
    if keyed := sorted(drep for drep in states if drep.startswith("key:")):
        hashed = keyed[0].removeprefix("key:")
        filters.append(("-other-kind", {"scripts": [hashed]}, {f"script:{hashed}"}))
    if named := named_filter(states, accounts):
        filters.append(("-named", *named))
    return found + [(f"delegateRepresentatives{suffix}", REPRESENTATIVES, params,
                     representatives(states, stock["drepDistr"], accounts, names))
                    for suffix, params, names in filters]


def ledger_accounts(timeout):
    """The accounts of the stock node's ledger state, as epoch.py reads them."""
    query = utxo.node_query(argparse.Namespace(cli=None, socket=None, magic=None, timeout=timeout))
    state = epoch.read_json(query("ledger-state"))["stateBefore"]["esLState"]
    return epoch.accounts(state["delegationState"]["dstate"])


def stock_answers(info, immutable, timeout):
    """The stock node's answers at the tip of the lab (`info`: REFERENCE_READY)."""
    tip = info["tip"]
    era = n2c.ERAS.index(tip["era"])
    if era < n2c.ERAS.index("Shelley"):
        raise Bad("the tip is Byron: serve a longer prefix")
    version = gov_compare.version_of(os.environ["REFERENCE_NODE_RELEASE"])
    with n2c.Client(info["socket"], info["magic"], timeout, version) as node:
        if n2c.decode(node.query([3])) != [tip["slot"], bytes.fromhex(tip["hash"])]:
            raise Bad("the node is not at the tip of the lab")
        pools = counters(node.current(tip["era"], n2c.CHAIN_DEP_STATE))
        headers = issued(immutable, info["chunks"], pools.keys())
        wrong = sorted(pool for pool, issue in headers.items() if pools.get(pool) != issue)
        if wrong:
            raise Bad(f"{len(wrong)} counters of the chain state differ from the newest block "
                      f"headers: {wrong[:5]}")
        found = {"counters": pools, "headerPools": len(headers), "drepState": {},
                 "drepDistr": {}, "accounts": {}}
        if era < CONWAY:
            return found
        found["drepState"] = gov_compare.DECODERS["drepState"](
            node.current(tip["era"], [25, frozenset()]))
        found["drepDistr"] = gov_compare.DECODERS["drepDistr"](
            node.current(tip["era"], [26, frozenset()]))
        registered = ledger_accounts(timeout)
        found["accounts"] = {name: account["drep"] for name, account in registered.items()
                             if account["drep"]}
        asked = frozenset((("key", "script").index(kind), bytes.fromhex(hashed))
                          for kind, _, hashed in (name.partition(":") for name in registered))
        delegatees = gov_compare.DECODERS["delegatees"](node.current(tip["era"], [28, asked]))
        if delegatees != found["accounts"]:
            raise Bad("GetFilteredVoteDelegatees and the ledger state disagree")
    return found


def unordered(method):
    return ["", "/*/delegators"] if method == REPRESENTATIVES else []


def write_pack(folder, info, requests):
    """ogmios.draft.json and the frozen ogmios.manifest.json of the cases."""
    tip = info["tip"]
    draft = values.Draft("ogmios")
    source = (f"tools/apilab/special.py: {info['profile']} at slot {tip['slot']} {tip['hash']} "
              f"from {info['node']} (stock.json) and the block headers; never Marrow or Dingo")
    for name, method, params, expected in requests:
        request = {"method": method} | ({} if params is None else {"params": params})
        draft.add("common", name, source, request, expected, unordered=unordered(method))
        if expected is None:
            draft.requests[name]["expect"]["error_code"] = UNAVAILABLE["code"]
    point = {"slot": tip["slot"], "id": tip["hash"], "height": tip["block"]}
    draft.write(folder, info["profile"], point, source)


def verdict(method, expected, response):
    """"match", or where a response differs from the expected answer."""
    if expected is None:
        if response.get("error") == UNAVAILABLE:
            return "match"
        return (f"expected the error {epoch.shown(UNAVAILABLE)}, got "
                f"{epoch.shown(response.get('error', 'a result'))}")
    if "error" in response:
        return f"error {epoch.shown(response['error'])}"
    entry = {"unordered": unordered(method)}
    want, got = copy.deepcopy(expected), response["result"]
    if workload.digest(want, entry) == workload.digest(got, entry):  # digest sorts the lists
        return "match"
    path, expected_value, value = next(epoch.differences(want, got, "", False, []))
    return (f"differs at {path or '$'}: expected {epoch.shown(expected_value)}, "
            f"got {epoch.shown(value)}")


def marrow_answers(args, info, requests, work):
    """Marrow's response to each case, served on the lab as tools/apilab/ogmios7.py serves it."""
    import builtin_api as api  # tests/, which gov_compare puts on the path

    name, tip = info["profile"], info["tip"]
    config = Path(os.environ["REFERENCE_CONFIG"])
    target = work / "ledger"
    if args.database:
        if not (args.database / "CURRENT").is_file():
            raise Bad("expected a closed Marrow database")
        shutil.copytree(args.database, target)
    topology, sock = work / "topology.json", work / "node.socket"
    topology.write_text(json.dumps(api.relay.topology(name, None if args.database else info["port"])))
    env = None
    if name.startswith("cardano-"):
        env = api.relay.historical_clock(info, work)
        folder = work / "node-config"
        shutil.copytree(config.parent, folder)
        settings = json.loads(config.read_bytes())
        settings["Configuration"].setdefault("Network", {})["PeerSharing"] = False
        config = folder / config.name
        config.write_text(json.dumps(settings))
    command = [args.marrow, "run", "--config", config, "--database-path", target,
               "--host-addr", "127.0.0.1", "--port", str(api.relay.RELAY_PORT),
               "--topology", topology, "--socket-path", sock, "--ogmios-port", str(api.OGMIOS_PORT)]
    with api.relay.running(command, work, "marrow", signal.SIGTERM, env=env) as proc:
        version = gov_compare.version_of(os.environ["REFERENCE_NODE_RELEASE"])
        api.relay.wait_tip(proc, sock, info["magic"], version,
                           [tip["slot"], bytes.fromhex(tip["hash"])], args.timeout)
        deadline = time.monotonic() + 60
        while True:  # its Ogmios may follow the node-to-client socket
            try:
                with ogmios.Session(api.OGMIOS_PORT) as session:
                    answer = session.call("queryLedgerState/tip")
                if answer.get("result") == {"slot": tip["slot"], "id": tip["hash"]}:
                    break
            except (OSError, ogmios.ClientError):
                pass
            api.relay.check_running(proc)
            if time.monotonic() > deadline:
                raise Bad("Marrow's Ogmios does not reach the point")
            time.sleep(0.2)
        with ogmios.Session(api.OGMIOS_PORT, timeout=120) as session:
            answers = {case: session.call(method, params) for case, method, params, _ in requests}
        api.relay.check_running(proc)
    return answers


def run(args):
    ready = os.environ.get("REFERENCE_READY")
    if not ready or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise Bad("run inside tools/reference/reference.py")
    info = json.loads(Path(ready).read_bytes())
    tip = info["tip"]
    args.out.mkdir(parents=True)
    stock = stock_answers(info, Path(os.environ["REFERENCE_IMMUTABLE"]), args.timeout)
    header = {"schema": SCHEMA, "network": info["profile"], "node": info["node"], "point": tip,
              "chunks": info["chunks"]}
    values.write(args.out / "stock.json", header | stock)
    requests = cases(n2c.ERAS.index(tip["era"]), stock)
    write_pack(args.out, info, requests)
    states, accounts = stock["drepState"], stock["accounts"]
    reverse = [(drep, name) for drep, state in states.items() for name in state["delegators"]]
    counts = {"pools": len(stock["counters"]), "poolsInHeaders": stock["headerPools"],
              "dreps": len(states), "delegations": len(accounts),
              "predefinedDelegations": sum(drep in PREDEFINED for drep in accounts.values()),
              "reverseDelegations": len(reverse),
              "staleReverseDelegations": sum(accounts.get(name) != drep for drep, name in reverse)}
    print(f"{info['profile']} {tip['era']} slot {tip['slot']} block {tip['block']}: "
          + ", ".join(f"{value} {key}" for key, value in counts.items()))
    print(f"{len(requests)} cases in {args.out / 'ogmios.manifest.json'}")
    if not args.marrow:
        return 0
    with tempfile.TemporaryDirectory(prefix="special.") as work:
        answers = marrow_answers(args, info, requests, Path(work))
    results = {name: verdict(method, expected, answers[name])
               for name, method, _, expected in requests}
    values.write(args.out / "report.json", header | {
        "marrow_sha256": reference.sha256(args.marrow), "counts": counts, "results": results})
    for name, result in results.items():
        print(f"{name}: {result}")
    return 0 if all(result == "match" for result in results.values()) else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True, help="the new folder of the results")
    parser.add_argument("--marrow", type=Path, help="the marrow executable to compare")
    parser.add_argument("--database", type=Path, help="a closed Marrow database at the point")
    parser.add_argument("--timeout", type=float, default=1800,
                        help="seconds per query, and for Marrow to reach the point")
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (Bad, OSError, ValueError, KeyError, IndexError, TypeError, RuntimeError,
            workload.Refused, ogmios.ClientError, subprocess.SubprocessError) as error:
        print(f"special: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
