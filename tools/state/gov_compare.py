#!/usr/bin/env python3
"""Compare the Conway governance state of the stock node and of Marrow at one ledger point, field
by field, from their node-to-client answers.

    gov_compare.py replay MARROW [--keep DIR]           inside tools/reference/reference.py
    gov_compare.py serve MARROW DATABASE                the same, on a replay just made
    gov_compare.py compare REFERENCE TARGET [--save DIR]
    gov_compare.py dump SOCKET --out FILE

replay replays the reference prefix with MARROW and then serves it: `marrow run` without peers on
that database, compared with the stock node at the tip. serve alone takes a database that the
same MARROW has just replayed to the tip (tests/replay.py keeps one), since `marrow run` answers
from what the replay stored. --keep DIR holds the database and reuses it for the same binary and
tip. MARROW needs its libraries in LD_LIBRARY_PATH.
A side of compare is a node-to-client socket or a dump. Both are asked at --point, else at the tip
of the reference lab, else at the point of the dump or of the reference socket. --release and
--magic default to the reference lab's.

The queries: constitution; gov state (proposals with their votes, committee, parameters and the
pulsing snapshot with its distributions and ratify state); DRep state (expiry, anchor, deposit,
delegators); DRep and SPO distributions; committee members state; vote delegations; account state;
proposals; ratify state; future parameters; the default vote of each pool. Every answer is decoded
in full, so that a difference names its field, and compared byte for byte too. A query that the
target refuses is a difference; one that the reference refuses is an error. The counts of what was
compared follow; a part that is empty on both sides is named as not measured.

Status 0: same, 1: different, 2: error.
"""
import argparse
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path += [str(ROOT / "tools/clients"), str(ROOT / "tests")]
import matrix  # noqa: E402
import n2c  # noqa: E402
from epoch import differences, shown  # noqa: E402
from ledgerstate import coin, hash_of, maybe, number, pool_id  # noqa: E402
from utxo import Bad  # noqa: E402

FORMAT = "marrow-governance/1"
CONWAY = matrix.CONWAY
EMPTY = frozenset()  # For vote delegatees this asks for all on node 11 and none on node 10.
QUERIES = {"constitution": [23], "govState": [24], "drepState": [25, EMPTY],
           "drepDistr": [26, EMPTY], "committeeState": [27, EMPTY, EMPTY, EMPTY],
           "delegatees": [28, EMPTY], "accountState": [29], "spoDistr": [30, EMPTY],
           "proposals": [31, EMPTY], "ratifyState": [32], "futurePParams": [33],
           "delegations": [39, EMPTY]}
DEFAULT_VOTE = 35

# ConwayPParams in ledger order; the keys of a parameter update are these fields but the
# protocol version, from 16 on after minPoolCost.
PPARAMS = ("minFeeA", "minFeeB", "maxBlockBodySize", "maxTxSize", "maxBlockHeaderSize",
           "keyDeposit", "poolDeposit", "poolRetireMaxEpoch", "poolTargetNum", "a0", "rho", "tau",
           "protocolVersion", "minPoolCost", "coinsPerUTxOByte", "costModels", "prices",
           "maxTxExUnits", "maxBlockExUnits", "maxValueSize", "collateralPercentage",
           "maxCollateralInputs", "poolVotingThresholds", "drepVotingThresholds",
           "committeeMinSize", "committeeMaxTermLength", "govActionLifetime", "govActionDeposit",
           "drepDeposit", "drepActivity", "minFeeRefScriptCostPerByte")
UPDATE_KEYS = dict(enumerate(PPARAMS[:12])) | {key: PPARAMS[key - 3] for key in range(16, 34)}
THRESHOLDS = {
    "poolVotingThresholds": ("motionNoConfidence", "committeeNormal", "committeeNoConfidence",
                             "hardFork", "securityGroup"),
    "drepVotingThresholds": ("motionNoConfidence", "committeeNormal", "committeeNoConfidence",
                             "updateConstitution", "hardFork", "networkGroup", "economicGroup",
                             "technicalGroup", "govGroup", "treasuryWithdrawal")}
ACTIONS = (("ParameterChange", "previous", "update", "policy"),
           ("HardForkInitiation", "previous", "version"),
           ("TreasuryWithdrawals", "withdrawals", "policy"),
           ("NoConfidence", "previous"),
           ("UpdateCommittee", "previous", "removed", "added", "threshold"),
           ("NewConstitution", "previous", "constitution"),
           ("InfoAction",))
VOTES = ("no", "yes", "abstain")
MEMBER_STATUS = ("Active", "Expired", "Unrecognized")
NEXT_CHANGE = ("ToBeEnacted", "ToBeRemoved", "NoChangeExpected", "ToBeExpired", "TermAdjusted")


# Decoding, strict: an encoding of another shape is an error, never skipped.

def fields(item, size, what):
    """`item`, an array of `size` elements; a map key arrives as a tuple."""
    if not isinstance(item, (list, tuple)) or len(item) != size:
        raise Bad(f"{what}: not {size} fields: {str(item)[:120]}")
    return item


def pick(names, value, what):
    if type(value) is not int or not 0 <= value < len(names):
        raise Bad(f"{what}: unknown value {value!r}")
    return names[value]


def mapped(item, key, value):
    if not isinstance(item, dict):
        raise Bad(f"not a map: {str(item)[:120]}")
    return {key(name): value(entry) for name, entry in item.items()}


def members_of(items, convert):
    """A set as {member: True}, so that a difference names the member."""
    found = {convert(item): True for item in items}
    if len(found) != len(items):
        raise Bad("a set repeats a member")
    return found


def nullable(item, convert):
    return None if item is None else convert(item)


def ratio(item):
    if not isinstance(item, Fraction):
        raise Bad(f"not a rational: {str(item)[:80]}")
    return f"{item.numerator}/{item.denominator}"


def plain(value):
    if type(value) is int:
        return value
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    return ratio(value)


def script_hash(item):
    return hash_of(item, 28, "script hash")


def credential(item):
    kind, value = fields(item, 2, "credential")
    return f"{pick(('key', 'script'), kind, 'credential')}:{hash_of(value, 28, 'credential')}"


def drep(item):
    if len(item) == 1:
        return {2: "abstain", 3: "noConfidence"}[item[0]]
    return credential(item)


def reward_account(item):
    if not isinstance(item, bytes) or len(item) != 29 or item[0] not in (0xE0, 0xE1, 0xF0, 0xF1):
        raise Bad(f"not a reward account: {item!r}")
    network = ("testnet", "mainnet")[item[0] & 1]
    return f"{network}:{('key', 'script')[item[0] >> 4 & 1]}:{item[1:].hex()}"


def action_id(item):
    tx, index = fields(item, 2, "action id")
    return f"{hash_of(tx, 32, 'action id')}#{number(index, 'action index')}"


def anchor(item):
    url, digest = fields(item, 2, "anchor")
    if not isinstance(url, str):
        raise Bad("an anchor URL is not a text")
    return {"url": url, "hash": hash_of(digest, 32, "anchor hash")}


def constitution(item):
    link, script = fields(item, 2, "constitution")
    return {"anchor": anchor(link), "script": nullable(script, script_hash)}


def committee(item):
    members, threshold = fields(item, 2, "committee")
    return {"members": mapped(members, credential, plain), "threshold": ratio(threshold)}


def roots(item):
    return {purpose: maybe(entry, action_id) for purpose, entry in zip(
        ("parameterChange", "hardFork", "committee", "constitution"),
        fields(item, 4, "enacted roots"))}


def parameter(name, value):
    if name == "costModels":
        return mapped(value, lambda language: f"PlutusV{number(language, 'language') + 1}", plain)
    if names := THRESHOLDS.get(name):
        return dict(zip(names, map(ratio, fields(value, len(names), name))))
    return plain(value)


def parameters(item):
    return {name: parameter(name, value)
            for name, value in zip(PPARAMS, fields(item, len(PPARAMS), "parameters"))}


def parameter_update(item):
    return {UPDATE_KEYS[key]: parameter(UPDATE_KEYS[key], value) for key, value in item.items()}


ACTION_FIELDS = {
    "previous": lambda item: nullable(item, action_id),
    "policy": lambda item: nullable(item, script_hash),
    "update": parameter_update, "version": plain, "threshold": ratio, "constitution": constitution,
    "withdrawals": lambda item: mapped(item, reward_account, coin),
    "removed": lambda item: members_of(item, credential),
    "added": lambda item: mapped(item, credential, plain)}


def action(item):
    name, *keys = pick(ACTIONS, item[0], "governance action")
    values = fields(item, len(keys) + 1, name)[1:]
    return {"type": name} | {key: ACTION_FIELDS[key](value) for key, value in zip(keys, values)}


def votes(item, voter):
    return mapped(item, voter, lambda vote: pick(VOTES, vote, "vote"))


def proposals(items):
    """Governance action states in their order, which ratification follows, by id."""
    found = {}
    for item in items:
        ident, cc, dreps, pools, procedure, proposed, expires = fields(item, 7, "proposal")
        deposit, account, act, link = fields(procedure, 4, "proposal procedure")
        found[action_id(ident)] = {
            "committeeVotes": votes(cc, credential), "drepVotes": votes(dreps, credential),
            "spoVotes": votes(pools, pool_id), "deposit": coin(deposit),
            "returnAddress": reward_account(account), "action": action(act),
            "anchor": anchor(link), "proposedIn": number(proposed, "epoch"),
            "expiresAfter": number(expires, "epoch")}
    if len(found) != len(items):
        raise Bad("a proposal appears twice")
    return {"order": list(found), "actions": found}


def drep_state(item):
    expiry, link, deposit, delegators = fields(item, 4, "DRep state")
    return {"expiry": number(expiry, "expiry"), "anchor": maybe(link, anchor),
            "deposit": coin(deposit), "delegators": members_of(delegators, credential)}


def member_state(item):
    hot, status, expiry, change = fields(item, 4, "committee member")
    tag = pick(("authorized", "none", "resigned"), hot[0], "hot key authorization")
    if tag == "authorized":
        hot = credential(fields(hot, 2, tag)[1])
    elif tag == "resigned":
        hot = {"resigned": maybe(fields(hot, 2, tag)[1], anchor)}
    else:
        fields(hot, 1, tag)
        hot = None
    next_change = pick(NEXT_CHANGE, change[0], "next epoch change")
    if next_change == "TermAdjusted":
        next_change = {next_change: number(fields(change, 2, next_change)[1], "epoch")}
    else:
        fields(change, 1, next_change)
    return {"hot": hot, "status": pick(MEMBER_STATUS, status, "member status"),
            "expiry": maybe(expiry, plain), "nextEpochChange": next_change}


def committee_state(item):
    members, threshold, epoch = fields(item, 3, "committee members state")
    return {"members": mapped(members, credential, member_state),
            "threshold": maybe(threshold, ratio), "epoch": number(epoch, "epoch")}


def ratify_state(item):
    enact, enacted, expired, delayed = fields(item, 4, "ratify state")
    held, rules, current, previous, treasury, withdrawals, enacted_roots = \
        fields(enact, 7, "enact state")
    if type(delayed) is not bool:
        raise Bad("the delay flag is not a boolean")
    return {"enactState": {"committee": maybe(held, committee), "constitution": constitution(rules),
                           "currentPParams": parameters(current),
                           "previousPParams": parameters(previous), "treasury": coin(treasury),
                           "withdrawals": mapped(withdrawals, credential, coin),
                           "roots": roots(enacted_roots)},
            "enacted": proposals(enacted), "expired": members_of(expired, action_id),
            "delayed": delayed}


def future_parameters(item):
    """FuturePParams of the gov state."""
    tag = pick(("none", "definite", "potential"), item[0], "future parameters")
    value = fields(item, 1 if tag == "none" else 2, tag)
    if tag == "none":
        return None
    return {tag: parameters(value[1]) if tag == "definite" else maybe(value[1], parameters)}


def gov_state(item):
    listed, held, rules, current, previous, future, pulsing = fields(item, 7, "gov state")
    enacted_roots, listed = fields(listed, 2, "proposals")
    snapshot, ratified = fields(pulsing, 2, "DRep pulsing state")
    pulsed, drep_distr, drep_states, pool_distr = fields(snapshot, 4, "pulsing snapshot")
    return {"roots": roots(enacted_roots), "proposals": proposals(listed),
            "committee": maybe(held, committee), "constitution": constitution(rules),
            "currentPParams": parameters(current), "previousPParams": parameters(previous),
            "futurePParams": future_parameters(future),
            "pulsing": {"proposals": proposals(pulsed), "drepDistr": mapped(drep_distr, drep, coin),
                        "drepState": mapped(drep_states, credential, drep_state),
                        "poolDistr": mapped(pool_distr, pool_id, coin)},
            "ratify": ratify_state(ratified)}


def account_state(item):
    treasury, reserves = fields(item, 2, "account state")
    return {"treasury": coin(treasury), "reserves": coin(reserves)}


DECODERS = {
    "constitution": constitution, "govState": gov_state, "committeeState": committee_state,
    "drepState": lambda item: mapped(item, credential, drep_state),
    "drepDistr": lambda item: mapped(item, drep, coin),
    "delegatees": lambda item: mapped(item, credential, drep), "accountState": account_state,
    "spoDistr": lambda item: mapped(item, pool_id, coin), "proposals": proposals,
    "ratifyState": ratify_state, "futurePParams": lambda item: maybe(item, parameters),
    "delegations": lambda item: mapped(item, drep, lambda found: members_of(found, credential)),
    "defaultVote": lambda item: pick(("no", "abstain", "noConfidence"), item, "default vote")}


def decode(capture):
    return {name: DECODERS[name.partition("/")[0]](n2c.decode(bytes.fromhex(data)))
            for name, data in capture["replies"].items()}


# Sides

def version_of(release):
    return max(matrix.RELEASES[release].versions)


def capture(socket, magic, release, point, timeout):
    """The replies of the node at `socket` to the governance queries at `point`."""
    version = version_of(release)
    link = matrix.Link(socket, magic, version, timeout, point)
    era = n2c.decode(link.get().query([0, [2, [1]]]))
    if era != CONWAY:
        raise Bad(f"{socket}: the ledger is in era {era}, not Conway")
    replies, refused = {}, {}

    def ask(name, query):
        try:
            replies[name] = link.get().result(CONWAY, query).hex()
        except (OSError, Bad) as error:
            refused[name] = str(error)[:200]
            link.drop()

    for name, query in QUERIES.items():
        if matrix.supported(matrix.RELEASES[release], version, CONWAY, query[0]):
            ask(name, query)
    if "spoDistr" in replies and matrix.supported(matrix.RELEASES[release], version, CONWAY,
                                                  DEFAULT_VOTE):
        for pool in n2c.decode(bytes.fromhex(replies["spoDistr"])):
            ask(f"defaultVote/{pool.hex()}", [DEFAULT_VOTE, pool])
    link.drop()
    return {"format": FORMAT, "release": release, "version": version,
            "point": {"slot": point[0], "hash": point[1].hex()}, "replies": replies,
            "refused": refused}


def is_socket(source):
    return stat.S_ISSOCK(os.stat(source).st_mode)


def load(source):
    found = json.loads(Path(source).read_bytes())
    if not isinstance(found, dict) or found.get("format") != FORMAT:
        raise Bad(f"{source} is not a {FORMAT} dump")
    return found


def node_version(args):
    if args.magic is None or args.release not in matrix.RELEASES:
        raise Bad("a socket needs --magic and --release (or the reference lab)")
    return version_of(args.release)


def point_of(args, reference):
    if args.point:
        slot, _, digest = args.point.partition(":")
        return [int(slot), bytes.fromhex(digest)]
    if "REFERENCE_TIP_SLOT" in os.environ:
        return [int(os.environ["REFERENCE_TIP_SLOT"]),
                bytes.fromhex(os.environ["REFERENCE_TIP_HASH"])]
    if not is_socket(reference):
        point = load(reference)["point"]
        return [point["slot"], bytes.fromhex(point["hash"])]
    version = node_version(args)
    with n2c.Client(reference, args.magic, args.timeout, version) as node:
        return n2c.decode(node.query([3]))


def side(source, args, point):
    if not is_socket(source):
        return load(source)
    node_version(args)
    return capture(source, args.magic, args.release, point, args.timeout)


def save(path, document):
    path.write_text(json.dumps(document, separators=(",", ":")) + "\n")


# Comparison

def measured(found):
    """How much of each part a decoded side holds."""
    live = found.get("govState", {}).get("proposals", {}).get("actions", {})
    ratified = found.get("ratifyState", {})
    dreps = found.get("drepState", {})
    cold = found.get("committeeState", {}).get("members", {}).values()
    return {
        "committee members": len(cold),
        "hot keys": sum(isinstance(member["hot"], str) for member in cold),
        "resignations": sum(isinstance(member["hot"], dict) for member in cold),
        "proposals": len(live),
        "committee votes": sum(len(p["committeeVotes"]) for p in live.values()),
        "DRep votes": sum(len(p["drepVotes"]) for p in live.values()),
        "SPO votes": sum(len(p["spoVotes"]) for p in live.values()),
        "DReps": len(dreps),
        "DRep delegators": sum(len(state["delegators"]) for state in dreps.values()),
        "vote delegations": len(found.get("delegatees", {})),
        "DRep stake entries": len(found.get("drepDistr", {})),
        "pools": len(found.get("spoDistr", {})),
        "enacted": len(ratified.get("enacted", {}).get("order", [])),
        "expired": len(ratified.get("expired", {}))}


def compare(a, b, show):
    """Print the comparison of two captures; 0 if every answer is the same."""
    for key in ("point", "version"):
        if a[key] != b[key]:
            raise Bad(f"different {key}: reference {a[key]}, target {b[key]}")
    if a["refused"]:  # no truth to compare with
        raise Bad(f"the reference refused {dict(list(a['refused'].items())[:show])}")
    left, right = decode(a), decode(b)
    found = list(differences(left, right, "", False, []))
    encoded = [name for name, data in a["replies"].items()
               if b["replies"].get(name, data) != data and left[name] == right[name]]
    print(f"governance at slot {a['point']['slot']} {a['point']['hash']}, node {a['release']}, "
          f"local version {a['version']}")
    theirs = measured(right)
    counts = {what: max(n, theirs[what]) for what, n in measured(left).items()}
    print(f"compared {len(left.keys() & right.keys())} answers: "
          + ", ".join(f"{n} {what}" for what, n in counts.items() if n))
    unasked = [name for name in QUERIES if name not in left and name not in right]
    if empty := [what for what, n in counts.items() if not n] + unasked:
        print(f"not measured, empty or not asked on both sides: {', '.join(empty)}")
    for name, reason in list(b["refused"].items())[:show]:
        print(f"target refused {name}: {reason}")
    if not found and not encoded and not b["refused"]:
        print("same: every field and every byte")
        return 0
    sections = {}
    for difference in found:
        sections.setdefault(re.split(r"[./\[]", difference[0])[0], []).append(difference)
    print(f"different: {len(found)} fields"
          + "".join(f", {name} {len(part)}" for name, part in sections.items()))
    for part in sections.values():
        for path, x, y in part[:show]:
            print(f"  {path}: reference {shown(x)}, target {shown(y)}")
    for name in encoded[:show]:
        print(f"  {name}: the same values in other bytes")
    return 1


# Commands

def compare_command(args):
    if is_socket(args.reference) and is_socket(args.target) \
            and os.path.samefile(args.reference, args.target):
        raise Bad("the reference and the target are one socket")
    point = point_of(args, args.reference)
    a = side(args.reference, args, point)
    b = side(args.target, args, point)
    if args.save:
        args.save.mkdir(parents=True, exist_ok=True)
        save(args.save / "reference.json", a)
        save(args.save / "target.json", b)
    return compare(a, b, args.show)


def dump_command(args):
    point = point_of(args, args.socket)
    document = side(args.socket, args, point)
    save(args.out, document)
    print(f"{len(document['replies'])} answers at slot {point[0]} in {args.out}, "
          f"{len(document['refused'])} refused")
    return 0


def serve(args, marrow, database, work):
    """`marrow run` without peers on `database`, compared with the reference lab's node at its
    tip."""
    import relay  # the process helpers of the relay checks

    reference = os.environ["REFERENCE_SOCKET"]
    topology, socket = work / "topology.json", work / "node.socket"
    topology.write_text(json.dumps(relay.topology(os.environ["REFERENCE_PROFILE"], None)))
    command = [marrow, "run", "--config", os.environ["REFERENCE_CONFIG"], "--topology", topology,
               "--database-path", database, "--socket-path", socket, "--host-addr", "127.0.0.1",
               "--port", str(relay.RELAY_PORT)]
    point = point_of(args, reference)
    with relay.running(command, work, "marrow", signal.SIGTERM) as node:
        relay.wait_tip(node, socket, args.magic, node_version(args), point, args.timeout)
        args.reference, args.target = reference, socket
        return compare_command(args)


def serve_command(args):
    with tempfile.TemporaryDirectory(prefix="gov.") as work:
        return serve(args, args.marrow.resolve(), args.database.resolve(), Path(work))


def replay_command(args):
    """Inside the reference lab: Marrow's replay of the reference prefix, then serve."""
    ready = json.loads(Path(os.environ["REFERENCE_READY"]).read_bytes())
    tip = ready["tip"]
    marrow = args.marrow.resolve()
    with tempfile.TemporaryDirectory(prefix="gov.") as temp:
        work = Path(temp)
        kept = (args.keep or work).resolve()
        database, stamp = kept / "db", kept / "marrow"
        # The database answers from the ledger that replayed it: a kept one is for that binary.
        made_by = f"{matrix.reference.sha256(marrow)} {tip['hash']}\n"
        if database.exists():
            if not stamp.is_file() or stamp.read_text() != made_by:
                raise Bad(f"{database} is not a complete replay of this binary to this tip")
        else:
            kept.mkdir(parents=True, exist_ok=True)
            report = json.loads(subprocess.check_output(
                [marrow, "replay", os.environ["REFERENCE_IMMUTABLE"], "--network",
                 ready["profile"], "--config", os.environ["REFERENCE_CONFIG"], "--database-path",
                 database], timeout=args.timeout))
            if report["tip"] != {key: tip[key] for key in ("slot", "hash", "block")}:
                raise Bad(f"the replay ended at {report['tip']}, the reference at {tip}")
            stamp.write_text(made_by)
        return serve(args, marrow, database, work)


def main(argv=None):
    env = os.environ
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--magic", type=int, default=env.get("REFERENCE_MAGIC"))
    common.add_argument("--release", default=env.get("REFERENCE_NODE_RELEASE"),
                        choices=sorted(matrix.RELEASES), help="the stock node release")
    common.add_argument("--point", help="SLOT:HASH")
    common.add_argument("--timeout", type=float, default=600,
                        help="seconds for the replay, and without data from a node")
    commands = parser.add_subparsers(required=True, metavar="COMMAND")
    for name, run, help_text in (
            ("replay", replay_command, "replay the reference prefix, then compare"),
            ("serve", serve_command, "compare the database of a replay just made"),
            ("compare", compare_command, "compare two sides"),
            ("dump", dump_command, "keep the answers of one node")):
        command = commands.add_parser(name, parents=[common], help=help_text)
        command.set_defaults(run=run)
        if name in ("replay", "serve"):
            command.add_argument("marrow", type=Path, help="the marrow executable")
        if name == "replay":
            command.add_argument("--keep", type=Path,
                                 help="keep the replayed database in DIR and reuse it")
        elif name == "serve":
            command.add_argument("database", type=Path)
        elif name == "compare":
            command.add_argument("reference")
            command.add_argument("target")
        else:
            command.add_argument("socket")
            command.add_argument("--out", type=Path, required=True)
        if name != "dump":
            command.add_argument("--show", type=int, default=10, help="differences per part")
            command.add_argument("--save", type=Path, help="keep both dumps in this folder")
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (Bad, matrix.Failure, OSError, ValueError, ArithmeticError, KeyError, IndexError,
            TypeError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"gov_compare: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
