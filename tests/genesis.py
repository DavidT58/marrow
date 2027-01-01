#!/usr/bin/env python3
"""Offline acceptance of the launch loader with its diagnostic program, genesischeck.

From the repository root, after `bash scripts/profiles.sh fetch`:

    blood --frozen build genesischeck.main -o OUT
    python3 tests/genesis.py OUT

The harness copies the cached public files of the six profiles into temporary directories, runs
OUT on them, on altered copies and on the configuration rewrites of the labs, and compares the
parameters, including those of `parameters.from_genesis`, with its own reading of the files.
It needs $MARROW_CACHE and no network.
"""
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "fixtures" / "profiles"), str(ROOT / "tools" / "reference")]
import pins  # noqa: E402
import reference  # noqa: E402

# Profiles whose files are swapped with each other. Four of them share network magic 764824073.
PARTNERS = {
    "vector-testnet": "vector-mainnet",
    "vector-mainnet": "vector-testnet",
    "prime-mainnet": "cardano-mainnet",
    "cardano-mainnet": "prime-mainnet",
    "prime-testnet": "cardano-preprod",
    "cardano-preprod": "prime-testnet",
}
HASH_KEYS = {era: f"{era.title()}GenesisHash" for era in pins.ERAS}
FILE_KEYS = {era: f"{era.title()}GenesisFile" for era in pins.ERAS}


class Launch:
    """One profile's files, held in memory; `run` writes them to a fresh directory."""

    def __init__(self, entry):
        self.entry = entry
        root = pins.cache_root() / entry["name"]
        self.config_path = entry["config"]["path"]
        self.files = {pin["path"]: (root / pin["path"]).read_bytes() for pin in pins.artifacts(entry)
                      if pin["path"] != entry["topology"]["path"]}

    def copy(self):
        other = Launch.__new__(Launch)
        other.entry, other.config_path, other.files = self.entry, self.config_path, dict(self.files)
        return other

    @property
    def envelope(self):
        return self.config.lstrip().startswith(b"{")

    @property
    def config(self):
        return self.files[self.config_path]

    @config.setter
    def config(self, value):
        self.files[self.config_path] = value

    def genesis_path(self, era):
        return self.entry["genesis"][era]["path"]

    def genesis(self, era):
        return self.files[self.genesis_path(era)]

    def set_genesis(self, era, data):
        self.files[self.genesis_path(era)] = data

    def edit_envelope(self, edit):
        document = json.loads(self.config)
        edit(document["Configuration"])
        self.config = json.dumps(document, indent=2).encode()

    def setting(self, section, key, value):
        """Set one chain setting where the format of the configuration puts it."""
        if self.envelope:
            self.edit_envelope(lambda c: c.setdefault(section, {}).__setitem__(key, value))
            return
        text = self.config.decode()
        line = f"{key}: {value}"
        text, count = re.subn(rf"(?m)^{key}:.*$", line, text)
        self.config = (text if count else f"{text}\n{line}\n").encode()

    def drop_setting(self, section, key):
        if self.envelope:
            self.edit_envelope(lambda c: c[section].pop(key))
        else:
            self.config, count = re.subn(rb"(?m)^" + key.encode() + rb":.*\n", b"", self.config)
            assert count == 1, f"no {key} to drop"

    def redeclare(self):
        """Declare the hashes that the genesis files have now, as an operator who edits them does."""
        keys = declared(self.config)
        for era in pins.ERAS:
            if HASH_KEYS[era] in keys:
                self.setting("Protocol", HASH_KEYS[era], pins.reference_hash(era, self.genesis(era)))
        if "CheckpointsFileHash" in keys:
            data = self.files[self.entry["checkpoints"]["path"]]
            self.setting("Protocol", "CheckpointsFileHash", pins.reference_hash("conway", data))


def declared(config):
    """The settings of a configuration: flat YAML, flat JSON or the envelope."""
    if config.lstrip().startswith(b"{"):
        document = json.loads(config)
        if "Configuration" not in document:
            return document
    return pins.declared(config)


def expected_files(launch, config, work):
    """The files that the loader returns for `launch`, loaded through the configuration at `config`."""
    keys = declared(launch.config)
    files = {}
    named = [(f"{era}_file", FILE_KEYS[era]) for era in pins.ERAS] + [("checkpoints_file", "CheckpointsFile")]
    for field, key in named:
        if key in keys:
            path = os.path.join(os.path.dirname(config), keys[key])
            digest = hashlib.blake2b((work / path).read_bytes(), digest_size=32).hexdigest()
            files[field] = {"path": path, "blake2b": digest}
        else:
            files[field] = None
    return files


def ratio(value):
    """A genesis ratio, a decimal or {numerator, denominator}, as n/d in lowest terms."""
    exact = Fraction(value["numerator"], value["denominator"]) if isinstance(value, dict) else Fraction(str(value))
    return f"{exact.numerator}/{exact.denominator}"


def expected_mode(launch):
    """cardano-node's consensus mode: the configuration's ConsensusMode, else PraosMode. Node 10.1
    has no consensus modes."""
    if launch.entry["reference"]["node"].startswith("10.1."):
        return None
    return declared(launch.config).get("ConsensusMode", "PraosMode")


def expected_ledger(launch):
    """What `parameters.from_genesis` gives, read from the files without it."""
    shelley, alonzo, conway = (json.loads(launch.genesis(era), parse_float=str)
                               for era in ("shelley", "alonzo", "conway"))
    pp = shelley["protocolParams"]
    names = ("minFeeA", "minFeeB", "maxBlockBodySize", "maxTxSize", "maxBlockHeaderSize", "keyDeposit",
             "poolDeposit", "eMax", "nOpt", "minPoolCost")
    keys = ("min_fee_a", "min_fee_b", "max_block_body_size", "max_tx_size", "max_block_header_size",
            "key_deposit", "pool_deposit", "e_max", "n_opt", "min_pool_cost")
    nonce = pp["extraEntropy"]
    # The ledger orders a PlutusV1 map by parameter, which for these names is their byte order.
    models = {name: values if isinstance(values, list) else [values[key] for key in sorted(values)]
              for name, values in alonzo["costModels"].items()}
    def units(value):
        return [value.get("memory", value.get("exUnitsMem")), value.get("steps", value.get("exUnitsSteps"))]

    prices = alonzo["executionPrices"]
    pool, drep = conway["poolVotingThresholds"], conway["dRepVotingThresholds"]
    constitution, committee = conway["constitution"], conway["committee"]
    members = sorted((0 if key.startswith("scriptHash-") else 1, key.split("-", 1)[1], expires)
                     for key, expires in committee["members"].items())
    return {
        "protocol": {
            **{key: pp[name] for key, name in zip(keys, names)},
            "a0": ratio(pp["a0"]), "rho": ratio(pp["rho"]), "tau": ratio(pp["tau"]),
            "protocol_version": [pp["protocolVersion"]["major"], pp["protocolVersion"]["minor"]],
            "d": ratio(pp["decentralisationParam"]),
            "extra_entropy": "neutral" if nonce["tag"] == "NeutralNonce" else nonce["contents"],
            "min_utxo_value": pp["minUTxOValue"],
        },
        "update_quorum": shelley["updateQuorum"],
        "max_lovelace_supply": shelley["maxLovelaceSupply"],
        "delegates": [[key, value["delegate"], value["vrf"]] for key, value in sorted(shelley["genDelegs"].items())],
        "alonzo": {
            "coins_per_utxo_word": alonzo["lovelacePerUTxOWord"],
            "prices": [ratio(prices.get("priceMemory", prices.get("prMem"))),
                       ratio(prices.get("priceSteps", prices.get("prSteps")))],
            "max_tx_units": units(alonzo["maxTxExUnits"]),
            "max_block_units": units(alonzo["maxBlockExUnits"]),
            "max_value_size": alonzo["maxValueSize"],
            "collateral_percentage": alonzo["collateralPercentage"],
            "max_collateral_inputs": alonzo["maxCollateralInputs"],
            "cost_v1": models["PlutusV1"],
            "cost_v2": models.get("PlutusV2"),
        },
        "conway": {
            "pool_voting_thresholds": [ratio(pool[name]) for name in (
                "motionNoConfidence", "committeeNormal", "committeeNoConfidence", "hardForkInitiation",
                "ppSecurityGroup")],
            "drep_voting_thresholds": [ratio(drep[name]) for name in (
                "motionNoConfidence", "committeeNormal", "committeeNoConfidence", "updateToConstitution",
                "hardForkInitiation", "ppNetworkGroup", "ppEconomicGroup", "ppTechnicalGroup", "ppGovGroup",
                "treasuryWithdrawal")],
            "committee_min_size": conway["committeeMinSize"],
            "committee_max_term_length": conway["committeeMaxTermLength"],
            "gov_action_lifetime": conway["govActionLifetime"],
            "gov_action_deposit": conway["govActionDeposit"],
            "drep_deposit": conway["dRepDeposit"],
            "drep_activity": conway["dRepActivity"],
            "min_fee_ref_script_cost_per_byte": ratio(conway["minFeeRefScriptCostPerByte"]),
            "plutus_v3_cost_model": conway["plutusV3CostModel"],
            "constitution_url": constitution["anchor"]["url"],
            "constitution_data_hash": constitution["anchor"]["dataHash"],
            "constitution_script": constitution.get("script"),
            "committee": [["script" if kind == 0 else "key", digest, str(expires)]
                          for kind, digest, expires in members],
            "committee_threshold": ratio(committee["threshold"]),
        },
    }


def expected_report(launch):
    """The report of an accepted launch, read from the files without the loader."""
    entry = launch.entry
    byron = json.loads(launch.genesis("byron"))
    shelley = json.loads(launch.genesis("shelley"), parse_float=str)
    start = datetime.datetime.fromisoformat(re.sub(r"\.\d+", "", shelley["systemStart"]).replace("Z", "+00:00"))
    k = byron["protocolConsts"]["k"]
    f = Fraction(str(shelley["activeSlotsCoeff"]))
    return {
        "profile": entry["name"],
        "network_magic": shelley["networkMagic"],
        "network_id": shelley["networkId"],
        "requires_network_magic": entry["requires_network_magic"],
        "hard_fork_epochs": {era: entry["hard_fork_epochs"].get(era) for era in pins.FORKS},
        "consensus_mode": expected_mode(launch),
        "system_start": int(start.timestamp()),
        "security_param": shelley["securityParam"],
        "byron_slot_ms": int(byron["blockVersionData"]["slotDuration"]),
        "byron_epoch_slots": 10 * k,
        "shelley_slot_ms": int(Fraction(str(shelley["slotLength"])) * 1000),
        "shelley_epoch_slots": shelley["epochLength"],
        "slots_per_kes_period": shelley["slotsPerKESPeriod"],
        "max_kes_evolutions": shelley["maxKESEvolutions"],
        "active_slots_coeff": f"{f.numerator}/{f.denominator}",
        "pbft_signature_threshold": ratio(entry["pbft_signature_threshold"]),
        "ledger": expected_ledger(launch),
        **{f"{era}_hash": entry["genesis"][era]["hash"] for era in pins.ERAS},
    }


class Harness:
    def __init__(self, binary, work):
        self.binary = binary
        self.work = Path(work)
        self.count = 0
        self.passed = 0
        self.failures = []

    def write(self, launch, directory):
        for path, data in launch.files.items():
            target = directory / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        return directory / launch.config_path

    def fresh(self):
        self.count += 1
        directory = self.work / f"case{self.count}"
        directory.mkdir()
        return directory

    def run(self, config, name=None, manifest=pins.MANIFEST):
        operands = [manifest, config] + ([name] if name else [])
        return subprocess.run([self.binary, *operands], cwd=self.work, capture_output=True, text=True, timeout=60)

    def check(self, label, ok, result):
        if ok:
            self.passed += 1
        else:
            self.failures.append(f"{label}: status {result.returncode} stdout {result.stdout!r} "
                                 f"stderr {result.stderr!r}")

    def accepts(self, label, config, launch, name=None, manifest=pins.MANIFEST):
        expected = {**expected_report(launch), **expected_files(launch, str(config), self.work)}
        result = self.run(config, name, manifest)
        ok = result.returncode == 0 and result.stdout.count("\n") == 1 and json.loads(result.stdout) == expected
        self.check(label, ok, result)

    def refuses(self, label, config, pattern, name=None, manifest=pins.MANIFEST):
        result = self.run(config, name, manifest)
        ok = result.returncode == 1 and re.fullmatch(f"refuse {pattern}\n", result.stdout) is not None
        self.check(label, ok, result)

    def refused(self, label, launch, pattern, name=None, manifest=pins.MANIFEST):
        self.refuses(label, self.write(launch, self.fresh()), pattern, name or launch.entry["name"], manifest)


def names_and_swaps(harness, launches):
    """Each profile loads with and without its name, and never under another name or files."""
    for name, launch in launches.items():
        directory = harness.fresh()
        config = harness.write(launch, directory)
        harness.accepts(f"{name} named", config, launch, name)
        harness.accepts(f"{name} by files", config, launch)
        relative = Path(directory.name) / launch.config_path
        harness.accepts(f"{name} relative config path", relative, launch, name)
        for other in launches:
            if other != name:
                harness.refuses(f"{name} named {other}", config,
                                f"wrong-profile claimed={other} actual={name}", other)
        harness.refuses(f"{name} unknown name", config, "unknown-profile preview", "preview")

        partner = launches[PARTNERS[name]]
        swapped = launch.copy()
        swapped.set_genesis("shelley", partner.genesis("shelley"))
        harness.refused(f"{name} with the {PARTNERS[name]} Shelley genesis", swapped,
                        r"declared-hash path=\S+ field=ShelleyGenesisHash declared=\S+ computed=\S+")
        swapped.redeclare()
        magic = launch.entry["network_magic"] != partner.entry["network_magic"]
        field = "network_magic" if magic else "shelley"
        harness.refused(f"{name} with the {PARTNERS[name]} Shelley genesis, redeclared", swapped,
                        f"mismatch profile={name} field={field}")

        replaced = launch.copy()
        for era in pins.ERAS:
            replaced.set_genesis(era, partner.genesis(era))
        replaced.redeclare()
        same_settings = all(launch.entry[key] == partner.entry[key]
                            for key in ("requires_network_magic", "hard_fork_epochs"))
        if same_settings:
            pattern = f"wrong-profile claimed={name} actual={PARTNERS[name]}"
        else:
            pattern = f"mismatch profile={name} field=network_magic"
        harness.refused(f"{name} with all genesis files of {PARTNERS[name]}", replaced, pattern)


def reverse_members(value):
    if isinstance(value, dict):
        return {key: reverse_members(value[key]) for key in reversed(list(value))}
    return [reverse_members(item) for item in value] if isinstance(value, list) else value


def altered_bytes(harness, launches):
    for name, launch in launches.items():
        for era in ("shelley", "alonzo", "conway"):
            newline = launch.copy()
            data = newline.genesis(era)
            newline.set_genesis(era, data[:-1] if data.endswith(b"\n") else data + b"\n")
            if HASH_KEYS[era] in declared(launch.config):
                harness.refused(f"{name} {era} newline", newline,
                                rf"declared-hash path=\S+ field={HASH_KEYS[era]} declared=\S+ computed=\S+")
                newline.redeclare()
            harness.refused(f"{name} {era} newline, redeclared", newline, f"mismatch profile={name} field={era}")
        crlf = launch.copy()
        crlf.set_genesis("shelley", crlf.genesis("shelley").replace(b"\n", b"\r\n"))
        crlf.redeclare()
        harness.refused(f"{name} CRLF Shelley genesis", crlf, f"mismatch profile={name} field=shelley")

        # The Byron hash covers canonical JSON: the reference accepts other spacing and order.
        respaced = launch.copy()
        document = json.loads(respaced.genesis("byron"))
        reordered = json.dumps(reverse_members(document), indent=1)
        respaced.set_genesis("byron", reordered.encode() + b"\n\n")
        harness.accepts(f"{name} Byron respaced", harness.write(respaced, harness.fresh()), respaced, name)

        changed = launch.copy()
        document["startTime"] += 1
        changed.set_genesis("byron", json.dumps(document).encode())
        harness.refused(f"{name} Byron start time", changed,
                        r"declared-hash path=\S+ field=ByronGenesisHash declared=\S+ computed=\S+")
        changed.redeclare()
        harness.refused(f"{name} Byron start time, redeclared", changed, f"mismatch profile={name} field=byron")


def overrides(harness, launches):
    for name, launch in launches.items():
        forced = launch.copy()
        if launch.entry["hard_fork_epochs"]:
            forced.drop_setting("Testing", "TestBabbageHardForkAtEpoch")
        else:
            forced.setting("Testing", "TestShelleyHardForkAtEpoch", 0)
        harness.refused(f"{name} forced hard forks", forced, f"mismatch profile={name} field=hard_fork_epochs")
        version = launch.copy()
        version.setting("Testing", "TestConwayHardForkAtVersion", 9)
        harness.refused(f"{name} fork at version", version,
                        r"unsupported path=\S+ field=TestConwayHardForkAtVersion")
        flipped = launch.copy()
        magic = launch.entry["requires_network_magic"]
        flipped.setting("Protocol", "RequiresNetworkMagic", "RequiresNoMagic" if magic else "RequiresMagic")
        harness.refused(f"{name} network magic rule", flipped,
                        f"mismatch profile={name} field=requires_network_magic")
        newer = launch.copy()
        if newer.envelope:
            document = json.loads(newer.config)
            document["MinNodeVersion"] = "99.0.0"
            newer.config = json.dumps(document).encode()
        else:
            newer.setting(None, "MinNodeVersion", "99.0.0")
        harness.refused(f"{name} newer MinNodeVersion", newer,
                        f"node-version required=99.0.0 reference={launch.entry['reference']['node']}")

    envelope = launches["cardano-preprod"].copy()
    envelope.setting("Protocol", "TestShelleyHardForkAtEpoch", 0)
    harness.refused("envelope fork in Protocol", envelope, r"misplaced path=\S+ field=TestShelleyHardForkAtEpoch")


def duplicates_and_bounds(harness, launches):
    vector = launches["vector-mainnet"]
    twice = vector.copy()
    twice.config += b"\nRequiresNetworkMagic: RequiresNoMagic\n"
    harness.refused("YAML duplicate setting", twice, r"duplicate path=\S+ key=at line \d+ column \d+")
    preprod = launches["cardano-preprod"].copy()
    preprod.config = preprod.config.replace(b'"ByronGenesisFile"', b'"RequiresNetworkMagic": "RequiresMagic", '
                                            b'"ByronGenesisFile"', 1)
    harness.refused("JSON duplicate setting", preprod, r"duplicate path=\S+ key=at line \d+ column \d+")
    for era in pins.ERAS:
        repeated = vector.copy()
        data = repeated.genesis(era).lstrip()
        first = re.match(rb'\{\s*("(?:[^"\\]|\\.)*")', data)[1]
        repeated.set_genesis(era, b"{" + first + b":0," + data[1:])
        harness.refused(f"{era} duplicate key", repeated, rf"duplicate path=\S+ key={first.decode()[1:-1]}")

    directory = harness.fresh()
    config = harness.write(vector, directory)
    (directory / vector.genesis_path("conway")).unlink()
    harness.refuses("missing genesis file", config,
                    r"read path=\S+genesis\.conway\.json reason=not found", "vector-mainnet")
    (directory / vector.genesis_path("conway")).mkdir()
    harness.refuses("genesis directory", config, r"read path=\S+ reason=a directory", "vector-mainnet")
    harness.refuses("missing configuration", directory / "absent.yaml",
                    r"read path=\S+absent\.yaml reason=not found")

    large = vector.copy()
    large.set_genesis("shelley", large.genesis("shelley") + b" " * (16 * 1024 * 1024))
    harness.refused("oversized genesis", large,
                    r"read path=\S+ reason=not a regular file of at most 16777216 bytes")
    padded = vector.copy()
    padded.config += b"#" * (1024 * 1024)
    harness.refused("oversized configuration", padded,
                    r"read path=\S+ reason=not a regular file of at most 1048576 bytes")

    checkpoints = launches["cardano-mainnet"].copy()
    path = checkpoints.entry["checkpoints"]["path"]
    checkpoints.files[path] += b"\n"
    harness.refused("altered checkpoints", checkpoints,
                    r"declared-hash path=\S+ field=CheckpointsFileHash declared=\S+ computed=\S+")
    checkpoints.redeclare()
    harness.refused("altered checkpoints and matching declaration", checkpoints,
                    r"conflict field=CheckpointsFileHash")


def formats(harness, launches):
    """Flat JSON, the older format, and declared hashes in upper case make the same launch."""
    preprod = launches["cardano-preprod"]
    envelope = json.loads(preprod.config)
    configuration = envelope["Configuration"]
    flat = preprod.copy()
    flat.config = json.dumps({**configuration["Protocol"], **configuration["Consensus"], "Protocol": "Cardano",
                              "MinNodeVersion": envelope["MinNodeVersion"]}, indent="\t").encode()
    harness.accepts("flat JSON", harness.write(flat, harness.fresh()), flat, "cardano-preprod")

    vector = launches["vector-mainnet"]
    upper = vector.copy()
    for era in pins.ERAS:
        upper.setting("Protocol", HASH_KEYS[era], vector.entry["genesis"][era]["hash"].upper())
    harness.accepts("upper-case declared hashes", harness.write(upper, harness.fresh()), upper)


def consensus_settings(harness, launches):
    """The configuration chooses the consensus mode, as in cardano-node; the PBFT threshold must be
    the profile's, after cardano-node's defaults. The lab's rewrites of a configuration change
    neither."""
    for name, launch in launches.items():
        lab = launch.copy()
        if lab.envelope:
            tracing = {"TraceOptions": {"": {"backends": ["Stdout HumanFormatUncoloured"], "severity": "Notice"}}}
            lab.edit_envelope(lambda c: c.__setitem__("HermodTracing", tracing))
        else:
            lab.config = reference.lab_config(lab.config.decode()).encode()
        harness.accepts(f"{name} lab configuration", harness.write(lab, harness.fresh()), lab, name)

        pinned = launch.entry.get("consensus_mode") or "PraosMode"
        other = launch.copy()
        other.setting("Consensus", "ConsensusMode", "PraosMode" if pinned == "GenesisMode" else "GenesisMode")
        harness.accepts(f"{name} other consensus mode", harness.write(other, harness.fresh()), other, name)

        half = launch.copy()
        half.setting("Protocol", "PBftSignatureThreshold", 0.5)
        harness.refused(f"{name} PBFT threshold 0.5", half, "conflict field=PBftSignatureThreshold")

    vector = launches["vector-mainnet"].copy()
    vector.drop_setting("Consensus", "ConsensusMode")
    harness.accepts("vector-mainnet without ConsensusMode", harness.write(vector, harness.fresh()), vector)
    default = launches["prime-mainnet"].copy()
    default.drop_setting("Protocol", "PBftSignatureThreshold")
    harness.refused("prime-mainnet default PBFT threshold", default, "conflict field=PBftSignatureThreshold")
    preprod = launches["cardano-preprod"]
    downgraded = preprod.copy()
    downgraded.drop_setting("Consensus", "ConsensusMode")
    harness.accepts("cardano-preprod without ConsensusMode", harness.write(downgraded, harness.fresh()), downgraded)
    # The envelope format has no threshold: a stated 0.22 is what the node takes anyway.
    stated = preprod.copy()
    stated.setting("Protocol", "PBftSignatureThreshold", 0.22)
    harness.accepts("cardano-preprod envelope threshold 0.22", harness.write(stated, harness.fresh()), stated)


def paths(harness, launches):
    """Genesis paths are relative to the configuration file; absolute paths stay absolute."""
    for name in ("vector-testnet", "cardano-preprod"):
        launch = launches[name]
        for absolute in (False, True):
            directory = harness.fresh()
            harness.write(launch, directory)
            moved = launch.copy()
            for era in pins.ERAS:
                path = launch.genesis_path(era)
                moved.setting("Protocol", FILE_KEYS[era], str(directory / path) if absolute else f"../{path}")
            config = directory / "nested" / Path(launch.config_path).name
            config.parent.mkdir()
            config.write_bytes(moved.config)
            label = f"{name} {'absolute' if absolute else 'parent-relative'} genesis paths"
            harness.accepts(label, config, moved, name)


def alternate_price_fields(harness, launches, manifest):
    """Load each profile with the price and limit fields of recent cardano-cli releases."""
    for name, original in launches.items():
        launch = original.copy()
        alonzo = json.loads(launch.genesis("alonzo"))
        prices = alonzo["executionPrices"]
        prices["priceMemory"] = prices.pop("prMem")
        prices["priceSteps"] = prices.pop("prSteps")
        for key in ("maxTxExUnits", "maxBlockExUnits"):
            units = alonzo[key]
            units["memory"] = units.pop("exUnitsMem")
            units["steps"] = units.pop("exUnitsSteps")
        launch.set_genesis("alonzo", json.dumps(alonzo).encode())
        launch.redeclare()
        pinned = json.loads(json.dumps(manifest))
        launch.entry = pins.profile(pinned, name)
        launch.entry["genesis"]["alonzo"]["hash"] = pins.reference_hash("alonzo", launch.genesis("alonzo"))
        path = harness.fresh() / "manifest.json"
        path.write_text(json.dumps(pinned))
        harness.accepts(f"{name} CLI prices and limits", harness.write(launch, harness.fresh()), launch, name, path)


def conflicts(harness, launches, manifest):
    """A manifest that pins disagreeing Byron and Shelley files still refuses them."""
    vector = launches["vector-mainnet"]
    changes = {
        "protocolMagic": ("byron", lambda g: g["protocolConsts"].__setitem__("protocolMagic", 1)),
        "securityParam": ("byron", lambda g: g["protocolConsts"].__setitem__("k", 2161)),
        "systemStart": ("byron", lambda g: g.__setitem__("startTime", g["startTime"] + 1)),
    }
    for field, (era, change) in changes.items():
        launch = vector.copy()
        document = json.loads(launch.genesis(era))
        change(document)
        launch.set_genesis(era, json.dumps(document).encode())
        launch.redeclare()
        pinned = json.loads(json.dumps(manifest))
        entry = pins.profile(pinned, "vector-mainnet")
        entry["genesis"][era]["hash"] = pins.reference_hash(era, launch.genesis(era))
        path = harness.fresh() / "manifest.json"
        path.write_text(json.dumps(pinned))
        harness.refused(f"pinned disagreement in {field}", launch, f"conflict field={field}", manifest=path)


def program(harness, launches):
    config = harness.write(launches["vector-testnet"], harness.fresh())
    for label, operands, manifest_text in (("usage", [], None), ("unreadable manifest", [config], None),
                                           ("invalid manifest", [config], "{}")):
        path = harness.fresh() / "manifest.json"
        if manifest_text is not None:
            path.write_text(manifest_text)
        arguments = [path, *operands] if operands else []
        result = subprocess.run([harness.binary, *arguments], capture_output=True, text=True, timeout=60)
        harness.check(label, result.returncode == 2 and not result.stdout and bool(result.stderr), result)


def main(argv):
    if len(argv) != 1:
        sys.exit("usage: tests/genesis.py PATH_TO_GENESISCHECK")
    manifest = pins.load_manifest()
    pins.check(manifest)
    launches = {entry["name"]: Launch(entry) for entry in manifest["profiles"]}
    assert sorted(launches) == sorted(PARTNERS), "the manifest does not hold the six profiles"
    with tempfile.TemporaryDirectory() as work:
        harness = Harness(str(Path(argv[0]).resolve()), work)
        names_and_swaps(harness, launches)
        altered_bytes(harness, launches)
        overrides(harness, launches)
        duplicates_and_bounds(harness, launches)
        formats(harness, launches)
        alternate_price_fields(harness, launches, manifest)
        consensus_settings(harness, launches)
        paths(harness, launches)
        conflicts(harness, launches, manifest)
        program(harness, launches)
    for failure in harness.failures:
        print(f"FAIL {failure}", file=sys.stderr)
    if harness.failures:
        sys.exit(1)
    print(f"genesis: {harness.passed} cases passed on the six pinned profiles")


if __name__ == "__main__":
    main(sys.argv[1:])
