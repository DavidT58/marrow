#!/usr/bin/env python3
"""Contract checks of Marrow's Ogmios v7.0.0 and Blockfrost (openapi v0.1.93) services.

    contracts.py fetch                        once, with network: the pinned public schemas
    contracts.py catalog [--out FILE]         every node request and response shape
    contracts.py cases [--values FILE] [--out FILE]
                                              requests and expected outcomes of the first routes
    contracts.py check SAMPLES... [--cases FILE] [--require first] [--require cases] [--out FILE]
    contracts.py vectors                      the checker on the upstream Ogmios test vectors

Only fetch uses the network. The other commands read the cache and verify it against pins.json.
The cache is --cache DIR, else $MARROW_CACHE/apilab (default ~/.cache/marrow/m0/apilab). Output
is deterministic JSON. Exit status: 0 pass, 1 findings, 2 usage or input error.

A SAMPLES file is JSON (one object or an array) or JSON Lines. Each sample is one real answer:

    {"api": "ogmios", "request": {...}, "response": {...}, "status": 200}
    {"api": "ogmios", "path": "/health", "status": 200, "body": {...}}
    {"api": "blockfrost", "method": "GET", "path": "/blocks/latest", "query": "count=1",
     "status": 200, "content_type": "application/json", "body": {...}}

request_text, response_text and body_text give the raw text instead of JSON: a request that is
not JSON, or an answer whose duplicate keys must be seen. status is the HTTP status; leave it out
for a WebSocket answer. "case" and "step" name the case of `cases` that produced the sample.
"expect" gives or replaces the expected outcome, for example {"outcome": "error", "code": -32600}.

--values is a JSON object with real chain facts for the cases: block_hash, block_number, slot
(the slot of block_hash), epoch, epoch_slot, tx_hash, output_index, address, unused_address,
asset, policy_id, lab_tx_cbor (only for an isolated lab). Cases without their facts are listed as
unfilled.
"""
import argparse
from collections import Counter, namedtuple
import functools
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent
PINS = HERE / "pins.json"
CATALOG_SCHEMA = "marrow-api-catalog/1"
CASES_SCHEMA = "marrow-api-cases/1"
REPORT_SCHEMA = "marrow-api-check/1"
FINDINGS_PER_SAMPLE = 20

# Where the pinned documents disagree with their own upstream server, or cannot be applied as
# written. The catalog repeats this list.
CORRECTIONS = (
    "ogmios.json RpcError: error.required names the non-existent field 'string' instead of "
    "'message' (server/modules/json-rpc Codec/Json/Rpc.hs)",
    "ogmios.json RewardsProvenance: the delegators items are not wrapped in an object schema; "
    "they are {from, credential, stake} (Data/Json/Query.hs, encodeCredential)",
    "cardano.json RewardTransfer: keys are hex credentials for pre-Conway MIR transfers "
    "(Data/Json/Shelley.hs) and stake addresses for Conway withdrawals (Conway.hs)",
    "ogmios.json ProjectedRewards: the inner keys are bech32 pool ids, not hex (upstream's "
    "draft-04 validator ignores propertyNames; the test vectors show the keys)",
    "Ogmios /health: docs/static/openapi.yaml is version 'nightly' with wrong patterns; the shape "
    "follows Data/Health.hs and Data/Metrics.hs of the pinned commit (nullable fields, the "
    "dijkstra era, 'unknown (N)' for any other network magic)",
    "propertyNames applies only to keys outside 'properties': Value declares 'ada' beside the "
    "policy-id propertyNames pattern",
    "Blockfrost empty_object matches only {}: the spec uses it as the anyOf alternative for a "
    "pool without metadata",
    "cardano.json Genesis<Byron>: it requires a non-existent 'protocolParameters' and types "
    "'updatableParameters' as Shelley parameters; the server emits the Byron parameters there "
    "(Data/Json/Byron.hs encodeGenesisData, encodeProtocolParameters)",
    "cardano.json BootstrapOperationalCertificate: the keys are 64-byte extended keys "
    "(Byron.hs encodeACertificate), not 32-byte VerificationKey",
    "ogmios.json QueryNetworkInvalidGenesis: the 2004 error response (Data/Protocol/"
    "StateQuery.hs) requires 'result' instead of 'error' and is listed as a genesis result",
    "Blockfrost: backend-ryo 97ed267 returns the standard 404 for a DRep without an anchor "
    "and for a proposal without a fetched document on the legacy metadata route "
    "(src/routes/governance/{dreps/drep-id,proposals/tx-hash/cert-index}/metadata.ts)",
    "ogmios.json ScriptExecutionFailure: the data items of a 3010 omit code 3004, which the pinned "
    "server sends for a redeemer whose script context the ledger cannot build, such as for a spent "
    "input (server/src/Ogmios/Data/Json/Ledger/ScriptFailure.hs, ContextError)",
)
OGMIOS_GROUPS = {"findIntersection": "chain-sync", "nextBlock": "chain-sync",
                 "submitTransaction": "transactions", "evaluateTransaction": "transactions",
                 "acquireLedgerState": "acquired-state", "releaseLedgerState": "acquired-state",
                 "acquireMempool": "mempool", "nextTransaction": "mempool",
                 "hasTransaction": "mempool", "sizeOfMempool": "mempool",
                 "releaseMempool": "mempool"}
SESSION_GROUPS = ("chain-sync", "acquired-state", "mempool")  # state of one WebSocket
OGMIOS_EXCLUDED = {
    "queryLedgerState/dump": "writes a file at a client-chosen path on the server (operator debug)",
    "GET /": "built-in HTML dashboard",
}
BLOCKFROST_EXCLUDED_GROUPS = {
    "ipfs": "hosted IPFS service", "metrics": "hosted account usage and billing",
    "nutlink": "third-party Nut.link service",
}
BLOCKFROST_EXCLUDED = {
    "GET /utils/addresses/xpub/{xpub}/{role}/{index}": "wallet key derivation without chain data",
}
# Response fields that come from content outside the chain (token registry, metadata URLs). A node
# has no source for them: they are null, and the optional 'error' objects beside them are absent.
# The {tx_hash}/{cert_index} proposal metadata is the exception: its 'bytes' cannot be null.
OFFCHAIN = {
    "GET /assets/{asset}": ["metadata"],
    "GET /pools/extended": ["metadata.ticker", "metadata.name", "metadata.description",
                            "metadata.homepage"],
    "GET /pools/{pool_id}/metadata": ["ticker", "name", "description", "homepage"],
    "GET /governance/dreps": ["metadata.json_metadata", "metadata.bytes"],
    "GET /governance/dreps/{drep_id}/metadata": ["json_metadata", "bytes"],
    "GET /governance/proposals/{tx_hash}/{cert_index}/metadata": ["json_metadata", "bytes"],
    "GET /governance/proposals/{gov_action_id}/metadata": ["json_metadata", "bytes"],
}
# ROADMAP A1 starts with tip, parameters, UTxOs and acquired state; A2 with these groups.
FIRST_OGMIOS = ("queryNetwork/tip", "queryNetwork/blockHeight", "queryLedgerState/tip",
                "queryLedgerState/protocolParameters", "queryLedgerState/utxo",
                "acquireLedgerState", "releaseLedgerState")
FIRST_BLOCKFROST_GROUPS = ("blocks", "transactions", "addresses", "assets")
VALUE_TYPES = {"block_hash": str, "block_number": int, "slot": int, "epoch": int,
               "epoch_slot": int, "tx_hash": str, "output_index": int, "address": str,
               "unused_address": str, "asset": str, "policy_id": str, "lab_tx_cbor": str}


class Failure(Exception):
    pass


Problem = namedtuple("Problem", "kind path detail")  # kind: missing extra type value request ...


def log(message):
    print(f"contracts: {message}", file=sys.stderr, flush=True)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# The pinned documents: fetch with the network, then read offline.

def load_pins():
    return json.loads(PINS.read_bytes())


def cache_root(option):
    if option:
        return Path(option)
    return Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0") / "apilab"


def source_folder(cache, pins, name):
    return cache / f"{name}-{pins['sources'][name]['commit'][:12]}"


def download(url):
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    part.write_bytes(data)
    part.replace(path)


def tree_digest(root, prefixes):
    """The SHA-256 of the `sha256sum` lines of every file below the prefixes, in byte order."""
    names = sorted(path.relative_to(root).as_posix() for prefix in prefixes
                   for path in (root / prefix).rglob("*") if path.is_file())
    return sha256("".join(f"{sha256((root / name).read_bytes())}  {name}\n"
                          for name in names).encode())


def fetch_tree(target, url, tree):
    """The files below the tree paths of a repository archive, if they match the tree digest."""
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target) as stage:
        stage = Path(stage)
        with tarfile.open(fileobj=io.BytesIO(download(url)), mode="r:gz") as archive:
            for member in archive:
                name = member.name.partition("/")[2]  # below the top folder of the archive
                if member.isfile() and any(name.startswith(p + "/") for p in tree["paths"]):
                    if ".." in Path(name).parts:
                        raise Failure(f"{url}: unsafe member {member.name}")
                    write(stage / name, archive.extractfile(member).read())
        if tree_digest(stage, tree["paths"]) != tree["sha256"]:
            raise Failure(f"{url}: {tree['paths']} do not have the pinned SHA-256")
        for prefix in tree["paths"]:
            shutil.rmtree(target / prefix, ignore_errors=True)
            (target / prefix).parent.mkdir(parents=True, exist_ok=True)
            (stage / prefix).rename(target / prefix)


def fetch(cache, pins):
    for name, source in pins["sources"].items():
        target = source_folder(cache, pins, name)
        raw = f"https://raw.githubusercontent.com/{source['repository']}/{source['commit']}/"
        for file, digest in source["files"].items():
            path = target / file
            if path.is_file() and sha256(path.read_bytes()) == digest:
                continue
            log(f"fetch {raw}{file}")
            data = download(raw + file)
            if sha256(data) != digest:
                raise Failure(f"{raw}{file} does not have the pinned SHA-256")
            write(path, data)
        tree = source.get("tree")
        if tree and tree_digest(target, tree["paths"]) != tree["sha256"]:
            url = f"https://github.com/{source['repository']}/archive/{source['commit']}.tar.gz"
            log(f"fetch {url}")
            fetch_tree(target, url, tree)


def pinned(cache, pins, name, file):
    """The bytes of a fetched document, only if they still have the pinned digest."""
    path = source_folder(cache, pins, name) / file
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        raise Failure(f"{path} is missing: run `contracts.py fetch`") from None
    if sha256(data) != pins["sources"][name]["files"][file]:
        raise Failure(f"{path} does not have the pinned SHA-256: delete it and fetch again")
    return data


# A strict checker for the JSON Schema keywords that these two documents use.

KEYWORDS = frozenset("$ref type nullable enum format pattern minLength maxLength minimum maximum "
                     "required properties additionalProperties propertyNames items minItems "
                     "maxItems oneOf anyOf allOf".split())
ANNOTATIONS = frozenset("title name description example examples default deprecated "
                        "contentEncoding definitions $schema $id".split())


def is_integer(value):
    return (isinstance(value, int) and not isinstance(value, bool)
            or isinstance(value, float) and value.is_integer())


TYPES = {"null": lambda v: v is None, "boolean": lambda v: isinstance(v, bool),
         "integer": is_integer,
         "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
         "string": lambda v: isinstance(v, str), "array": lambda v: isinstance(v, list),
         "object": lambda v: isinstance(v, dict)}


def kind(value):
    return {type(None): "null", bool: "boolean", int: "integer", float: "number", str: "string",
            list: "array", dict: "object"}[type(value)]


def brief(value):
    text = json.dumps(value)
    return text if len(text) <= 80 else text[:77] + "..."


def same(left, right):
    """JSON equality: 1, 1.0 and true are different values."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(same(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(map(same, left, right))
    return left == right


@functools.lru_cache(maxsize=None)
def ecma(pattern):
    # An ECMA `$` is the end of the string; a Python `$` also matches before a final newline.
    return re.compile(re.sub(r"(?<!\\)\$", r"\\Z", pattern))


def score(problems, path):
    """Rank failed alternatives, lowest first: a wrong type, a wrong discriminator, then the
    members missing or unknown at the value's own level (an alternative for another message
    fails there); problems deeper in the value only break ties."""
    direct = path + "."

    def own(problem):
        name = problem.path.removeprefix(direct)
        return problem.path.startswith(direct) and "." not in name and "[" not in name

    return (any(p.kind == "type" and p.path == path for p in problems),
            sum(p.kind == "value" and own(p) for p in problems),
            sum(p.kind in ("missing", "extra") and own(p) for p in problems),
            len(problems))


class Schemas:
    """Documents by file name; `base` is the document of a reference without a file."""

    def __init__(self, documents):
        self.documents = documents

    def resolve(self, ref, base):
        file, _, pointer = ref.partition("#")
        file = file or base
        node = self.documents[file]
        for part in pointer.split("/")[1:]:
            part = part.replace("~1", "/").replace("~0", "~")
            node = node[int(part)] if isinstance(node, list) else node[part]
        return node, file

    def problems(self, value, schema, base, path="$", closed=True):
        """Every violation. With `closed`, a key that no schema declares is `extra`."""
        out = []
        self._walk(value, schema, base, path, closed, out)
        return out

    def _walk(self, value, schema, base, path, closed, out):
        unknown = schema.keys() - KEYWORDS - ANNOTATIONS
        if unknown:
            raise Failure(f"unsupported schema keywords {sorted(unknown)}")
        if "$ref" in schema:  # draft-07 and OpenAPI 3.0 ignore its siblings
            target, file = self.resolve(schema["$ref"], base)
            self._walk(value, target, file, path, closed, out)
            return
        if value is None and schema.get("nullable"):
            return
        types = schema.get("type")
        if types is not None:
            types = [types] if isinstance(types, str) else types
            if not any(TYPES[t](value) for t in types):
                out.append(Problem("type", path, f"expected {'|'.join(types)}, got {kind(value)}"))
                return
        if "enum" in schema and not any(same(value, item) for item in schema["enum"]):
            out.append(Problem("value", path, f"{brief(value)} is not in {brief(schema['enum'])}"))
        if isinstance(value, str):
            if not schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", math.inf):
                out.append(Problem("value", path, f"length {len(value)} is out of bounds"))
            if "pattern" in schema and not ecma(schema["pattern"]).search(value):
                out.append(Problem("value", path, f"{brief(value)} does not match "
                                                  f"{schema['pattern']}"))
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            if not schema.get("minimum", -math.inf) <= value <= schema.get("maximum", math.inf):
                out.append(Problem("value", path, f"{brief(value)} is out of bounds"))
        elif isinstance(value, list):
            if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", math.inf):
                out.append(Problem("value", path, f"{len(value)} items are out of bounds"))
            if "items" in schema:
                for index, item in enumerate(value):
                    self._walk(item, schema["items"], base, f"{path}[{index}]", closed, out)
        elif isinstance(value, dict):
            self._object(value, schema, base, path, closed, out)
        for branch in schema.get("allOf", ()):  # the siblings declare the other keys
            self._walk(value, branch, base, path, False, out)
        for keyword in ("oneOf", "anyOf"):
            if keyword in schema:
                self._branches(value, schema[keyword], keyword, base, path, closed, out)

    def _object(self, value, schema, base, path, closed, out):
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties")
        composed = any(key in schema for key in ("allOf", "anyOf", "oneOf"))
        for key in schema.get("required", ()):
            if key not in value:
                out.append(Problem("missing", f"{path}.{key}", "required field"))
        for key, item in value.items():
            at = f"{path}.{key}"
            if key in properties:
                self._walk(item, properties[key], base, at, closed, out)
                continue
            if "propertyNames" in schema:
                self._walk(key, schema["propertyNames"], base, f"{at}(name)", closed, out)
            if isinstance(additional, dict):
                self._walk(item, additional, base, at, closed, out)
            elif additional is False or (additional is None and closed and properties
                                         and not composed):
                out.append(Problem("extra", at, "field not in the schema"))

    def _branches(self, value, branches, keyword, base, path, closed, out):
        results = [(self.problems(value, branch, base, path, closed), branch)
                   for branch in self._tagged(value, branches, base)]
        matches = sum(not found for found, _ in results)
        if not matches:
            found, branch = min(results, key=lambda result: score(result[0], path))
            if title := self._title(branch, base):  # say which shape the problems are against
                found = [p if "[against " in p.detail else
                         p._replace(detail=f"{p.detail} [against {title}]") for p in found]
            out.extend(found)
        elif matches > 1 and keyword == "oneOf":
            out.append(Problem("value", path, f"matches {matches} oneOf alternatives"))

    def _title(self, schema, base):
        while "$ref" in schema:
            schema, base = self.resolve(schema["$ref"], base)
        return schema.get("title")

    def _tagged(self, value, branches, base):
        """The alternatives whose enum discriminators admit the value, else all of them."""
        if not isinstance(value, dict):
            return branches

        def admits(branch):
            while "$ref" in branch:
                branch, _ = self.resolve(branch["$ref"], base)
            return all(any(same(value[key], e) for e in schema["enum"])
                       for key, schema in branch.get("properties", {}).items()
                       if key in value and "enum" in schema)

        return [branch for branch in branches if admits(branch)] or branches


# The two contracts.

def health_schema():
    """Ogmios v7.0.0 GET /health as Data/Health.hs and Data/Metrics.hs encode it."""
    count = {"type": "integer", "minimum": 0}
    time = {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"}

    def record(**fields):
        return {"type": "object", "additionalProperties": False, "required": list(fields),
                "properties": fields}

    return record(
        startTime=time,
        lastKnownTip={"oneOf": [
            record(slot=count, id={"type": "string", "pattern": "^[0-9a-f]{64}$"}, height=count),
            {"type": "string", "enum": ["origin"]}]},
        lastTipUpdate={**time, "nullable": True},
        networkSynchronization={"type": "number", "minimum": 0, "maximum": 1, "nullable": True},
        currentEra={"type": "string", "nullable": True, "enum": [
            "byron", "shelley", "allegra", "mary", "alonzo", "babbage", "conway", "dijkstra"]},
        metrics=record(
            runtimeStats=record(maxHeapSize=count, currentHeapSize=count, cpuTime=count,
                                gcCpuTime=count),
            activeConnections=count, totalConnections=count,
            sessionDurations=record(mean={"type": "number"}, min={"type": "number"},
                                    max={"type": "number"}),
            totalMessages=count, totalUnrouted=count),
        connectionStatus={"type": "string", "enum": ["connected", "disconnected"]},
        currentEpoch={**count, "nullable": True},
        slotInEpoch={**count, "nullable": True},
        version={"type": "string"},
        network={"type": "string", "nullable": True, "pattern":
                 r"^(mainnet|preprod|preview|sanchonet|catastrophically-broken-testnet"
                 r"|unknown \([0-9]+\))$"})


class Ogmios:
    """The JSON-RPC methods of ogmios.json: request, result and error shapes of each."""

    def __init__(self, ogmios, cardano):
        rpc = ogmios["properties"]["RpcError"]
        rpc["properties"]["error"]["required"] = ["code", "message"]
        pools = ogmios["definitions"]["RewardsProvenance"]["properties"]["stakePools"]
        delegators = pools["additionalProperties"]["properties"]["delegators"]
        fields = delegators["items"]
        delegators["items"] = {"type": "object", "additionalProperties": False,
                               "required": list(fields), "properties": fields}
        transfer = cardano["definitions"]["RewardTransfer"]
        transfer["propertyNames"] = {"pattern": "^([0-9a-f]{56}|stake(_test)?1[0-9a-z]+)$"}
        rewards = ogmios["definitions"]["ProjectedRewards"]["additionalProperties"]
        rewards["propertyNames"] = {"$ref": "cardano.json#/definitions/StakePoolId"}
        byron = cardano["definitions"]["Genesis<Byron>"]
        byron["required"] = ["updatableParameters" if name == "protocolParameters" else name
                             for name in byron["required"]]
        byron["properties"]["updatableParameters"] = {
            "$ref": "cardano.json#/definitions/BootstrapProtocolParameters"}
        certificate = cardano["definitions"]["BootstrapOperationalCertificate"]["properties"]
        for role in ("issuer", "delegate"):
            certificate[role]["properties"]["verificationKey"] = {
                "$ref": "cardano.json#/definitions/ExtendedVerificationKey"}
        # The data items of a 3010 also carry the 3004 of EvaluateTransactionFailure.
        evaluation = ogmios["definitions"]["EvaluateTransactionFailure"]["oneOf"]
        ogmios["definitions"]["ScriptExecutionFailure"]["oneOf"].append(next(
            b for b in evaluation if b.get("properties", {}).get("code", {}).get("enum") == [3004]))
        ogmios["properties"]["QueryNetworkInvalidGenesis"]["required"] = [
            "jsonrpc", "method", "error"]
        genesis = ogmios["properties"]["QueryNetworkGenesisConfigurationResponse"]["properties"]
        genesis["result"] = genesis["result"]["oneOf"][1]  # an error response is not a result
        self.schemas = Schemas({"ogmios.json": ogmios, "cardano.json": cardano})
        self.rpc_error = (rpc, "ogmios.json#/properties/RpcError")
        self.requests, results, errors = {}, {}, {}
        for name, schema in ogmios["properties"].items():
            for leaf, pointer in self._leaves(schema, f"ogmios.json#/properties/{name}"):
                fields = leaf["properties"]
                for method in fields.get("method", {}).get("enum", ()):
                    if "error" in fields:
                        errors.setdefault(method, {})[pointer] = leaf
                    elif "result" in fields:
                        results.setdefault(method, {})[pointer] = leaf
                    else:
                        self.requests[method] = (leaf, pointer)
        self.results = {method: list(found.items()) for method, found in results.items()}
        self.errors = {method: list(found.items()) for method, found in errors.items()}
        self.groups = {method: self.group(method) for method in self.requests}
        self.health = health_schema()

    @staticmethod
    def group(method):
        if method.startswith("queryLedgerState/"):
            return "ledger-state"
        if method.startswith("queryNetwork/"):
            return "network"
        return OGMIOS_GROUPS[method]  # a new method needs a group

    def _leaves(self, schema, pointer):
        """The single message shapes below a property, with their reference."""
        if "$ref" in schema:
            target, _ = self.schemas.resolve(schema["$ref"], "ogmios.json")
            yield from self._leaves(target, schema["$ref"])
        elif "properties" in schema:
            yield schema, pointer
        else:
            for keyword in ("oneOf", "anyOf"):
                for index, branch in enumerate(schema.get(keyword, ())):
                    yield from self._leaves(branch, f"{pointer}/{keyword}/{index}")

    def codes(self, schema, base="ogmios.json"):
        """{code: title} of the error codes that a schema of an error object declares."""
        if "$ref" in schema:
            return self.codes(*self.schemas.resolve(schema["$ref"], base))
        found = {}
        for keyword in ("oneOf", "anyOf"):
            for branch in schema.get(keyword, ()):
                found.update(self.codes(branch, base))
        for code in schema.get("properties", {}).get("code", {}).get("enum", ()):
            found[code] = schema.get("title", "")
        return found

    def best(self, value, shapes):
        """The problems of the closest shape; none when one of them admits the value."""
        found = [self.schemas.problems(value, schema, "ogmios.json") for schema in shapes]
        return min(found, key=lambda problems: score(problems, "$"))

    def response_problems(self, response, method):
        """(outcome, error code, problems) of a JSON-RPC response to a method."""
        if not isinstance(response, dict):
            return None, None, [Problem("protocol", "$", "the response is not a JSON object")]
        if ("result" in response) == ("error" in response):
            return None, None, [Problem("protocol", "$", "needs exactly one of result and error")]
        if "result" in response:
            if method not in self.results:
                return "result", None, [Problem("protocol", "$.method",
                                                f"a result for the unknown method {method}")]
            return "result", None, self.best(response, [s for _, s in self.results[method]])
        error = response["error"]
        code = error.get("code") if isinstance(error, dict) else None
        if "method" not in response:  # a protocol error of the server, not of a handler
            return "error", code, self.best(response, [self.rpc_error[0]])
        variants = [leaf for _, leaf in self.errors.get(method, ())
                    if is_integer(code) and code in self.codes(leaf["properties"]["error"])]
        if not variants:
            return "error", code, [Problem("error", "$.error.code",
                                           f"code {brief(code)} is not declared for {method}")]
        return "error", code, self.best(response, variants)


class Blockfrost:
    """The routes of openapi.json."""

    def __init__(self, document):
        document["components"]["schemas"]["empty_object"]["additionalProperties"] = False
        for path in ("/governance/dreps/{drep_id}/metadata",
                     "/governance/proposals/{tx_hash}/{cert_index}/metadata"):
            document["paths"][path]["get"]["responses"].setdefault(
                "404", {"$ref": "#/components/responses/404"})
        self.schemas = Schemas({"openapi.json": document})
        self.operations, self.groups = {}, {}
        for path, item in document["paths"].items():
            for method in ("get", "post"):
                if method in item:
                    key = f"{method.upper()} {path}"
                    tag = item[method]["tags"][0]
                    self.operations[key] = item[method]
                    self.groups[key] = ("ipfs" if tag.startswith("IPFS") else
                                        "nutlink" if tag == "Nut.link" else
                                        tag.rpartition(" ")[2].lower())

    def excluded(self, key):
        return BLOCKFROST_EXCLUDED.get(key) or BLOCKFROST_EXCLUDED_GROUPS.get(self.groups[key])

    def first(self, key):
        return self.groups[key] in FIRST_BLOCKFROST_GROUPS and not self.excluded(key)

    def match(self, method, path):
        """The route of a path without /api/v0; literal segments beat parameters."""
        parts, found = path.split("/"), None
        for key in self.operations:
            verb, template = key.split(" ")
            names = template.split("/")
            if verb != method or len(names) != len(parts):
                continue
            if all(n == p or n.startswith("{") and p for n, p in zip(names, parts)):
                literal = sum(not n.startswith("{") for n in names)
                if found is None or literal > found[0]:
                    found = literal, key, {n[1:-1]: p for n, p in zip(names, parts)
                                           if n.startswith("{")}
        return (found[1], found[2]) if found else (None, {})

    def response(self, key, status):
        """(content type, schema) of a declared status, else None."""
        response = self.operations[key]["responses"].get(str(status))
        if response is None:
            return None
        if "$ref" in response:
            response, _ = self.schemas.resolve(response["$ref"], "openapi.json")
        (content_type, media), = response["content"].items()
        return content_type, media["schema"]

    def parameters(self, key, place):
        return {p["name"]: p["schema"] for p in self.operations[key].get("parameters", ())
                if p["in"] == place}

    def refusal(self, key, path_values, query):
        """Why Blockfrost must refuse the request with 400, or None."""
        given = [(name, value, self.parameters(key, "path").get(name, {}))
                 for name, value in path_values.items()]
        declared = self.parameters(key, "query")
        given += [(name, value, declared[name])
                  for name, value in urllib.parse.parse_qsl(query, keep_blank_values=True)
                  if name in declared]
        for name, value, schema in given:
            if schema.get("type") == "integer":
                if not (re.fullmatch(r"-?[0-9]+", value) and schema.get("minimum", -math.inf)
                        <= int(value) <= schema.get("maximum", math.inf)):
                    return f"{name}={value}"
            elif ("enum" in schema and value not in schema["enum"]
                  or schema.get("type") == "boolean" and value not in ("true", "false")):
                return f"{name}={value}"
        return None


def load(cache, pins):
    def document(name, file):
        return json.loads(pinned(cache, pins, name, file))

    ogmios = Ogmios(document("ogmios", "docs/static/ogmios.json"),
                    document("ogmios", "docs/static/cardano.json"))
    for file in ("docs/static/openapi.yaml", "server/src/Ogmios/Data/Health.hs",
                 "server/src/Ogmios/Data/Metrics.hs"):
        pinned(cache, pins, "ogmios", file)  # the sources of the health shape
    return ogmios, Blockfrost(document("blockfrost", "openapi.json"))


# The catalog.

class Shapes:
    """Schemas without prose; every referenced definition appears once under a name."""

    PREFIXES = (("cardano.json#/definitions/", "cardano/"),
                ("ogmios.json#/definitions/", "ogmios/"),
                ("ogmios.json#/properties/", "ogmios.properties/"),
                ("openapi.json#/components/schemas/", "blockfrost/"),
                ("openapi.json#/components/responses/", "blockfrost.responses/"))

    def __init__(self):
        self.named = {}

    def of(self, schemas, schema, base):
        unknown = schema.keys() - KEYWORDS - ANNOTATIONS
        if unknown:
            raise Failure(f"unsupported schema keywords {sorted(unknown)}")
        if "$ref" in schema:
            file, _, pointer = schema["$ref"].partition("#")
            ref = f"{file or base}#{pointer}"
            name = next(short + ref[len(long):] for long, short in self.PREFIXES
                        if ref.startswith(long))
            if name not in self.named:
                self.named[name] = None  # a recursive definition stops here
                target, file = schemas.resolve(ref, base)
                if name.startswith("blockfrost.responses/"):
                    target = target["content"]["application/json"]["schema"]
                self.named[name] = self.of(schemas, target, file)
            return {"ref": name}
        out = {}
        for key, value in schema.items():
            if key == "properties":
                out[key] = {k: self.of(schemas, v, base) for k, v in value.items()}
            elif key in ("items", "propertyNames") or (key == "additionalProperties"
                                                       and isinstance(value, dict)):
                out[key] = self.of(schemas, value, base)
            elif key in ("oneOf", "anyOf", "allOf"):
                out[key] = [self.of(schemas, v, base) for v in value]
            elif key in KEYWORDS or key in ("title", "default", "contentEncoding"):
                out[key] = value
        return out


def ogmios_catalog(ogmios, shapes):
    methods = {}
    for method, (request, _) in ogmios.requests.items():
        if method in OGMIOS_EXCLUDED:
            continue
        group = ogmios.groups[method]
        params = request["properties"].get("params")
        errors = []
        for _, leaf in ogmios.errors.get(method, ()):
            error = leaf["properties"]["error"]
            names = ogmios.codes(error)
            errors.append({"codes": sorted(names), "names": {str(c): n or leaf.get("title", "")
                                                             for c, n in names.items()},
                           "error": shapes.of(ogmios.schemas, error, "ogmios.json")})
        methods[method] = {
            "group": group, "first": method in FIRST_OGMIOS,
            "transports": ["websocket"] if group in SESSION_GROUPS else ["http", "websocket"],
            "params": params and shapes.of(ogmios.schemas, params, "ogmios.json"),
            "params_required": "params" in request.get("required", ()),
            "results": [shapes.of(ogmios.schemas, leaf["properties"]["result"], "ogmios.json")
                        for _, leaf in ogmios.results.get(method, ())],
            "errors": errors,
        }
    return {
        "methods": methods,
        "protocol_error": shapes.of(ogmios.schemas, ogmios.rpc_error[0], "ogmios.json"),
        "http": {
            "GET /health": {"statuses": [200, 202, 500],
                            "shape": shapes.of(ogmios.schemas, ogmios.health, "ogmios.json")},
            "GET /metrics": {"statuses": [200], "content_type": "text/plain"},
        },
        "excluded": OGMIOS_EXCLUDED,
    }


def blockfrost_catalog(blockfrost, shapes):
    operations, excluded = {}, {}
    for key, operation in blockfrost.operations.items():
        if reason := blockfrost.excluded(key):
            excluded[key] = reason
            continue
        responses = {}
        for status, response in operation["responses"].items():
            if "$ref" in response:
                responses[status] = shapes.of(blockfrost.schemas, response, "openapi.json")
            else:
                content_type, schema = blockfrost.response(key, status)
                responses[status] = {"content_type": content_type,
                                     "shape": shapes.of(blockfrost.schemas, schema,
                                                        "openapi.json")}
        entry = {
            "group": blockfrost.groups[key], "first": blockfrost.first(key),
            "parameters": [{"name": p["name"], "in": p["in"], "required": p.get("required", False),
                            "schema": shapes.of(blockfrost.schemas, p["schema"], "openapi.json")}
                           for p in operation.get("parameters", ())],
            "responses": responses,
        }
        if body := operation.get("requestBody"):
            entry["request_body"] = {
                content_type: shapes.of(blockfrost.schemas, media["schema"], "openapi.json")
                for content_type, media in body["content"].items()}
        if key in OFFCHAIN:
            entry["offchain"] = OFFCHAIN[key]
        operations[key] = entry
    return {"operations": operations, "excluded": excluded}


def build_catalog(pins, ogmios, blockfrost):
    shapes = Shapes()
    o = ogmios_catalog(ogmios, shapes)
    b = blockfrost_catalog(blockfrost, shapes)
    methods, operations = o["methods"].values(), b["operations"].values()
    return {
        "schema": CATALOG_SCHEMA,
        "sources": pins["sources"],
        "corrections": CORRECTIONS,
        "totals": {
            "ogmios": {
                "methods": len(ogmios.requests), "included": len(o["methods"]),
                "excluded": len(ogmios.requests) - len(o["methods"]),
                "first": sum(m["first"] for m in methods),
                "groups": Counter(m["group"] for m in methods),
                "error_codes": len({c for m in methods for e in m["errors"] for c in e["codes"]}),
            },
            "blockfrost": {
                "operations": len(blockfrost.operations), "included": len(b["operations"]),
                "excluded": len(b["excluded"]), "first": sum(x["first"] for x in operations),
                "groups": Counter(x["group"] for x in operations),
            },
        },
        "ogmios": o,
        "blockfrost": b,
        "shapes": shapes.named,
    }


# The samples.

# The JSON types of the sample fields that the checks read.
SAMPLE_FIELDS = {"method": str, "path": str, "query": str, "status": int, "content_type": str,
                 "case": str, "step": int, "expect": dict, "request_text": str,
                 "request_content_type": str,
                 "response_text": str, "body_text": str}


def parse(text, duplicates):
    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            duplicates.extend(k for k, n in Counter(k for k, _ in items).items() if n > 1)
        return result

    def constant(name):
        raise ValueError(f"{name} is not JSON")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def read_samples(path):
    """(label, sample, duplicate keys) of a JSON or JSON Lines file."""
    text = Path(path).read_text()
    duplicates = []
    try:
        document = parse(text, duplicates)
    except ValueError as whole:
        lines = [(n, line) for n, line in enumerate(text.splitlines(), 1) if line.strip()]
        if len(lines) < 2:
            raise Failure(f"{path}: {whole}") from None
        for number, line in lines:
            duplicates = []
            try:
                yield f"{path}:{number}", parse(line, duplicates), duplicates
            except ValueError as error:
                raise Failure(f"{path}:{number}: {error}") from None
        return
    if isinstance(document, list):
        for index, sample in enumerate(document):
            yield f"{path}[{index}]", sample, []
        if duplicates:
            yield path, None, duplicates
    else:
        yield path, document, duplicates


def embedded(sample, field, duplicates):
    """(present, value) of `field` or its raw `field_text`; a text that is no JSON gives it
    unparsed as a string."""
    if field in sample:
        return True, sample[field]
    if f"{field}_text" not in sample:
        return False, None
    try:
        return True, parse(sample[f"{field}_text"], duplicates)
    except ValueError:
        return True, sample[f"{field}_text"]


def check_http(ogmios, sample, duplicates):
    """(entry, outcome, problems) of GET /health and /metrics of Ogmios."""
    path, status = sample["path"], sample.get("status")
    problems = []
    if path == "/health":
        present, body = embedded(sample, "body", duplicates)
        if status not in (200, 202, 500):
            problems.append(Problem("error", "$", f"status {status} is not 200, 202 or 500"))
        if not present or not isinstance(body, dict):
            return "GET /health", None, problems + [Problem("missing", "$", "no JSON body")]
        problems += ogmios.schemas.problems(body, ogmios.health, "ogmios.json")
        synchronized = body.get("networkSynchronization")
        expected = (500 if body.get("connectionStatus") == "disconnected" else
                    200 if is_integer(synchronized) and synchronized == 1 else 202)
        if status != expected:
            problems.append(Problem("error", "$", f"this health needs status {expected}, "
                                                  f"not {status}"))
        return "GET /health", "result", problems
    if path == "/metrics":
        if status != 200:
            problems.append(Problem("error", "$", f"status {status} is not 200"))
        if not sample.get("content_type", "text/plain").startswith("text/plain"):
            problems.append(Problem("protocol", "$", "content type is not text/plain"))
        if not sample.get("body_text"):
            problems.append(Problem("missing", "$", "no metrics text"))
        return "GET /metrics", "result", problems
    return None, None, [Problem("protocol", "$", f"no Ogmios HTTP route {path}")]


def check_ogmios(ogmios, sample, expect, duplicates):
    if "path" in sample:
        entry, outcome, problems = check_http(ogmios, sample, duplicates)
        return entry, outcome, problems, {"status": sample.get("status"), "outcome": outcome}
    asked, request = embedded(sample, "request", duplicates)
    answered, response = embedded(sample, "response", duplicates)
    if not asked or not answered:
        raise Failure("an Ogmios sample needs request(_text) and response(_text), or path")

    def known(name):
        return isinstance(name, str) and name in ogmios.requests

    method = request.get("method") if isinstance(request, dict) else None
    if not known(method) and isinstance(response, dict):
        method = response.get("method")
    entry = method if known(method) else None
    if entry in OGMIOS_EXCLUDED:
        return entry, None, [], {"status": sample.get("status")}
    outcome, code, problems = ogmios.response_problems(response, entry)
    facts = {"status": sample.get("status"), "outcome": outcome, "code": code}
    if not isinstance(response, dict):
        return entry, outcome, problems, facts
    facts["result"] = response.get("result")
    if response.get("jsonrpc") != "2.0":
        problems.append(Problem("protocol", "$.jsonrpc", "is not \"2.0\""))
    wanted = request.get("id") if isinstance(request, dict) else None
    if "id" not in response or not same(response["id"], wanted):
        problems.append(Problem("protocol", "$.id", "does not mirror the request id"))
    valid = bool(entry and isinstance(request, dict) and not ogmios.schemas.problems(
        request, ogmios.requests[entry][0], "ogmios.json"))
    if outcome == "result" and entry and not valid:
        problems.append(Problem("request", "$", "an invalid request got a result"))
    if valid and outcome == "error" and "method" not in response and not (
            expect and expect.get("code") == code):
        problems.append(Problem("error", "$.error.code",
                                f"a schema-valid request got the protocol error {brief(code)}"))
    if (status := sample.get("status")) is not None and outcome:
        wanted_status = 200 if outcome == "result" else 400  # App/Server/Http.hs
        if status != wanted_status:
            problems.append(Problem("protocol", "$",
                                    f"an HTTP {outcome} needs status {wanted_status}"))
    return entry, outcome, problems, facts


def check_blockfrost(blockfrost, sample, expect, duplicates):
    try:
        method, target, status = sample.get("method", "GET").upper(), sample["path"], \
            sample["status"]
    except KeyError as error:
        raise Failure(f"a Blockfrost sample needs {error}") from None
    path, _, query = target.partition("?")
    path = path.removeprefix("/api/v0") or "/"
    query = sample.get("query", query)
    key, path_values = blockfrost.match(method, path)
    outcome = "result" if status == 200 else "error"
    facts = {"status": status, "outcome": outcome}
    if key is None:
        return None, outcome, [Problem("protocol", "$", f"no route {method} {path}")], facts
    if blockfrost.excluded(key):
        return key, outcome, [], facts
    problems = []
    refusal = blockfrost.refusal(key, path_values, query)
    if refusal and status != 400:
        problems.append(Problem("request", "$", f"{refusal} must be refused with 400, "
                                                f"not {status}"))
    if status >= 500 and not (expect and expect.get("status") == status):
        problems.append(Problem("error", "$", f"server failure {status}"))
    present, body = embedded(sample, "body", duplicates)
    declared = blockfrost.response(key, status)
    if declared is None:
        problems.append(Problem("error", "$", f"status {status} is not declared for {key}"))
        return key, outcome, problems, facts
    content_type, schema = declared
    if (given := sample.get("content_type")) and given.partition(";")[0].strip() != content_type:
        problems.append(Problem("protocol", "$", f"content type {given} is not {content_type}"))
    if not present:
        return key, outcome, problems + [Problem("missing", "$", "no body")], facts
    problems += blockfrost.schemas.problems(body, schema, "openapi.json")
    if outcome == "error":
        if isinstance(body, dict) and not same(body.get("status_code"), status):
            problems.append(Problem("error", "$.status_code", f"is not the HTTP status {status}"))
    else:
        facts["result"] = body
        count = dict(urllib.parse.parse_qsl(query)).get("count")
        if isinstance(body, list) and not refusal and "count" in blockfrost.parameters(key,
                                                                                     "query"):
            limit = int(count or blockfrost.parameters(key, "query")["count"]["default"])
            if len(body) > limit:
                problems.append(Problem("value", "$", f"{len(body)} items on a page of {limit}"))
    return key, outcome, problems, facts


def expectation_problems(expect, facts):
    """Differences between a sample and the outcome that its case expects."""
    problems = []
    for field in ("status", "outcome", "code"):
        if field in expect and not same(facts.get(field), expect[field]):
            problems.append(Problem("expect", field, f"expected {expect[field]}, got "
                                                     f"{brief(facts.get(field))}"))
    result = facts.get("result")
    if "result" in expect and not same(result, expect["result"]):
        problems.append(Problem("expect", "result", f"expected {brief(expect['result'])}"))
    for field, fits in (("items", lambda n: n == expect["items"]),
                        ("max_items", lambda n: n <= expect["max_items"])):
        if field in expect and not (isinstance(result, list) and fits(len(result))):
            problems.append(Problem("expect", field, f"expected {expect[field]}"))
    return problems


def same_request(api, step, sample):
    """True if the sample sent the request of the case step."""
    if api == "ogmios":
        return same(embedded(sample, "request", [])[1], embedded(step, "request", [])[1])
    path, _, query = sample.get("path", "").partition("?")
    if "body_hex" in step and (sample.get("request_text") != step["body_hex"]
                               or sample.get("request_content_type") != step["content_type"]):
        return False
    return (sample.get("method", "GET").upper() == step["method"]
            and (path.removeprefix("/api/v0") or "/") == step["path"]
            and sorted(urllib.parse.parse_qsl(sample.get("query", query), True))
            == sorted(urllib.parse.parse_qsl(step["query"], True)))


def check(ogmios, blockfrost, samples, cases=None, require=()):
    """The report of samples against the two contracts and, optionally, against cases."""
    by_case = {case["id"]: case for case in cases["cases"]} if cases else {}
    entries = {"ogmios": {m: Counter() for m in ogmios.requests if m not in OGMIOS_EXCLUDED}
                        | {"GET /health": Counter(), "GET /metrics": Counter()},
               "blockfrost": {k: Counter() for k in blockfrost.operations
                              if not blockfrost.excluded(k)}}
    findings, excluded, steps, count = [], Counter(), {}, 0
    for label, sample, duplicates in samples:
        count += sample is not None
        found = [Problem("protocol", "$", f"duplicate keys {sorted(set(duplicates))}")
                 ] if duplicates else []
        api = sample.get("api") if isinstance(sample, dict) else None
        if sample is not None:
            if api not in ("ogmios", "blockfrost"):
                raise Failure(f"{label}: a sample needs \"api\": \"ogmios\" or \"blockfrost\"")
            for name, expected in SAMPLE_FIELDS.items():
                if name in sample and type(sample[name]) is not expected:
                    raise Failure(f"{label}: \"{name}\" has the wrong JSON type")
        entry = None
        if sample is not None:
            expect, step_key = sample.get("expect"), None
            if (case_id := sample.get("case")) is not None:
                number = sample.get("step", 0)
                case = by_case.get(case_id)
                if not case or case["api"] != api or not 0 <= number < len(case["steps"]):
                    found.append(Problem("expect", "case", f"no case {case_id} step {number}"))
                else:
                    step_key = case_id, number
                    step = case["steps"][number]
                    if expect and expect != step["expect"]:
                        found.append(Problem("expect", "case", "cannot override the case outcome"))
                    expect = step["expect"]
                    if not same_request(api, step, sample):
                        found.append(Problem("expect", "request",
                                             "is not the request of the case"))
            raw = []
            try:
                if api == "ogmios":
                    entry, outcome, problems, facts = check_ogmios(ogmios, sample, expect, raw)
                else:
                    entry, outcome, problems, facts = check_blockfrost(blockfrost, sample,
                                                                       expect, raw)
            except Failure as error:
                raise Failure(f"{label}: {error}") from None
            found += problems
            if raw:
                found.append(Problem("protocol", "$", f"duplicate keys {sorted(set(raw))}"))
            if expect:
                found += expectation_problems(expect, facts)
            if step_key:
                steps[step_key] = steps.get(step_key, True) and not found
            if entry in entries[api]:
                entries[api][entry][outcome or "protocol"] += 1
                entries[api][entry]["problems"] += bool(found)
            elif entry:
                excluded[entry] += 1
        for problem in found[:FINDINGS_PER_SAMPLE]:
            findings.append({"sample": label, "entry": entry, "kind": problem.kind,
                             "path": problem.path, "detail": problem.detail})
        if len(found) > FINDINGS_PER_SAMPLE:
            findings.append({"sample": label, "entry": entry, "kind": "more", "path": "$",
                             "detail": f"{len(found) - FINDINGS_PER_SAMPLE} more findings"})
    report = {"schema": REPORT_SCHEMA, "samples": count, "findings": findings,
              "excluded_samples": excluded}
    for api, table in entries.items():
        report[api] = {entry: {**seen, "status": (
            "failing" if seen["problems"] else "verified" if seen["result"] else
            "errors-only" if sum(seen.values()) else "unsampled")}
            for entry, seen in table.items()}
    report["totals"] = {api: Counter(e["status"] for e in report[api].values())
                        for api in entries}
    unmet = []
    if "first" in require:
        first = [("ogmios", m) for m in FIRST_OGMIOS] + [
            ("blockfrost", k) for k in blockfrost.operations if blockfrost.first(k)]
        report["required_unverified"] = [f"{api} {entry}" for api, entry in first
                                         if report[api][entry]["status"] != "verified"]
        unmet += report["required_unverified"]
    if cases:
        every = [(case["id"], n) for case in cases["cases"] for n in range(len(case["steps"]))]
        report["cases"] = {
            "steps": len(every), "satisfied": sum(steps.get(s, False) for s in every),
            "failed": [f"{c}#{n}" for c, n in every if steps.get((c, n)) is False],
            "unsampled": [f"{c}#{n}" for c, n in every if (c, n) not in steps],
        }
        if "cases" in require:
            unmet += report["cases"]["failed"] + report["cases"]["unsampled"]
    elif "cases" in require:
        raise Failure("--require cases needs --cases")
    report["verdict"] = "fail" if findings or unmet else "pass"
    return report


# The cases of the first routes.

def ogmios_cases(values, add):
    get = values.get
    point = {"slot": get("slot"), "id": get("block_hash")}
    reference = {"transaction": {"id": get("tx_hash")}, "index": get("output_index")}
    zero = "0" * 64

    def rpc(method, params=None, request_id=None):
        request = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            request["params"] = params
        return request | ({"id": request_id} if request_id is not None else {})

    def one(case_id, method, request, expect, needs=(), basis="spec", transport="http"):
        step = {"request": request} if isinstance(request, dict) else {"request_text": request}
        if transport == "http":
            expect = {"status": 200 if expect["outcome"] == "result" else 400} | expect
        add(f"og-{case_id}", "ogmios", method, transport, basis, [step | {"expect": expect}],
            needs)

    result = {"outcome": "result"}
    for method in ("queryNetwork/tip", "queryNetwork/blockHeight", "queryLedgerState/tip",
                   "queryLedgerState/protocolParameters"):
        slug = method.replace("/", "-")
        one(slug, method, rpc(method, request_id=slug), result)
    utxo = "queryLedgerState/utxo"
    one("utxo-by-reference", utxo, rpc(utxo, {"outputReferences": [reference]}), result,
        ("tx_hash", "output_index"))
    one("utxo-by-address", utxo, rpc(utxo, {"addresses": [get("address")]}), result,
        ("address",))
    one("utxo-unknown-reference", utxo,
        rpc(utxo, {"outputReferences": [{"transaction": {"id": zero}, "index": 0}]}),
        result | {"items": 0})
    one("utxo-no-references", utxo, rpc(utxo, {"outputReferences": []}), result | {"items": 0})
    one("utxo-whole", utxo, rpc(utxo), result, basis="spec, the whole set: heavy")
    height = "queryNetwork/blockHeight"
    for name, request_id in (("integer", 18446744073709551616), ("object", {"a": [1, None]}),
                             ("string", "x y")):
        one(f"id-{name}", height, rpc(height, request_id=request_id), result)
    add("og-acquire", "ogmios", "acquireLedgerState", "websocket", "spec", [
        {"request": rpc("acquireLedgerState", {"point": point}, "acquire"),
         "expect": result | {"result": {"acquired": "ledgerState", "point": point}}},
        {"request": rpc("queryLedgerState/tip", request_id="acquired-tip"),
         "expect": result | {"result": point}},
        {"request": rpc("releaseLedgerState", request_id="release"),
         "expect": result | {"result": {"released": "ledgerState"}}},
    ], ("slot", "block_hash"))
    acquire = "acquireLedgerState"
    one("acquire-unknown-point", acquire, rpc(acquire, {"point": {"slot": 1, "id": zero}}),
        {"outcome": "error", "code": 2000}, transport="websocket")
    refused = {"outcome": "error", "code": -32600}
    basis = "upstream server: every undecodable request is -32600"
    one("not-json", None, "{", refused, basis=basis)
    one("unknown-method", None, rpc("queryLedgerState/Tip"), refused, basis=basis)
    one("bad-params", utxo, rpc(utxo, {"addresses": "x"}), refused, basis=basis)
    one("missing-params", acquire, rpc(acquire), refused, basis=basis, transport="websocket")


def submission_cases(transaction):
    """Only a private lab may send these requests. The read-only driver skips them."""
    for suffix, body, status in (("", transaction, 200), ("-empty", "", 400),
                                 ("-garbage", "00", 400)):
        yield {"id": "bf-tx-submit" + suffix, "api": "blockfrost", "entry": "POST /tx/submit",
               "transport": "http", "basis": "upstream service" if suffix else "spec, an isolated lab only",
               "steps": [{"method": "POST", "path": "/tx/submit", "query": "", "body_hex": body,
                          "content_type": "application/cbor", "expect": {"status": status}}]}


def blockfrost_cases(blockfrost, values, add):
    get = values.get
    zero = "0" * 64
    int32 = 2 ** 31 - 1
    names = {"hash_or_number": "block_hash", "slot_number": "slot", "epoch_number": "epoch",
             "hash": "tx_hash", "address": "address", "asset": "asset", "policy_id": "policy_id"}
    # The upstream server, blockfrost-backend-ryo v7.0.1 (97ed267, openapi v0.1.93): slot, epoch
    # and block numbers are signed int32, else 400. Digits are a block number (64 zeros is block
    # 0: src/sql/blocks/blocks_hash_or_number.sql), so the unknown block hash has letters. A tx
    # hash has no format check (src/routes/txs/hash): a malformed one is 404, not 400.
    unknown = {"hash_or_number": "f" * 64, "slot_number": int32, "epoch_number": 10 ** 9,
               "hash": zero, "address": get("unused_address"), "asset": "0" * 56,
               "policy_id": "0" * 56}
    numbers = ("hash_or_number", "slot_number", "epoch_number")

    def step(path, expect, query="", **extra):
        return [{"method": "GET", "path": path, "query": query, "expect": expect} | extra]

    for key, operation in blockfrost.operations.items():
        if not blockfrost.first(key):
            continue
        verb, template = key.split(" ")
        slug = "bf" + template.replace("{", "").replace("}", "").replace("/", "-")
        if key == "POST /tx/submit":
            for case in submission_cases(get("lab_tx_cbor")):
                needs = ("lab_tx_cbor",) if case["id"] == slug else ()
                add(case["id"], case["api"], key, case["transport"], case["basis"], case["steps"], needs)
            continue
        params = re.findall(r"\{(\w+)\}", template)
        keys = {p: names[p] for p in params}
        if "/slot/{slot_number}" in template and "epoch_number" in params:
            keys["slot_number"] = "epoch_slot"
        real = {p: get(v) for p, v in keys.items()}
        path = template.format(**real)
        needs = tuple(keys.values())
        add(slug, "blockfrost", key, "http", "spec", step(path, {"status": 200}), needs)
        if params == ["hash_or_number"]:
            add(f"{slug}-by-number", "blockfrost", key, "http", "spec",
                step(template.format(hash_or_number=get("block_number")), {"status": 200}),
                ("block_number",))
        if params:
            first = params[0]
            others = tuple(v for p, v in keys.items() if p != first)
            if "404" in operation["responses"]:
                missing = real | {first: unknown[first]}
                address = first == "address"
                add(f"{slug}-unknown", "blockfrost", key, "http",
                    "upstream service: an unused address is 404" if address else "spec",
                    step(template.format(**missing), {"status": 404}),
                    others + (("unused_address",) if address else ()))
                if first == "hash_or_number":
                    add(f"{slug}-unknown-number", "blockfrost", key, "http", "upstream service",
                        step(template.format(hash_or_number=int32), {"status": 404}))
            integer = blockfrost.parameters(key, "path")[first].get("type") == "integer"
            add(f"{slug}-malformed", "blockfrost", key, "http",
                "spec" if integer else "upstream service",
                step(template.format(**real | {first: "zz"}),
                     {"status": 404 if first == "hash" else 400}), others)
            for name in params:
                if name in numbers:  # one over the largest signed int32
                    suffix = "" if name == first else f"-{name}"
                    add(f"{slug}{suffix}-out-of-range", "blockfrost", key, "http",
                        "upstream service",
                        step(template.format(**real | {name: int32 + 1}), {"status": 400}),
                        tuple(v for p, v in keys.items() if p != name))
        query = blockfrost.parameters(key, "query")
        if "count" not in query:
            continue
        add(f"{slug}-page", "blockfrost", key, "http", "spec",
            step(path, {"status": 200, "max_items": 1}, "count=1"), needs)
        add(f"{slug}-count-over-limit", "blockfrost", key, "http", "spec",
            step(path, {"status": 400}, "count=101"), needs)
        add(f"{slug}-page-zero", "blockfrost", key, "http", "spec",
            step(path, {"status": 400}, "page=0"), needs)
        add(f"{slug}-past-the-end", "blockfrost", key, "http", "upstream service",
            step(path, {"status": 200, "items": 0}, f"page={query['page']['maximum']}"), needs)
        if "order" in query:
            add(f"{slug}-bad-order", "blockfrost", key, "http", "spec",
                step(path, {"status": 400}, "order=up"), needs)


def build_cases(pins, blockfrost, values):
    if not isinstance(values, dict):
        raise Failure("--values needs a JSON object")
    unknown = values.keys() - VALUE_TYPES.keys()
    if unknown:
        raise Failure(f"unknown values {sorted(unknown)}; the names are {sorted(VALUE_TYPES)}")
    for name, value in values.items():
        if type(value) is not VALUE_TYPES[name]:
            raise Failure(f"value {name} needs a JSON {VALUE_TYPES[name].__name__}")
    cases, unfilled = [], {}

    def add(case_id, api, entry, transport, basis, steps, needs=()):
        if missing := sorted(set(needs) - values.keys()):
            unfilled[case_id] = missing
        else:
            cases.append({"id": case_id, "api": api, "entry": entry, "transport": transport,
                          "basis": basis, "steps": steps})

    ogmios_cases(values, add)
    blockfrost_cases(blockfrost, values, add)
    return {"schema": CASES_SCHEMA, "sources": pins["sources"], "cases": cases,
            "unfilled": unfilled}


# The upstream vectors: the checker must admit every one of them.

def check_vectors(cache, pins, ogmios):
    source = pins["sources"]["ogmios"]
    root = source_folder(cache, pins, "ogmios")
    if tree_digest(root, source["tree"]["paths"]) != source["tree"]["sha256"]:
        raise Failure(f"the test vectors in {root} are not the pinned ones: run fetch")
    count, findings = 0, []
    for file in sorted((root / "server/test/vectors").rglob("*.json")):
        value = json.loads(file.read_bytes())
        method = value.get("method")
        if "result" in value or "error" in value:
            problems = ogmios.response_problems(value, method)[2]
        else:
            problems = ogmios.schemas.problems(value, ogmios.requests[method][0], "ogmios.json")
        count += 1
        findings += [{"sample": str(file.relative_to(root)), "entry": method, "kind": p.kind,
                      "path": p.path, "detail": p.detail} for p in problems[:3]]
    return {"vectors": count, "findings": findings, "verdict": "fail" if findings else "pass"}


def emit(document, out):
    text = json.dumps(document, indent=1, sort_keys=True) + "\n"
    if out:
        Path(out).write_text(text)
    else:
        sys.stdout.write(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0], epilog=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cache", help="folder of the pinned documents")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("fetch")
    commands.add_parser("catalog").add_argument("--out")
    cases_command = commands.add_parser("cases")
    cases_command.add_argument("--values")
    cases_command.add_argument("--out")
    check_command = commands.add_parser("check")
    check_command.add_argument("samples", nargs="+")
    check_command.add_argument("--cases")
    check_command.add_argument("--require", action="append", choices=("first", "cases"),
                               default=[])
    check_command.add_argument("--out")
    commands.add_parser("vectors")
    args = parser.parse_args(argv)
    cache = cache_root(args.cache)
    try:
        pins = load_pins()
        if args.command == "fetch":
            fetch(cache, pins)
            load(cache, pins)
            log(f"pinned documents verified in {cache}")
            return 0
        ogmios, blockfrost = load(cache, pins)
        if args.command == "catalog":
            emit(build_catalog(pins, ogmios, blockfrost), args.out)
            return 0
        if args.command == "cases":
            values = json.loads(Path(args.values).read_bytes()) if args.values else {}
            document = build_cases(pins, blockfrost, values)
            emit(document, args.out)
            log(f"{len(document['cases'])} cases, {len(document['unfilled'])} unfilled")
            return 0
        if args.command == "vectors":
            report = check_vectors(cache, pins, ogmios)
            emit(report, None)
        else:
            cases = json.loads(Path(args.cases).read_bytes()) if args.cases else None
            if cases is not None and not (isinstance(cases, dict)
                                          and cases.get("schema") == CASES_SCHEMA):
                raise Failure(f"{args.cases} is not the output of `contracts.py cases`")
            samples = (s for path in args.samples for s in read_samples(path))
            report = check(ogmios, blockfrost, samples, cases, args.require)
            emit(report, args.out)
            log(f"{report['samples']} samples, {len(report['findings'])} findings: "
                f"{report['verdict']}")
        return 0 if report["verdict"] == "pass" else 1
    except (Failure, OSError, ValueError) as error:
        log(str(error))
        return 2


if __name__ == "__main__":
    sys.exit(main())
