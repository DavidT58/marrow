"""The real clients of a Dingo socket on each node: cardano-cli 11.2.4 (the only release that
reads Dingo's era history) and 10.5.3, and the external Ogmios releases, each through the
tracing proxy of tools/clients. The probes are those of tools/clients/check.py, plus a
submission of an invalid transaction; a read-only run drops that submission, the evaluation and
every request that a node must refuse. Stored results hold digests and redacted messages."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path

import compare
import wire

check = wire.load("clients_check", wire.ROOT / "tools/clients/check.py")
chain, ogmios, reference = check.chain, check.ogmios, check.reference

NEWEST_OGMIOS = "6.15.0"


def versions_of(traces):
    """"offers, answer" of the handshakes in the proxy's event lists."""
    found = set()
    for events in traces:
        offers = [e.removeprefix("handshake ") for e in events if e.startswith("handshake")]
        if offers:
            found.add(", ".join(offers))
    return sorted(found)


def answer(result):
    """A client result as a compare.Answer: only an ok result can match, and failures are
    alike only with the same message."""
    message = "" if result["status"] == "ok" else result["message"]
    text = json.dumps([result["value"], message], sort_keys=True, default=repr).encode()
    return compare.Answer(result["status"], (text,))


def read_only_probes(probes):
    """The Ogmios probes of a read-only run: no evaluation or submission, and none that a working
    node must refuse."""
    return [probe for probe in probes if not probe.errors and not any(
        method in ("evaluateTransaction", "submitTransaction") for method, _ in probe.steps)]


def support(negotiation, broken):
    """{node: "ok", "refused" or "cannot-start"} of one client, from its handshakes."""
    return {node: "refused" if offers and all(o.endswith("refused") for o in offers)
            else "cannot-start" if node in broken else "ok"
            for node, offers in negotiation.items()}


def capacity_only(probe, results, capacity):
    """Whether only the mempool capacity differs from stock, and Marrow reports Dingo's (the
    bytes of `capacity`, from the wire probes; Dingo need not serve this client)."""
    if (probe.name not in ("query tx-mempool info", "mempool")
            or capacity.get("marrow") != capacity.get("dingo")
            or any(results[node]["status"] != "ok" for node in ("stock", "marrow"))):
        return False
    stock, marrow = results["stock"]["value"], results["marrow"]["value"]
    expected = check.expected_for_target(probe, stock, capacity.get("dingo"))
    return (check.difference(expected, marrow) is None
            and check.difference(stock, marrow) is not None)


def reasons(probe, results, supported, negotiation, era, capacity):
    """The compare.REASONS tags of a probe that is not alike."""
    why = []
    if supported["stock"] == "refused" and negotiation["marrow"] == ["propose [23], accept 23"]:
        why.append("v23-extra")
    elif any(state != "ok" for state in supported.values()):
        why.append("unsupported-client")
    if check.ERAS.index(probe.since) > era:
        why.append("unavailable-era")
    if capacity_only(probe, results, capacity):
        why.append("capacity")
    return why


def row(client, name, results, why=()):
    """One probe on every node; `results` are check.py results."""
    answers = {node: answer(result) for node, result in results.items()}
    found = {"client": client, "probe": name, "class": compare.classify(answers)}
    if found["class"] in compare.ALIKE:
        found["reply"] = shown(next(iter(results.values())))
        return found
    if why:
        found["why"] = list(why)
    found.update({node: shown(result) for node, result in results.items()})
    pairs = {}
    for a, b in compare.PAIRS:
        if a in results and b in results:
            left, right = results[a], results[b]
            if left["status"] == right["status"] == "ok":
                text = check.difference(left["value"], right["value"])
                if text:
                    pairs[f"{a}/{b}"] = text.replace("stock ", f"{a} ").replace("target ", f"{b} ")
    if pairs:
        found["difference"] = pairs
    return found


def shown(result):
    found = {"status": result["status"]}
    if result["value"] is not None:
        text = json.dumps(result["value"], sort_keys=True, default=repr)
        found["sha256"] = hashlib.sha256(text.encode()).hexdigest()[:16]
    if result["message"]:
        found["message"] = result["message"]
    return found


def stop_reason(log):
    """The last error line of an Ogmios log, without addresses or hashes."""
    lines = log.read_text(errors="replace").strip().splitlines() if log.is_file() else []
    wanted = [line for line in lines
              if re.search(r"(?i)error|exception|mismatch|refused|unable|fail", line)]
    return check.short((wanted or lines or ["no log"])[-1], 300)


def run_ogmios(release, root, run, sockets, config, tip, probes, negotiation, port):
    """[(probe, {node: result})] and the nodes on which this Ogmios cannot start."""
    client = f"ogmios-{release}"
    executable = ogmios.binary(root, release, False)
    targets, broken, found = {}, {}, []
    try:
        for index, node in enumerate(compare.NODES):
            targets[node] = check.Target(f"{client}-{node}", run, sockets[node], executable,
                                         config, port + index)
            try:
                targets[node].server.wait(tip["slot"], 60)
            except ogmios.ClientError as error:
                why = stop_reason(run / f"{client}-{node}.ogmios.log")
                broken[node] = {"status": "failed", "value": None,
                                "message": f"{check.short(str(error), 80)}; log: {why}"}
        for probe in probes:
            found.append((probe, {node: broken.get(node) or targets[node].run(probe)
                                  for node in compare.NODES}))
        for node, target in targets.items():
            negotiation.setdefault(client, {})[node] = versions_of(target.proxy.since(0))
    finally:
        for target in targets.values():
            target.close()
    return found, broken


def run_cli(label, cli, network, run, sockets, inputs, start, negotiation, read_only):
    """The cardano-cli version and [(probe, {node: result})] of the probes of check.py and, unless
    `read_only`, of a submission of `unknown-input.tx` in `run`."""
    version = subprocess.run([cli, "--version"], capture_output=True, text=True,
                             check=True).stdout.split()[1]
    commands = {(): check.cli_commands(cli, []), ("conway",): check.cli_commands(cli, ["conway"])}
    probes = []
    for probe in check.cli_probes(inputs, start, int(version.split(".")[0])):
        group = ("conway",) if probe.steps[0] == "conway" else ()
        if probe.steps[len(group) + 1] in commands[group]:
            probes.append(probe._replace(client=label))
    if not read_only:
        probes.append(check.Probe(label, "transaction submit of an unknown input",
                                  ["latest", "transaction", "submit", "--tx-file",
                                   "unknown-input.tx"]))
    proxies = {node: check.n2c.Proxy(run / f"{label}-{node}.sock", sockets[node])
               for node in compare.NODES}
    found = []
    try:
        for probe in probes:
            results = {}
            for node, proxy in proxies.items():
                status, value, message = check.run_cli(probe, cli, network, proxy.path)
                results[node] = {"status": status, "value": value, "message": message}
            found.append((probe, results))
        for node, proxy in proxies.items():
            negotiation.setdefault(label, {})[node] = versions_of(proxy.since(0))
    finally:
        for proxy in proxies.values():
            proxy.close()
    return version, found


def run(facts, sockets, clis, era, read_only=False):
    """{"clients": rows, "negotiation": ..., "client_support": ..., "client_versions": ...}."""
    env = os.environ
    root = Path(env.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(p for p in manifest["profiles"] if p["name"] == facts["network"])
    config = Path(env["REFERENCE_CONFIG"])
    inputs = chain.read(Path(env["REFERENCE_IMMUTABLE"]), facts["chunks"], profile, config.parent,
                        wire.n2c.ERAS[era])
    genesis = json.loads((config.parent / profile["genesis"]["shelley"]["path"]).read_bytes())
    start = datetime.fromisoformat(genesis["systemStart"].replace("Z", "+00:00"))
    network = (["--mainnet"] if profile["network_id"] == "Mainnet"
               else ["--testnet-magic", str(facts["magic"])])
    tip = facts["tip"]
    rows, negotiation, supported, cli_versions = [], {}, {}, {}
    releases = list(dict.fromkeys([ogmios.OF_NETWORK[facts["network"]], NEWEST_OGMIOS]))

    def add(client, found, broken=()):
        supported[client] = support(negotiation[client], broken)
        rows.extend(row(client, probe.name, results,
                        reasons(probe, results, supported[client], negotiation[client], era,
                                facts["mempool_capacity"]))
                    for probe, results in found)

    run_dir = Path(tempfile.mkdtemp(prefix="dingowire-clients."))
    back = os.getcwd()
    try:
        if not read_only:
            network_id = 1 if profile["network_id"] == "Mainnet" else 0
            tx = compare.transaction(era, network_id, tip["slot"] + 10_000)
            submit = check.Probe("ogmios", "submitTransaction of an unknown input", [
                ("submitTransaction", {"transaction": {"cbor": tx.hex()}})], since="shelley")
            envelope = {"type": f"Witnessed Tx {wire.n2c.ERAS[era]}Era", "description": "",
                        "cborHex": tx.hex()}
            (run_dir / "unknown-input.tx").write_text(json.dumps(envelope))
        for index, release in enumerate(releases):
            probes = check.ogmios_probes(release, inputs, tip)
            probes = read_only_probes(probes) if read_only else probes + [submit]
            add(f"ogmios-{release}", *run_ogmios(release, root, run_dir, sockets, config, tip,
                                                  probes, negotiation, 1410 + 10 * index))
        os.chdir(run_dir)  # a relative file name: the errors then compare across runs
        for label, cli in clis.items():
            cli_versions[label], found = run_cli(label, cli, network, run_dir, sockets, inputs,
                                                 start, negotiation, read_only)
            add(label, found)
    finally:
        os.chdir(back)
        shutil.rmtree(run_dir, ignore_errors=True)
    return {"clients": rows, "negotiation": negotiation, "client_support": supported,
            "client_versions": {**cli_versions, **{f"ogmios-{r}": r for r in releases}}}


def report(rows):
    """Per client: the count of each class, then the probes that are not alike, grouped by
    their statuses."""
    counts = {}
    for found in rows:
        counts.setdefault(found["client"], {}).setdefault(found["class"], []).append(found)
    lines = []
    for client, classes in counts.items():
        lines.append(f"{client}: " + ", ".join(f"{len(found)} {kind}" for kind, found
                                               in sorted(classes.items())))
        for kind, found in classes.items():
            if kind in ("same", "all-refuse"):
                continue
            statuses = {}
            for item in found:
                text = " ".join(f"{node}={item[node]['status']}" for node in compare.NODES)
                if why := item.get("why"):
                    text += f"; {', '.join(why)}"
                statuses.setdefault(text, []).append(item["probe"])
            for text, probes in statuses.items():
                lines.append(f"  {kind} ({text}): " + "; ".join(probes))
    return lines
