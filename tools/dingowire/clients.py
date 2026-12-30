"""The real clients of a Dingo socket on each node: cardano-cli 11.2.4 (the only release that
reads Dingo's era history) and 10.5.3, and the external Ogmios releases, each through the
tracing proxy of tools/clients. The probes are those of tools/clients/check.py, plus a
submission of an invalid transaction. Stored results hold digests and redacted messages."""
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


def row(client, name, results):
    """One probe on every node; `results` are check.py results."""
    answers = {node: answer(result) for node, result in results.items()}
    found = {"client": client, "probe": name, "class": compare.classify(answers)}
    if found["class"] in ("same", "all-refuse"):
        found["reply"] = shown(next(iter(results.values())))
        return found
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


def run_ogmios(release, root, run, sockets, config, inputs, tip, submit, rows, negotiation, port):
    client = f"ogmios-{release}"
    executable = ogmios.binary(root, release, False)
    probes = check.ogmios_probes(release, inputs, tip) + [submit]
    targets, broken = {}, {}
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
            results = {node: broken.get(node) or targets[node].run(probe)
                       for node in compare.NODES}
            rows.append(row(client, probe.name, results))
        for node, target in targets.items():
            negotiation.setdefault(client, {})[node] = versions_of(target.proxy.since(0))
    finally:
        for target in targets.values():
            target.close()


def run_cli(label, cli, network, run, sockets, inputs, start, rows, negotiation):
    """The cardano-cli probes of check.py and a submission of `unknown-input.tx` in `run`."""
    version = subprocess.run([cli, "--version"], capture_output=True, text=True,
                             check=True).stdout.split()[1]
    commands = {(): check.cli_commands(cli, []), ("conway",): check.cli_commands(cli, ["conway"])}
    probes = []
    for probe in check.cli_probes(inputs, start, int(version.split(".")[0])):
        group = ("conway",) if probe.steps[0] == "conway" else ()
        if probe.steps[len(group) + 1] in commands[group]:
            probes.append(probe._replace(client=label))
    probes.append(check.Probe(label, "transaction submit of an unknown input",
                              ["latest", "transaction", "submit", "--tx-file",
                               "unknown-input.tx"]))
    proxies = {node: check.n2c.Proxy(run / f"{label}-{node}.sock", sockets[node])
               for node in compare.NODES}
    try:
        for probe in probes:
            results = {}
            for node, proxy in proxies.items():
                status, value, message = check.run_cli(probe, cli, network, proxy.path)
                results[node] = {"status": status, "value": value, "message": message}
            rows.append(row(label, probe.name, results))
        for node, proxy in proxies.items():
            negotiation.setdefault(label, {})[node] = versions_of(proxy.since(0))
    finally:
        for proxy in proxies.values():
            proxy.close()
    return version


def run(facts, sockets, clis, era):
    """{"clients": rows, "negotiation": ..., "client_versions": ...}."""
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
    network_id = 1 if profile["network_id"] == "Mainnet" else 0
    tx = compare.transaction(era, network_id, facts["tip"]["slot"] + 10_000)
    tip = facts["tip"]
    rows, negotiation = [], {}
    releases = list(dict.fromkeys([ogmios.OF_NETWORK[facts["network"]], NEWEST_OGMIOS]))
    run_dir = Path(tempfile.mkdtemp(prefix="dingowire-clients."))
    back = os.getcwd()
    try:
        submit = check.Probe("ogmios", "submitTransaction of an unknown input", [
            ("submitTransaction", {"transaction": {"cbor": tx.hex()}})], since="shelley")
        for index, release in enumerate(releases):
            run_ogmios(release, root, run_dir, sockets, config, inputs, tip, submit, rows,
                       negotiation, 1410 + 10 * index)
        envelope = {"type": f"Witnessed Tx {wire.n2c.ERAS[era]}Era", "description": "",
                    "cborHex": tx.hex()}
        (run_dir / "unknown-input.tx").write_text(json.dumps(envelope))
        os.chdir(run_dir)  # a relative file name: the errors then compare across runs
        cli_versions = {}
        for label, cli in clis.items():
            cli_versions[label] = run_cli(label, cli, network, run_dir, sockets, inputs, start,
                                          rows, negotiation)
    finally:
        os.chdir(back)
        shutil.rmtree(run_dir, ignore_errors=True)
    return {"clients": rows, "negotiation": negotiation,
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
                statuses.setdefault(text, []).append(item["probe"])
            for text, probes in statuses.items():
                lines.append(f"  {kind} ({text}): " + "; ".join(probes))
    return lines
