"""Run order, summaries, control eligibility and the lab gate. A gate is awarded only when
every part of the comparison is present and matched; anything missing makes it unproven."""

import statistics

CONTROLS = ("cardano-node", "dingo")
MIN_RUNS = 3
MIN_CONTROL_SECONDS = 60  # below this, start-up costs and noise decide the ratio
BUSY_SOURCE = 0.8  # of the source peer's CPUs
# What other work may take during a run, at most. It shares the cores, caches, memory bandwidth,
# clock speed or disk of the candidate or of its source.
QUIET = {
    "foreign_cpu_fraction": (0.05, "{:.1%} of the candidate's CPUs"),
    "host_foreign_cpu_fraction": (0.05, "{:.1%} of all CPUs of the candidate's host"),
    "source_host_foreign_cpu_fraction": (0.05, "{:.1%} of all CPUs of the source's host"),
    "foreign_disk_mb_s": (20, "{:.1f} MB/s of the candidate's disk"),
}
# ROADMAP "Genesis sync": Marrow's median time over the faster eligible control's, at most
# this; and the aim.
THRESHOLDS = {"vector-mainnet": (2 / 3, 0.5)}
RELEASE_GATE = ("not awarded: this lab runs the source peer on the same host over loopback; "
                "ROADMAP M6 needs identical, independently hosted peers")
METRICS = {
    "ready_s": lambda run: run["times"]["ready_s"],
    "tip_s": lambda run: run["times"]["tip_s"],
    "cpu_s": lambda run: run["resources"]["cpu_s"],
    "rss_peak_bytes": lambda run: run["resources"]["rss_peak_bytes"],
    "memory_peak_bytes": lambda run: run["resources"].get("memory_peak_bytes"),
    "written_bytes": lambda run: run["resources"]["written_bytes"],
    "data_bytes": lambda run: run["resources"]["data_bytes"],
}


def orders(names, rounds):
    """A Williams design: over a full cycle every node runs equally often in every position
    and after every other node."""
    size = len(names)
    first, low, high = [0], 1, size - 1
    while len(first) < size:
        if len(first) % 2:
            first.append(low)
            low += 1
        else:
            first.append(high)
            high -= 1
    square = [[(index + row) % size for index in first] for row in range(size)]
    if size % 2 and size > 1:
        square += [row[::-1] for row in square]
    return [[names[index] for index in square[turn % len(square)]] for turn in range(rounds)]


def balanced(order, names):
    """Whether every node ran equally often in every position."""
    return all(len({sum(row[position] == name for row in order)
                    for position in range(len(names))}) == 1 for name in names)


def summarize(name, runs):
    own = [run for run in runs if run["node"] == name]
    done = [run for run in own if run["ok"]]
    out = {"runs": len(own), "ok": len(done)}
    for metric, read in METRICS.items():
        values = [value for value in map(read, done) if value is not None]
        if values:
            out[metric] = {"median": statistics.median(values), "min": min(values),
                           "max": max(values), "values": values}
    return out


def shortfalls(name, runs):
    """Why a node's runs cannot take part in a comparison; empty when they can."""
    own = [run for run in runs if run["node"] == name]
    failed = [run for run in own if not run["ok"]]
    reasons = []
    if failed:
        first = failed[0]["failure"][:300]
        reasons.append(f"{len(failed)} of {len(own)} runs failed: {first}")
    if len(own) - len(failed) < MIN_RUNS:
        reasons.append(f"fewer than {MIN_RUNS} complete runs")
    return reasons


def cpu_list(cpus):
    """The Linux Cpus_allowed_list notation of the assigned logical processors."""
    ranges = []
    for cpu in sorted(cpus):
        if ranges and cpu == ranges[-1][1] + 1:
            ranges[-1][1] = cpu
        else:
            ranges.append([cpu, cpu])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)


def disturbance(run):
    """What other work took from a run beyond the limits; empty when the run may count."""
    return ["other work used " + text.format(run["resources"][key]) for key, (most, text) in QUIET.items()
            if (run["resources"].get(key) or 0) > most]


def other_work(runs):
    """The most that other work used during one of these runs, as text."""
    return ", ".join(text.format(max(run["resources"][key] for run in runs))
                     for key, (_, text) in QUIET.items()
                     if runs and all(run["resources"].get(key) is not None for run in runs)) or "not measured"


def settled(once, retries, keep):
    """The run of once() that counts. Other work on the hosts voids a try: keep(run, why) gets it
    and once() runs again, up to `retries` times. No result voids a try, and a failure counts."""
    while True:
        run = once()
        why = disturbance(run) if run["ok"] else []
        if not why or not retries:
            return run
        keep(run, why)
        retries -= 1


def lab_gate(report):
    """The verdict of the comparison measured here: pass, fail or unproven."""
    names, runs, limits = list(report["nodes"]), report["runs"], report["limits"]
    summary = {name: summarize(name, runs) for name in names}
    done = [run for run in runs if run["ok"]]
    most, aim = THRESHOLDS.get(report["network"], (1.0, None))
    reasons = []
    if len(runs) != sum(map(len, report["order"])) or not balanced(report["order"], names):
        reasons.append("the run order is incomplete or unbalanced: use --runs as a multiple of the "
                       "number of nodes")
    separated = limits.get("link") == "wireguard"
    if separated:
        if not report["source"].get("host") or any(
                run["resources"].get("remote_sessions", 0) < 1 for run in done):
            reasons.append("no proof of the independent source peer")
        if set(limits["candidate_cpus"]) & set(limits["harness_cpus"]):
            reasons.append("the test driver shares CPUs with the candidates")
    elif set(limits["candidate_cpus"]) & set(limits["source_cpus"]):
        reasons.append("the candidates share CPUs with the source peer")
    allowed = cpu_list(limits["candidate_cpus"])
    if not allowed or any(run["resources"].get("cpus_allowed") != allowed for run in done):
        reasons.append("not every candidate ran on the assigned CPUs")
    if not all(run["resources"].get("memory_limit") for run in done):
        reasons.append("a candidate ran without a memory limit of its own")
    elif not limits.get("memory_bytes") or any(
            run["resources"].get("memory_max_bytes") != limits["memory_bytes"]
            or run["resources"].get("swap_max_bytes") != 0 for run in done):
        reasons.append("the memory and no-swap limits were not confirmed for every candidate")
    if report["tracing"] != "quiet":
        reasons.append("--tracing pinned: the shipped tracing slows the stock node (twice the "
                       "time on Vector mainnet); compare with --tracing quiet")
    if limits["filesystem"] in ("tmpfs", "ramfs"):
        reasons.append("the data volumes are in memory")
    if any("source_busy_fraction" not in run["resources"] for run in done):
        reasons.append("no measurement of other work on the source CPUs")
    elif any(max(run["resources"]["source_cpu_fraction"], run["resources"]["source_busy_fraction"])
             > BUSY_SOURCE for run in done):
        reasons.append("the source peer was busy: it may have limited a candidate")
    if any(run["resources"].get(key) is None for run in done for key in QUIET):
        reasons.append("no measurement of other work on the hosts: run the lab as a delegated service")
    if shared := [why for why in map(disturbance, done) if why]:
        reasons.append(f"{len(shared)} of {len(done)} runs did not have quiet hosts: "
                       f"{'; '.join(shared[0])}")
    if report["source"]["tip"]["era"] == "Byron":
        reasons.append("the prefix ends in Byron: no ledger state to compare")
    elif report["state_check"] != "full":
        reasons.append("the UTxO set was not compared (--state light)")

    controls = {}
    for control in CONTROLS:
        if control not in names:
            reasons.append(f"control {control} was not run")
            continue
        why = shortfalls(control, runs)
        controls[control] = {"eligible": not why, "reasons": why}
        # A control that never worked here is excluded; one that worked partly must be whole.
        if why and any(run["ok"] for run in runs if run["node"] == control):
            reasons.append(f"control {control} is incomplete: {'; '.join(why)}")
    eligible = [control for control, entry in controls.items() if entry["eligible"]]
    best = min(eligible, key=lambda name: summary[name]["ready_s"]["median"], default=None)
    if best is None:
        reasons.append("no eligible control")
    elif summary[best]["ready_s"]["median"] < MIN_CONTROL_SECONDS:
        reasons.append(f"the faster control needs under {MIN_CONTROL_SECONDS} s: "
                       "use a longer prefix")

    ratio = None
    if "marrow" not in names:
        reasons.append("marrow was not run")
    elif best and summary[best]["ready_s"]["median"] > 0 and "ready_s" in summary["marrow"]:
        ratio = summary["marrow"]["ready_s"]["median"] / summary[best]["ready_s"]["median"]
    verdict = "unproven"
    if not reasons:
        own = shortfalls("marrow", runs)
        if any(run["node"] == "marrow" and not run["ok"] for run in runs):
            verdict, reasons = "fail", own
        elif own:
            reasons = own
        elif ratio <= most:
            verdict = "pass"
        else:
            verdict = "fail"
            reasons = [f"ratio {ratio:.3f} is above {most:.3f}"]
    return {"verdict": verdict, "reasons": reasons, "control": best,
            "controls": controls, "ratio": ratio, "threshold": most, "aim": aim}


def evaluate(report, planned):
    """Add the summaries and verdicts; complete only if every planned run succeeded."""
    runs = report["runs"]
    report["complete"] = len(runs) == planned and all(run["ok"] for run in runs)
    report["summary"] = {name: summarize(name, runs) for name in report["nodes"]}
    report["lab_gate"] = lab_gate(report)
    report["release_gate"] = (
        "not awarded: check the pinned end block, validation work and release gates separately"
        if report["limits"].get("link") == "wireguard" else RELEASE_GATE)
    return report


def seconds(entry):
    if entry is None:
        return "-"
    return f"{entry['median']:.2f} [{entry['min']:.2f}-{entry['max']:.2f}]"


def mebibytes(entry):
    return "-" if entry is None else f"{entry['median'] / 2 ** 20:.0f}"


def render(report):
    tip, limits, gate = report["source"]["tip"], report["limits"], report["lab_gate"]
    lines = [
        f"sync benchmark {report['network']}: {report['chunks']} chunks, tip slot "
        f"{tip['slot']} block {tip['block']} ({tip['era']}), tracing {report['tracing']}",
        f"limits: candidate CPUs {limits['candidate_cpus']}, source CPUs "
        f"{limits['source_cpus']}, memory {limits['memory_bytes'] >> 30} GiB without swap, "
        f"data on {limits['filesystem']}, {limits.get('link', 'loopback')} unshaped",
        "work by era: " + ", ".join(
            f"{era} {entry['blocks']} blocks {entry['transactions']} transactions "
            f"{entry['redeemers']} redeemers ({entry['repeated_redeemers']} repeats excluded) "
            f"{entry['collateral_transactions']} collateral transactions"
            for era, entry in report["work"].items()),
        "",
        f"{'node':<13} {'ok/runs':>7} {'ready s median [min-max]':>27} {'tip s':>8} "
        f"{'CPU s':>8} {'peak RSS MiB':>12} {'written MiB':>11}",
    ]
    for name, entry in report["summary"].items():
        tip_s = entry.get("tip_s", {}).get("median")
        cpu_s = entry.get("cpu_s", {}).get("median")
        lines.append(
            f"{name:<13} {entry['ok']:>3}/{entry['runs']:<3} "
            f"{seconds(entry.get('ready_s')):>27} "
            f"{'-' if tip_s is None else f'{tip_s:.2f}':>8} "
            f"{'-' if cpu_s is None else f'{cpu_s:.1f}':>8} "
            f"{mebibytes(entry.get('rss_peak_bytes')):>12} "
            f"{mebibytes(entry.get('written_bytes')):>11}")
    for run in report["runs"]:
        if not run["ok"]:
            lines.append(f"failed: run {run['sequence']} {run['node']}: "
                         f"{run['failure'].splitlines()[0][:300]}")
    lines += ["", f"other work, at most: {other_work([run for run in report['runs'] if run['ok']])}"]
    for run in report["void"]:
        lines.append(f"void: {run['node']} ready in {run['times']['ready_s']:.2f} s, measured again: "
                     f"{'; '.join(run['void'])}")
    for control, entry in gate["controls"].items():
        why = "eligible" if entry["eligible"] else "excluded: " + "; ".join(entry["reasons"])
        lines.append(f"control {control}: {why}")
    ratio = "" if gate["ratio"] is None else f", marrow/{gate['control']} {gate['ratio']:.3f}"
    aim = "" if gate["aim"] is None else f", aim {gate['aim']:.3f}"
    lines.append(f"lab gate (ratio <= {gate['threshold']:.3f}{aim}): {gate['verdict']}{ratio}")
    lines += [f"  - {reason}" for reason in gate["reasons"]]
    lines.append(f"release gate: {report['release_gate']}")
    lines.append(f"complete: {'yes' if report['complete'] else 'NO'}")
    lines += [f"note: {note}" for note in report["notes"]]
    return "\n".join(lines)
