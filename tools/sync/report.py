"""Run order, summaries, control eligibility and the lab gate. A control repeat may give a
lower bound, never a substitute for the first full comparison or for any Marrow run."""

import math
import signal
import statistics

SCHEMA = "marrow-sync-bench/3"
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
    "source_foreign_disk_mb_s": (20, "{:.1f} MB/s of the source's disk"),
}
# ROADMAP "Genesis sync": Marrow is faster than both controls on every network. On these, its
# median time over the faster control's is also at most this; and the aim.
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


def measured(run):
    """A full result or an explicit lower bound. A timeout or failure is neither."""
    return run["ok"] or "ready_lower_bound_s" in run


def stop_after(document, node, previous):
    """The control cutoff in seconds. A later Marrow time can still change the verdict."""
    if document["limits"].get("stop_slower") is not True or node not in CONTROLS:
        return None
    if not any(r["node"] == node and r["ok"] for r in previous):
        return None
    times = [r["times"]["ready_s"] for r in previous if r["node"] == "marrow" and r["ok"]]
    if not times or not all(math.isfinite(t) and 0 < t < document["limits"].get("timeout_s", math.inf)
                            for t in times):
        return None
    most, _ = THRESHOLDS.get(document["network"], (1.0, None))
    return max(MIN_CONTROL_SECONDS, math.ceil(max(times) / most))


def valid_bounds(document):
    """Replay the decision at each stop. Require fresh progress below the end point."""
    runs = document["runs"]
    for i, run in enumerate(runs):
        if "ready_lower_bound_s" not in run:
            continue
        cutoff = run["ready_lower_bound_s"]
        progress = run.get("progress", [])
        if (run["ok"] or "failure" in run or run["checks"] or set(run["times"]) != {"n2c_s"}
                or run.get("stop", {}).get("status") != -signal.SIGKILL
                or run["resources"].get("oom_kills") != 0 or len(progress) < 2
                or cutoff is None or cutoff != stop_after(document, run["node"], runs[:i])):
            return False
        end, limits = document["source"]["tip"], document["limits"]
        when, slot, block = progress[-1]
        window = run["resources"]["window_s"]
        if not (0 <= run["times"]["n2c_s"] <= progress[-2][0] < when
                and cutoff < when <= limits["timeout_s"] and when <= window < math.inf
                and 0 <= run["longest_stall_s"] <= limits["stall_s"]
                and 0 <= slot < end["slot"] and 0 <= progress[-2][2] < block < end["block"]):
            return False
    return True


def summarize(name, runs):
    own = [run for run in runs if run["node"] == name]
    done = [run for run in own if run["ok"]]
    out = {"runs": len(own), "ok": len(done)}
    stopped = [r for r in own if "ready_lower_bound_s" in r]
    if stopped:
        # The median is monotone in each input. Never mix partial CPU, memory or write
        # counts into the measurements of complete runs. A stopped run took longer than its
        # bound, so the bound sorts after an equal full time. Where a bound is a middle value,
        # the true median is above median_lower_bound_s, not only at it.
        floor = sorted([(r["times"]["ready_s"], False) for r in done]
                       + [(r["ready_lower_bound_s"], True) for r in stopped])
        middle = floor[(len(floor) - 1) // 2:len(floor) // 2 + 1]
        out.update(stopped=len(stopped),
                   median_lower_bound_s=statistics.median(time for time, _ in floor),
                   median_above_bound=any(bound for _, bound in middle))
    for metric, read in METRICS.items():
        # A stopped run reached neither its tip nor its end. The cutoff decides which runs are
        # full, so their times alone are no sample of the node: only the bound above describes it.
        if stopped and metric in ("ready_s", "tip_s"):
            continue
        values = [value for value in map(read, done) if value is not None]
        if values:
            out[metric] = {"median": statistics.median(values), "min": min(values),
                           "max": max(values), "values": values}
    return out


def shortfalls(name, runs):
    """Why a node's runs cannot take part in a comparison; empty when they can."""
    own = [run for run in runs if run["node"] == name]
    failed = [run for run in own if not measured(run)]
    reasons = []
    if failed:
        first = failed[0]["failure"][:300]
        reasons.append(f"{len(failed)} of {len(own)} runs failed: {first}")
    if len(own) - len(failed) < MIN_RUNS:
        reasons.append(f"fewer than {MIN_RUNS} measurements")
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
    """The run of once() that counts. Other work on the hosts voids a try, whatever its result:
    keep(run, why) gets it and once() runs again, up to `retries` times. Only measured work
    voids a try, so a failure without those readings counts."""
    while True:
        run = once()
        why = disturbance(run)
        if not why or not retries:
            return run
        keep(run, why)
        retries -= 1


def lab_gate(report, summary, bounds_ok):
    """The verdict of the comparison measured here: pass, fail or unproven."""
    names, runs, limits = list(report["nodes"]), report["runs"], report["limits"]
    done = [run for run in runs if measured(run)]
    most, aim = THRESHOLDS.get(report["network"], (1.0, None))
    reasons = []
    if not bounds_ok:
        reasons.append("invalid early stop: no verified control or no progress past its cutoff")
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
    elif any(not 0 <= run["resources"][key] <= BUSY_SOURCE
             for run in done for key in ("source_cpu_fraction", "source_busy_fraction")):
        reasons.append("the source peer was busy: it may have limited a candidate")
    if any(run["resources"].get(key) is None or not math.isfinite(run["resources"][key])
           for run in done for key in QUIET):
        reasons.append("no measurement of other work on the hosts: run the lab as a delegated service")
    if shared := [why for why in map(disturbance, runs) if why]:
        reasons.append(f"{len(shared)} of {len(runs)} runs did not have quiet hosts: "
                       f"{'; '.join(shared[0])}")
    # The load sample ends at readiness. It cannot explain a later failure.
    for attempt in report["void"]:
        if not measured(attempt) and "ready_s" in attempt["times"]:
            reasons.append(f"{attempt['node']} failed after sync on a void try: {attempt['failure'][:300]}")
    if report["source"]["tip"]["era"] == "Byron":
        reasons.append("the prefix ends in Byron: no ledger state to compare")
    elif report["state_check"] != "full":
        reasons.append("the UTxO set was not compared (--state light)")

    controls, broken = {}, []
    for control in CONTROLS:
        if control not in names:
            reasons.append(f"control {control} was not run")
            continue
        why = shortfalls(control, runs)
        controls[control] = {"eligible": not why, "reasons": why}
        if "stopped" in summary[control]:  # the counts show how few runs were full
            controls[control].update({key: summary[control][key] for key in (
                "runs", "ok", "stopped", "median_lower_bound_s", "median_above_bound")})
        if why:
            # A partly measured control spoils the whole comparison. With no measurement of one
            # control, Marrow can still fail against the other, but never pass.
            worked = any(measured(run) for run in runs if run["node"] == control)
            (reasons if worked else broken).append(f"control {control} is incomplete: {'; '.join(why)}")
    eligible = [control for control, entry in controls.items() if entry["eligible"]]

    def floor(name):
        entry = summary[name]
        return entry["median_lower_bound_s"] if "stopped" in entry else entry["ready_s"]["median"]

    # Only name the faster control if its exact median is known to be the smallest.
    best = min(eligible, key=lambda n: (floor(n), "stopped" in summary[n]), default=None)
    bounded = best is not None and "stopped" in summary[best]
    if best is None:
        reasons.append("no eligible control")
    elif floor(best) < MIN_CONTROL_SECONDS:
        reasons.append(f"the faster control needs under {MIN_CONTROL_SECONDS} s: "
                       "use a longer prefix")

    ratio = None
    if "marrow" not in names:
        reasons.append("marrow was not run")
    elif best and floor(best) > 0 and "ready_s" in summary["marrow"]:
        ratio = summary["marrow"]["ready_s"]["median"] / floor(best)
    verdict = "unproven"
    if not reasons:
        own = shortfalls("marrow", runs)
        if any(run["node"] == "marrow" and not run["ok"] for run in runs):
            verdict, reasons = "fail", own
        elif own:
            reasons = own
        elif ratio > most and bounded:
            reasons.append("the lower time bound does not prove the required ratio; repeat without --stop-slower")
        elif ratio > most:
            verdict, reasons = "fail", [f"ratio {ratio:.3f} is above {most:.3f}"]
        # A ratio of 1 leaves Marrow level with a control, which is not faster. It is faster
        # when that control's median is above its bound.
        elif level := [name for name in eligible if floor(name) <= summary["marrow"]["ready_s"]["median"]
                       and not summary[name].get("median_above_bound")]:
            if exact := [name for name in level if "stopped" not in summary[name]]:
                verdict, reasons = "fail", [f"marrow is not faster than {' and '.join(exact)}: "
                                            "the median ready time is the same"]
            else:
                reasons = [f"the lower time bound does not prove that marrow is faster than "
                           f"{' and '.join(level)}; repeat without --stop-slower"]
        elif not broken:
            verdict = "pass"
    reasons += broken
    return {"verdict": verdict, "reasons": reasons, "control": None if bounded else best,
            "controls": controls, "ratio": None if bounded else ratio,
            "ratio_upper_bound": ratio if bounded else None, "threshold": most, "aim": aim}


def evaluate(report, planned):
    """A requested bound completes a timing run, not a recovery or a state comparison."""
    runs = report["runs"]
    bounds_ok = valid_bounds(report)
    report["complete"] = len(runs) == planned and bounds_ok and all(map(measured, runs))
    report["summary"] = {name: summarize(name, runs) for name in report["nodes"]}
    report["lab_gate"] = lab_gate(report, report["summary"], bounds_ok)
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


def timing(run):
    """The result of one run as text. A failed run has no time that counts."""
    if "ready_lower_bound_s" in run:
        return f"not ready after {run['ready_lower_bound_s']} s; stopped before recovery"
    if not run["ok"]:
        return f"failed: {run['failure'].splitlines()[0][:300]}"
    return f"ready in {run['times']['ready_s']:.2f} s, recovered in {run['times']['recovered_s']:.2f} s"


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
        f"{'node':<13} {'full/runs':>9} {'ready s median [min-max]':>27} {'tip s':>8} "
        f"{'CPU s':>8} {'peak RSS MiB':>12} {'written MiB':>11}",
    ]
    for name, entry in report["summary"].items():
        tip_s = entry.get("tip_s", {}).get("median")
        cpu_s = entry.get("cpu_s", {}).get("median")
        ready = (f"{'>' if entry['median_above_bound'] else '>='} {entry['median_lower_bound_s']}"
                 if "stopped" in entry else seconds(entry.get("ready_s")))
        mark = "*" if "stopped" in entry else ""  # figures of only some of the runs
        lines.append(
            f"{name:<13} {entry['ok']:>5}/{entry['runs']:<3} "
            f"{ready:>27} "
            f"{'-' if tip_s is None else f'{tip_s:.2f}':>8} "
            f"{('-' if cpu_s is None else f'{cpu_s:.1f}') + mark:>8} "
            f"{mebibytes(entry.get('rss_peak_bytes')) + mark:>12} "
            f"{mebibytes(entry.get('written_bytes')) + mark:>11}")
    if any("stopped" in entry for entry in report["summary"].values()):
        lines.append("* from the full runs only; a stopped run gives only a lower bound of its ready time")
    for run in report["runs"]:
        if "ready_lower_bound_s" in run:
            lines.append(f"bound: run {run['sequence']} {run['node']} {timing(run)}")
        elif not run["ok"]:  # the last try counts, also after other work on the hosts: say so
            lines.append("; ".join([f"failed: run {run['sequence']} {run['node']}: "
                                    f"{run['failure'].splitlines()[0][:300]}", *disturbance(run)]))
    lines += ["", f"other work during sync, at most: {other_work([run for run in report['runs'] if measured(run)])}"]
    for run in report["void"]:
        lines.append(f"void: {run['node']} {timing(run)}, measured again: "
                     f"{'; '.join(run['void'])}")
    for control, entry in gate["controls"].items():
        why = "eligible" if entry["eligible"] else "not eligible: " + "; ".join(entry["reasons"])
        lines.append(f"control {control}: {why}")
    ratio = "" if gate["ratio"] is None else f", marrow/{gate['control']} {gate['ratio']:.3f}"
    if gate["ratio_upper_bound"] is not None:
        ratio = f", marrow/faster control <= {gate['ratio_upper_bound']}"
    aim = "" if gate["aim"] is None else f", aim {gate['aim']:.3f}"
    relation = "<" if gate["threshold"] == 1 else "<="
    lines.append(f"lab gate (ratio {relation} {gate['threshold']:.3f}{aim}): {gate['verdict']}{ratio}")
    lines += [f"  - {reason}" for reason in gate["reasons"]]
    lines.append(f"release gate: {report['release_gate']}")
    lines.append(f"complete: {'yes' if report['complete'] else 'NO'}")
    lines += [f"note: {note}" for note in report["notes"]]
    return "\n".join(lines)
