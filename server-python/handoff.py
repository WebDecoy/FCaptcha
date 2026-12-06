"""Observe positively supported human/agent control transitions."""

import json


HANDOFF_POLICY = "human-agent-handoff-v1"
ACTION_WINDOW_QUANTUM_MS = 250
ACTION_WINDOW_LIMIT = 48
ACTION_WINDOW_BYTE_LIMIT = 8192
ACTION_KINDS = frozenset(("click", "key", "scroll", "touch"))
ACTION_EVIDENCE_FAMILIES = frozenset((
    "pointer_path", "pointer_provenance", "typing_cadence",
    "scroll_behavior", "touch_provenance", "field_injection",
))


def _valid_families(value):
    return (isinstance(value, list) and len(value) <= 4
            and len(value) == len(set(value))
            and all(isinstance(family, str) and family in ACTION_EVIDENCE_FAMILIES for family in value))


def _parse(value):
    if (not isinstance(value, dict) or value.get("version") != 1
            or value.get("quantumMs") != ACTION_WINDOW_QUANTUM_MS
            or value.get("maxWindows") != ACTION_WINDOW_LIMIT
            or not isinstance(value.get("truncated"), bool)
            or not isinstance(value.get("windows"), list)
            or len(value["windows"]) > ACTION_WINDOW_LIMIT):
        return None
    try:
        if len(json.dumps(value, separators=(",", ":"))) > ACTION_WINDOW_BYTE_LIMIT:
            return None
    except (TypeError, ValueError):
        return None
    previous = -1
    for window in value["windows"]:
        if (not isinstance(window, dict) or type(window.get("t")) is not int
                or window["t"] < previous or not 0 <= window["t"] <= 65535
                or window.get("kind") not in ACTION_KINDS
                or type(window.get("events")) is not int or not 1 <= window["events"] <= 255
                or not _valid_families(window.get("humanEvidenceFamilies"))
                or not _valid_families(window.get("agentEvidenceFamilies"))):
            return None
        previous = window["t"]
    return value


def _actor(window):
    human = bool(window["humanEvidenceFamilies"])
    agent = bool(window["agentEvidenceFamilies"])
    if human == agent:
        return "unknown"
    return "human" if human else "agent"


def _confidence(families):
    return 0.9 if len(families) > 1 else 0.75


def _runs(windows):
    runs = []
    for window in windows:
        actor = _actor(window)
        evidence = (window["humanEvidenceFamilies"] if actor == "human"
                    else window["agentEvidenceFamilies"] if actor == "agent" else [])
        if runs and runs[-1]["actor"] == actor:
            run = runs[-1]
            run["endQ"] = window["t"]
            run["windows"] += 1
            run["actions"] += window["events"]
            run["evidenceFamilies"] = sorted(set(run["evidenceFamilies"] + evidence))
            run["confidence"] = 0 if actor == "unknown" else _confidence(run["evidenceFamilies"])
        else:
            runs.append({
                "actor": actor, "startQ": window["t"], "endQ": window["t"],
                "windows": 1, "actions": window["events"],
                "confidence": 0 if actor == "unknown" else _confidence(evidence),
                "evidenceFamilies": sorted(evidence),
            })
    return runs


def _merge_segments(segments):
    merged = []
    for source in segments:
        if not merged or merged[-1]["actor"] != source["actor"]:
            segment = dict(source)
            segment["evidenceFamilies"] = list(source["evidenceFamilies"])
            merged.append(segment)
            continue
        segment = merged[-1]
        segment["endQ"] = source["endQ"]
        segment["windows"] += source["windows"]
        segment["actions"] += source["actions"]
        segment["evidenceFamilies"] = sorted(set(
            segment["evidenceFamilies"] + source["evidenceFamilies"]))
        segment["confidence"] = _confidence(segment["evidenceFamilies"])
    return merged


def _supported(segment):
    return segment["windows"] >= 2 or len(segment["evidenceFamilies"]) >= 2


def _confirmed_segments(runs):
    segments = _merge_segments([run for run in runs if run["actor"] != "unknown"])
    changed = True
    while changed:
        changed = False
        for index in range(1, len(segments) - 1):
            if (not _supported(segments[index])
                    and segments[index - 1]["actor"] == segments[index + 1]["actor"]):
                del segments[index]
                segments = _merge_segments(segments)
                changed = True
                break
    return _merge_segments([segment for segment in segments if _supported(segment)])


def handoff_observation(signals):
    behavioral = signals.get("behavioral") if isinstance(signals, dict) else None
    value = behavioral.get("actionWindows") if isinstance(behavioral, dict) else None
    windows = _parse(value)
    if windows is None:
        return {"mode": "observe", "status": "unknown", "detections": [],
                "details": {"version": 1, "truncated": False, "runs": [], "handoffs": []}}
    runs = _runs(windows["windows"])
    confirmed = _confirmed_segments(runs)
    handoffs = []
    for before, after in zip(confirmed, confirmed[1:]):
        handoffs.append({
            "direction": f'{before["actor"]}_to_{after["actor"]}',
            "atQ": after["startQ"],
            "confidence": min(before["confidence"], after["confidence"]),
            "beforeEvidenceFamilies": before["evidenceFamilies"],
            "afterEvidenceFamilies": after["evidenceFamilies"],
        })
    status = ("detected" if handoffs else "unknown" if windows["truncated"]
              else "clear" if any(run["actor"] != "unknown" for run in runs) else "unknown")
    return {
        "mode": "observe", "status": status,
        "detections": [{
            "id": "human-agent-handoff",
            "reason": "A positively supported actor run changed control within one bounded browser session",
        }] if handoffs else [],
        "details": {"version": 1, "truncated": windows["truncated"],
                    "quantumMs": ACTION_WINDOW_QUANTUM_MS, "runs": runs, "handoffs": handoffs},
    }
