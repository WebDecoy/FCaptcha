"""Bounded hidden-page trusted input observation. Never scores."""

import math


HIDDEN_PAGE_INPUT_POLICY = "hidden-page-input-v1"
MAX_EVENTS = 64


def _object(value):
    return value if isinstance(value, dict) else {}


def _count(value):
    return (type(value) in (int, float) and math.isfinite(value)
            and value == int(value) and 0 <= value <= MAX_EVENTS)


def hidden_page_input_observation(signals):
    result = {"mode": "observe", "status": "unknown", "detections": []}
    summary = _object(_object(_object(_object(signals).get("behavioral"))
                              .get("inputForensics")).get("hiddenPageInput"))
    events = summary.get("hiddenTrustedEvents")
    pointer_downs = summary.get("hiddenTrustedPointerDowns")
    focused = summary.get("hiddenTrustedFocusedEvents")
    kinds = summary.get("actionKinds")
    if (summary.get("version") != 1 or summary.get("supported") is not True
            or summary.get("maxEvents") != MAX_EVENTS or type(summary.get("truncated")) is not bool
            or not all(_count(value) for value in (events, pointer_downs, focused))
            or events == 0 or pointer_downs > events or focused > events
            or (summary["truncated"] and events != MAX_EVENTS)
            or not isinstance(kinds, list) or not 1 <= len(kinds) <= 2
            or any(type(kind) is not str or kind not in ("keyboard", "pointer") for kind in kinds)
            or len(set(kinds)) != len(kinds) or kinds != sorted(kinds)
            or (("pointer" in kinds) != (pointer_downs > 0))
            or (("keyboard" in kinds) != (events > pointer_downs))):
        return result
    result["status"] = "observed"
    result["details"] = {
        "version": 1, "evidenceFamily": "page_visibility_input",
        "hiddenTrustedEvents": events, "hiddenTrustedPointerDowns": pointer_downs,
        "hiddenTrustedFocusedEvents": focused, "actionKinds": kinds,
        "truncated": summary["truncated"],
    }
    return result
