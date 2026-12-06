"""Bounded pointer press provenance. Descriptive only; never scores."""

import math


POINTER_PRESS_PROVENANCE_POLICY = "pointer-press-provenance-v1"
MAX_PRESSES = 64
MIN_PRESSES = 3


def _object(value):
    return value if isinstance(value, dict) else {}


def _count(value):
    if type(value) not in (int, float):
        return False
    try:
        return (math.isfinite(value) and value == int(value)
                and 0 <= value <= MAX_PRESSES)
    except (OverflowError, ValueError):
        return False


def pointer_press_provenance_observation(signals):
    result = {"mode": "observe", "status": "unknown", "detections": []}
    summary = _object(_object(_object(_object(signals).get("behavioral"))
                              .get("inputForensics")).get("pressProvenance"))
    fields = ("mousePresses", "zeroPressurePresses", "samePointMovePresses", "distinctPressPlaces")
    if (type(summary.get("version")) not in (int, float) or summary.get("version") != 1
            or summary.get("supported") is not True
            or summary.get("maxPresses") != MAX_PRESSES or summary.get("truncated") is not False
            or any(not _count(summary.get(name)) for name in fields)):
        return result
    presses, zero = summary["mousePresses"], summary["zeroPressurePresses"]
    same, distinct = summary["samePointMovePresses"], summary["distinctPressPlaces"]
    if presses < MIN_PRESSES or zero > presses or same > presses or not 1 <= distinct <= presses:
        return result
    result["status"] = "observed"
    result["details"] = {
        "version": 1, "evidenceFamily": "pointer_provenance", "mousePresses": presses,
        "zeroPressurePresses": zero, "samePointMovePresses": same,
        "distinctPressPlaces": distinct, "zeroPressureRatio": zero / presses,
        "samePointMoveRatio": same / presses,
        "repeatedPlacementRatio": 1 - distinct / presses,
    }
    return result
