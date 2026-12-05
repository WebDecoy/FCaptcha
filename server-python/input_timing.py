"""Content-free input timing observation. Never contributes to scoring."""
import math

INPUT_TIMING_POLICY = "regular-input-timing-v1"


def _object(value):
    return value if isinstance(value, dict) else {}


def _number(value):
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _count(value, low, high):
    return _number(value) and value == int(value) and low <= value <= high


def _summary(value, maximum):
    s = _object(value)
    if not _count(s.get("samples"), 20, maximum):
        return None
    if not all(_number(s.get(k)) for k in ("mean", "variance", "min", "max")):
        return None
    if (s["min"] < 20 or s["max"] > 2000 or s["min"] >= s["max"]
            or not s["min"] < s["mean"] < s["max"] or s["variance"] <= 0
            or s["variance"] > (s["max"] - s["min"]) ** 2 / 4):
        return None
    return s


def input_timing_observation(signals):
    result = {"mode": "observe", "status": "unknown", "detections": []}
    signals = _object(signals)
    b = _object(signals.get("behavioral"))
    typing = _object(_object(signals.get("formAnalysis")).get("typing"))
    timing = _object(_object(b.get("inputForensics")).get("keyTiming"))
    zero_fields = [b.get("touchEvents")] + [typing.get(k) for k in
        ("pasteEvents", "pasteInputs", "inputsWithoutKeys", "inputsWithoutInputType")]
    if (not _number(timing.get("version")) or timing["version"] != 1
            or not _count(timing.get("keydowns"), 21, 200)
            or not _count(b.get("totalPoints"), 1, 1000000)
            or b.get("pointerHasNonMouseType") is not False
            or not all(_number(v) and v == 0 for v in zero_fields)
            or not _number(typing.get("inputEvents"))
            or typing["inputEvents"] != timing["keydowns"]):
        return result
    intervals = _summary(timing.get("intervals"), 199)
    holds = _summary(timing.get("holds"), 200)
    if (intervals is None or holds is None or intervals["samples"] != timing["keydowns"] - 1
            or holds["samples"] != timing["keydowns"]):
        return result
    regular = all(s["variance"] < (s["mean"] * 0.08) ** 2 for s in (intervals, holds))
    result["status"] = "detected" if regular else "clear"
    if regular:
        result["detections"].append({"id": "regular-input-timing",
            "reason": "Regular input timing; descriptive observation, not proof of automation"})
    return result
