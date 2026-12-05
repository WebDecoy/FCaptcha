"""Stable diagnostic families for detections derived from the same evidence."""

import re


FAMILY_RULES = (
    ("pointer_absence", re.compile(r"No mouse movement detected|No approach trajectory|No exploratory mouse movement|Zero mouse, touch, or keyboard events|Insufficient mouse movement")),
    ("pointer_path", re.compile(r"Mouse movement lacks natural micro-tremor|Mouse path to target is unnaturally direct|Mouse event timing unnaturally consistent|Mouse velocity too consistent|No overshoot corrections|Mouse movements too straight|Too few direction changes")),
    ("pointer_provenance", re.compile(r"Pointer moves never coalesced|Pointer movement deltas incoherent|teleport click", re.I)),
    ("typing_cadence", re.compile(r"typing rhythm|typing speed impossibly fast|Keystroke cadence|Typing cadence is mechanical|keydown/keyup ratio|short key holds", re.I)),
    ("field_injection", re.compile(r"Field populated without keystrokes|filled programmatically|chars but no keyboard events", re.I)),
    ("interaction_speed", re.compile(r"Interaction completed too quickly|First interaction too fast|First interaction too soon")),
    ("interaction_cadence", re.compile(r"Interaction cadence matches agent act/think loop|Unusually long interaction time|Mouse event rate abnormally")),
    ("execution_timing", re.compile(r"JS execution unusually|RequestAnimationFrame timing too consistent")),
    ("notification_state", re.compile(r"Notifications pre-denied|Notification permission contradicts")),
    ("platform_coherence", re.compile(r"Paste shortcut contradicts platform|Font set contradicts platform|UA/platform mismatch|UA claims mobile but no touch|Worker/main thread mismatch|Page and Worker disagree|Windows UA but Segoe UI font not detected|Linux UA but DejaVu Sans font not detected")),
    ("explicit_automation", re.compile(r"^WebDriver detected|CDP (automation detected|indicator)|Multiple CDP indicators|Playwright artifact|Native function.*patched|Function\.prototype\.toString is proxied", re.I)),
    ("proof_of_work", re.compile(r"PoW verification failed|PoW completed impossibly fast|PoW timing suggests external processing|Challenge nonce mismatch|Challenge solved too fast|Challenge submitted before the required delay|No PoW solution provided|Signals tampered after PoW")),
    ("agent_declaration", re.compile(r"Declared AI agent user-agent|User-Agent indicates bot|Automation pattern in User-Agent")),
    ("agent_authentication", re.compile(r"Web Bot Auth|Signed agent request")),
    ("network_origin", re.compile(r"known datacenter IP|Reverse DNS suggests VPN/proxy")),
    ("request_headers", re.compile(r"Missing \d+ expected browser headers|Suspicious header present|Invalid Accept-Language|Unusual Accept-Encoding")),
    ("transport_fingerprint", re.compile(r"TLS (JA4 )?fingerprint matches")),
    ("browser_surface", re.compile(r"No browser plugins|No navigator\.languages|Window lacks outer dimensions|Viewport equals window size|window\.chrome missing|Very few navigator APIs|Very few fonts detected|No local IP addresses detected via WebRTC|DOMRect")),
    ("graphics_surface", re.compile(r"Software(?:/virtualized)? WebGL renderer|Canvas fingerprinting blocked|Canvas readback changed")),
    ("touch_provenance", re.compile(r"Touch force is identical|touches report force=1\.0|Touch contact radius identical|touches lack identifier tracking", re.I)),
    ("touch_path", re.compile(r"Touch path too straight|Touch path has no micro-tremor|Touch path has zero direction changes")),
    ("device_sensors", re.compile(r"Motion sensor active but flat|Orientation sensor active but completely flat")),
    ("form_submission", re.compile(r"Form submitted programmatically|Form submitted too quickly|Form submitted with no user interaction|Very few events before submit")),
    ("paste_behavior", re.compile(r"filled mostly by paste")),
    ("scroll_behavior", re.compile(r"Page scrolled by API rather than by gesture")),
    ("fingerprint_churn", re.compile(r"IP has used many different fingerprints|Fingerprint seen from many IPs")),
    ("rate_behavior", re.compile(r"Verification rate exceeded|Rate limit exceeded|High request rate")),
    ("media_surface", re.compile(r"media devices|speech (?:synthesis )?voices|AudioContext", re.I)),
    ("input_capability", re.compile(r"CSS reports coarse pointer|Fine pointer reported but no hover")),
)
KNOWN_FAMILIES = frozenset(family for family, _ in FAMILY_RULES)


def evidence_family_for_detection(detection) -> str:
    supplied = getattr(detection, "evidence_family", None)
    if supplied in KNOWN_FAMILIES:
        return supplied
    reason = str(getattr(detection, "reason", "") or "")
    for family, pattern in FAMILY_RULES:
        if pattern.search(reason):
            return family
    return "unclassified"


def annotate_evidence_families(detections):
    for detection in detections:
        detection.evidence_family = evidence_family_for_detection(detection)
    return detections
