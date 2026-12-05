'use strict';

/** Stable provenance families for detections that read the same phenomenon. */
const FAMILY_RULES = [
  ['pointer_absence', /No mouse movement detected|No approach trajectory|No exploratory mouse movement|Zero mouse, touch, or keyboard events|Insufficient mouse movement/],
  ['pointer_path', /Mouse movement lacks natural micro-tremor|Mouse path to target is unnaturally direct|Mouse event timing unnaturally consistent|Mouse velocity too consistent|No overshoot corrections|Mouse movements too straight|Too few direction changes/],
  ['pointer_provenance', /Pointer moves never coalesced|Pointer movement deltas incoherent|teleport click/i],
  ['typing_cadence', /typing rhythm|typing speed impossibly fast|Keystroke cadence|Typing cadence is mechanical|keydown\/keyup ratio|short key holds/i],
  ['field_injection', /Field populated without keystrokes|filled programmatically|chars but no keyboard events/i],
  ['interaction_speed', /Interaction completed too quickly|First interaction too fast|First interaction too soon/],
  ['interaction_cadence', /Interaction cadence matches agent act\/think loop|Unusually long interaction time|Mouse event rate abnormally/],
  ['execution_timing', /JS execution unusually|RequestAnimationFrame timing too consistent/],
  ['notification_state', /Notifications pre-denied|Notification permission contradicts/],
  ['platform_coherence', /Paste shortcut contradicts platform|Font set contradicts platform|UA\/platform mismatch|UA claims mobile but no touch|Worker\/main thread mismatch|Page and Worker disagree|Windows UA but Segoe UI font not detected|Linux UA but DejaVu Sans font not detected/],
  ['explicit_automation', /^WebDriver detected|CDP (automation detected|indicator)|Multiple CDP indicators|Playwright artifact|Native function.*patched|Function\.prototype\.toString is proxied/i],
  ['proof_of_work', /PoW verification failed|PoW completed impossibly fast|PoW timing suggests external processing|Challenge nonce mismatch|Challenge solved too fast|Challenge submitted before the required delay|No PoW solution provided|Signals tampered after PoW/],
  ['agent_declaration', /Declared AI agent user-agent|User-Agent indicates bot|Automation pattern in User-Agent/],
  ['agent_authentication', /Web Bot Auth|Signed agent request/],
  ['network_origin', /known datacenter IP|Reverse DNS suggests VPN\/proxy/],
  ['request_headers', /Missing \d+ expected browser headers|Suspicious header present|Invalid Accept-Language|Unusual Accept-Encoding/],
  ['transport_fingerprint', /TLS (JA4 )?fingerprint matches/],
  ['browser_surface', /No browser plugins|No navigator\.languages|Window lacks outer dimensions|Viewport equals window size|window\.chrome missing|Very few navigator APIs|Very few fonts detected|No local IP addresses detected via WebRTC|DOMRect/],
  ['graphics_surface', /Software(?:\/virtualized)? WebGL renderer|Canvas fingerprinting blocked|Canvas readback changed/],
  ['touch_provenance', /Touch force is identical|touches report force=1\.0|Touch contact radius identical|touches lack identifier tracking/i],
  ['touch_path', /Touch path too straight|Touch path has no micro-tremor|Touch path has zero direction changes/],
  ['device_sensors', /Motion sensor active but flat|Orientation sensor active but completely flat/],
  ['form_submission', /Form submitted programmatically|Form submitted too quickly|Form submitted with no user interaction|Very few events before submit/],
  ['paste_behavior', /filled mostly by paste/],
  ['scroll_behavior', /Page scrolled by API rather than by gesture/],
  ['fingerprint_churn', /IP has used many different fingerprints|Fingerprint seen from many IPs/],
  ['rate_behavior', /Verification rate exceeded|Rate limit exceeded|High request rate/],
  ['media_surface', /media devices|speech (?:synthesis )?voices|AudioContext/i],
  ['input_capability', /CSS reports coarse pointer|Fine pointer reported but no hover/],
];

const KNOWN_FAMILIES = new Set(FAMILY_RULES.map(([family]) => family));

function evidenceFamilyForDetection(detection) {
  if (KNOWN_FAMILIES.has(detection && detection.evidenceFamily)) return detection.evidenceFamily;
  const reason = String(detection && detection.reason || '');
  for (const [family, pattern] of FAMILY_RULES) {
    if (pattern.test(reason)) return family;
  }
  // Unknown evidence must not become independent merely because its category differs.
  return 'unclassified';
}

function annotateEvidenceFamilies(detections) {
  for (const detection of detections) {
    detection.evidenceFamily = evidenceFamilyForDetection(detection);
  }
  return detections;
}

module.exports = { annotateEvidenceFamilies, evidenceFamilyForDetection };
