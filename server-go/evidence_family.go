package main

import "strings"

var knownEvidenceFamilies = map[string]bool{
	"pointer_absence":       true,
	"pointer_path":          true,
	"pointer_provenance":    true,
	"typing_cadence":        true,
	"field_injection":       true,
	"interaction_speed":     true,
	"interaction_cadence":   true,
	"execution_timing":      true,
	"notification_state":    true,
	"platform_coherence":    true,
	"explicit_automation":   true,
	"proof_of_work":         true,
	"agent_declaration":     true,
	"agent_authentication":  true,
	"network_origin":        true,
	"request_headers":       true,
	"transport_fingerprint": true,
	"browser_surface":       true,
	"graphics_surface":      true,
	"touch_provenance":      true,
	"touch_path":            true,
	"device_sensors":        true,
	"form_submission":       true,
	"paste_behavior":        true,
	"scroll_behavior":       true,
	"fingerprint_churn":     true,
	"rate_behavior":         true,
	"media_surface":         true,
	"input_capability":      true,
}

func evidenceFamilyForDetection(detection DetectionResult) string {
	if knownEvidenceFamilies[detection.EvidenceFamily] {
		return detection.EvidenceFamily
	}
	reason := detection.Reason
	lower := strings.ToLower(reason)
	switch {
	case strings.Contains(reason, "No mouse movement detected"),
		strings.Contains(reason, "No approach trajectory"),
		strings.Contains(reason, "No exploratory mouse movement"),
		strings.Contains(reason, "Zero mouse, touch, or keyboard events"),
		strings.Contains(reason, "Insufficient mouse movement"):
		return "pointer_absence"
	case strings.Contains(reason, "Mouse movement lacks natural micro-tremor"),
		strings.Contains(reason, "Mouse path to target is unnaturally direct"),
		strings.Contains(reason, "Mouse event timing unnaturally consistent"),
		strings.Contains(reason, "Mouse velocity too consistent"),
		strings.Contains(reason, "No overshoot corrections"),
		strings.Contains(reason, "Mouse movements too straight"),
		strings.Contains(reason, "Too few direction changes"):
		return "pointer_path"
	case strings.Contains(reason, "Pointer moves never coalesced"), strings.Contains(reason, "Pointer movement deltas incoherent"),
		strings.Contains(lower, "teleport click"):
		return "pointer_provenance"
	case strings.Contains(lower, "typing rhythm"), strings.Contains(lower, "typing speed impossibly fast"),
		strings.Contains(lower, "keystroke cadence"), strings.Contains(lower, "typing cadence is mechanical"),
		strings.Contains(lower, "keydown/keyup ratio"), strings.Contains(lower, "short key holds"):
		return "typing_cadence"
	case strings.Contains(lower, "field populated without keystrokes"),
		strings.Contains(lower, "filled programmatically"),
		strings.Contains(lower, "chars but no keyboard events"):
		return "field_injection"
	case strings.Contains(reason, "Interaction completed too quickly"), strings.Contains(reason, "First interaction too fast"),
		strings.Contains(reason, "First interaction too soon"):
		return "interaction_speed"
	case strings.Contains(reason, "Interaction cadence matches agent act/think loop"),
		strings.Contains(reason, "Unusually long interaction time"), strings.Contains(reason, "Mouse event rate abnormally"):
		return "interaction_cadence"
	case strings.Contains(reason, "JS execution unusually"), strings.Contains(reason, "RequestAnimationFrame timing too consistent"):
		return "execution_timing"
	case strings.Contains(reason, "Notifications pre-denied"), strings.Contains(reason, "Notification permission contradicts"):
		return "notification_state"
	case strings.Contains(reason, "Paste shortcut contradicts platform"),
		strings.Contains(reason, "Font set contradicts platform"),
		strings.Contains(reason, "UA/platform mismatch"),
		strings.Contains(reason, "UA claims mobile but no touch"),
		strings.Contains(reason, "Worker/main thread mismatch"),
		strings.Contains(reason, "Page and Worker disagree"),
		strings.Contains(reason, "Windows UA but Segoe UI font not detected"),
		strings.Contains(reason, "Linux UA but DejaVu Sans font not detected"):
		return "platform_coherence"
	case strings.HasPrefix(reason, "WebDriver detected"), strings.Contains(lower, "cdp automation detected"),
		strings.Contains(lower, "cdp indicator"), strings.Contains(lower, "multiple cdp indicators"),
		strings.Contains(lower, "playwright artifact"), strings.Contains(lower, "native function") && strings.Contains(lower, "patched"),
		strings.Contains(reason, "Function.prototype.toString is proxied"):
		return "explicit_automation"
	case strings.Contains(reason, "PoW verification failed"),
		strings.Contains(reason, "PoW completed impossibly fast"),
		strings.Contains(reason, "PoW timing suggests external processing"),
		strings.Contains(reason, "Challenge nonce mismatch"),
		strings.Contains(reason, "Challenge solved too fast"),
		strings.Contains(reason, "Challenge submitted before the required delay"),
		strings.Contains(reason, "No PoW solution provided"),
		strings.Contains(reason, "Signals tampered after PoW"):
		return "proof_of_work"
	case strings.Contains(reason, "Declared AI agent user-agent"), strings.Contains(reason, "User-Agent indicates bot"),
		strings.Contains(reason, "Automation pattern in User-Agent"):
		return "agent_declaration"
	case strings.Contains(reason, "Web Bot Auth"), strings.Contains(reason, "Signed agent request"):
		return "agent_authentication"
	case strings.Contains(reason, "known datacenter IP"), strings.Contains(reason, "Reverse DNS suggests VPN/proxy"):
		return "network_origin"
	case strings.Contains(reason, "expected browser headers"), strings.Contains(reason, "Suspicious header present"),
		strings.Contains(reason, "Invalid Accept-Language"), strings.Contains(reason, "Unusual Accept-Encoding"):
		return "request_headers"
	case strings.Contains(reason, "TLS fingerprint matches"), strings.Contains(reason, "TLS JA4 fingerprint matches"):
		return "transport_fingerprint"
	case strings.Contains(reason, "No browser plugins"), strings.Contains(reason, "No navigator.languages"),
		strings.Contains(reason, "Window lacks outer dimensions"), strings.Contains(reason, "Viewport equals window size"),
		strings.Contains(reason, "window.chrome missing"), strings.Contains(reason, "Very few navigator APIs"),
		strings.Contains(reason, "Very few fonts detected"), strings.Contains(reason, "No local IP addresses detected via WebRTC"),
		strings.Contains(reason, "DOMRect"):
		return "browser_surface"
	case strings.Contains(reason, "Software WebGL renderer"), strings.Contains(reason, "Software/virtualized WebGL renderer"),
		strings.Contains(reason, "Canvas fingerprinting blocked"), strings.Contains(reason, "Canvas readback changed"):
		return "graphics_surface"
	case strings.Contains(lower, "touch force is identical"), strings.Contains(lower, "touches report force=1.0"),
		strings.Contains(lower, "touch contact radius identical"), strings.Contains(lower, "touches lack identifier tracking"):
		return "touch_provenance"
	case strings.Contains(reason, "Touch path too straight"), strings.Contains(reason, "Touch path has no micro-tremor"),
		strings.Contains(reason, "Touch path has zero direction changes"):
		return "touch_path"
	case strings.Contains(reason, "Motion sensor active but flat"), strings.Contains(reason, "Orientation sensor active but completely flat"):
		return "device_sensors"
	case strings.Contains(reason, "Form submitted programmatically"), strings.Contains(reason, "Form submitted too quickly"),
		strings.Contains(reason, "Form submitted with no user interaction"), strings.Contains(reason, "Very few events before submit"):
		return "form_submission"
	case strings.Contains(reason, "filled mostly by paste"):
		return "paste_behavior"
	case strings.Contains(reason, "Page scrolled by API rather than by gesture"):
		return "scroll_behavior"
	case strings.Contains(reason, "IP has used many different fingerprints"), strings.Contains(reason, "Fingerprint seen from many IPs"):
		return "fingerprint_churn"
	case strings.Contains(reason, "Verification rate exceeded"), strings.Contains(reason, "Rate limit exceeded"),
		strings.Contains(reason, "High request rate"):
		return "rate_behavior"
	case strings.Contains(lower, "media devices"), strings.Contains(lower, "speech voices"),
		strings.Contains(lower, "speech synthesis voices"), strings.Contains(lower, "audiocontext"):
		return "media_surface"
	case strings.Contains(reason, "CSS reports coarse pointer"), strings.Contains(reason, "Fine pointer reported but no hover"):
		return "input_capability"
	default:
		return "unclassified"
	}
}

func annotateEvidenceFamilies(detections []DetectionResult) []DetectionResult {
	for i := range detections {
		detections[i].EvidenceFamily = evidenceFamilyForDetection(detections[i])
	}
	return detections
}
