package main

import "sort"

const hiddenPageInputPolicy = "hidden-page-input-v1"

func hiddenActionKinds(value interface{}) ([]string, bool) {
	var kinds []string
	switch values := value.(type) {
	case []interface{}:
		for _, value := range values {
			kind, ok := value.(string)
			if !ok {
				return nil, false
			}
			kinds = append(kinds, kind)
		}
	case []string:
		kinds = append(kinds, values...)
	default:
		return nil, false
	}
	if len(kinds) < 1 || len(kinds) > 2 || !sort.StringsAreSorted(kinds) {
		return nil, false
	}
	seen := map[string]bool{}
	for _, kind := range kinds {
		if (kind != "keyboard" && kind != "pointer") || seen[kind] {
			return nil, false
		}
		seen[kind] = true
	}
	return kinds, true
}

func hiddenPageInputObservation(signals map[string]interface{}) ExperimentalObservation {
	result := ExperimentalObservation{Mode: "observe", Status: "unknown", Detections: []ExperimentalDetection{}}
	summary := getMap(getMap(getMap(signals, "behavioral"), "inputForensics"), "hiddenPageInput")
	version, vok := finiteNumber(summary["version"])
	maximum, maxOK := finiteNumber(summary["maxEvents"])
	supported, supportOK := summary["supported"].(bool)
	truncated, truncatedOK := summary["truncated"].(bool)
	events, eok := timingCount(summary["hiddenTrustedEvents"], 0, 64)
	pointerDowns, pok := timingCount(summary["hiddenTrustedPointerDowns"], 0, 64)
	focused, fok := timingCount(summary["hiddenTrustedFocusedEvents"], 0, 64)
	kinds, kok := hiddenActionKinds(summary["actionKinds"])
	if !vok || version != 1 || !maxOK || maximum != 64 || !supportOK || !supported ||
		!truncatedOK || !eok || !pok || !fok || !kok || events == 0 || pointerDowns > events || focused > events ||
		(truncated && events != 64) {
		return result
	}
	seen := map[string]bool{}
	for _, kind := range kinds {
		seen[kind] = true
	}
	if seen["pointer"] != (pointerDowns > 0) || seen["keyboard"] != (events > pointerDowns) {
		return result
	}
	result.Status = "observed"
	result.Details = map[string]interface{}{
		"version": 1, "evidenceFamily": "page_visibility_input", "hiddenTrustedEvents": events,
		"hiddenTrustedPointerDowns": pointerDowns, "hiddenTrustedFocusedEvents": focused,
		"actionKinds": kinds, "truncated": truncated,
	}
	return result
}
