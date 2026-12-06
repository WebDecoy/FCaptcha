package main

const pointerPressProvenancePolicy = "pointer-press-provenance-v1"

func provenanceCount(value interface{}) (float64, bool) {
	return timingCount(value, 0, 64)
}

func pointerPressProvenanceObservation(signals map[string]interface{}) ExperimentalObservation {
	result := ExperimentalObservation{Mode: "observe", Status: "unknown", Detections: []ExperimentalDetection{}}
	summary := getMap(getMap(getMap(signals, "behavioral"), "inputForensics"), "pressProvenance")
	version, vok := finiteNumber(summary["version"])
	maximum, maxOK := finiteNumber(summary["maxPresses"])
	supported, supportOK := summary["supported"].(bool)
	truncated, truncatedOK := summary["truncated"].(bool)
	presses, pok := provenanceCount(summary["mousePresses"])
	zero, zok := provenanceCount(summary["zeroPressurePresses"])
	samePoint, sok := provenanceCount(summary["samePointMovePresses"])
	distinct, dok := provenanceCount(summary["distinctPressPlaces"])
	if !vok || version != 1 || !maxOK || maximum != 64 || !supportOK || !supported ||
		!truncatedOK || truncated || !pok || !zok || !sok || !dok || presses < 3 ||
		zero > presses || samePoint > presses || distinct < 1 || distinct > presses {
		return result
	}
	result.Status = "observed"
	result.Details = map[string]interface{}{
		"version": 1, "evidenceFamily": "pointer_provenance", "mousePresses": presses,
		"zeroPressurePresses": zero, "samePointMovePresses": samePoint, "distinctPressPlaces": distinct,
		"zeroPressureRatio": zero / presses, "samePointMoveRatio": samePoint / presses,
		"repeatedPlacementRatio": 1 - distinct/presses,
	}
	return result
}
