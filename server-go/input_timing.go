package main

import "math"

const inputTimingPolicy = "regular-input-timing-v1"

func timingCount(v interface{}, low, high float64) (float64, bool) {
	n, ok := finiteNumber(v)
	return n, ok && n == math.Trunc(n) && n >= low && n <= high
}

type timingSummary struct{ samples, mean, variance float64 }

func readTimingSummary(value interface{}, maximum float64) (timingSummary, bool) {
	s, _ := value.(map[string]interface{})
	n, nok := timingCount(s["samples"], 20, maximum)
	mean, mok := finiteNumber(s["mean"])
	v, vok := finiteNumber(s["variance"])
	lo, lok := finiteNumber(s["min"])
	hi, hok := finiteNumber(s["max"])
	return timingSummary{n, mean, v}, nok && mok && vok && lok && hok &&
		lo >= 20 && hi <= 2000 && lo < hi && mean > lo && mean < hi && v > 0 && v <= (hi-lo)*(hi-lo)/4
}

// Descriptive only: regular timing does not prove automation or exclude assistive input.
func inputTimingObservation(signals map[string]interface{}) ExperimentalObservation {
	result := ExperimentalObservation{Mode: "observe", Status: "unknown", Detections: []ExperimentalDetection{}}
	b := getMap(signals, "behavioral")
	typing := getMap(getMap(signals, "formAnalysis"), "typing")
	timing := getMap(getMap(b, "inputForensics"), "keyTiming")
	v, vok := finiteNumber(timing["version"])
	keys, kok := timingCount(timing["keydowns"], 21, 200)
	_, pok := timingCount(b["totalPoints"], 1, 1000000)
	input, iok := finiteNumber(typing["inputEvents"])
	nonMouse, supported := b["pointerHasNonMouseType"].(bool)
	if !vok || v != 1 || !kok || !pok || !iok || input != keys || !supported || nonMouse {
		return result
	}
	for _, field := range []interface{}{b["touchEvents"], typing["pasteEvents"], typing["pasteInputs"], typing["inputsWithoutKeys"], typing["inputsWithoutInputType"]} {
		value, ok := finiteNumber(field)
		if !ok || value != 0 {
			return result
		}
	}
	intervals, aok := readTimingSummary(timing["intervals"], 199)
	holds, bok := readTimingSummary(timing["holds"], 200)
	if !aok || !bok || intervals.samples != keys-1 || holds.samples != keys {
		return result
	}
	result.Status = "clear"
	regular := func(s timingSummary) bool { limit := s.mean * 0.08; return s.variance < limit*limit }
	if regular(intervals) && regular(holds) {
		result.Status = "detected"
		result.Detections = append(result.Detections, ExperimentalDetection{ID: "regular-input-timing", Reason: "Regular input timing; descriptive observation, not proof of automation"})
	}
	return result
}
