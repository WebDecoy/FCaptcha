package main

import "encoding/json"

const handoffPolicy = "human-agent-handoff-v1"
const actionWindowQuantumMS = 250
const actionWindowLimit = 48
const actionWindowByteLimit = 8192

var actionKinds = map[string]bool{"click": true, "key": true, "scroll": true, "touch": true}
var actionEvidenceFamilies = map[string]bool{
	"pointer_path": true, "pointer_provenance": true, "typing_cadence": true,
	"scroll_behavior": true, "touch_provenance": true, "field_injection": true,
}

type actionWindow struct {
	T                     int      `json:"t"`
	Kind                  string   `json:"kind"`
	Events                int      `json:"events"`
	HumanEvidenceFamilies []string `json:"humanEvidenceFamilies"`
	AgentEvidenceFamilies []string `json:"agentEvidenceFamilies"`
}

type actionWindowSet struct {
	Version    int            `json:"version"`
	QuantumMS  int            `json:"quantumMs"`
	MaxWindows int            `json:"maxWindows"`
	Truncated  bool           `json:"truncated"`
	Windows    []actionWindow `json:"windows"`
}

type actorRun struct {
	Actor            string   `json:"actor"`
	StartQ           int      `json:"startQ"`
	EndQ             int      `json:"endQ"`
	Windows          int      `json:"windows"`
	Actions          int      `json:"actions"`
	Confidence       float64  `json:"confidence"`
	EvidenceFamilies []string `json:"evidenceFamilies"`
}

type controlHandoff struct {
	Direction              string   `json:"direction"`
	AtQ                    int      `json:"atQ"`
	Confidence             float64  `json:"confidence"`
	BeforeEvidenceFamilies []string `json:"beforeEvidenceFamilies"`
	AfterEvidenceFamilies  []string `json:"afterEvidenceFamilies"`
}

type handoffDetails struct {
	Version   int              `json:"version"`
	Truncated bool             `json:"truncated"`
	QuantumMS int              `json:"quantumMs,omitempty"`
	Runs      []actorRun       `json:"runs"`
	Handoffs  []controlHandoff `json:"handoffs"`
}

func validActionFamilies(families []string) bool {
	if families == nil || len(families) > 4 {
		return false
	}
	seen := map[string]bool{}
	for _, family := range families {
		if !actionEvidenceFamilies[family] || seen[family] {
			return false
		}
		seen[family] = true
	}
	return true
}

func parseActionWindows(value interface{}) (*actionWindowSet, bool) {
	object, ok := value.(map[string]interface{})
	if !ok {
		return nil, false
	}
	if _, ok := object["truncated"].(bool); !ok {
		return nil, false
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > actionWindowByteLimit {
		return nil, false
	}
	var set actionWindowSet
	if err := json.Unmarshal(raw, &set); err != nil || set.Version != 1 || set.QuantumMS != actionWindowQuantumMS ||
		set.MaxWindows != actionWindowLimit || set.Windows == nil || len(set.Windows) > actionWindowLimit {
		return nil, false
	}
	previous := -1
	for _, window := range set.Windows {
		if window.T < previous || window.T < 0 || window.T > 65535 || !actionKinds[window.Kind] ||
			window.Events < 1 || window.Events > 255 || !validActionFamilies(window.HumanEvidenceFamilies) ||
			!validActionFamilies(window.AgentEvidenceFamilies) {
			return nil, false
		}
		previous = window.T
	}
	return &set, true
}

func actionActor(window actionWindow) string {
	human := len(window.HumanEvidenceFamilies) > 0
	agent := len(window.AgentEvidenceFamilies) > 0
	if human == agent {
		return "unknown"
	}
	if human {
		return "human"
	}
	return "agent"
}

func mergeFamilies(current, added []string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, list := range [][]string{current, added} {
		for _, family := range list {
			if !seen[family] {
				seen[family] = true
				result = append(result, family)
			}
		}
	}
	// The collectors emit stable family order and the fixtures never depend on
	// map iteration, so a tiny insertion sort keeps output deterministic.
	for i := 1; i < len(result); i++ {
		for j := i; j > 0 && result[j] < result[j-1]; j-- {
			result[j], result[j-1] = result[j-1], result[j]
		}
	}
	return result
}

func runConfidence(families []string) float64 {
	if len(families) > 1 {
		return 0.9
	}
	return 0.75
}

func buildActorRuns(windows []actionWindow) []actorRun {
	runs := []actorRun{}
	for _, window := range windows {
		actor := actionActor(window)
		evidence := []string{}
		if actor == "human" {
			evidence = window.HumanEvidenceFamilies
		} else if actor == "agent" {
			evidence = window.AgentEvidenceFamilies
		}
		if len(runs) > 0 && runs[len(runs)-1].Actor == actor {
			run := &runs[len(runs)-1]
			run.EndQ = window.T
			run.Windows++
			run.Actions += window.Events
			run.EvidenceFamilies = mergeFamilies(run.EvidenceFamilies, evidence)
			if actor != "unknown" {
				run.Confidence = runConfidence(run.EvidenceFamilies)
			}
			continue
		}
		confidence := float64(0)
		if actor != "unknown" {
			confidence = runConfidence(evidence)
		}
		runs = append(runs, actorRun{Actor: actor, StartQ: window.T, EndQ: window.T, Windows: 1,
			Actions: window.Events, Confidence: confidence, EvidenceFamilies: mergeFamilies(nil, evidence)})
	}
	return runs
}

func mergeActorSegments(segments []actorRun) []actorRun {
	merged := []actorRun{}
	for _, source := range segments {
		if len(merged) == 0 || merged[len(merged)-1].Actor != source.Actor {
			source.EvidenceFamilies = mergeFamilies(nil, source.EvidenceFamilies)
			merged = append(merged, source)
			continue
		}
		segment := &merged[len(merged)-1]
		segment.EndQ = source.EndQ
		segment.Windows += source.Windows
		segment.Actions += source.Actions
		segment.EvidenceFamilies = mergeFamilies(segment.EvidenceFamilies, source.EvidenceFamilies)
		segment.Confidence = runConfidence(segment.EvidenceFamilies)
	}
	return merged
}

func supportedActorSegment(segment actorRun) bool {
	return segment.Windows >= 2 || len(segment.EvidenceFamilies) >= 2
}

func confirmedActorSegments(runs []actorRun) []actorRun {
	decided := []actorRun{}
	for _, run := range runs {
		if run.Actor != "unknown" {
			decided = append(decided, run)
		}
	}
	segments := mergeActorSegments(decided)
	for changed := true; changed; {
		changed = false
		for i := 1; i < len(segments)-1; i++ {
			if !supportedActorSegment(segments[i]) && segments[i-1].Actor == segments[i+1].Actor {
				segments = append(segments[:i], segments[i+1:]...)
				segments = mergeActorSegments(segments)
				changed = true
				break
			}
		}
	}
	supported := []actorRun{}
	for _, segment := range segments {
		if supportedActorSegment(segment) {
			supported = append(supported, segment)
		}
	}
	return mergeActorSegments(supported)
}

func handoffObservation(signals map[string]interface{}) ExperimentalObservation {
	result := ExperimentalObservation{Mode: "observe", Status: "unknown", Detections: []ExperimentalDetection{},
		Details: handoffDetails{Version: 1, Truncated: false, Runs: []actorRun{}, Handoffs: []controlHandoff{}}}
	set, ok := parseActionWindows(getMap(getMap(signals, "behavioral"), "actionWindows"))
	if !ok {
		return result
	}
	runs := buildActorRuns(set.Windows)
	confirmed := confirmedActorSegments(runs)
	handoffs := []controlHandoff{}
	for i := 1; i < len(confirmed); i++ {
		before, after := confirmed[i-1], confirmed[i]
		confidence := before.Confidence
		if after.Confidence < confidence {
			confidence = after.Confidence
		}
		handoffs = append(handoffs, controlHandoff{Direction: before.Actor + "_to_" + after.Actor,
			AtQ: after.StartQ, Confidence: confidence, BeforeEvidenceFamilies: before.EvidenceFamilies,
			AfterEvidenceFamilies: after.EvidenceFamilies})
	}
	result.Status = "clear"
	if len(handoffs) > 0 {
		result.Status = "detected"
		result.Detections = append(result.Detections, ExperimentalDetection{ID: "human-agent-handoff",
			Reason: "A positively supported actor run changed control within one bounded browser session"})
	} else if set.Truncated {
		result.Status = "unknown"
	} else {
		decided := false
		for _, run := range runs {
			decided = decided || run.Actor != "unknown"
		}
		if !decided {
			result.Status = "unknown"
		}
	}
	result.Details = handoffDetails{Version: 1, Truncated: set.Truncated, QuantumMS: actionWindowQuantumMS,
		Runs: runs, Handoffs: handoffs}
	return result
}
