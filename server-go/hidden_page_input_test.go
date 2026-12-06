package main

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestHiddenPageInputFixtures(t *testing.T) {
	data, err := os.ReadFile("../test/fixtures/hidden-page-input.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Cases []struct {
			Name    string                 `json:"name"`
			Signals map[string]interface{} `json:"signals"`
			Status  string                 `json:"status"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range fixtures.Cases {
		fixture := fixture
		t.Run(fixture.Name, func(t *testing.T) {
			got := hiddenPageInputObservation(fixture.Signals)
			if got.Status != fixture.Status || got.Mode != "observe" || len(got.Detections) != 0 {
				t.Fatalf("observation=%+v", got)
			}
			baseline := evaluateExperimental(map[string]interface{}{}, 0.1, nil, false)
			actual := evaluateExperimental(fixture.Signals, 0.1, nil, false)
			inputForensics := getMap(getMap(fixture.Signals, "behavioral"), "inputForensics")
			if _, present := inputForensics["hiddenPageInput"]; present {
				if !reflect.DeepEqual(actual.Observations[hiddenPageInputPolicy], got) {
					t.Fatalf("runtime observation mismatch: %+v", actual)
				}
			} else if actual.Observations[hiddenPageInputPolicy].Mode != "" {
				t.Fatalf("old client gained observation: %+v", actual)
			}
			if actual.Score != baseline.Score || actual.WouldBlock != baseline.WouldBlock {
				t.Fatal("observation changed policy")
			}
		})
	}
}

func TestHiddenPageInputDetailsAreContentFree(t *testing.T) {
	signals := map[string]interface{}{"behavioral": map[string]interface{}{"inputForensics": map[string]interface{}{"hiddenPageInput": map[string]interface{}{
		"version": 1, "supported": true, "maxEvents": 64, "truncated": false,
		"hiddenTrustedEvents": 1, "hiddenTrustedPointerDowns": 1, "hiddenTrustedFocusedEvents": 1,
		"actionKinds": []string{"pointer"}, "text": "PRIVATE", "selector": "#checkout",
	}}}}
	encoded, err := json.Marshal(hiddenPageInputObservation(signals))
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) == "" || containsAny(string(encoded), "PRIVATE", "checkout", "selector") {
		t.Fatalf("private field escaped: %s", encoded)
	}
}

func containsAny(value string, candidates ...string) bool {
	for _, candidate := range candidates {
		for i := 0; i+len(candidate) <= len(value); i++ {
			if value[i:i+len(candidate)] == candidate {
				return true
			}
		}
	}
	return false
}
