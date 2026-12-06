package main

import (
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"
)

func TestPointerPressProvenanceFixtures(t *testing.T) {
	data, err := os.ReadFile("../test/fixtures/pointer-press-provenance.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Cases []struct {
			Name    string
			Signals map[string]interface{}
			Status  string
		}
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range fixtures.Cases {
		t.Run(fixture.Name, func(t *testing.T) {
			before, _ := json.Marshal(fixture.Signals)
			got := pointerPressProvenanceObservation(fixture.Signals)
			if got.Status != fixture.Status || got.Mode != "observe" || len(got.Detections) != 0 {
				t.Fatalf("got %+v, want %s", got, fixture.Status)
			}
			for _, blocking := range []bool{false, true} {
				baseline := evaluateExperimental(map[string]interface{}{}, 0.1, nil, blocking)
				actual := evaluateExperimental(fixture.Signals, 0.1, nil, blocking)
				inputForensics := getMap(getMap(fixture.Signals, "behavioral"), "inputForensics")
				_, present := inputForensics["pressProvenance"]
				if (present && !reflect.DeepEqual(actual.Observations[pointerPressProvenancePolicy], got)) ||
					(!present && actual.Observations[pointerPressProvenancePolicy].Mode != "") ||
					actual.Score != baseline.Score || actual.WouldBlock != baseline.WouldBlock ||
					!reflect.DeepEqual(actual.Detections, baseline.Detections) {
					t.Fatalf("observation affected enforcement: %+v", actual)
				}
			}
			after, _ := json.Marshal(fixture.Signals)
			if string(before) != string(after) {
				t.Fatal("mutated signals")
			}
		})
	}
}

func TestPointerPressProvenanceRejectsNonFiniteCounts(t *testing.T) {
	for _, invalid := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		signals := map[string]interface{}{"behavioral": map[string]interface{}{"inputForensics": map[string]interface{}{
			"pressProvenance": map[string]interface{}{"version": 1, "supported": true, "maxPresses": 64,
				"truncated": false, "mousePresses": invalid, "zeroPressurePresses": 0,
				"samePointMovePresses": 0, "distinctPressPlaces": 1},
		}}}
		if got := pointerPressProvenanceObservation(signals); got.Status != "unknown" {
			t.Fatalf("accepted non-finite count: %+v", got)
		}
	}
}
