package main

import (
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"
)

func TestInputTimingFixtures(t *testing.T) {
	data, err := os.ReadFile("../test/fixtures/input-timing.json")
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
	for _, f := range fixtures.Cases {
		t.Run(f.Name, func(t *testing.T) {
			before, _ := json.Marshal(f.Signals)
			got := inputTimingObservation(f.Signals)
			if got.Status != f.Status || got.Mode != "observe" {
				t.Fatalf("got %+v, want %s", got, f.Status)
			}
			for _, blocking := range []bool{false, true} {
				baseline := evaluateExperimental(map[string]interface{}{}, 0.1, nil, blocking)
				actual := evaluateExperimental(f.Signals, 0.1, nil, blocking)
				if !reflect.DeepEqual(actual.Observations[inputTimingPolicy], got) || actual.Score != baseline.Score || actual.WouldBlock != baseline.WouldBlock || !reflect.DeepEqual(actual.Detections, baseline.Detections) {
					t.Fatalf("observation affected enforcement: %+v", actual)
				}
			}
			after, _ := json.Marshal(f.Signals)
			if string(before) != string(after) {
				t.Fatal("mutated signals")
			}
		})
	}
}

func TestInputTimingNonFinite(t *testing.T) {
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, ok := readTimingSummary(map[string]interface{}{"samples": 31, "mean": 100, "min": 90, "max": 110, "variance": bad}, 199); ok {
			t.Fatal("non-finite summary accepted")
		}
	}
}
