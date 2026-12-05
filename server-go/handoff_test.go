package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestHandoffObservationSharedFixture(t *testing.T) {
	raw, err := os.ReadFile("../test/fixtures/human-agent-handoff.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name       string                 `json:"name"`
			Windows    map[string]interface{} `json:"windows"`
			Status     string                 `json:"status"`
			Actors     []string               `json:"actors"`
			Directions []string               `json:"directions"`
			AtQ        []int                  `json:"atQ"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, tc := range fixture.Cases {
		observation := handoffObservation(map[string]interface{}{"behavioral": map[string]interface{}{"actionWindows": tc.Windows}})
		if observation.Status != tc.Status {
			t.Errorf("%s: status %q, want %q", tc.Name, observation.Status, tc.Status)
			continue
		}
		details := observation.Details.(handoffDetails)
		actors := []string{}
		for _, run := range details.Runs {
			actors = append(actors, run.Actor)
		}
		if !equalStrings(actors, tc.Actors) {
			t.Errorf("%s: actors %v, want %v", tc.Name, actors, tc.Actors)
		}
		directions, atQ := []string{}, []int{}
		for _, row := range details.Handoffs {
			directions = append(directions, row.Direction)
			atQ = append(atQ, row.AtQ)
		}
		if !equalStrings(directions, tc.Directions) || !equalInts(atQ, tc.AtQ) {
			t.Errorf("%s: handoffs %v/%v, want %v/%v", tc.Name, directions, atQ, tc.Directions, tc.AtQ)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
