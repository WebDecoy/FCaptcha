package main

import (
	"encoding/json"
	"os"
	"testing"
)

type evidenceFamilyFixture struct {
	Cases []struct {
		Reason string `json:"reason"`
		Family string `json:"family"`
	} `json:"cases"`
}

func TestEvidenceFamiliesMatchSharedFixture(t *testing.T) {
	raw, err := os.ReadFile("../test/fixtures/evidence-families.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture evidenceFamilyFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, tc := range fixture.Cases {
		got := evidenceFamilyForDetection(DetectionResult{Category: CategoryBehavioral, Reason: tc.Reason})
		if got != tc.Family {
			t.Errorf("%q: got %q, want %q", tc.Reason, got, tc.Family)
		}
	}
}

func TestEvidenceFamilyAnnotationDoesNotChangeScore(t *testing.T) {
	engine := NewScoringEngine("test-secret")
	detections := []DetectionResult{
		{Category: CategoryVisionAI, Score: 0.7, Confidence: 0.6, Reason: "No approach trajectory to target"},
		{Category: CategoryBehavioral, Score: 0.5, Confidence: 0.5, Reason: "Mouse path to target is unnaturally direct"},
	}
	before := engine.calculateFinalScore(engine.calculateCategoryScores(detections))
	annotateEvidenceFamilies(detections)
	after := engine.calculateFinalScore(engine.calculateCategoryScores(detections))
	if after != before {
		t.Fatalf("annotation changed score: before=%v after=%v", before, after)
	}
	if detections[0].EvidenceFamily != "pointer_absence" || detections[1].EvidenceFamily != "pointer_path" {
		t.Fatalf("unexpected families: %+v", detections)
	}
}
