import json
import os
import unittest

from evidence_family import annotate_evidence_families, evidence_family_for_detection
from server import Detection, ThreatCategory, calculate_category_scores, calculate_final_score


class EvidenceFamilyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture_path = os.path.join(os.path.dirname(__file__), "..", "test", "fixtures", "evidence-families.json")
        with open(fixture_path, encoding="utf-8") as fixture_file:
            cls.cases = json.load(fixture_file)["cases"]

    def test_shared_fixture(self):
        for case in self.cases:
            detection = Detection(ThreatCategory.BEHAVIORAL, 0.5, 0.5, case["reason"])
            self.assertEqual(evidence_family_for_detection(detection), case["family"], case["reason"])

    def test_annotation_does_not_change_score(self):
        detections = [
            Detection(ThreatCategory.VISION_AI, 0.7, 0.6, self.cases[0]["reason"]),
            Detection(ThreatCategory.BEHAVIORAL, 0.5, 0.5, self.cases[2]["reason"]),
        ]
        before = calculate_final_score(calculate_category_scores(detections))
        annotate_evidence_families(detections)
        after = calculate_final_score(calculate_category_scores(detections))
        self.assertEqual(after, before)
        self.assertEqual([d.evidence_family for d in detections], ["pointer_absence", "pointer_path"])


if __name__ == "__main__":
    unittest.main()
