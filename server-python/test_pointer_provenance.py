import copy
import json
import math
from pathlib import Path
import unittest

from pointer_provenance import (
    POINTER_PRESS_PROVENANCE_POLICY,
    pointer_press_provenance_observation,
)
from server import evaluate_experimental


class PointerPressProvenanceTests(unittest.TestCase):
    def test_shared_cases_and_enforcement_isolation(self):
        fixtures = json.loads((Path(__file__).parent.parent / "test/fixtures/pointer-press-provenance.json").read_text())
        for case in fixtures["cases"]:
            with self.subTest(case["name"]):
                before = json.dumps(case["signals"])
                result = pointer_press_provenance_observation(case["signals"])
                self.assertEqual(result["status"], case["status"])
                self.assertEqual(result["mode"], "observe")
                self.assertEqual(result["detections"], [])
                for blocking in (False, True):
                    baseline = evaluate_experimental({}, 0.1, [], blocking)
                    actual = evaluate_experimental(case["signals"], 0.1, [], blocking)
                    present = "pressProvenance" in case["signals"].get("behavioral", {}).get("inputForensics", {})
                    if present:
                        self.assertEqual(actual["observations"][POINTER_PRESS_PROVENANCE_POLICY], result)
                    else:
                        self.assertNotIn(POINTER_PRESS_PROVENANCE_POLICY, actual["observations"])
                    for field in ("score", "wouldBlock", "detections"):
                        self.assertEqual(actual[field], baseline[field])
                self.assertEqual(json.dumps(case["signals"]), before)

    def test_non_finite_counts_are_unknown(self):
        fixture = json.loads((Path(__file__).parent.parent / "test/fixtures/pointer-press-provenance.json").read_text())["cases"][0]["signals"]
        for invalid in (math.nan, math.inf, -math.inf, 10 ** 400):
            signals = copy.deepcopy(fixture)
            signals["behavioral"]["inputForensics"]["pressProvenance"]["mousePresses"] = invalid
            self.assertEqual(pointer_press_provenance_observation(signals)["status"], "unknown")
