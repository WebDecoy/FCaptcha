import json
import unittest
from pathlib import Path

from hidden_page_input import HIDDEN_PAGE_INPUT_POLICY, hidden_page_input_observation
from server import evaluate_experimental


class HiddenPageInputTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = json.loads((Path(__file__).parent.parent / "test/fixtures/hidden-page-input.json").read_text())

    def test_shared_fixtures(self):
        for case in self.fixtures["cases"]:
            with self.subTest(case=case["name"]):
                result = hidden_page_input_observation(case["signals"])
                self.assertEqual(result["status"], case["status"])
                self.assertEqual(result["mode"], "observe")
                self.assertEqual(result["detections"], [])
                baseline = evaluate_experimental({}, 0.1, [], False)
                actual = evaluate_experimental(case["signals"], 0.1, [], False)
                present = "hiddenPageInput" in case["signals"].get("behavioral", {}).get("inputForensics", {})
                if present:
                    self.assertEqual(actual["observations"][HIDDEN_PAGE_INPUT_POLICY], result)
                else:
                    self.assertNotIn(HIDDEN_PAGE_INPUT_POLICY, actual["observations"])
                for field in ("score", "wouldBlock", "detections"):
                    self.assertEqual(actual[field], baseline[field])

    def test_private_fields_are_discarded(self):
        signals = json.loads(json.dumps(self.fixtures["cases"][0]["signals"]))
        summary = signals["behavioral"]["inputForensics"]["hiddenPageInput"]
        summary.update({"text": "PRIVATE", "selector": "#checkout", "coordinates": [1, 2]})
        encoded = json.dumps(hidden_page_input_observation(signals))
        self.assertNotIn("PRIVATE", encoded)
        self.assertNotIn("checkout", encoded)
        self.assertEqual(HIDDEN_PAGE_INPUT_POLICY, "hidden-page-input-v1")


if __name__ == "__main__":
    unittest.main()
