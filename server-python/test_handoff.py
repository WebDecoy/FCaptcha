import json
import os
import unittest

from handoff import handoff_observation


class HandoffObservationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.path.join(os.path.dirname(__file__), "..", "test", "fixtures", "human-agent-handoff.json")
        with open(path, encoding="utf-8") as fixture_file:
            cls.cases = json.load(fixture_file)["cases"]

    def test_shared_fixture(self):
        for case in self.cases:
            result = handoff_observation({"behavioral": {"actionWindows": case["windows"]}})
            self.assertEqual(result["status"], case["status"], case["name"])
            self.assertEqual([run["actor"] for run in result["details"]["runs"]], case["actors"], case["name"])
            self.assertEqual([row["direction"] for row in result["details"]["handoffs"]], case["directions"], case["name"])
            self.assertEqual([row["atQ"] for row in result["details"]["handoffs"]], case["atQ"], case["name"])


if __name__ == "__main__":
    unittest.main()
