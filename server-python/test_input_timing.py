import json
from pathlib import Path
import unittest
from input_timing import input_timing_observation, INPUT_TIMING_POLICY
from server import evaluate_experimental


class InputTimingTests(unittest.TestCase):
    def test_shared_cases_and_enforcement_isolation(self):
        fixtures = json.loads((Path(__file__).parent.parent / 'test/fixtures/input-timing.json').read_text())
        for case in fixtures['cases']:
            with self.subTest(case['name']):
                before = json.dumps(case['signals'])
                result = input_timing_observation(case['signals'])
                self.assertEqual(result['status'], case['status'])
                self.assertEqual(result['mode'], 'observe')
                self.assertEqual(len(result['detections']), int(case['status'] == 'detected'))
                for blocking in (False, True):
                    baseline = evaluate_experimental({}, 0.1, [], blocking)
                    actual = evaluate_experimental(case['signals'], 0.1, [], blocking)
                    self.assertEqual(actual['observations'][INPUT_TIMING_POLICY], result)
                    for field in ('score', 'wouldBlock', 'detections'):
                        self.assertEqual(actual[field], baseline[field])
                self.assertEqual(json.dumps(case['signals']), before)

    def test_non_finite(self):
        fixtures = json.loads((Path(__file__).parent.parent / 'test/fixtures/input-timing.json').read_text())
        for invalid in (float('nan'), float('inf'), -float('inf'), 10 ** 400):
            signals = fixtures['cases'][0]['signals']
            signals['behavioral']['inputForensics']['keyTiming']['intervals']['variance'] = invalid
            self.assertEqual(input_timing_observation(signals)['status'], 'unknown')
