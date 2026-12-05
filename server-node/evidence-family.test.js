'use strict';

const assert = require('node:assert/strict');
const fixture = require('../test/fixtures/evidence-families.json');
const { calculateCategoryScores, calculateFinalScore } = require('./engine');
const { annotateEvidenceFamilies, evidenceFamilyForDetection } = require('./evidence-family');

for (const testCase of fixture.cases) {
  assert.equal(
    evidenceFamilyForDetection({ category: 'behavioral', reason: testCase.reason }),
    testCase.family,
    testCase.reason
  );
}

const detections = [
  { category: 'vision_ai', score: 0.7, confidence: 0.6, reason: fixture.cases[0].reason },
  { category: 'behavioral', score: 0.5, confidence: 0.5, reason: fixture.cases[2].reason },
];
const before = calculateFinalScore(calculateCategoryScores(detections));
annotateEvidenceFamilies(detections);
const after = calculateFinalScore(calculateCategoryScores(detections));
assert.equal(after, before, 'family annotation must not change scoring');
assert.deepEqual(detections.map((detection) => detection.evidenceFamily), ['pointer_absence', 'pointer_path']);

assert.equal(evidenceFamilyForDetection({ reason: 'custom', evidenceFamily: 'pointer_path' }), 'pointer_path');
assert.equal(evidenceFamilyForDetection({ reason: 'custom', evidenceFamily: 'invented' }), 'unclassified');

console.log('evidence family tests passed');
