'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fixtures = require('../test/fixtures/pointer-press-provenance.json');
const { evaluateExperimental } = require('./experimental');
const { POINTER_PRESS_PROVENANCE_POLICY, pointerPressProvenanceObservation } = require('./pointer-provenance');

for (const fixture of fixtures.cases) test(`pointer press provenance: ${fixture.name}`, () => {
  const before = JSON.stringify(fixture.signals);
  const result = pointerPressProvenanceObservation(fixture.signals);
  assert.equal(result.status, fixture.status);
  assert.equal(result.mode, 'observe');
  assert.deepEqual(result.detections, []);
  for (const blocking of [false, true]) {
    const baseline = evaluateExperimental({}, 0.1, [], blocking);
    const actual = evaluateExperimental(fixture.signals, 0.1, [], blocking);
    if (fixture.signals.behavioral?.inputForensics?.pressProvenance === undefined) {
      assert.equal(actual.observations[POINTER_PRESS_PROVENANCE_POLICY], undefined);
    } else {
      assert.deepEqual(actual.observations[POINTER_PRESS_PROVENANCE_POLICY], result);
    }
    assert.equal(actual.score, baseline.score);
    assert.equal(actual.wouldBlock, baseline.wouldBlock);
    assert.deepEqual(actual.detections, baseline.detections);
  }
  assert.equal(JSON.stringify(fixture.signals), before);
});

test('observed ratios stay bounded and no placement value is returned', () => {
  const result = pointerPressProvenanceObservation(fixtures.cases[0].signals);
  assert.deepEqual(result.details, {
    version: 1, evidenceFamily: 'pointer_provenance', mousePresses: 4,
    zeroPressurePresses: 4, samePointMovePresses: 0, distinctPressPlaces: 1,
    zeroPressureRatio: 1, samePointMoveRatio: 0, repeatedPlacementRatio: 0.75,
  });
  assert.doesNotMatch(JSON.stringify(result), /clientX|clientY|coordinate|selector|target/);
});

test('non-finite counts remain unknown', () => {
  for (const invalid of [NaN, Infinity, -Infinity]) {
    const signals = structuredClone(fixtures.cases[0].signals);
    signals.behavioral.inputForensics.pressProvenance.mousePresses = invalid;
    assert.equal(pointerPressProvenanceObservation(signals).status, 'unknown');
  }
});
