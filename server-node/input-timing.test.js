'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { inputTimingObservation, INPUT_TIMING_POLICY } = require('./input-timing');
const { evaluateExperimental } = require('./experimental');
const fixtures = require('../test/fixtures/input-timing.json');

for (const f of fixtures.cases) test(`input timing: ${f.name}`, () => {
  const before = JSON.stringify(f.signals);
  const result = inputTimingObservation(f.signals);
  assert.equal(result.status, f.status);
  assert.equal(result.mode, 'observe');
  assert.equal(result.detections.length, f.status === 'detected' ? 1 : 0);
  for (const blocking of [false, true]) {
    const baseline = evaluateExperimental({}, 0.1, [], blocking);
    const actual = evaluateExperimental(f.signals, 0.1, [], blocking);
    assert.deepEqual(actual.observations[INPUT_TIMING_POLICY], result);
    assert.equal(actual.score, baseline.score);
    assert.equal(actual.wouldBlock, baseline.wouldBlock);
    assert.deepEqual(actual.detections, baseline.detections);
  }
  assert.equal(JSON.stringify(f.signals), before);
});

test('non-finite summaries cannot produce timing evidence', () => {
  for (const invalid of [NaN, Infinity, -Infinity]) {
    const signals = structuredClone(fixtures.cases[0].signals);
    signals.behavioral.inputForensics.keyTiming.intervals.variance = invalid;
    assert.equal(inputTimingObservation(signals).status, 'unknown');
  }
});
