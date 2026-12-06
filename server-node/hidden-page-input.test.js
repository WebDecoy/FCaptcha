'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fixtures = require('../test/fixtures/hidden-page-input.json');
const { evaluateExperimental } = require('./experimental');
const { HIDDEN_PAGE_INPUT_POLICY, hiddenPageInputObservation } = require('./hidden-page-input');

for (const fixture of fixtures.cases) test(`hidden page input: ${fixture.name}`, () => {
  const before = JSON.stringify(fixture.signals);
  const result = hiddenPageInputObservation(fixture.signals);
  assert.equal(result.status, fixture.status);
  assert.equal(result.mode, 'observe');
  assert.deepEqual(result.detections, []);
  const actual = evaluateExperimental(fixture.signals, 0.1, [], false);
  if (fixture.signals.behavioral?.inputForensics?.hiddenPageInput === undefined) {
    assert.equal(actual.observations[HIDDEN_PAGE_INPUT_POLICY], undefined);
  } else {
    assert.deepEqual(actual.observations[HIDDEN_PAGE_INPUT_POLICY], result);
  }
  assert.equal(actual.score, 0.1);
  assert.equal(actual.wouldBlock, false);
  assert.equal(JSON.stringify(fixture.signals), before);
});

test('observed result contains no event content or location', () => {
  const result = hiddenPageInputObservation(fixtures.cases[0].signals);
  assert.deepEqual(result.details, {
    version: 1, evidenceFamily: 'page_visibility_input', hiddenTrustedEvents: 3,
    hiddenTrustedPointerDowns: 2, hiddenTrustedFocusedEvents: 3,
    actionKinds: ['keyboard', 'pointer'], truncated: false,
  });
  assert.doesNotMatch(JSON.stringify(result), /keyValue|clientX|clientY|coordinate|selector|target/);
});
