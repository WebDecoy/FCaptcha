'use strict';

const assert = require('assert');
const fixture = require('../test/fixtures/human-agent-handoff.json');
const { evaluateHandoffObservation } = require('./handoff');

for (const testCase of fixture.cases) {
  const result = evaluateHandoffObservation({ behavioral: { actionWindows: testCase.windows } });
  assert.equal(result.status, testCase.status, testCase.name);
  assert.deepEqual(result.details.runs.map((run) => run.actor), testCase.actors, testCase.name);
  assert.deepEqual(result.details.handoffs.map((handoff) => handoff.direction), testCase.directions, testCase.name);
  assert.deepEqual(result.details.handoffs.map((handoff) => handoff.atQ), testCase.atQ, testCase.name);
}

console.log('handoff observation tests passed');
