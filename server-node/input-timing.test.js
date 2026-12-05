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

const { COMPRESSED_FORM_POLICY } = require('./input-timing');
const fs = require('node:fs');
const path = require('node:path');
const corpus = path.join(__dirname, '../bench/corpus/captured');

test('compressed form input flags the five recorded agent sessions and spares human controls', () => {
  let agentCount = 0;
  let humanCount = 0;
  for (const file of fs.readdirSync(corpus).filter(f => f.endsWith('.json'))) {
    for (const sample of require(path.join(corpus, file))) {
      const agent = sample.id.startsWith('agent/claude-in-chrome-form/');
      if (!agent && sample.label !== 'human') continue;
      const result = evaluateExperimental(sample.signals, 0, []);
      assert.equal(result.observations[COMPRESSED_FORM_POLICY].status === 'detected', agent, sample.id);
      assert.equal(result.wouldBlock, false);
      if (agent) agentCount++;
      else humanCount++;
    }
  }
  assert.ok(agentCount >= 5 && humanCount >= 10);
});

test('missing, corrupt and paste-only input cannot trigger the compressed form observation', () => {
  const source = require(path.join(corpus, 'agent-browser-internal-claude-form-0000.json'))[0];
  for (const edit of [
    s => { delete s.behavioral.inputForensics; },
    s => { s.behavioral.inputForensics.keyTiming.holds.samples = 0; },
    s => { s.behavioral.inputForensics.keyTiming.intervals.mean = NaN; },
    s => { s.formAnalysis.typing.pasteInputs = 1; },
  ]) {
    const signals = structuredClone(source.signals);
    edit(signals);
    assert.equal(evaluateExperimental(signals, 0, []).observations[COMPRESSED_FORM_POLICY].status, 'unknown');
  }
});
