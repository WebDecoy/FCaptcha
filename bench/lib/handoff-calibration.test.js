'use strict';

const assert = require('assert');
const test = require('node:test');

const { aggregateHandoffReports, analyzeHandoffReport } = require('./handoff-calibration');

function report(sequence, events, handoffs, status = handoffs.length ? 'detected' : 'clear') {
  return {
    samples: [{
      scenario: sequence.join('-to-'),
      actorSequence: sequence,
      operatorOutcome: 'valid',
      handoffGroundTruth: { version: 1, quantumMs: 250, truncated: false, events },
      capture: {
        request: { signals: { behavioral: { actionWindows: {
          version: 1,
          quantumMs: 250,
          maxWindows: 48,
          truncated: false,
          windows: events.map((event) => ({ t: event.t + 1, kind: event.kind, events: 1,
            humanEvidenceFamilies: [], agentEvidenceFamilies: [] })),
        } } } },
        response: { experimental: { observations: { 'human-agent-handoff-v1': {
          status,
          details: { handoffs },
        } } } },
      },
    }],
  };
}

test('reports a correctly placed human to agent handoff', () => {
  const result = analyzeHandoffReport(report(
    ['human', 'agent'],
    [
      { t: 1, kind: 'key', phase: 0, actor: 'human' },
      { t: 8, kind: 'click', phase: 1, actor: 'agent' },
    ],
    [{ direction: 'human_to_agent', atQ: 9 }]
  ));
  assert.equal(result.pass, true);
  assert.equal(result.missedHandoffs, 0);
  assert.equal(result.extraHandoffs, 0);
  assert.equal(result.timingFailures, 0);
  assert.equal(result.timing[0].timingErrorMs, 0);
});

test('counts missed and extra handoffs independently', () => {
  const result = analyzeHandoffReport(report(
    ['agent', 'human'],
    [
      { t: 2, kind: 'click', phase: 0, actor: 'agent' },
      { t: 7, kind: 'key', phase: 1, actor: 'human' },
    ],
    [{ direction: 'human_to_agent', atQ: 12 }]
  ));
  assert.equal(result.pass, false);
  assert.equal(result.missedHandoffs, 1);
  assert.equal(result.extraHandoffs, 1);
});

test('single actor controls fail on an extra detection', () => {
  const result = analyzeHandoffReport(report(
    ['human'],
    [{ t: 1, kind: 'scroll', phase: 0, actor: 'human' }],
    [{ direction: 'human_to_agent', atQ: 3 }],
    'detected'
  ));
  assert.equal(result.expectedHandoffs, 0);
  assert.equal(result.extraHandoffs, 1);
  assert.equal(result.pass, false);
});

test('single actor controls must be positively classified as clear', () => {
  const result = analyzeHandoffReport(report(
    ['agent'],
    [{ t: 1, kind: 'click', phase: 0, actor: 'agent' }],
    [],
    'unknown'
  ));
  assert.equal(result.extraHandoffs, 0);
  assert.equal(result.pass, false);
});

test('fails a directionally correct handoff that occurs too early', () => {
  const result = analyzeHandoffReport(report(
    ['human', 'agent'],
    [
      { t: 1, kind: 'key', phase: 0, actor: 'human' },
      { t: 300, kind: 'click', phase: 1, actor: 'agent' },
    ],
    [{ direction: 'human_to_agent', atQ: 20 }]
  ));
  assert.equal(result.missedHandoffs, 0);
  assert.equal(result.extraHandoffs, 0);
  assert.equal(result.timingFailures, 1);
  assert.equal(result.timing[0].withinTolerance, false);
  assert.equal(result.pass, false);
});

test('matches repeated directions by nearest transition time', () => {
  const result = analyzeHandoffReport(report(
    ['human', 'agent'],
    [
      { t: 1, kind: 'key', phase: 0, actor: 'human' },
      { t: 20, kind: 'click', phase: 1, actor: 'agent' },
    ],
    [
      { direction: 'human_to_agent', atQ: 5 },
      { direction: 'human_to_agent', atQ: 21 },
    ]
  ));
  assert.equal(result.timing[0].detectedAtQ, 21);
  assert.equal(result.extraHandoffs, 1);
  assert.equal(result.pass, false);
});

test('refuses truncated or phase-empty ground truth', () => {
  const truncated = report(['human'], [{ t: 1, kind: 'key', phase: 0, actor: 'human' }], []);
  truncated.samples[0].handoffGroundTruth.truncated = true;
  assert.throws(() => analyzeHandoffReport(truncated), /truncated ground truth/);

  const emptyPhase = report(['human', 'agent'], [{ t: 1, kind: 'key', phase: 0, actor: 'human' }], []);
  assert.throws(() => analyzeHandoffReport(emptyPhase), /phase 2 contains no recorded action/);
});

test('aggregates session errors and absolute timing', () => {
  const passed = analyzeHandoffReport(report(
    ['human', 'agent'],
    [
      { t: 1, kind: 'key', phase: 0, actor: 'human' },
      { t: 8, kind: 'click', phase: 1, actor: 'agent' },
    ],
    [{ direction: 'human_to_agent', atQ: 10 }]
  ));
  const failed = { ...passed, pass: false, missedHandoffs: 1, extraHandoffs: 2, timingFailures: 1 };
  assert.deepEqual(aggregateHandoffReports([passed, failed]), {
    sessions: 2,
    passed: 1,
    failed: 1,
    expectedHandoffs: 2,
    detectedHandoffs: 2,
    missedHandoffs: 1,
    extraHandoffs: 2,
    timingFailures: 1,
    maxAbsoluteTimingErrorMs: 250,
  });
});
