'use strict';

const POLICY = 'human-agent-handoff-v1';
const MAX_EARLY_TIMING_ERROR_MS = 500;
const MAX_LATE_TIMING_ERROR_MS = 10000;
const ACTORS = new Set(['human', 'agent']);
const KINDS = new Set(['click', 'key', 'scroll', 'touch']);

function invalid(message) {
  throw new Error(`invalid handoff capture: ${message}`);
}

function observationFor(capture) {
  return capture?.response?.experimental?.observations?.[POLICY] ||
    capture?.verdictLog?.experimental?.observations?.[POLICY] || null;
}

function validateEvents(groundTruth, sequence) {
  if (!groundTruth || groundTruth.version !== 1 || groundTruth.quantumMs !== 250 ||
      typeof groundTruth.truncated !== 'boolean' || !Array.isArray(groundTruth.events) ||
      groundTruth.events.length > 256) invalid('ground truth contract is missing or malformed');
  let previousT = -1;
  for (const event of groundTruth.events) {
    if (!event || !Number.isInteger(event.t) || event.t < previousT || event.t < 0 || event.t > 65535 ||
        !KINDS.has(event.kind) || !Number.isInteger(event.phase) || event.phase < 0 ||
        event.phase >= sequence.length || event.actor !== sequence[event.phase]) {
      invalid('ground truth contains an invalid event');
    }
    previousT = event.t;
  }
  if (groundTruth.truncated) invalid('truncated ground truth cannot calibrate a handoff');
  for (let phase = 0; phase < sequence.length; phase++) {
    if (!groundTruth.events.some((event) => event.phase === phase)) {
      invalid(`phase ${phase + 1} contains no recorded action`);
    }
  }
}

function validateWindows(windows) {
  if (!windows || windows.version !== 1 || windows.quantumMs !== 250 ||
      typeof windows.truncated !== 'boolean' || !Array.isArray(windows.windows)) {
    invalid('production action windows are missing or malformed');
  }
  if (windows.truncated) invalid('truncated production action windows cannot calibrate timing');
  for (const window of windows.windows) {
    if (!window || !Number.isInteger(window.t) || !KINDS.has(window.kind)) {
      invalid('production action windows contain an invalid window');
    }
  }
}

function expectedHandoffs(sequence, events, offsetQ) {
  const handoffs = [];
  for (let phase = 1; phase < sequence.length; phase++) {
    if (sequence[phase - 1] === sequence[phase]) continue;
    const first = events.find((event) => event.phase === phase);
    handoffs.push({
      direction: `${sequence[phase - 1]}_to_${sequence[phase]}`,
      atQ: first.t + offsetQ,
      phase,
    });
  }
  return handoffs;
}

function alignClock(events, windows) {
  const firstEvent = events[0];
  const firstWindow = windows[0];
  if (!firstWindow || firstWindow.kind !== firstEvent.kind) {
    invalid('actions occurred before phase recording or clocks could not be aligned');
  }
  const offset = firstWindow.t - firstEvent.t;
  if (Math.abs(offset) > 1) invalid('ground truth and production clocks differ by more than one quantum');
  return offset;
}

function pairHandoffs(expected, actual) {
  const used = new Set();
  const matched = [];
  const missed = [];
  for (const want of expected) {
    let matchIndex = -1;
    let matchDistance = Infinity;
    for (let i = 0; i < actual.length; i++) {
      if (!used.has(i) && actual[i]?.direction === want.direction && Number.isInteger(actual[i]?.atQ)) {
        const distance = Math.abs(actual[i].atQ - want.atQ);
        if (distance >= matchDistance) continue;
        matchIndex = i;
        matchDistance = distance;
      }
    }
    if (matchIndex < 0) {
      missed.push(want);
      continue;
    }
    used.add(matchIndex);
    const got = actual[matchIndex];
    const timingErrorQ = got.atQ - want.atQ;
    const timingErrorMs = timingErrorQ * 250;
    matched.push({
      direction: want.direction,
      expectedAtQ: want.atQ,
      detectedAtQ: got.atQ,
      timingErrorQ,
      timingErrorMs,
      withinTolerance: timingErrorMs >= -MAX_EARLY_TIMING_ERROR_MS &&
        timingErrorMs <= MAX_LATE_TIMING_ERROR_MS,
    });
  }
  return {
    matched,
    missed,
    extra: actual.filter((_, index) => !used.has(index)),
  };
}

function analyzeHandoffReport(report, source = 'report') {
  if (!report || !Array.isArray(report.samples) || report.samples.length !== 1) {
    invalid(`${source} must contain exactly one sample`);
  }
  const sample = report.samples[0];
  const sequence = sample.actorSequence;
  if (!Array.isArray(sequence) || sequence.length < 1 || sequence.length > 3 ||
      sequence.some((actor) => !ACTORS.has(actor))) invalid('actor sequence is missing or malformed');
  if (sample.operatorOutcome !== 'valid') invalid('operator did not confirm a valid controlled session');
  if (sample.error) invalid(sample.error);
  validateEvents(sample.handoffGroundTruth, sequence);
  const actionWindows = sample.capture?.request?.signals?.behavioral?.actionWindows;
  validateWindows(actionWindows);
  const observation = observationFor(sample.capture);
  if (!observation || !['detected', 'clear', 'unknown'].includes(observation.status)) {
    invalid('handoff observation is missing from the scoring response');
  }

  const offsetQ = alignClock(sample.handoffGroundTruth.events, actionWindows.windows);
  const expected = expectedHandoffs(sequence, sample.handoffGroundTruth.events, offsetQ);
  const actual = Array.isArray(observation.details?.handoffs) ? observation.details.handoffs : [];
  for (const handoff of actual) {
    if (!handoff || !['human_to_agent', 'agent_to_human'].includes(handoff.direction) ||
        !Number.isInteger(handoff.atQ)) invalid('observation contains a malformed handoff');
  }
  const paired = pairHandoffs(expected, actual);
  const timingFailures = paired.matched.filter((entry) => !entry.withinTolerance).length;
  return {
    source,
    scenario: sample.scenario || sequence.join('-to-'),
    actorSequence: sequence,
    classification: observation.status,
    expectedHandoffs: expected.length,
    detectedHandoffs: actual.length,
    missedHandoffs: paired.missed.length,
    extraHandoffs: paired.extra.length,
    timingFailures,
    timing: paired.matched,
    pass: paired.missed.length === 0 && paired.extra.length === 0 && timingFailures === 0 &&
      (expected.length ? observation.status === 'detected' : observation.status === 'clear'),
  };
}

function aggregateHandoffReports(results) {
  const timing = results.flatMap((result) => result.timing)
    .filter((entry) => Number.isFinite(entry.timingErrorMs));
  return {
    sessions: results.length,
    passed: results.filter((result) => result.pass).length,
    failed: results.filter((result) => !result.pass).length,
    expectedHandoffs: results.reduce((sum, result) => sum + result.expectedHandoffs, 0),
    detectedHandoffs: results.reduce((sum, result) => sum + result.detectedHandoffs, 0),
    missedHandoffs: results.reduce((sum, result) => sum + result.missedHandoffs, 0),
    extraHandoffs: results.reduce((sum, result) => sum + result.extraHandoffs, 0),
    timingFailures: results.reduce((sum, result) => sum + (result.timingFailures || 0), 0),
    maxAbsoluteTimingErrorMs: timing.length
      ? Math.max(...timing.map((entry) => Math.abs(entry.timingErrorMs)))
      : null,
  };
}

module.exports = {
  MAX_EARLY_TIMING_ERROR_MS, MAX_LATE_TIMING_ERROR_MS, POLICY,
  aggregateHandoffReports, analyzeHandoffReport,
};
