'use strict';

const { INPUT_TIMING_POLICY, inputTimingObservation } = require('./input-timing');
const { identityObservation, IDENTITY_POLICY } = require('./identity');
const { evaluateHandoffObservation, HANDOFF_POLICY } = require('./handoff');
const { pointerPressProvenanceObservation, POINTER_PRESS_PROVENANCE_POLICY } = require('./pointer-provenance');
const { hiddenPageInputObservation, HIDDEN_PAGE_INPUT_POLICY } = require('./hidden-page-input');
const { calculateCategoryScores, BEHAVIOURAL_CATEGORIES, CORROBORATION_AGREE_AT,
  CORROBORATION_FLOOR } = require('./engine');

// Change this ID whenever the policy's evidence, thresholds, or scoring semantics
// change. An old selector must never silently opt an operator into a new policy.
const EXPERIMENTAL_POLICY = 'stealth-corroboration-v1';
const ANIMATION_POLICY = 'animation-consistency-v1';
const EXTERNAL_CDP_INPUT_POLICY = 'external-cdp-input-shape-v1';

const finite = (value) => typeof value === 'number' && Number.isFinite(value);

/**
 * Observe the complete Browser Harness 0.1.13 form-input shape.
 *
 * None of the components is safe alone. Assistive input, dictation, autofill,
 * password managers, keyboard shortcuts, anchor navigation, and reduced-motion
 * interfaces can each overlap one or two of them. The initial paired cohort
 * separated only when the synthetic fill, select-all, and repeated instant
 * scrolling occurred together. Even that conjunction remains observation-only
 * until independent accessibility and machine/profile replication exists.
 */
function externalCdpInputObservation(signals) {
  const typing = signals.formAnalysis?.typing;
  const scroll = signals.behavioral?.scrollMorphology;
  const fields = [
    typing?.inputEvents,
    typing?.inputsWithoutKeys,
    typing?.inputsWithoutInputType,
    typing?.selectAllShortcuts,
    typing?.pasteEvents,
    typing?.pasteInputs,
    scroll?.gestures,
    scroll?.instantRatio,
  ];
  if (!typing || !scroll || !fields.every(finite)) {
    return { mode: 'observe', status: 'unknown', detections: [] };
  }

  const syntheticFill = typing.inputEvents > 0 && typing.inputsWithoutKeys > 0 &&
    typing.inputsWithoutInputType > 0 && typing.pasteEvents === 0 && typing.pasteInputs === 0;
  const selectAll = typing.selectAllShortcuts > 0;
  const repeatedInstantScroll = scroll.gestures >= 2 && scroll.instantRatio > 0.5;
  const status = syntheticFill && selectAll && repeatedInstantScroll ? 'detected' : 'clear';

  return { mode: 'observe', status, detections: status === 'detected' ? [{
    id: 'external-cdp-form-input-shape',
    reason: 'External-CDP form-input shape; observe only because assistive input, autofill, shortcuts, and navigation can overlap',
  }] : [] };
}

function animationObservation(signals) {
  const probe = signals.environmental?.animationConsistency;
  const realm = (value) => {
    if (value?.status !== 'ok' || !Array.isArray(value.specified) || value.specified.length !== 3 ||
        !value.specified.every((n) => n === 1000) || !Array.isArray(value.durations) || value.durations.length !== 3 ||
        !value.durations.every((row) => Array.isArray(row) && row.length === 4 &&
          row.every((n) => typeof n === 'number' && Number.isFinite(n) && n >= 0 && n <= 1e9))) return null;
    return value.durations.every((row, i) => row.every((n) => n === (i === 2 ? 1000 : 0)));
  };
  const main = probe?.version === 1 ? realm(probe.main) : null;
  const frame = probe?.version === 1 ? realm(probe.iframe) : null;
  const status = main === null || frame === null ? 'unknown' : main && frame ? 'detected' : 'clear';
  // Always observe: existing policy selectors must never enable new evidence.
  return { mode: 'observe', status, detections: status === 'detected' ? [{
    id: 'animation-timing-inconsistency',
    reason: 'Browser API timing inconsistency; experimental observation, not proof of automation',
  }] : [] };
}

// Observe by default. This intentionally measures a known-ambiguous hypothesis:
// #87's stealth session and a DevTools hardware override can look identical.
// Never merge these detections into production scoring or state updates. The
// server's explicit blocking option adds a separate token gate.
function evaluateExperimental(signals, productionScore, detections, blocking = false, context = {}) {
  const worker = signals.environmental?.workerConsistency;
  const mismatch = worker?.supported === true && worker.consistent === false &&
    Array.isArray(worker.mismatches) && worker.mismatches.includes('hardwareConcurrency');
  const categoryScores = calculateCategoryScores(detections.filter((d) => !d.nonCorroborating));
  const corroboratingCategories = BEHAVIOURAL_CATEGORIES.filter(
    (c) => (categoryScores[c] || 0) >= CORROBORATION_AGREE_AT - 1e-9);
  const score = mismatch && corroboratingCategories.length > 0
    ? Math.max(productionScore, CORROBORATION_FLOOR) : productionScore;
  const observations = {
    [INPUT_TIMING_POLICY]: inputTimingObservation(signals),
    [ANIMATION_POLICY]: animationObservation(signals),
    [IDENTITY_POLICY]: identityObservation(signals, context.ja4),
    [EXTERNAL_CDP_INPUT_POLICY]: externalCdpInputObservation(signals),
    [HANDOFF_POLICY]: evaluateHandoffObservation(signals),
  };
  if (signals?.behavioral?.inputForensics?.pressProvenance !== undefined) {
    observations[POINTER_PRESS_PROVENANCE_POLICY] = pointerPressProvenanceObservation(signals);
  }
  if (signals?.behavioral?.inputForensics?.hiddenPageInput !== undefined) {
    observations[HIDDEN_PAGE_INPUT_POLICY] = hiddenPageInputObservation(signals);
  }
  return {
    mode: blocking ? 'block' : 'observe',
    policy: EXPERIMENTAL_POLICY,
    score,
    // Score threshold only; this is not a hypothetical PoW/hostname/rate verdict.
    wouldBlock: score >= 0.5,
    detections: mismatch ? [{
      id: 'worker-hardware-concurrency-mismatch',
      reason: 'Page and Worker disagree on hardwareConcurrency; also possible with DevTools or privacy tools',
    }] : [],
    corroboratingCategories,
    observations,
  };
}

module.exports = {
  evaluateExperimental,
  EXPERIMENTAL_POLICY,
  EXTERNAL_CDP_INPUT_POLICY,
  externalCdpInputObservation,
};
