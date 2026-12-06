'use strict';

const HANDOFF_POLICY = 'human-agent-handoff-v1';
const ACTION_WINDOW_VERSION = 1;
const ACTION_WINDOW_QUANTUM_MS = 250;
const ACTION_WINDOW_LIMIT = 48;
const ACTION_WINDOW_BYTE_LIMIT = 8192;
const ACTION_KINDS = new Set(['click', 'key', 'scroll', 'touch']);
const ACTION_EVIDENCE_FAMILIES = new Set([
  'pointer_path', 'pointer_provenance', 'typing_cadence',
  'scroll_behavior', 'touch_provenance', 'field_injection',
]);

function validFamilyList(value) {
  return Array.isArray(value) && value.length <= 4 &&
    value.every((family) => typeof family === 'string' && ACTION_EVIDENCE_FAMILIES.has(family)) &&
    new Set(value).size === value.length;
}

function parseActionWindows(value) {
  if (!value || value.version !== ACTION_WINDOW_VERSION || value.quantumMs !== ACTION_WINDOW_QUANTUM_MS ||
      value.maxWindows !== ACTION_WINDOW_LIMIT || typeof value.truncated !== 'boolean' ||
      !Array.isArray(value.windows) || value.windows.length > ACTION_WINDOW_LIMIT) return null;
  try {
    if (JSON.stringify(value).length > ACTION_WINDOW_BYTE_LIMIT) return null;
  } catch (_err) { return null; }

  let previousT = -1;
  for (const window of value.windows) {
    if (!window || !Number.isInteger(window.t) || window.t < previousT || window.t < 0 || window.t > 65535 ||
        !ACTION_KINDS.has(window.kind) || !Number.isInteger(window.events) || window.events < 1 || window.events > 255 ||
        !validFamilyList(window.humanEvidenceFamilies) || !validFamilyList(window.agentEvidenceFamilies)) return null;
    previousT = window.t;
  }
  return value;
}

function actorForWindow(window) {
  const human = window.humanEvidenceFamilies.length > 0;
  const agent = window.agentEvidenceFamilies.length > 0;
  if (human === agent) return 'unknown';
  return human ? 'human' : 'agent';
}

function actorConfidence(families) {
  return families.length > 1 ? 0.9 : 0.75;
}

function buildRuns(windows) {
  const runs = [];
  for (const window of windows) {
    const actor = actorForWindow(window);
    const evidence = actor === 'human' ? window.humanEvidenceFamilies :
      actor === 'agent' ? window.agentEvidenceFamilies : [];
    const last = runs[runs.length - 1];
    if (last && last.actor === actor) {
      last.endQ = window.t;
      last.windows++;
      last.actions += window.events;
      last.evidenceFamilies = [...new Set([...last.evidenceFamilies, ...evidence])].sort();
      last.confidence = actor === 'unknown' ? 0 : actorConfidence(last.evidenceFamilies);
      continue;
    }
    runs.push({
      actor, startQ: window.t, endQ: window.t, windows: 1, actions: window.events,
      confidence: actor === 'unknown' ? 0 : actorConfidence(evidence),
      evidenceFamilies: [...evidence].sort(),
    });
  }
  return runs;
}

function mergeActorSegments(segments) {
  const merged = [];
  for (const segment of segments) {
    const last = merged[merged.length - 1];
    if (!last || last.actor !== segment.actor) {
      merged.push({ ...segment, evidenceFamilies: [...segment.evidenceFamilies] });
      continue;
    }
    last.endQ = segment.endQ;
    last.windows += segment.windows;
    last.actions += segment.actions;
    last.evidenceFamilies = [...new Set([...last.evidenceFamilies, ...segment.evidenceFamilies])].sort();
    last.confidence = actorConfidence(last.evidenceFamilies);
  }
  return merged;
}

function supportedActorSegment(segment) {
  return segment.windows >= 2 || segment.evidenceFamilies.length >= 2;
}

// A single strong-looking click can occur during ordinary human navigation
// (for example after the pointer leaves and re-enters the content area). Treat
// an isolated contrary window between two same-actor segments as noise, then
// require the remaining actor segments to have repeated or independent support.
function confirmedActorSegments(runs) {
  let segments = mergeActorSegments(runs.filter((run) => run.actor !== 'unknown'));
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 1; i < segments.length - 1; i++) {
      if (!supportedActorSegment(segments[i]) && segments[i - 1].actor === segments[i + 1].actor) {
        segments.splice(i, 1);
        segments = mergeActorSegments(segments);
        changed = true;
        break;
      }
    }
  }
  return mergeActorSegments(segments.filter(supportedActorSegment));
}

function evaluateHandoffObservation(signals) {
  const actionWindows = parseActionWindows(signals?.behavioral?.actionWindows);
  if (!actionWindows) {
    return { mode: 'observe', status: 'unknown', detections: [], details: { version: 1, truncated: false, runs: [], handoffs: [] } };
  }
  const runs = buildRuns(actionWindows.windows);
  const confirmed = confirmedActorSegments(runs);
  const handoffs = [];
  for (let i = 1; i < confirmed.length; i++) {
    const before = confirmed[i - 1];
    const after = confirmed[i];
    handoffs.push({
      direction: `${before.actor}_to_${after.actor}`,
      atQ: after.startQ,
      confidence: Math.min(before.confidence, after.confidence),
      beforeEvidenceFamilies: before.evidenceFamilies,
      afterEvidenceFamilies: after.evidenceFamilies,
    });
  }
  const status = handoffs.length ? 'detected' : actionWindows.truncated ? 'unknown' :
    runs.some((run) => run.actor !== 'unknown') ? 'clear' : 'unknown';
  return {
    mode: 'observe', status,
    detections: handoffs.length ? [{
      id: 'human-agent-handoff',
      reason: 'A positively supported actor run changed control within one bounded browser session',
    }] : [],
    details: { version: 1, truncated: actionWindows.truncated, quantumMs: ACTION_WINDOW_QUANTUM_MS, runs, handoffs },
  };
}

module.exports = {
  ACTION_WINDOW_BYTE_LIMIT, ACTION_WINDOW_LIMIT, ACTION_WINDOW_QUANTUM_MS,
  HANDOFF_POLICY, evaluateHandoffObservation,
};
