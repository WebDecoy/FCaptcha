'use strict';

const POINTER_PRESS_PROVENANCE_POLICY = 'pointer-press-provenance-v1';
const MAX_PRESSES = 64;
const MIN_PRESSES = 3;

const object = (value) => value && typeof value === 'object' && !Array.isArray(value) ? value : {};
const count = (value) => typeof value === 'number' && Number.isFinite(value) &&
  Number.isInteger(value) && value >= 0 && value <= MAX_PRESSES;

function unknown() {
  return { mode: 'observe', status: 'unknown', detections: [] };
}

// Descriptive only. These correlated counts are one evidence family and have
// no suspicious/clear threshold until paired human controls are reviewed.
function pointerPressProvenanceObservation(signals) {
  const summary = object(object(object(object(signals).behavioral).inputForensics).pressProvenance);
  if (summary.version !== 1 || summary.supported !== true || summary.maxPresses !== MAX_PRESSES ||
      summary.truncated !== false || !count(summary.mousePresses) ||
      !count(summary.zeroPressurePresses) || !count(summary.samePointMovePresses) ||
      !count(summary.distinctPressPlaces) || summary.mousePresses < MIN_PRESSES ||
      summary.zeroPressurePresses > summary.mousePresses ||
      summary.samePointMovePresses > summary.mousePresses ||
      summary.distinctPressPlaces < 1 || summary.distinctPressPlaces > summary.mousePresses) return unknown();

  return {
    mode: 'observe', status: 'observed', detections: [],
    details: {
      version: 1, evidenceFamily: 'pointer_provenance', mousePresses: summary.mousePresses,
      zeroPressurePresses: summary.zeroPressurePresses,
      samePointMovePresses: summary.samePointMovePresses,
      distinctPressPlaces: summary.distinctPressPlaces,
      zeroPressureRatio: summary.zeroPressurePresses / summary.mousePresses,
      samePointMoveRatio: summary.samePointMovePresses / summary.mousePresses,
      repeatedPlacementRatio: 1 - summary.distinctPressPlaces / summary.mousePresses,
    },
  };
}

module.exports = { POINTER_PRESS_PROVENANCE_POLICY, pointerPressProvenanceObservation };
