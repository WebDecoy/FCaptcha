'use strict';

const HIDDEN_PAGE_INPUT_POLICY = 'hidden-page-input-v1';
const MAX_EVENTS = 64;
const object = (value) => value && typeof value === 'object' && !Array.isArray(value) ? value : {};
const count = (value) => typeof value === 'number' && Number.isFinite(value) &&
  Number.isInteger(value) && value >= 0 && value <= MAX_EVENTS;

function unknown() {
  return { mode: 'observe', status: 'unknown', detections: [] };
}

function hiddenPageInputObservation(signals) {
  const summary = object(object(object(object(signals).behavioral).inputForensics).hiddenPageInput);
  const events = summary.hiddenTrustedEvents;
  const pointerDowns = summary.hiddenTrustedPointerDowns;
  const focused = summary.hiddenTrustedFocusedEvents;
  const kinds = summary.actionKinds;
  if (summary.version !== 1 || summary.supported !== true || summary.maxEvents !== MAX_EVENTS ||
      typeof summary.truncated !== 'boolean' || !count(events) || !count(pointerDowns) || !count(focused) ||
      events === 0 || pointerDowns > events || focused > events ||
      (summary.truncated && events !== MAX_EVENTS) || !Array.isArray(kinds) || kinds.length < 1 || kinds.length > 2 ||
      kinds.some((kind) => kind !== 'keyboard' && kind !== 'pointer') || new Set(kinds).size !== kinds.length ||
      kinds.join(',') !== [...kinds].sort().join(',') || kinds.includes('pointer') !== (pointerDowns > 0) ||
      kinds.includes('keyboard') !== (events > pointerDowns)) return unknown();

  return { mode: 'observe', status: 'observed', detections: [], details: {
    version: 1, evidenceFamily: 'page_visibility_input', hiddenTrustedEvents: events,
    hiddenTrustedPointerDowns: pointerDowns, hiddenTrustedFocusedEvents: focused,
    actionKinds: kinds, truncated: summary.truncated,
  } };
}

module.exports = { HIDDEN_PAGE_INPUT_POLICY, hiddenPageInputObservation };
