'use strict';

const INPUT_TIMING_POLICY = 'regular-input-timing-v1';
const object = (value) => value && typeof value === 'object' && !Array.isArray(value) ? value : {};
const number = (value) => typeof value === 'number' && Number.isFinite(value);
const count = (value, min, max) => number(value) && Number.isInteger(value) && value >= min && value <= max;

function summary(value, maxSamples) {
  const s = object(value);
  if (!count(s.samples, 20, maxSamples) ||
      ![s.mean, s.variance, s.min, s.max].every(number) ||
      s.min < 20 || s.max > 2000 || s.min >= s.max ||
      s.mean <= s.min || s.mean >= s.max || s.variance <= 0 ||
      s.variance > (s.max - s.min) ** 2 / 4) return null;
  return s;
}

// A descriptive observation, not an automation verdict. Timing quantization,
// assistive input and scripted input can overlap; never feed this into scoring.
function inputTimingObservation(signals) {
  const result = { mode: 'observe', status: 'unknown', detections: [] };
  const b = object(object(signals).behavioral);
  const typing = object(object(object(signals).formAnalysis).typing);
  const timing = object(object(b.inputForensics).keyTiming);
  if (timing.version !== 1 || !count(timing.keydowns, 21, 200) ||
      !count(b.totalPoints, 1, 1000000) || b.touchEvents !== 0 ||
      b.pointerHasNonMouseType !== false ||
      typing.pasteEvents !== 0 || typing.pasteInputs !== 0 ||
      typing.inputsWithoutKeys !== 0 || typing.inputsWithoutInputType !== 0 ||
      typing.inputEvents !== timing.keydowns) return result;
  const intervals = summary(timing.intervals, 199);
  const holds = summary(timing.holds, 200);
  if (!intervals || !holds || intervals.samples !== timing.keydowns - 1 ||
      holds.samples !== timing.keydowns) return result;
  const regular = (s) => s.variance < (s.mean * 0.08) ** 2;
  result.status = regular(intervals) && regular(holds) ? 'detected' : 'clear';
  if (result.status === 'detected') result.detections.push({
    id: 'regular-input-timing',
    reason: 'Regular input timing; descriptive observation, not proof of automation',
  });
  return result;
}

const COMPRESSED_FORM_POLICY = 'compressed-form-input-v1';

// A burst of keyed form input accompanied by a short pointer click. Preserve
// unknown for missing evidence, including clients without timing summaries.
function compressedFormObservation(signals) {
  const result = { mode: 'observe', status: 'unknown', detections: [] };
  const b = signals?.behavioral;
  const typing = signals?.formAnalysis?.typing;
  const t = b?.inputForensics?.keyTiming;
  const click = b?.clickData?.holdDuration;
  if (!typing || t?.version !== 1 || !count(t.keydowns, 7, 200) ||
      typing.inputEvents !== t.keydowns || typing.inputsWithoutKeys !== 0 ||
      typing.pasteEvents !== 0 || typing.pasteInputs !== 0 ||
      b.touchEvents !== 0 || b.pointerHasNonMouseType !== false ||
      !number(click) || click <= 0) return result;

  const valid = (s) => s && [s.min, s.mean, s.max].every(number) &&
    s.min >= 0 && s.min <= s.mean && s.mean <= s.max && s.max > 0;
  if (!valid(t.intervals) || !valid(t.holds) ||
      t.intervals.samples !== t.keydowns - 1 ||
      !count(t.holds.samples, 6, t.keydowns)) return result;

  const compressed = t.intervals.max <= 5 && t.holds.max <= 5 && click <= 5;
  result.status = compressed ? 'detected' : 'clear';
  if (compressed) result.detections.push({
    id: 'compressed-form-input',
    reason: 'Repeated compressed keystrokes and a short mouse click during form input',
  });
  return result;
}

module.exports = { INPUT_TIMING_POLICY, inputTimingObservation, COMPRESSED_FORM_POLICY, compressedFormObservation };
