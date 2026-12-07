'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { coarseOS, coherence, summarize, validEnvironmentLabel } = require('./font-alias-research');

test('coarse OS claims do not retain user-agent text', () => {
  assert.equal(coarseOS('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'), 'macos');
  assert.equal(coarseOS('Mozilla/5.0 (Windows NT 10.0; Win64; x64)'), 'windows');
  assert.equal(coarseOS('Mozilla/5.0 (X11; Linux x86_64)'), 'linux');
  assert.equal(coarseOS('unrecognized'), 'other');
});

test('only positive Apple-alias resolution produces a coherence outcome', () => {
  assert.equal(coherence('macos', 'resolves-with-system'), 'agreement');
  assert.equal(coherence('windows', 'resolves-with-system'), 'contradiction');
  for (const relation of ['falls-back', 'distinct', 'ambiguous', 'unsupported']) {
    assert.equal(coherence('macos', relation), 'unknown');
  }
  assert.equal(coherence('invented', 'resolves-with-system'), 'unknown');
});

test('summary never turns missing or ambiguous evidence into agreement', () => {
  const result = summarize([
    { aliases: { apple: { coherence: 'agreement' }, blink: { coherence: 'unknown' } } },
    { aliases: { apple: { coherence: 'contradiction' }, blink: { coherence: 'unknown' } } },
  ]);
  assert.deepEqual(result, {
    profiles: 2,
    outcomes: { agreement: 1, contradiction: 1, unknown: 2 },
    hasIncrementalCandidate: true,
  });
});

test('output environment is a coarse label, not free-form identifying text', () => {
  assert.equal(validEnvironmentLabel('github-macos-15-arm64'), true);
  assert.equal(validEnvironmentLabel('Chris laptop'), false);
});
