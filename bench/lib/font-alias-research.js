'use strict';

const CLAIMS = new Set(['macos', 'windows', 'linux', 'other']);
const RELATIONS = new Set(['resolves-with-system', 'falls-back', 'distinct', 'ambiguous', 'unsupported']);

function coarseOS(userAgent = '') {
  const ua = String(userAgent).toLowerCase();
  if (/iphone|ipad|macintosh|mac os x/.test(ua)) return 'macos';
  if (/windows/.test(ua)) return 'windows';
  if (/linux|x11|android/.test(ua)) return 'linux';
  return 'other';
}

function coherence(claimedOS, relation) {
  if (!CLAIMS.has(claimedOS) || !RELATIONS.has(relation)) return 'unknown';
  if (relation !== 'resolves-with-system') return 'unknown';
  return claimedOS === 'macos' ? 'agreement' : 'contradiction';
}

function validEnvironmentLabel(value) {
  return /^[a-z0-9][a-z0-9-]{0,63}$/.test(String(value || ''));
}

function summarize(rows) {
  const counts = { agreement: 0, contradiction: 0, unknown: 0 };
  for (const row of rows) {
    for (const alias of Object.values(row.aliases || {})) {
      const result = alias && alias.coherence;
      counts[result === 'agreement' || result === 'contradiction' ? result : 'unknown']++;
    }
  }
  return {
    profiles: rows.length,
    outcomes: counts,
    hasIncrementalCandidate: counts.agreement > 0 && counts.contradiction > 0,
  };
}

module.exports = { CLAIMS, RELATIONS, coarseOS, coherence, summarize, validEnvironmentLabel };
