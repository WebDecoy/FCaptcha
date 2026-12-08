'use strict';

// Framework-free tests for poppy.js (run: `node poppy.test.js`). Replays the
// shared vectors and the shared verdict-to-detection contract.

const assert = require('assert');
const poppy = require('./poppy');
const vectors = require('../test/fixtures/poppy-vectors.json');
const outcomes = require('../test/fixtures/poppy-outcomes.json').cases;

async function main() {
  assert.ok(vectors.cases.length >= 30);
  for (const c of vectors.cases) {
    const r = c.request;
    const got = await poppy.verifyPoppyParts(
      { method: r.method, url: r.url, session: r.session || '', authorization: r.authorization },
      vectors.trusted,
      vectors.now
    );
    assert.strictEqual(got.status, c.expect.status, `${c.name}: ${got.status} (${got.reason || ''})`);
    if (got.status === 'verified') {
      assert.strictEqual(got.client_id, c.expect.client_id, c.name);
      assert.strictEqual(got.operator, c.expect.operator, c.name);
      assert.strictEqual(got.delegated, true, c.name);
    }
  }

  for (const o of outcomes) {
    const ds = poppy.classifyPoppy({ status: o.status, operator: 'muse.ai', client_id: 'https://muse.ai/poppy/agent.json' });
    if (o.expectedCategory === null) {
      assert.strictEqual(ds.length, 0, o.status);
      continue;
    }
    assert.strictEqual(ds.length, 1, o.status);
    assert.strictEqual(ds[0].category, o.expectedCategory, o.status);
    assert.strictEqual(ds[0].details.verified, o.expectedVerified, o.status);
    assert.strictEqual(Boolean(ds[0].details.delegated), o.expectedDelegated, o.status);
    assert.ok(ds[0].reason.includes(o.reasonContains), o.status);
  }

  // Merge: verified under either protocol wins.
  const verified = poppy.classifyPoppy({ status: 'verified', operator: 'muse.ai' });
  const forged = poppy.classifyPoppy({ status: 'invalid', operator: 'muse.ai' });
  const wbaForged = [{ category: 'bot', details: { verified: false } }];
  const wbaVerified = [{ category: 'declared_ai', details: { verified: true } }];
  assert.deepStrictEqual(poppy.mergeAgentDetections(wbaForged, verified), verified);
  assert.deepStrictEqual(poppy.mergeAgentDetections(wbaVerified, forged), wbaVerified);
  assert.strictEqual(poppy.mergeAgentDetections([], forged).length, 1);

  // Through an Express-shaped request, with a preloaded keyring at the vectors' clock.
  const ring = poppy.createKeyring([], fetch, () => vectors.now * 1000);
  ring.agents = vectors.trusted;
  ring.fetchedAt = vectors.now * 1000;
  const c = vectors.cases.find((x) => x.name === 'valid signed-out GET');
  const u = new URL(c.request.url);
  const req = { method: 'GET', protocol: 'http', originalUrl: u.pathname, headers: { host: u.host, 'x-forwarded-proto': 'https', 'poppy-session': c.request.session } };
  const ds = await poppy.checkPoppy(req, ring);
  assert.strictEqual(ds.length, 1);
  assert.strictEqual(ds[0].details.delegated, true);
  assert.strictEqual(ring.inflight, null, 'a preloaded keyring must not fetch');
  assert.deepStrictEqual(await poppy.checkPoppy({ method: 'GET', headers: { host: u.host } }, ring), []);

  // The fetcher: redirects refused, client_id echoed, jwks_uri on the same host.
  const agent = vectors.trusted[0];
  const meta = { client_id: agent.client_id, jwks_uri: 'https://muse.example/poppy/jwks.json' };
  const calls = [];
  const fake = (routes) => async (url, init) => {
    calls.push(init);
    return url in routes ? new Response(JSON.stringify(routes[url])) : new Response('', { status: 404 });
  };
  const src = { clientId: agent.client_id, name: 'Muse', category: 'ai_crawlers' };
  const fetched = await poppy.fetchAgent(src, fake({ [agent.client_id]: meta, [meta.jwks_uri]: { keys: agent.keys } }));
  assert.strictEqual(fetched.keys.length, agent.keys.length);
  assert.ok(calls.every((i) => i.redirect === 'error'));
  await assert.rejects(poppy.fetchAgent(src, fake({ [agent.client_id]: { ...meta, client_id: 'https://evil.example/a.json' } })));
  await assert.rejects(poppy.fetchAgent(src, fake({ [agent.client_id]: { ...meta, jwks_uri: 'https://evil.example/j.json' }, 'https://evil.example/j.json': { keys: agent.keys } })));

  console.log(`poppy.test.js: ${vectors.cases.length} vectors + contract OK`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
