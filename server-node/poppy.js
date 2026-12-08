'use strict';

// Personal Agent Protocol (Poppy 1.0) verification, the same rules as
// server-go/poppy.go and server-python/poppy.py. All three replay
// test/fixtures/poppy-vectors.json, and map verdicts to detections per
// test/fixtures/poppy-outcomes.json.
//
// A Poppy agent (Meta's Muse) sends a Poppy-Session JWT on each request,
// signed with a short-lived P-256 key that a delegation JWT (signed with one
// of the agent's published keys) authorizes. A verified session proves which
// agent sent the request and that it acts for a user; it never identifies the
// user. Spec: https://personalagentprotocol.org/docs/1.0/spec.
//
// Trust is curated (CURATED). The client_id a request names is never fetched.
// Not checked: aud (the business's issuer, unknowable here; htu and iat
// already bind the session to this URL and minute) and jti reuse (optional).

const SESSION_TYP = "poppy-session+jwt";
const DELEGATION_TYP = "poppy-delegation+jwt";
const MAX_DELEGATION_SECONDS = 24 * 60 * 60;
const IAT_MAX_AGE = 60;
const CLOCK_SKEW = 30;
const MAX_HEADER_BYTES = 16 * 1024;
async function verifyPoppyParts(req, agents, now) {
  const session = req.session.trim();
  if (!session) return { status: "none" };
  if (session.length > MAX_HEADER_BYTES) return { status: "unknown_key", reason: "session header too large" };
  const sess = parseJws(session);
  if (!sess) return { status: "unknown_key", reason: "session: not a compact JWS" };
  const iss = sess.payload.iss;
  if (typeof iss !== "string" || !iss) return { status: "unknown_key", reason: "session: no iss" };
  const agent = (agents ?? []).find((a) => a.client_id === iss);
  if (!agent) return { status: "unknown_key", reason: "untrusted agent" };
  const operator = operatorOf(agent.client_id);
  const invalid = (reason) => ({ status: "invalid", client_id: agent.client_id, operator, reason });
  const sh = sess.header;
  if (sh.typ !== SESSION_TYP) return invalid("session typ");
  if (sh.alg !== "ES256") return invalid("session alg");
  if (typeof sh.poppy_dlg !== "string" || !sh.poppy_dlg) return invalid("session has no poppy_dlg");
  const dlg = parseJws(sh.poppy_dlg);
  if (!dlg) return invalid("delegation: not a compact JWS");
  const dh = dlg.header;
  if (dh.typ !== DELEGATION_TYP) return invalid("delegation typ");
  if (dh.alg !== "ES256" && dh.alg !== "PS384") return invalid("delegation alg");
  const signer = typeof dh.kid === "string" && dh.kid ? agent.keys.find((k) => k.kid === dh.kid) : void 0;
  if (!signer) return { status: "unknown_key", reason: "unknown delegation kid" };
  if (signer.alg && signer.alg !== dh.alg) return invalid("delegation alg does not match key");
  if (!await verifyJws(dlg, dh.alg, signer)) return invalid("delegation signature");
  const dc = dlg.payload;
  if (dc.iss !== iss) return invalid("delegation iss does not match session iss");
  if (typeof dc.iat !== "number" || typeof dc.exp !== "number") return invalid("delegation missing iat or exp");
  const dIat = Math.trunc(dc.iat);
  const dExp = Math.trunc(dc.exp);
  if (dExp <= dIat) return invalid("delegation exp is not after iat");
  if (dExp - dIat > MAX_DELEGATION_SECONDS) return invalid("delegation lifetime exceeds 24h");
  if (now > dExp + CLOCK_SKEW) return invalid("delegation expired");
  if (dIat > now + CLOCK_SKEW) return invalid("delegation iat in the future");
  const cnf = dc.cnf?.jwk;
  if (!cnf || typeof cnf !== "object") return invalid("delegation has no cnf.jwk");
  if (cnf.d !== void 0 && cnf.d !== "") return invalid("cnf.jwk contains private key material");
  if (cnf.kty !== "EC" || cnf.crv !== "P-256") return invalid("cnf.jwk is not an EC P-256 key");
  const tp = await thumbprint(cnf);
  if (!tp || sh.kid !== tp) return invalid("session kid is not the delegated key thumbprint");
  if (!await verifyJws(sess, "ES256", cnf)) return invalid("session signature");
  const sc = sess.payload;
  if (!nonEmpty(sc.sid) || !nonEmpty(sc.sub) || !nonEmpty(sc.jti)) return invalid("session missing sid, sub or jti");
  if (sc.htm !== req.method) return invalid("htm does not match method");
  const want = normalizeHtu(req.url);
  const got = typeof sc.htu === "string" ? normalizeHtu(sc.htu) : null;
  if (!want || !got || got !== want) return invalid("htu does not match request");
  if (typeof sc.iat !== "number") return invalid("session missing iat");
  const sIat = Math.trunc(sc.iat);
  if (sIat > now + CLOCK_SKEW) return invalid("session iat in the future");
  if (now - sIat > IAT_MAX_AGE + CLOCK_SKEW) return invalid("session iat too old");
  if (sIat > dExp + CLOCK_SKEW) return invalid("session signed after its delegation expired");
  const token = accessToken(req.authorization ?? "");
  if (sc.ath !== void 0 && sc.ath !== "") {
    if (!token) return invalid("ath present without an access token");
    const sum = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
    if (sc.ath !== b64urlEncode(sum)) return invalid("ath does not match the access token");
  }
  return {
    status: "verified",
    name: agent.name,
    category: agent.category,
    client_id: agent.client_id,
    operator,
    keyid: dh.kid,
    delegated: true
  };
}
function nonEmpty(v) {
  return typeof v === "string" && v.length > 0;
}
function operatorOf(clientId) {
  try {
    return new URL(clientId).hostname.toLowerCase();
  } catch {
    return "";
  }
}
function parseJws(s) {
  const parts = s.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0])));
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
    if (!isObject(header) || !isObject(payload)) return null;
    return { header, payload, signingInput: `${parts[0]}.${parts[1]}`, sig: b64urlDecode(parts[2]) };
  } catch {
    return null;
  }
}
function isObject(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
async function verifyJws(t, alg, key) {
  const data = new TextEncoder().encode(t.signingInput);
  try {
    if (alg === "ES256") {
      if (key.kty !== "EC" || key.crv !== "P-256" || t.sig.length !== 64) return false;
      const pub = await crypto.subtle.importKey(
        "jwk",
        { kty: "EC", crv: "P-256", x: key.x, y: key.y, ext: true },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );
      return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, t.sig, data);
    }
    if (alg === "PS384") {
      if (key.kty !== "RSA" || !key.n || !key.e) return false;
      const bits = b64urlDecode(key.n).length * 8;
      if (bits < 2048 || bits > 4096) return false;
      const pub = await crypto.subtle.importKey(
        "jwk",
        { kty: "RSA", n: key.n, e: key.e, alg: "PS384", ext: true },
        { name: "RSA-PSS", hash: "SHA-384" },
        false,
        ["verify"]
      );
      return await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 48 }, pub, t.sig, data);
    }
  } catch {
    return false;
  }
  return false;
}
async function thumbprint(k) {
  let canon;
  if (k.kty === "EC" && k.crv && k.x && k.y) {
    canon = `{"crv":${JSON.stringify(k.crv)},"kty":"EC","x":${JSON.stringify(k.x)},"y":${JSON.stringify(k.y)}}`;
  } else if (k.kty === "RSA" && k.n && k.e) {
    canon = `{"e":${JSON.stringify(k.e)},"kty":"RSA","n":${JSON.stringify(k.n)}}`;
  } else {
    return null;
  }
  const sum = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canon)));
  return b64urlEncode(sum);
}
function normalizeHtu(raw) {
  const s = raw.trim();
  const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)([^?#]*)/.exec(s);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  if (scheme !== "https" && scheme !== "http") return null;
  let authority = m[2];
  const at = authority.lastIndexOf("@");
  if (at >= 0) authority = authority.slice(at + 1);
  let host = authority;
  let port = "";
  const pm = /^(.*):(\d*)$/.exec(authority);
  if (pm && !authority.endsWith("]")) {
    host = pm[1];
    port = pm[2];
  }
  host = host.toLowerCase();
  if (!host) return null;
  if (scheme === "https" && port === "443" || scheme === "http" && port === "80") port = "";
  const path = m[3] === "" ? "/" : m[3];
  return `${scheme}://${host}${port ? `:${port}` : ""}${path}`;
}
function accessToken(authz) {
  const s = authz.trim();
  const sp = s.indexOf(" ");
  if (sp < 0) return "";
  const scheme = s.slice(0, sp).toLowerCase();
  if (scheme !== "bearer" && scheme !== "dpop") return "";
  return s.slice(sp + 1).trim();
}
function b64urlDecode(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("bad base64url");
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64urlEncode(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// --- curated agents and their keys -------------------------------------------

const CURATED = [
  { clientId: 'https://muse.ai/poppy/agent.json', name: 'Meta Muse', category: 'ai_crawlers' },
];

const KEY_REFRESH_MS = 6 * 60 * 60 * 1000;
const KEY_RETRY_MS = 5 * 60 * 1000;
const FETCH_TIMEOUT_MS = 5000;
const MAX_DOC_BYTES = 64 * 1024;

async function getJson(url, fetchImpl) {
  if (!url.startsWith('https://')) throw new Error('not https');
  const res = await fetchImpl(url, {
    headers: { accept: 'application/json' },
    redirect: 'error', // the spec fetches client_id without following redirects
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const text = await res.text();
  if (text.length > MAX_DOC_BYTES) throw new Error('document too large');
  return JSON.parse(text);
}

// fetchAgent resolves a curated source: metadata at client_id (which must echo
// its own URL), then the JWKS at jwks_uri (https, same host).
async function fetchAgent(src, fetchImpl = fetch) {
  const meta = await getJson(src.clientId, fetchImpl);
  if (!meta || meta.client_id !== src.clientId || typeof meta.jwks_uri !== 'string') {
    throw new Error('client_id does not match');
  }
  const cu = new URL(src.clientId);
  const ju = new URL(meta.jwks_uri);
  if (ju.protocol !== 'https:' || ju.hostname.toLowerCase() !== cu.hostname.toLowerCase()) {
    throw new Error('jwks_uri is not https on the client_id host');
  }
  const set = await getJson(meta.jwks_uri, fetchImpl);
  const keys = [];
  for (const k of (set && set.keys) || []) {
    if (!k || typeof k.kid !== 'string' || !k.kid || k.d !== undefined) continue;
    if (k.use !== undefined && k.use !== 'sig') continue;
    const ec = k.kty === 'EC' && k.crv === 'P-256' && (!k.alg || k.alg === 'ES256');
    const rsa = k.kty === 'RSA' && (!k.alg || k.alg === 'PS384');
    if (!ec && !rsa) continue;
    keys.push({ kty: k.kty, crv: k.crv, x: k.x, y: k.y, n: k.n, e: k.e, kid: k.kid, alg: k.alg });
  }
  if (keys.length === 0) throw new Error('no usable keys');
  return { client_id: src.clientId, name: src.name, category: src.category, keys };
}

// A keyring never blocks a request on the network: the first Poppy request
// starts a background fetch and is reported unverified.
function createKeyring(sources = CURATED, fetchImpl = fetch, now = () => Date.now()) {
  const ring = { agents: [], fetchedAt: 0, attempted: 0, inflight: null, now };
  ring.refresh = () => {
    if (ring.inflight) return ring.inflight;
    ring.attempted = ring.now();
    ring.inflight = Promise.all(
      sources.map((s) => fetchAgent(s, fetchImpl).catch((e) => {
        console.error(`[poppy] fetch ${s.clientId}: ${e && e.message}`);
        return null;
      }))
    ).then((results) => {
      const next = [];
      sources.forEach((s, i) => {
        if (results[i]) next.push(results[i]);
        else {
          const old = ring.agents.find((a) => a.client_id === s.clientId);
          if (old) next.push(old);
        }
      });
      ring.agents = next;
      if (results.every(Boolean)) ring.fetchedAt = ring.now();
    }).finally(() => { ring.inflight = null; });
    return ring.inflight;
  };
  ring.trusted = (force = false) => {
    const t = ring.now();
    const due = force || !ring.fetchedAt || t - ring.fetchedAt > KEY_REFRESH_MS;
    if (due && !ring.inflight && (!ring.attempted || t - ring.attempted > KEY_RETRY_MS)) {
      ring.refresh().catch(() => {});
    }
    return ring.agents;
  };
  return ring;
}

const defaultKeyring = createKeyring();

// --- detections ----------------------------------------------------------------

function classifyPoppy(res) {
  switch (res.status) {
    case 'verified':
      return [{
        category: 'declared_ai', score: 0.5, confidence: 0.99,
        reason: `Verified AI agent (Personal Agent Protocol): ${res.operator}, acting for a user`,
        details: { protocol: 'poppy', verified: true, delegated: true, operator: res.operator, clientId: res.client_id, keyId: res.keyid },
      }];
    case 'invalid':
      return [{
        category: 'bot', score: 0.5, confidence: 0.5,
        reason: `Forged Personal Agent Protocol session (verification failed): ${res.operator}`,
        details: { protocol: 'poppy', verified: false, operator: res.operator, clientId: res.client_id, error: res.reason },
      }];
    case 'unknown_key':
      return [{
        category: 'declared_ai', score: 0.4, confidence: 0.95,
        reason: 'Personal agent request (Personal Agent Protocol, unverified)',
        details: { protocol: 'poppy', verified: false },
      }];
    default:
      return [];
  }
}

// checkPoppy verifies an Express request's Poppy-Session, if any. The URL is
// rebuilt the same way webbotauth.js rebuilds the signed target.
async function checkPoppy(req, keyring = defaultKeyring) {
  const headers = (req && req.headers) || {};
  const session = headers['poppy-session'];
  if (!session || !headers.host) return [];
  let scheme = req.protocol || 'http';
  const xfp = headers['x-forwarded-proto'];
  if (xfp) scheme = String(xfp).split(',')[0].trim().toLowerCase();
  const path = String(req.originalUrl || req.url || '/').split('?')[0];
  const res = await verifyPoppyParts(
    { method: req.method, url: `${scheme}://${headers.host}${path}`, session: String(session), authorization: headers.authorization || '' },
    keyring.trusted(),
    keyring.now() / 1000
  );
  if (res.status === 'unknown_key' && res.reason === 'unknown delegation kid') keyring.trusted(true);
  return classifyPoppy(res);
}

// mergeAgentDetections: a valid signature under either protocol can only come
// from the operator, so when one verified, the other's failure is dropped.
function mergeAgentDetections(wba, poppy) {
  const all = [...(wba || []), ...(poppy || [])];
  const verified = all.some((d) => d.details && d.details.verified === true);
  return verified ? all.filter((d) => d.details && d.details.verified === true) : all;
}

module.exports = {
  verifyPoppyParts,
  normalizeHtu,
  thumbprint,
  fetchAgent,
  createKeyring,
  classifyPoppy,
  checkPoppy,
  mergeAgentDetections,
  CURATED,
};
