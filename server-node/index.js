/**
 * @webdecoy/fcaptcha - Open source CAPTCHA with PoW, bot detection, and Vision AI protection
 *
 * Main entry point for library usage.
 *
 * Usage:
 *   const fcaptcha = require('@webdecoy/fcaptcha');
 *   const engine = fcaptcha.createScoringEngine({ secret: 'your-secret' });
 *   const result = engine.verify(signals, ip, siteKey, userAgent, headers,
 *     powSolution, signalsJson, powTiming, { hostname, action, cdata });
 */

const crypto = require('crypto');
const detection = require('./detection');
const { ProxyTrust, networkIdentity } = require('./clientip');
const { SuspicionLedger, computeChallengeCost, BASE_MIN_AGE_MS } = require('./suspicion');
const { signingSecret, experimentalBlockingEnabled } = require('./config');
const { AdmissionLimiter, ChallengeMap } = require('./admission');
const { ipBinding } = require('./ip-binding');
const { BoundedMap, BoundedSet, SiteKeyGuard } = require('./limits');
const { FingerprintStore } = require('./fingerprint-store');
const { TokenStore } = require('./token-store');
const { resolveSignals } = require('./protocol');
const { requestHostname, sanitizeAction, sanitizeCdata, secretMatches } = require('./siteverify');
const { canonicalTokenPayload } = require('./token-canonical');

// Independent engines in one process are equivalent redemption authorities.
// Sharing the default store prevents a token from being spent once per engine.
// Multi-process/replica deployments must still inject one atomic shared store.
const DEFAULT_TOKEN_STORE = new TokenStore();

// =============================================================================
// PoW Challenge Store (can be extended with Redis)
// =============================================================================

class PoWChallengeStore {
  constructor(options = {}) {
    this.secret = signingSecret(options.secret);
    this.challenges = new ChallengeMap();
    this.issuance = new AdmissionLimiter();
    this.usedSolutions = new BoundedSet();
    this.expirationMs = options.expirationMs || 5 * 60 * 1000; // 5 minutes
  }

  generate(siteKey, ip, difficulty = 4, minAgeMs = BASE_MIN_AGE_MS) {
    if (!this.issuance.allow(ip, 128, Math.ceil(this.expirationMs / 1000))) throw new Error('challenge_quota_exceeded');
    const challengeId = crypto.randomBytes(16).toString('hex');
    const timestamp = Date.now();
    const expiresAt = timestamp + this.expirationMs;

    const challengeData = {
      protocolVersion: 1,
      id: challengeId,
      siteKey,
      timestamp,
      expiresAt,
      difficulty,
      // How long the client must hold this challenge before submitting a
      // solution. Inside the signed payload so it cannot be talked down.
      minAgeMs,
      nonce: crypto.randomBytes(16).toString('hex'),
      prefix: `${challengeId}:${timestamp}:${difficulty}`
    };

    // Sign the challenge
    const sig = crypto.createHmac('sha256', this.secret)
      .update(JSON.stringify(challengeData))
      .digest('hex');

    challengeData.sig = sig;

    // Store challenge
    this.challenges.set(challengeId, {
      ...challengeData,
      ip,
      createdAt: timestamp
    });

    // Periodic cleanup
    if (Math.random() < 0.1) this._cleanup();

    return challengeData;
  }

  verify(challengeId, nonce, hash, siteKey, ip, signalsHash = null) {
    const challenge = this.challenges.get(challengeId);

    if (!challenge) {
      return { valid: false, reason: 'challenge_not_found' };
    }

    if (Date.now() > challenge.expiresAt) {
      this.challenges.delete(challengeId);
      return { valid: false, reason: 'challenge_expired' };
    }

    if (challenge.siteKey !== siteKey) {
      return { valid: false, reason: 'site_key_mismatch' };
    }

    if (networkIdentity(challenge.ip) !== networkIdentity(ip)) {
      return { valid: false, reason: 'challenge_network_mismatch' };
    }

    // Check for replay
    const solutionKey = `${challengeId}:${nonce}`;
    if (this.usedSolutions.has(solutionKey)) {
      return { valid: false, reason: 'solution_already_used' };
    }

    // Verify the hash
    const input = signalsHash ? `${challenge.prefix}:${signalsHash}:${nonce}` : `${challenge.prefix}:${nonce}`;
    const expectedHash = crypto.createHash('sha256').update(input).digest('hex');

    if (hash !== expectedHash) {
      return { valid: false, reason: 'invalid_hash' };
    }

    // Check difficulty
    const target = '0'.repeat(challenge.difficulty);
    if (!hash.startsWith(target)) {
      return { valid: false, reason: 'insufficient_difficulty' };
    }

    // Mark as used
    this.usedSolutions.add(solutionKey);
    this.challenges.delete(challengeId);

    return {
      valid: true,
      difficulty: challenge.difficulty,
      nonce: challenge.nonce,
      serverElapsed: Date.now() - challenge.timestamp,
      // Fall back for challenges issued before adaptive cost existed.
      minAgeMs: challenge.minAgeMs || BASE_MIN_AGE_MS
    };
  }

  _cleanup() {
    const now = Date.now();
    for (const [id, challenge] of this.challenges) {
      if (now > challenge.expiresAt) {
        this.challenges.delete(id);
      }
    }
  }
}

// =============================================================================
// Rate Limiter
// =============================================================================

class RateLimiter {
  constructor() {
    this.requests = new BoundedMap();
  }

  check(key, windowSeconds = 60, maxRequests = 10) {
    const now = Date.now();
    const cutoff = now - (windowSeconds * 1000);

    let timestamps = this.requests.get(key) || [];
    timestamps = timestamps.filter(t => t > cutoff);

    const count = timestamps.length;
    if (count >= maxRequests) {
      return [true, count];
    }

    timestamps.push(now);
    this.requests.set(key, timestamps);
    return [false, count + 1];
  }
}

// =============================================================================
// Scoring Engine
// =============================================================================

// The detection and scoring core is shared with server.js. These used to be two
// separate implementations, and the library was the one that fell behind: it
// was missing seventeen detectors, had no `cdp` or `declared_ai` weight
// category, and still aggregated with the pre-v1.18.0 confidence-weighted mean
// (where corroborating evidence lowers the verdict) and no dispositive floor.
// Both engines now run the same code. See engine.js.
const {
  AUTOMATION_UA_PATTERNS,
  WEIGHTS,
  setInteractionMode,
  detectVisionAI,
  detectHeadless,
  detectStealthArtifacts,
  detectAutomation,
  detectCDP,
  detectBehavioral,
  detectTouchAuthenticity,
  detectSensorEntropy,
  detectTouchKinematics,
  detectCanvasStability,
  calculateCategoryScores,
  calculateFinalScore,
  applyDispositiveFloor,
  applyCorroborationFloor,
  widgetInstance, deviceRateKey, deviceRateDetection, DEVICE_VERIFICATIONS_PER_MINUTE
} = require('./engine');
const { detectInputForensics } = require('./inputforensics');
const { evaluateExperimental } = require('./experimental');
const { annotateEvidenceFamilies } = require('./evidence-family');

class ScoringEngine {
  constructor(options = {}) {
    this.experimentalBlocking = experimentalBlockingEnabled(options.experimentalBlocking);
    this.secret = signingSecret(options.secret);
    this.powStore = options.powStore || new PoWChallengeStore({ secret: this.secret });
    this.rateLimiter = options.rateLimiter || new RateLimiter();
    this.fingerprintStore = options.fingerprintStore || new FingerprintStore();
    this.suspicion = options.suspicion || new SuspicionLedger();
    this.weights = options.weights || WEIGHTS;
    this.tokenStore = options.tokenStore || DEFAULT_TOKEN_STORE;
    this.verifySecret = options.verifySecret === undefined
      ? this.secret
      : signingSecret(options.verifySecret);
  }

  // Generate a PoW challenge
  generateChallenge(siteKey, ip, options = {}) {
    // See suspicion.js for why the escalation lands almost entirely on
    // minAgeMs rather than on difficulty.
    let difficulty = options.difficulty || 4;
    let minAgeMs = BASE_MIN_AGE_MS;

    if (options.scaleByReputation !== false) {
      const rateKey = `pow:${siteKey}:${ip}`;
      const [exceeded, count] = this.rateLimiter.check(rateKey, 60, 20);
      const cost = computeChallengeCost(
        this.suspicion.count(siteKey, ip),
        detection.isDatacenterIP(ip),
        count,
        exceeded
      );
      difficulty = Math.max(difficulty, cost.difficulty);
      minAgeMs = cost.minAgeMs;
    }

    return this.powStore.generate(siteKey, ip, difficulty, minAgeMs);
  }

  // Verify signals and return score
  verify(signals, ip, siteKey, userAgent, headers = {}, powSolution = null, signalsJson = null, powTiming = null, binding = {}) {
    const resolved = resolveSignals(signals, signalsJson, powSolution?.signalsHash);
    signals = resolved.signals;
    if (powTiming) {
      signals.temporal = signals.temporal || {};
      signals.temporal.pow = powTiming;
    }
    const detections = [];
    if (!resolved.commitmentValid) detections.push({ category: 'bot', score: 0.95,
      confidence: 0.95, reason: 'Signals tampered after PoW (signalsHash mismatch)' });
    let powSatisfied = false;

    // Run all detection modules
    // Run the shared detection core — the same detectors server.js runs.
    detections.push(
      ...detectVisionAI(signals),
      ...detectHeadless(signals, userAgent),
      ...detectStealthArtifacts(signals),
      ...detectAutomation(signals),
      ...detectCDP(signals),
      ...detectBehavioral(signals),
      // Input forensics v2: typing cadence and modality, the paste-shortcut /
      // platform contradiction, scroll morphology, font coherence.
      ...detectInputForensics(signals),
      ...detectTouchAuthenticity(signals, userAgent),
      ...detectSensorEntropy(signals, userAgent),
      ...detectTouchKinematics(signals),
      ...detectCanvasStability(signals),
      // Stateful detectors stay on the engine, which owns the stores.
      ...this._detectFingerprint(signals, ip, siteKey),
      ...this._detectRateAbuse(ip, siteKey)
    );

    // Verify PoW
    if (powSolution && powSolution.challengeId) {
      const powResult = this.powStore.verify(
        powSolution.challengeId,
        powSolution.nonce,
        powSolution.hash,
        siteKey,
        ip,
        powSolution.signalsHash
      );

      if (!powResult.valid) {
        detections.push({
          category: 'bot',
          score: 0.7,
          confidence: 0.8,
          reason: `PoW verification failed: ${powResult.reason}`
        });
      } else if (powResult.serverElapsed < BASE_MIN_AGE_MS) {
        powSatisfied = false;
        // Under the universal baseline nothing legitimate can have happened —
        // no human completes an interaction that fast.
        detections.push({
          category: 'bot',
          score: 0.8,
          confidence: 0.85,
          reason: `Challenge solved too fast (${powResult.serverElapsed}ms server-side)`
        });
      } else if (powResult.serverElapsed < powResult.minAgeMs) {
        powSatisfied = false;
        // Keep the diagnostic weaker than a baseline violation; token issuance
        // independently requires the full advertised delay.
        detections.push({
          category: 'bot',
          score: 0.5,
          confidence: 0.5,
          reason: `Challenge submitted before the required delay for this source (${powResult.serverElapsed}ms of ${powResult.minAgeMs}ms)`
        });
      } else {
        powSatisfied = resolved.commitmentValid;
      }
      // The server-issued nonce is required even for legacy, uncommitted PoW.
      if (powResult.valid && powResult.nonce && signals.meta?.challengeNonce !== powResult.nonce) {
        powSatisfied = false;
        detections.push({ category: 'bot', score: 0.9, confidence: 0.9,
          reason: 'Challenge nonce mismatch (signals not bound to challenge)' });
      }
    } else {
      detections.push({
        category: 'bot',
        score: 0.5,
        confidence: 0.6,
        reason: 'No PoW solution provided'
      });
    }

    // IP reputation
    if (detection.isDatacenterIP(ip)) {
      detections.push({
        category: 'datacenter',
        score: 0.6,
        confidence: 0.8,
        reason: 'Request from known datacenter IP range'
      });
    }

    // Header analysis
    detections.push(...detection.analyzeHeaders(headers));

    // Browser consistency
    detections.push(...detection.checkBrowserConsistency(userAgent, signals));

    // JA3 fingerprint
    if (headers['x-ja3-hash']) {
      detections.push(...detection.checkJA3Fingerprint(headers['x-ja3-hash']));
    }

    // Form interaction
    if (signals.formAnalysis) {
      detections.push(...detection.analyzeFormInteraction(signals.formAnalysis));
    }

    // Calculate scores
    // Same aggregation as server.js: noisy-OR within a category, weighted sum
    // across them, then the dispositive and corroboration floors.
    // Per-device verification rate — a precondition, not evidence. Keyed on the
    // widget instance too, so identical machines behind one NAT do not share a
    // budget. See DEVICE_VERIFICATIONS_PER_MINUTE in engine.js.
    let deviceRateExceeded = false;
    const instance = widgetInstance(signals);
    if (instance) {
      const [exceeded, count] = this.rateLimiter.check(deviceRateKey(siteKey, ip, signals, instance), 60, DEVICE_VERIFICATIONS_PER_MINUTE);
      const hit = deviceRateDetection(exceeded, count);
      if (hit) { deviceRateExceeded = true; detections.push(hit); }
    }

    annotateEvidenceFamilies(detections);
    const categoryScores = calculateCategoryScores(detections, this.weights);
    const finalScore = applyCorroborationFloor(
      applyDispositiveFloor(calculateFinalScore(categoryScores, this.weights), detections),
      detections
    );

    const experimental = evaluateExperimental(signals, finalScore, detections, this.experimentalBlocking);
    const experimentalBlocked = this.experimentalBlocking && experimental.wouldBlock && finalScore < 0.5;
    let recommendation;
    if (experimentalBlocked) recommendation = 'block';
    else if (finalScore < 0.3) recommendation = 'allow';
    else if (finalScore < 0.6) recommendation = 'challenge';
    else recommendation = 'block';

    // PoW is a precondition, not weighted evidence. Expressing a missing or
    // invalid solution only as a bot-category score lets the category weight
    // dilute it below the allow threshold and used to mint a token for an empty
    // request. Keep this gate independent of scoring so weight changes cannot
    // reopen the bypass.
    const success = finalScore < 0.5 && powSatisfied && !deviceRateExceeded && !experimentalBlocked;
    const token = success ? this._generateToken(ip, siteKey, finalScore, binding) : null;

    // Feed the ledger so the next challenge this source asks for is priced on
    // what it just did.
    this.suspicion.record(siteKey, ip, finalScore);

    return {
      success,
      score: finalScore,
      experimental,
      token,
      timestamp: Math.floor(Date.now() / 1000),
      recommendation,
      categoryScores,
      detections,
      ...(deviceRateExceeded ? { reason: 'rate_limited' } : !powSatisfied ? { reason: 'pow_not_satisfied' }
        : experimentalBlocked ? { reason: 'experimental_detection' } : {})
    };
  }

  // Verify a previously issued token
  verifyToken(token, ip = null) {
    try {
      const decoded = JSON.parse(Buffer.from(token, 'base64url').toString());

      if (Date.now() / 1000 - decoded.timestamp > 300) {
        return { valid: false, reason: 'expired' };
      }

      const sig = decoded.sig;
      delete decoded.sig;

      const payload = canonicalTokenPayload(decoded);
      const expectedSig = crypto.createHmac('sha256', this.secret).update(payload).digest('hex');

      if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig))) {
        return { valid: false, reason: 'invalid_signature' };
      }

      if (ip && decoded.ip_hash !== ipBinding(this.secret, ip)) {
        return { valid: false, reason: 'ip_mismatch' };
      }
      const claim = this.tokenStore.claim(sig);
      if (!claim.claimed) return { valid: false, reason: claim.reason };
      return {
        valid: true,
        site_key: decoded.site_key,
        timestamp: decoded.timestamp,
        score: decoded.score,
        hostname: decoded.hostname || '',
        action: decoded.action || '',
        cdata: decoded.cdata || ''
      };
    } catch (e) {
      return { valid: false, reason: 'invalid_token' };
    }
  }

  // Internal detection methods
  _getNestedValue(obj, ...keys) {
    return keys.reduce((o, k) => (o && o[k] !== undefined) ? o[k] : null, obj);
  }

  _detectFingerprint(signals, ip, siteKey) {
    const detections = [];
    const env = signals.environmental || {};
    const automation = env.automationFlags || {};

    const components = [
      String(this._getNestedValue(env, 'canvasHash', 'hash') || ''),
      String(this._getNestedValue(env, 'webglInfo', 'renderer') || ''),
      String(automation.platform || ''),
      String(automation.hardwareConcurrency || '')
    ];
    const fp = crypto.createHash('sha256').update(components.join('|')).digest('hex').slice(0, 16);

    this.fingerprintStore.record(fp, ip, siteKey);

    const ipFpCount = this.fingerprintStore.getIpFpCount(ip);
    if (ipFpCount > 5) {
      detections.push({
        category: 'fingerprint', score: 0.6, confidence: 0.6,
        reason: 'IP has used many different fingerprints'
      });
    }

    const fpIpCount = this.fingerprintStore.getFpIpCount(fp, siteKey);
    if (fpIpCount > 10) {
      detections.push({
        category: 'fingerprint', score: 0.5, confidence: 0.5,
        reason: 'Fingerprint seen from many IPs'
      });
    }

    const canvas = env.canvasHash || {};
    if (canvas.error || canvas.supported === false) {
      detections.push({
        category: 'fingerprint', score: 0.4, confidence: 0.4,
        reason: 'Canvas fingerprinting blocked or failed'
      });
    }

    return detections;
  }

  _detectRateAbuse(ip, siteKey) {
    const detections = [];
    const key = `${siteKey}:${ip}`;

    const [exceeded, count] = this.rateLimiter.check(key, 60, 10);
    if (exceeded) {
      detections.push({
        category: 'rate_limit', score: 0.8, confidence: 0.9,
        reason: 'Rate limit exceeded'
      });
    } else if (count > 5) {
      detections.push({
        category: 'rate_limit', score: 0.3, confidence: 0.5,
        reason: 'High request rate'
      });
    }

    return detections;
  }

  _generateToken(ip, siteKey, score, binding = {}) {
    const ipHash = ipBinding(this.secret, ip);
    const data = {
      v: 2,
      site_key: siteKey,
      jti: crypto.randomBytes(16).toString('hex'),
      timestamp: Math.floor(Date.now() / 1000),
      score: Math.round(score * 1000) / 1000,
      ip_hash: ipHash,
      hostname: typeof binding.hostname === 'string' ? binding.hostname : '',
      action: sanitizeAction(binding.action),
      cdata: sanitizeCdata(binding.cdata)
    };

    const payload = canonicalTokenPayload(data);
    const sig = crypto.createHmac('sha256', this.secret).update(payload).digest('hex');
    data.sig = sig;

    return Buffer.from(JSON.stringify(data)).toString('base64url');
  }
}

// =============================================================================
// Express Middleware Factory
// =============================================================================

function createMiddleware(options = {}) {
  const engine = new ScoringEngine(options);
  const siteKeys = SiteKeyGuard.fromEnv();
  const proxyTrust = options.trustedProxies !== undefined
    ? new ProxyTrust(options.trustedProxies)
    : ProxyTrust.fromEnv();

  return {
    engine,
    proxyTrust,

    // Middleware to extract IP from request. Forwarding headers are honoured
    // only from a peer in the trusted-proxy set (TRUSTED_PROXIES, or the
    // loopback-only default) — otherwise any caller could claim a clean
    // residential IP and skip the datacenter, Tor/VPN and rate-limit checks.
    // Pass options.trustedProxies to override the env for this instance.
    getIP: (req) => proxyTrust.clientIP(req),

    // Challenge route handler
    challengeHandler: (req, res) => {
      const rawSiteKey = req.query.siteKey || 'default';
      const ip = options.getIP ? options.getIP(req) : proxyTrust.clientIP(req);
      const siteKey = siteKeys.normalize(rawSiteKey, ip);
      const challenge = engine.generateChallenge(siteKey, ip);

      res.json({
        challengeId: challenge.id,
        prefix: challenge.prefix,
        difficulty: challenge.difficulty,
        expiresAt: challenge.expiresAt,
        sig: challenge.sig,
        nonce: challenge.nonce,
        minAgeMs: challenge.minAgeMs
      });
    },

    // Verify route handler
    verifyHandler: (req, res) => {
      const { siteKey: rawSiteKey, signals, powSolution, signalsJson, powTiming, action, cdata } = req.body;
      const ip = options.getIP ? options.getIP(req) : proxyTrust.clientIP(req);
      const siteKey = siteKeys.normalize(rawSiteKey || 'default', ip);
      const userAgent = req.headers['user-agent'] || '';

      const headers = {};
      for (const [key, value] of Object.entries(req.headers)) {
        headers[key.toLowerCase()] = Array.isArray(value) ? value[0] : value;
      }

      const result = engine.verify(signals, ip, siteKey, userAgent, headers, powSolution, signalsJson, powTiming, {
        hostname: requestHostname(headers),
        action: sanitizeAction(action),
        cdata: sanitizeCdata(cdata)
      });
      res.json(result);
    },

    // Token verify route handler
    tokenVerifyHandler: (req, res) => {
      const { token, secret, remoteip } = req.body || {};
      if (!secret) return res.status(401).json({ valid: false, reason: 'missing_secret' });
      if (!secretMatches(secret, engine.verifySecret)) {
        return res.status(401).json({ valid: false, reason: 'invalid_secret' });
      }
      res.json(engine.verifyToken(token, typeof remoteip === 'string' ? remoteip : null));
    }
  };
}

// =============================================================================
// Exports
// =============================================================================

module.exports = {
  // Core classes
  ScoringEngine,
  PoWChallengeStore,
  RateLimiter,
  FingerprintStore,
  TokenStore,

  // Detection module (re-export)
  detection,

  // Factory functions
  createScoringEngine: (options) => new ScoringEngine(options),
  createMiddleware,

  // Call before verify() when scoring a session that had no widget to click,
  // so click-derived checks are not read off absent fields.
  setInteractionMode,

  // Constants
  WEIGHTS,
  AUTOMATION_UA_PATTERNS
};
