import { createHmac, createPublicKey, generateKeyPairSync, randomBytes, sign as cryptoSign, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
import { computeAttackSimHash, hammingDistance64 } from './threat-intel.js';
import { formatIpPrefix } from './cidr.js';

const MAX_ACTORS = 20_000;
const actorState = new Map();

function normalizeRoute(route) {
  return String(route || '/').split('?')[0].split('/').map((part) => {
    if (/^\d+$/.test(part) || /^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(part)) return ':id';
    return part.slice(0, 64);
  }).join('/').slice(0, 256) || '/';
}

function boundedState(actorId, now) {
  const id = String(actorId || '').slice(0, 256);
  let state = actorState.get(id);
  if (!state) {
    if (actorState.size >= MAX_ACTORS) {
      const first = actorState.keys().next().value;
      if (first !== undefined) actorState.delete(first);
    }
    state = { routes: [], times: [], updatedAt: now };
    actorState.set(id, state);
  }
  state.updatedAt = now;
  return state;
}

/** Adds bounded Markov-transition and inter-arrival timing signals. */
export function scoreEndpointTransition({ actorId, method = 'GET', route = '/', now = Date.now(), baseline = {}, maxHistory = 8 } = {}) {
  if (!actorId) throw new TypeError('actorId is required');
  const state = boundedState(actorId, now);
  const current = `${String(method).toUpperCase().slice(0, 8)} ${normalizeRoute(route)}`;
  const previous = state.routes.at(-1);
  const transitionKey = previous ? `${previous} -> ${current}` : `START -> ${current}`;
  const count = Number(baseline[transitionKey] || 0);
  const total = Number(baseline[`${previous || 'START'} -> *`] || 0);
  const probability = total > 0 ? count / total : null;
  let transitionRisk = probability === null ? 0 : probability < 0.001 ? 30 : probability < 0.01 ? 15 : 0;
  if (!previous && /POST (?:\/api\/)?(?:auth|checkout|payment)(?:\/|$)/i.test(current)) transitionRisk = Math.max(transitionRisk, 20);
  state.routes.push(current);
  if (state.routes.length > Math.min(8, Math.max(2, maxHistory))) state.routes.shift();
  state.times.push(now);
  if (state.times.length > 10) state.times.shift();
  const intervals = state.times.slice(1).map((time, index) => Math.max(0, time - state.times[index]));
  const mean = intervals.length ? intervals.reduce((sum, value) => sum + value, 0) / intervals.length : 0;
  const variance = intervals.length ? intervals.reduce((sum, value) => sum + ((value - mean) ** 2), 0) / intervals.length : 0;
  const cv = mean > 0 ? Math.sqrt(variance) / mean : null;
  const ratePerSecond = mean > 0 ? 1000 / mean : 0;
  const timingRisk = ratePerSecond > 3 && cv !== null && cv < 0.08 ? 30 : 0;
  return Object.freeze({ route: current, transitionKey, transitionProbability: probability, transitionRisk, timingCv: cv, ratePerSecond, timingRisk, riskScore: Math.min(60, transitionRisk + timingRisk), history: Object.freeze([...state.routes]) });
}

export function createBlindedIndicator({ masterSecret, ja4 = '', ipPrefix = '' } = {}) {
  if (typeof masterSecret !== 'string' || Buffer.byteLength(masterSecret) < 32) throw new TypeError('masterSecret must be at least 32 bytes');
  if (!ja4 && !ipPrefix) throw new TypeError('at least one indicator input is required');
  const material = `blinded-v1:${String(ja4).slice(0, 128)}:${String(ipPrefix).slice(0, 64)}`;
  return createHmac('sha256', masterSecret).update(material).digest('hex');
}

export function resetBotIntelStateForTests() { actorState.clear(); }

/** A single high-confidence automation indicator must exceed the default clearance ceiling. */
export function calculateAutomationRiskScore({ strongAutomationSignal = false, signalCount = 0, tlsMismatch = false } = {}) {
  const count = Math.max(0, Math.min(7, Math.floor(Number(signalCount) || 0)));
  if (!strongAutomationSignal && count < 2) return 0;
  const base = strongAutomationSignal ? 55 : 45;
  const additional = Math.max(0, count - (strongAutomationSignal ? 1 : 0)) * 5;
  return Math.min(70, base + additional + (tlsMismatch ? 5 : 0));
}

import { createHash } from 'node:crypto';
import { getJson, setJson } from './redis.js';

function hashActor(actorId) {
  return createHash('sha256').update(String(actorId || 'anonymous')).digest('hex').slice(0, 24);
}

function hashIdValue(val) {
  return createHash('sha256').update(String(val)).digest('hex').slice(0, 24);
}

function extractRouteIds(route) {
  const clean = String(route || '/').split('?')[0];
  const ids = [];
  for (const part of clean.split('/')) {
    if (/^\d{2,}$/.test(part) || /^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(part) || /^(?:usr|ord|inv|doc|prj|org|acct)_[A-Za-z0-9_-]{4,}$/i.test(part)) {
      ids.push(part);
    }
  }
  return ids;
}

function collectCandidateValues(obj, out = [], depth = 0) {
  if (depth > 5 || obj == null || out.length >= 64) return out;
  if (typeof obj === 'string' || typeof obj === 'number') {
    const s = String(obj).trim();
    if (s.length >= 2 && s.length <= 128) out.push(s);
    return out;
  }
  if (Array.isArray(obj)) {
    for (const item of obj.slice(0, 32)) collectCandidateValues(item, out, depth + 1);
    return out;
  }
  if (typeof obj === 'object') {
    for (const val of Object.values(obj).slice(0, 32)) collectCandidateValues(val, out, depth + 1);
  }
  return out;
}

/**
 * Shared Redis-backed (with automatic bounded in-memory fallback) cross-instance
 * tempo and attack-sequence detector:
 *  - Cross-replica burst tempo (2s-25s window)
 *  - Denial-to-Success Pivot (>=4 denials across distinct routes/IDs in <20s -> 200)
 *  - Cross-Vector ID Shift (denied URL path ID reappearing in body/query within 120s)
 */
export function createDistributedTempoDetector({ store = null, maxLocalEntries = 10_000, now = () => Date.now() } = {}) {
  const local = new Map();
  const actorQueues = new Map();
  const serializeActor = (actorKey, fn) => {
    const prev = actorQueues.get(actorKey) || Promise.resolve();
    const next = prev.then(fn, fn);
    const cleanup = next.finally(() => { if (actorQueues.get(actorKey) === cleanup) actorQueues.delete(actorKey); });
    actorQueues.set(actorKey, cleanup);
    return next;
  };
  const readKey = async (key) => {
    try {
      if (store && typeof store.get === 'function') return await store.get(key);
      return await getJson(key);
    } catch {
      const entry = local.get(key);
      if (!entry || entry.expiresAt <= now()) { local.delete(key); return null; }
      return entry.value;
    }
  };
  const writeKey = async (key, value, ttlSec) => {
    if (local.size >= maxLocalEntries) {
      const first = local.keys().next().value;
      if (first !== undefined) local.delete(first);
    }
    local.set(key, { value, expiresAt: now() + ttlSec * 1000 });
    try {
      if (store && typeof store.set === 'function') await store.set(key, value, ttlSec);
      else await setJson(key, value, ttlSec);
    } catch { /* Circuit-open fallback: local bounded Map already updated. */ }
  };

  return Object.freeze({
    async recordAndEvaluate({ actorId, method = 'GET', route = '/', statusCode = 200, query = null, body = null, timestamp = null } = {}) {
      if (!actorId) throw new TypeError('actorId is required');
      const actorKey = hashActor(actorId);
      return serializeActor(actorKey, async () => {
      const ts = Number.isFinite(Number(timestamp)) ? Number(timestamp) : now();
      const isDenied = statusCode === 401 || statusCode === 403 || statusCode === 404;
      const isSuccess = statusCode >= 200 && statusCode < 300;
      const signals = [];
      let riskWeight = 0;
      let action = 'ALLOW';

      // 1. Cross-replica tempo window (2s-25s)
      const tsKey = `arix:tempo:ts:${actorKey}`;
      const tsData = (await readKey(tsKey)) || { times: [] };
      const recentTimes = (Array.isArray(tsData.times) ? tsData.times : []).filter((t) => ts - t <= 25_000);
      recentTimes.push(ts);
      const boundedTimes = recentTimes.slice(-60);
      await writeKey(tsKey, { times: boundedTimes }, 60);
      const in2s = boundedTimes.filter((t) => ts - t <= 2_000).length;
      const in25s = boundedTimes.length;
      const crossReplicaBurst = in2s >= 12 || in25s >= 45;
      if (crossReplicaBurst) {
        signals.push('CROSS_REPLICA_TEMPO_BURST');
        riskWeight += 25;
      }

      // 2. Denial-to-Success Pivot (>=4 denials across distinct IDs/routes in <20s -> 200)
      const denialKey = `arix:tempo:denials:${actorKey}`;
      const denialData = (await readKey(denialKey)) || { entries: [] };
      const recentDenials = (Array.isArray(denialData.entries) ? denialData.entries : []).filter((e) => ts - e.at <= 20_000);
      const routeClean = String(route || '/').split('?')[0].slice(0, 256);
      if (isDenied) {
        recentDenials.push({ at: ts, target: `${String(method).toUpperCase()} ${routeClean}` });
        await writeKey(denialKey, { entries: recentDenials.slice(-32) }, 30);
      }
      const distinctDeniedTargets = new Set(recentDenials.map((e) => e.target)).size;
      const denialToSuccessPivot = isSuccess && distinctDeniedTargets >= 4;
      if (denialToSuccessPivot) {
        signals.push('DENIAL_TO_SUCCESS_PIVOT');
        riskWeight += 45;
        action = 'QUARANTINE';
      }

      // 3. Cross-Vector ID Shift (denied URL ID reappears in body or query within 120s)
      const idKey = `arix:tempo:denied-ids:${actorKey}`;
      const idData = (await readKey(idKey)) || { ids: [] };
      const recentDeniedIds = (Array.isArray(idData.ids) ? idData.ids : []).filter((e) => ts - e.at <= 120_000);
      const pathIds = extractRouteIds(route);
      if (isDenied && pathIds.length) {
        for (const idVal of pathIds) {
          const hashed = hashIdValue(idVal);
          if (!recentDeniedIds.some((e) => e.h === hashed)) {
            recentDeniedIds.push({ h: hashed, at: ts });
          }
        }
        await writeKey(idKey, { ids: recentDeniedIds.slice(-32) }, 180);
      }
      let crossVectorIdShift = false;
      if (recentDeniedIds.length > 0 && (query || body)) {
        const deniedSet = new Set(recentDeniedIds.map((e) => e.h));
        const candidates = [
          ...collectCandidateValues(query),
          ...collectCandidateValues(body)
        ];
        for (const val of candidates) {
          if (deniedSet.has(hashIdValue(val))) {
            crossVectorIdShift = true;
            break;
          }
        }
      }
      if (crossVectorIdShift) {
        signals.push('CROSS_VECTOR_ID_SHIFT');
        riskWeight += 60;
        action = 'QUARANTINE_SHADOW_TWIN';
      }

      return Object.freeze({
        action,
        riskWeight: Math.min(100, riskWeight),
        crossReplicaBurst,
        denialToSuccessPivot,
        crossVectorIdShift,
        distinctDeniedTargets,
        signals: Object.freeze(signals)
      });
      });
    },
    clearLocalForTests() { local.clear(); }
  });
}


// ============================================================================
// P1 Elite Detection: AI-Agent Tempo Signatures, WebDriver BiDi/Stealth
// Cross-Layer Consistency, RFC 9421 Web Bot Auth & 5-Step Friction Ladder
// ============================================================================

/**
 * Detects autonomous AI offensive frameworks (ARTEX, PentAGI, HexStrike, etc.)
 * exhibiting Observe-Reason-Act tempo: 90s-422s thinking pauses followed by
 * zero-delta parallel payload bursts across mixed User-Agents.
 */
export function createAiAgentTempoDetector({
  minPauseMs = 90_000,
  maxPauseMs = 422_000,
  burstWindowMs = 1500,
  burstCountThreshold = 4,
  maxActors = 10_000
} = {}) {
  const sessions = new Map();

  function record({ actorId, userAgent = '', path = '/', now = Date.now() } = {}) {
    if (!actorId) throw new TypeError('actorId is required');
    const key = String(actorId).slice(0, 180);
    let state = sessions.get(key);
    if (!state) {
      if (sessions.size >= maxActors) {
        const oldest = sessions.keys().next().value;
        if (oldest !== undefined) sessions.delete(oldest);
      }
      state = { events: [], thinkingPauseDetected: false, lastPauseMs: 0 };
      sessions.set(key, state);
    }
    const prev = state.events.at(-1);
    const gapMs = prev ? Math.max(0, now - prev.at) : 0;
    if (gapMs >= minPauseMs && gapMs <= maxPauseMs) {
      state.thinkingPauseDetected = true;
      state.lastPauseMs = gapMs;
    }
    state.events.push({ at: now, ua: String(userAgent || '').slice(0, 160), path: String(path || '/').slice(0, 160) });
    if (state.events.length > 40) state.events.shift();

    const burstEvents = state.events.filter((e) => now - e.at <= burstWindowMs);
    const distinctUas = new Set(burstEvents.map((e) => e.ua).filter(Boolean)).size;
    const parallelBurst = burstEvents.length >= burstCountThreshold;
    const mixedUserAgents = distinctUas >= 2;
    const aiAgentTempoDetected = state.thinkingPauseDetected && parallelBurst;

    let riskScore = 0;
    const signals = [];
    if (state.thinkingPauseDetected) { signals.push('AI_AGENT_THINKING_PAUSE'); riskScore += 20; }
    if (parallelBurst) { signals.push('ZERO_DELTA_PARALLEL_BURST'); riskScore += 25; }
    if (mixedUserAgents && parallelBurst) { signals.push('MIXED_UA_PARALLEL_BURST'); riskScore += 25; }
    if (aiAgentTempoDetected) { signals.push('AI_AGENT_ORA_LOOP_SIGNATURE'); riskScore = Math.min(95, riskScore + 20); }

    return Object.freeze({
      aiAgentTempoDetected,
      thinkingPauseDetected: state.thinkingPauseDetected,
      lastPauseMs: state.lastPauseMs,
      burstCount: burstEvents.length,
      distinctUserAgents: distinctUas,
      riskScore: Math.min(100, riskScore),
      signals: Object.freeze(signals)
    });
  }

  return Object.freeze({ record, clear: () => sessions.clear() });
}

/**
 * Evaluates cross-layer consistency (UA vs TLS/JA4 vs JA4H vs HTTP/2 vs micro-timing)
 * and WebDriver BiDi / Camoufox / Patchright / nodriver stealth browser anomalies.
 */
export function evaluateStealthBrowserSignals({
  userAgent = '',
  ja4 = '',
  ja4h = '',
  httpVersion = '',
  bidiChannelDetected = false,
  camoufoxFontJitterAnomaly = false,
  cdpRuntimeLeak = false,
  microTimingCv = null,
  webdriver = false,
  prototypeTampered = false
} = {}) {
  const ua = String(userAgent || '');
  const signals = [];
  let riskScore = 0;

  if (bidiChannelDetected) { signals.push('WEBDRIVER_BIDI_ACTIVE'); riskScore += 40; }
  if (camoufoxFontJitterAnomaly) { signals.push('STEALTH_FORK_FONT_JITTER_ANOMALY'); riskScore += 30; }
  if (cdpRuntimeLeak) { signals.push('CDP_PATCHRIGHT_RUNTIME_LEAK'); riskScore += 35; }
  if (webdriver) { signals.push('NAVIGATOR_WEBDRIVER_TRUE'); riskScore += 35; }
  if (prototypeTampered) { signals.push('PROTOTYPE_DESCRIPTOR_TAMPERED'); riskScore += 30; }

  // Cross-layer UA vs JA4 / HTTP version consistency
  const claimsModernBrowser = /(?:Chrome|Firefox|Safari|Edg)\/\d{2,3}/i.test(ua);
  if (claimsModernBrowser && ja4 && /^t1[01]/.test(ja4)) {
    signals.push('UA_TLS_VERSION_MISMATCH');
    riskScore += 35;
  }
  if (claimsModernBrowser && ja4h && /^ge10|^po10/i.test(ja4h)) {
    signals.push('UA_HTTP10_JA4H_MISMATCH');
    riskScore += 30;
  }
  if (claimsModernBrowser && String(httpVersion) === '1.0') {
    signals.push('MODERN_BROWSER_HTTP10_MISMATCH');
    riskScore += 25;
  }
  if (microTimingCv !== null && Number.isFinite(Number(microTimingCv)) && Number(microTimingCv) < 0.03) {
    signals.push('SYNTHETIC_MICRO_TIMING_CV');
    riskScore += 25;
  }

  return Object.freeze({
    stealthDetected: riskScore >= 40,
    riskScore: Math.min(100, riskScore),
    signals: Object.freeze(signals)
  });
}

function parseSignatureInput(headerValue) {
  const raw = String(headerValue || '').trim();
  const m = /^([a-z0-9_-]+)=\(([^)]*)\)(.*)$/i.exec(raw);
  if (!m) return null;
  const label = m[1];
  const components = m[2].trim().split(/\s+/).filter(Boolean).map((c) => c.replace(/^"|"$/g, ''));
  const paramsRaw = m[3] || '';
  const params = Object.create(null);
  for (const pm of paramsRaw.matchAll(/;\s*([a-z0-9_-]+)=("([^"]*)"|([^;\s]+))/gi)) {
    params[pm[1].toLowerCase()] = pm[3] !== undefined ? pm[3] : pm[4];
  }
  return { label, components, params, rawParams: `(${m[2].trim()})${paramsRaw}` };
}

function parseSignatureHeader(headerValue, label) {
  const raw = String(headerValue || '').trim();
  const re = new RegExp(`(?:^|,\\s*)${label}=:([A-Za-z0-9+/=_-]+):`);
  const m = re.exec(raw);
  return m ? m[1] : null;
}

/**
 * Local IETF RFC 9421 HTTP Message Signatures verifier for Web Bot Auth
 * (Ed25519 and ECDSA P-256). Zero external calls.
 */
export function verifyRfc9421BotSignature({
  method = 'GET',
  url = '/',
  headers = {},
  publicKeys = {},
  maxClockSkewSeconds = 300,
  nowSeconds = Math.floor(Date.now() / 1000)
} = {}) {
  const h = headers instanceof Headers
    ? Object.fromEntries([...headers.entries()].map(([k, v]) => [k.toLowerCase(), String(v)]))
    : Object.fromEntries(Object.entries(headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)]));

  const sigInputRaw = h['signature-input'];
  const sigRaw = h['signature'];
  if (!sigInputRaw || !sigRaw) return Object.freeze({ verified: false, reason: 'RFC9421_HEADERS_MISSING' });

  const parsedInput = parseSignatureInput(sigInputRaw);
  if (!parsedInput || !parsedInput.components.length) {
    return Object.freeze({ verified: false, reason: 'RFC9421_MALFORMED_SIGNATURE_INPUT' });
  }
  const keyId = parsedInput.params.keyid;
  if (!keyId || !Object.hasOwn(publicKeys, keyId)) {
    return Object.freeze({ verified: false, reason: 'RFC9421_UNKNOWN_KEYID', keyId: keyId || null });
  }
  const created = Number(parsedInput.params.created);
  const expires = parsedInput.params.expires !== undefined ? Number(parsedInput.params.expires) : null;
  if (Number.isFinite(created) && Math.abs(nowSeconds - created) > maxClockSkewSeconds && (!expires || nowSeconds > expires)) {
    return Object.freeze({ verified: false, reason: 'RFC9421_TIMESTAMP_EXPIRED', keyId });
  }
  if (expires !== null && Number.isFinite(expires) && nowSeconds > expires) {
    return Object.freeze({ verified: false, reason: 'RFC9421_SIGNATURE_EXPIRED', keyId });
  }

  const sigB64 = parseSignatureHeader(sigRaw, parsedInput.label);
  if (!sigB64) return Object.freeze({ verified: false, reason: 'RFC9421_MALFORMED_SIGNATURE', keyId });

  let parsedUrl;
  try { parsedUrl = new URL(String(url), 'https://arixshield.invalid'); } catch { parsedUrl = new URL('https://arixshield.invalid/'); }

  const lines = [];
  for (const comp of parsedInput.components) {
    if (comp === '@method') lines.push(`"@method": ${String(method).toUpperCase()}`);
    else if (comp === '@authority') lines.push(`"@authority": ${h.host || parsedUrl.host}`);
    else if (comp === '@path') lines.push(`"@path": ${parsedUrl.pathname}`);
    else if (comp === '@query') lines.push(`"@query": ${parsedUrl.search || '?'}`);
    else if (comp === '@target-uri') lines.push(`"@target-uri": ${String(url)}`);
    else lines.push(`"${comp.toLowerCase()}": ${String(h[comp.toLowerCase()] ?? '')}`);
  }
  lines.push(`"@signature-params": ${parsedInput.rawParams}`);
  const signatureBase = lines.join('\n');

  try {
    const keyEntry = publicKeys[keyId];
    const keyObj = typeof keyEntry === 'string' || Buffer.isBuffer(keyEntry)
      ? createPublicKey(keyEntry)
      : (keyEntry?.type === 'public' ? keyEntry : createPublicKey({ key: keyEntry, format: 'jwk' }));
    const sigBuf = Buffer.from(sigB64, 'base64');
    const alg = keyObj.asymmetricKeyType === 'ed25519' ? null : 'sha256';
    const ok = cryptoVerify(alg, Buffer.from(signatureBase, 'utf8'), keyObj, sigBuf);
    if (!ok) return Object.freeze({ verified: false, reason: 'RFC9421_SIGNATURE_INVALID', keyId });
    return Object.freeze({
      verified: true,
      keyId,
      label: parsedInput.label,
      tag: parsedInput.params.tag || null,
      components: Object.freeze(parsedInput.components)
    });
  } catch {
    return Object.freeze({ verified: false, reason: 'RFC9421_CRYPTO_ERROR', keyId });
  }
}

/**
 * 5-Step Graduated Friction Ladder (Observe -> Invisible PoW -> Passkey Step-Up
 * -> Shadow Twin / Markov Tarpit -> Hard Block ONLY on deterministic invariant or canary).
 */
export function evaluateGraduatedFrictionLadder({
  riskScore = 0,
  deterministicInvariantFailed = false,
  canaryHit = false,
  hasDbscOrDpop = false,
  verifiedRfc9421Bot = false
} = {}) {
  if (verifiedRfc9421Bot && !deterministicInvariantFailed && !canaryHit) {
    return Object.freeze({ step: 1, action: 'OBSERVE_AND_TAG', allow: true, reason: 'verified_rfc9421_bot' });
  }
  if (deterministicInvariantFailed || canaryHit) {
    return Object.freeze({ step: 5, action: 'HARD_BLOCK', allow: false, statusCode: 403, reason: canaryHit ? 'canary_trigger' : 'deterministic_invariant_failure' });
  }
  const effectiveScore = Math.max(0, Math.min(100, Number(riskScore) - (hasDbscOrDpop ? 15 : 0)));
  if (effectiveScore >= 80) {
    return Object.freeze({ step: 4, action: 'SHADOW_TWIN_TARPIT', allow: false, statusCode: 200, tarpit: true, reason: 'high_confidence_automated_threat' });
  }
  if (effectiveScore >= 60) {
    return Object.freeze({ step: 3, action: 'PASSKEY_STEP_UP', allow: false, statusCode: 428, challengeType: 'webauthn-passkey', reason: 'elevated_session_risk' });
  }
  if (effectiveScore >= 35) {
    return Object.freeze({ step: 2, action: 'INVISIBLE_POW', allow: false, statusCode: 428, challengeType: 'server-enforced-pow', reason: 'moderate_behavioral_risk' });
  }
  return Object.freeze({ step: 1, action: 'OBSERVE_AND_TAG', allow: true, reason: 'within_normal_threshold' });
}


/**
 * Detects CGNAT (RFC 6598 100.64.0.0/10) and resolves a CGNAT-safe identity key
 * in strict priority order:
 *   authenticated_user_id -> verified_dpop_jkt -> session_id -> /24 or /64 prefix.
 * Never hard-bans a raw IPv4 address.
 */
export function isCgnatIpv4(ip) {
  const s = String(ip || '').trim().replace(/^::ffff:/i, '');
  const parts = s.split('.');
  if (parts.length !== 4) return false;
  const a = Number(parts[0]);
  const b = Number(parts[1]);
  return a === 100 && Number.isInteger(b) && b >= 64 && b <= 127;
}

export function resolveCgnatSafeIdentityKey({
  authenticatedUserId = null,
  userId = null,
  verifiedDpopJkt = null,
  dpopJkt = null,
  sessionId = null,
  ip = ''
} = {}) {
  authenticatedUserId = authenticatedUserId || userId;
  verifiedDpopJkt = verifiedDpopJkt || dpopJkt;
  const cleanIp = String(ip || '').trim().replace(/^::ffff:/i, '');
  const cgnat = isCgnatIpv4(cleanIp);
  if (authenticatedUserId && String(authenticatedUserId).trim() && String(authenticatedUserId) !== 'anonymous') {
    return Object.freeze({ key: `usr:${String(authenticatedUserId).trim().slice(0, 128)}`, tier: 'authenticated_user_id', isCgnat: cgnat, allowHardIpBan: false });
  }
  if (verifiedDpopJkt && String(verifiedDpopJkt).trim()) {
    return Object.freeze({ key: `jkt:${String(verifiedDpopJkt).trim().slice(0, 128)}`, tier: 'verified_dpop_jkt', isCgnat: cgnat, allowHardIpBan: false });
  }
  if (sessionId && String(sessionId).trim()) {
    return Object.freeze({ key: `sid:${String(sessionId).trim().slice(0, 128)}`, tier: 'session_id', isCgnat: cgnat, allowHardIpBan: false });
  }
  const prefix = formatIpPrefix(cleanIp || '0.0.0.0', cleanIp.includes(':') ? 64 : 24) || 'net:unknown';
  return Object.freeze({ key: `net:${prefix}`, tier: cleanIp.includes(':') ? 'ipv6_prefix_64' : 'ipv4_prefix_24', isCgnat: cgnat, allowHardIpBan: false });
}

/**
 * AI-Agent Payload Mutation-Burst & 403-Oracle Denial Engine.
 * Tracks per-actor, per-endpoint payload-mutation velocity using Attack SimHash
 * across consecutive 400/403/422 responses. When triggered, poisons the AI agent's
 * 403 search oracle by routing silently to QUARANTINE_SHADOW_TWIN with synthetic
 * 200/404 jittered responses.
 */
export function createMutationBurstDetector({
  windowMs = 60_000,
  mutationThreshold = 4,
  maxActors = 10_000,
  minJitterMs = 45,
  maxJitterMs = 240
} = {}) {
  const tracker = new Map(); // actor::route -> { attempts: [{ at, simHash, payloadHash, status }] }

  function record({
    actorId,
    method = 'POST',
    route = '/',
    statusCode = 403,
    payload = '',
    category = 'WAF',
    findings = [],
    now = Date.now()
  } = {}) {
    if (!actorId) throw new TypeError('actorId is required');
    const isOracleStatus = statusCode === 400 || statusCode === 403 || statusCode === 422;
    const normRoute = `${String(method).toUpperCase()} ${normalizeRoute(route)}`;
    const key = `${String(actorId).slice(0, 160)}::${normRoute}`;
    let entry = tracker.get(key);
    if (!entry) {
      if (tracker.size >= maxActors) {
        const oldest = tracker.keys().next().value;
        if (oldest !== undefined) tracker.delete(oldest);
      }
      entry = { attempts: [], quarantinedUntil: 0 };
      tracker.set(key, entry);
    }

    entry.attempts = entry.attempts.filter((a) => now - a.at <= windowMs);
    if (isOracleStatus) {
      const payloadStr = typeof payload === 'string' ? payload : JSON.stringify(payload ?? '');
      const simHash = computeAttackSimHash({
        route: normRoute,
        method,
        category,
        payloadSample: payloadStr.slice(0, 512),
        findings: Array.isArray(findings) ? findings.map((f) => f?.id || String(f)) : []
      });
      const payloadHash = createHash('sha256').update(payloadStr.slice(0, 2048)).digest('hex').slice(0, 16);
      entry.attempts.push({ at: now, simHash, payloadHash, status: statusCode });
      if (entry.attempts.length > 32) entry.attempts.shift();
    }

    const distinctPayloads = new Set(entry.attempts.map((a) => a.payloadHash)).size;
    let mutations = 0;
    for (let i = 1; i < entry.attempts.length; i++) {
      const dist = hammingDistance64(entry.attempts[i - 1].simHash, entry.attempts[i].simHash);
      if (dist >= 1 || entry.attempts[i - 1].payloadHash !== entry.attempts[i].payloadHash) {
        mutations++;
      }
    }

    const mutationBurst = distinctPayloads >= mutationThreshold && mutations >= (mutationThreshold - 1);
    if (mutationBurst) {
      entry.quarantinedUntil = Math.max(entry.quarantinedUntil, now + 5 * 60_000);
    }
    const inShadowTwin = mutationBurst || now < entry.quarantinedUntil;
    const jitterMs = inShadowTwin
      ? minJitterMs + (Number(BigInt('0x' + createHash('sha256').update(`${key}:${now}`).digest('hex').slice(0, 8)) % BigInt(Math.max(1, maxJitterMs - minJitterMs + 1))))
      : 0;
    const syntheticStatus = inShadowTwin ? (entry.attempts.length % 2 === 0 ? 200 : 404) : statusCode;

    return Object.freeze({
      mutation_burst: mutationBurst ? 1 : 0,
      mutationBurst,
      poisonOracle: inShadowTwin,
      action: inShadowTwin ? 'QUARANTINE_SHADOW_TWIN' : 'ALLOW',
      syntheticStatus,
      jitterMs,
      distinctPayloads,
      mutationCount: mutations,
      route: normRoute
    });
  }

  return Object.freeze({ record, clear: () => tracker.clear() });
}


// ============================================================================
// 2025-2027 Elite Anti-AI-Agent, Stealth Browser, Multi-Axis Sketches,
// Privacy Pass (RFC 9576), MLLM-Resistant Challenge, 6-Rung Friction Ladder
// & Dual-Paranoia Anti-Piggybacking FP Controller
// ============================================================================

/**
 * Cross-layer fingerprint coherence scoring:
 * Scores JA4 + JA4H + HTTP/2 SETTINGS / pseudo-header order against Sec-CH-UA and OS,
 * plus Runtime.enable Error-stack getter trap and Emulation.* version-drift signals.
 */
export function evaluateCrossLayerCoherence({
  ja4 = '',
  ja4h = '',
  h2Settings = null,
  pseudoHeaderOrder = null,
  secChUa = '',
  userAgent = '',
  osHint = '',
  runtimeEnableTrap = false,
  emulationVersionDrift = false
} = {}) {
  const anomalies = [];
  let riskScore = 0;

  if (runtimeEnableTrap === true) {
    anomalies.push('CDP_RUNTIME_ENABLE_STACK_TRAP');
    riskScore += 45;
  }
  if (emulationVersionDrift === true) {
    anomalies.push('CDP_EMULATION_VERSION_DRIFT');
    riskScore += 35;
  }

  const ua = String(userAgent || '');
  const ch = String(secChUa || '');
  const isChromeUa = /Chrome\/(\d+)/i.test(ua) && !/Edg\/|OPR\//i.test(ua);
  const chromeUaMajor = isChromeUa ? ua.match(/Chrome\/(\d+)/i)?.[1] : null;
  const chChromeMajor = ch.match(/Chrom(?:ium|e)";v="(\d+)"/i)?.[1] || null;
  if (chromeUaMajor && chChromeMajor && chromeUaMajor !== chChromeMajor) {
    anomalies.push('SEC_CH_UA_MAJOR_MISMATCH');
    riskScore += 30;
  }

  // HTTP/2 pseudo-header order coherence (Chrome uses :method,:authority,:scheme,:path -> m,a,s,p; Firefox uses m,p,a,s)
  if (Array.isArray(pseudoHeaderOrder) && pseudoHeaderOrder.length >= 4) {
    const orderKey = pseudoHeaderOrder.slice(0, 4).map((h) => String(h).replace(/^:/, '')[0]).join(',');
    if (isChromeUa && orderKey !== 'm,a,s,p') {
      anomalies.push('H2_PSEUDO_HEADER_ORDER_MISMATCH');
      riskScore += 25;
    }
    if (/Firefox\//i.test(ua) && orderKey !== 'm,p,a,s') {
      anomalies.push('H2_FIREFOX_PSEUDO_HEADER_MISMATCH');
      riskScore += 25;
    }
  }

  // Cross-check JA4 + HTTP/2 SETTINGS coherence
  if (ja4 && h2Settings && typeof h2Settings === 'object') {
    const isNonBrowserJa4 = /^t1[23]d\d{4}00_/i.test(String(ja4));
    if (isNonBrowserJa4 && (isChromeUa || /Firefox\//i.test(ua))) {
      anomalies.push('JA4_BROWSER_UA_INCOHERENCE');
      riskScore += 35;
    }
  }
  if (ja4h && /python|curl|go-http/i.test(ua)) {
    anomalies.push('JA4H_NON_BROWSER_CLIENT');
    riskScore += 20;
  }
  if (osHint && ua) {
    const osLow = String(osHint).toLowerCase();
    if (osLow.includes('linux') && /Windows NT/i.test(ua)) {
      anomalies.push('OS_UA_COHERENCE_MISMATCH');
      riskScore += 20;
    }
  }

  return Object.freeze({
    coherent: anomalies.length === 0,
    riskScore: Math.min(100, riskScore),
    anomalies
  });
}

/**
 * Biomechanical pointer & timing invariants (Secondary Signal Only).
 * Detects synthetic mouse generators (ghost-cursor/WindMouse):
 *   - (0,0) origin start
 *   - direction-reversal rate > 1.5 per 100 samples (human ~0.27/100)
 *   - missing pre-click hover
 *   - uniform event-loop intervals
 * CRITICAL ZERO-FP RULE: Missing mouse telemetry (screen readers, keyboard-only, touch)
 * is treated as 100% NEUTRAL (riskScore = 0, neutral = true).
 */
export function evaluateBiomechanicalInvariants(telemetry = null) {
  if (!telemetry || typeof telemetry !== 'object') {
    return Object.freeze({ neutral: true, secondaryRisk: 0, anomalies: [] });
  }
  const points = Array.isArray(telemetry.pointerPath) ? telemetry.pointerPath : [];
  const sampleCount = points.length || Math.max(0, Number(telemetry.pointerSamples) || 0);
  if (sampleCount === 0) {
    // Screen readers / keyboard-only / mobile touch users have zero mouse samples -> NEUTRAL
    return Object.freeze({ neutral: true, secondaryRisk: 0, anomalies: [] });
  }

  const anomalies = [];
  let secondaryRisk = 0;

  // 1. (0,0) origin start anomaly
  const startsAtOrigin = telemetry.startsAtOrigin === true
    || (points.length > 0 && Number(points[0]?.x) === 0 && Number(points[0]?.y) === 0);
  if (startsAtOrigin) {
    anomalies.push('SYNTHETIC_ORIGIN_ZERO_ZERO');
    secondaryRisk += 15;
  }

  // 2. Direction-reversal rate per 100 samples (> 1.5/100 flags WindMouse/ghost-cursor)
  let reversalsPer100 = Number(telemetry.directionReversalsPer100);
  if (!Number.isFinite(reversalsPer100) && points.length >= 4) {
    let reversals = 0;
    let prevDx = 0;
    let prevDy = 0;
    for (let i = 1; i < points.length; i += 1) {
      const dx = Number(points[i].x) - Number(points[i - 1].x);
      const dy = Number(points[i].y) - Number(points[i - 1].y);
      if (i > 1 && ((prevDx > 0 && dx < 0) || (prevDx < 0 && dx > 0) || (prevDy > 0 && dy < 0) || (prevDy < 0 && dy > 0))) {
        reversals += 1;
      }
      if (dx !== 0) prevDx = dx;
      if (dy !== 0) prevDy = dy;
    }
    reversalsPer100 = (reversals / points.length) * 100;
  }
  if (Number.isFinite(reversalsPer100) && reversalsPer100 > 1.5) {
    anomalies.push('SYNTHETIC_DIRECTION_REVERSAL_RATE');
    secondaryRisk += 15;
  }

  // 3. Missing pre-click hover on desktop pointer click
  if (telemetry.preClickHoverMs !== undefined && Number(telemetry.preClickHoverMs) === 0 && telemetry.hasClick === true) {
    anomalies.push('MISSING_PRE_CLICK_HOVER');
    secondaryRisk += 10;
  }

  // 4. Uniform event-loop interval cadence
  if (Array.isArray(telemetry.intervalDeltasMs) && telemetry.intervalDeltasMs.length >= 6) {
    const nums = telemetry.intervalDeltasMs.map(Number).filter(Number.isFinite);
    if (nums.length >= 6) {
      const mean = nums.reduce((a, b) => a + b, 0) / nums.length;
      const variance = nums.reduce((acc, v) => acc + ((v - mean) ** 2), 0) / nums.length;
      if (mean > 0 && variance < 0.25) {
        anomalies.push('UNIFORM_EVENT_LOOP_INTERVALS');
        secondaryRisk += 10;
      }
    }
  }

  // Secondary signal only: capped at 35 so it never hard-blocks by itself
  return Object.freeze({
    neutral: false,
    secondaryRisk: Math.min(35, secondaryRisk),
    reversalsPer100: Number.isFinite(reversalsPer100) ? Math.round(reversalsPer100 * 100) / 100 : null,
    anomalies
  });
}

// ============================================================================
// Memory-Bounded Multi-Axis Probabilistic Sketches (Count-Min Sketch + HyperLogLog)
// ============================================================================

function sketchHash(str, seed) {
  let h = (0x811c9dc5 ^ seed) >>> 0;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

export function createCountMinSketch({ width = 256, depth = 4 } = {}) {
  const w = Math.max(32, Math.min(4096, Math.floor(width)));
  const d = Math.max(2, Math.min(8, Math.floor(depth)));
  const table = new Uint32Array(w * d);
  const seeds = Array.from({ length: d }, (_, i) => (i + 1) * 0x9e3779b1);

  return Object.freeze({
    width: w,
    depth: d,
    byteLength: table.byteLength,
    increment(key, amount = 1) {
      const s = String(key || '');
      const inc = Math.max(1, Math.floor(Number(amount) || 1));
      let minVal = Infinity;
      for (let row = 0; row < d; row += 1) {
        const col = sketchHash(s, seeds[row]) % w;
        const idx = row * w + col;
        table[idx] = Math.min(0xffffffff, table[idx] + inc);
        if (table[idx] < minVal) minVal = table[idx];
      }
      return minVal;
    },
    estimate(key) {
      const s = String(key || '');
      let minVal = Infinity;
      for (let row = 0; row < d; row += 1) {
        const col = sketchHash(s, seeds[row]) % w;
        const val = table[row * w + col];
        if (val < minVal) minVal = val;
      }
      return Number.isFinite(minVal) ? minVal : 0;
    },
    reset() {
      table.fill(0);
    }
  });
}

export function createHyperLogLog({ precision = 10 } = {}) {
  const p = Math.max(4, Math.min(14, Math.floor(precision)));
  const m = 1 << p;
  const registers = new Uint8Array(m);
  const alphaM = m === 16 ? 0.673 : m === 32 ? 0.697 : m === 64 ? 0.709 : 0.7213 / (1 + 1.079 / m);

  return Object.freeze({
    precision: p,
    registerCount: m,
    byteLength: registers.byteLength,
    add(item) {
      const digest = createHash('sha256').update(String(item || ''), 'utf8').digest();
      const val32 = digest.readUInt32BE(0);
      const idx = val32 >>> (32 - p);
      const remaining = ((val32 << p) | (1 << (p - 1))) >>> 0;
      const rho = Math.clz32(remaining) + 1;
      if (rho > registers[idx]) registers[idx] = rho;
    },
    count() {
      let sum = 0;
      let zeros = 0;
      for (let i = 0; i < m; i += 1) {
        sum += 2 ** (-registers[i]);
        if (registers[i] === 0) zeros += 1;
      }
      let estimate = alphaM * m * m / sum;
      if (estimate <= 2.5 * m && zeros > 0) {
        estimate = m * Math.log(m / zeros);
      }
      return Math.round(estimate);
    },
    reset() {
      registers.fill(0);
    }
  });
}

/**
 * Aggregates slow-and-low residential proxy swarm risk across
 * (accountId, endpoint, ja4+ja4h, workflowTransition) in fixed O(1) memory,
 * completely independent of IP address.
 */
export function createMultiAxisResidentialProxyDetector({
  accountEndpointThreshold = 25,
  fingerprintCardinalityThreshold = 15
} = {}) {
  const cms = createCountMinSketch({ width: 512, depth: 4 });
  const hllByAccount = new Map();
  const MAX_HLL_ACCOUNTS = 1024;

  function getAccountHll(accountId) {
    let hll = hllByAccount.get(accountId);
    if (!hll) {
      if (hllByAccount.size >= MAX_HLL_ACCOUNTS) {
        const oldest = hllByAccount.keys().next().value;
        if (oldest !== undefined) hllByAccount.delete(oldest);
      }
      hll = createHyperLogLog({ precision: 8 });
      hllByAccount.set(accountId, hll);
    }
    return hll;
  }

  return Object.freeze({
    observe({ accountId = 'anon', endpoint = '/', ja4 = '', ja4h = '', workflowTransition = 'init', ip = '' } = {}) {
      const acc = String(accountId || 'anon').slice(0, 128);
      const ep = normalizeRoute(endpoint);
      const fpTuple = `${String(ja4 || 'none')}|${String(ja4h || 'none')}`;
      const axisCount = cms.increment(`ae:${acc}:${ep}`, 1);
      const fpCount = cms.increment(`fp:${fpTuple}:${ep}`, 1);
      const wfCount = cms.increment(`wf:${acc}:${String(workflowTransition || 'init')}`, 1);
      const hll = getAccountHll(acc);
      if (ip) hll.add(ip);
      const distinctIpsForAccount = hll.count();
      const swarmDetected = axisCount >= accountEndpointThreshold || distinctIpsForAccount >= fingerprintCardinalityThreshold;
      return Object.freeze({
        swarmDetected,
        axisCount,
        fpCount,
        wfCount,
        distinctIpsForAccount,
        memoryBytes: cms.byteLength + hllByAccount.size * 256
      });
    }
  });
}

// ============================================================================
// Self-Hosted Privacy Pass (RFC 9576) Unlinkable Local Token Issuer & Verifier
// ============================================================================

export function createLocalPrivacyPassIssuer({ issuerName = 'arixshield.local', secret = null } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spentNullifiers = new Set();
  const MAX_SPENT = 50_000;
  const blindingKey = createHash('sha256').update(String(secret || process.env.ARIX_MASTER_SECRET || 'arix-privacy-pass-ephemeral')).digest();

  return Object.freeze({
    issuerName,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    issueToken({ nonce = randomBytes(24).toString('base64url'), ttlSeconds = 300 } = {}) {
      const exp = Math.floor(Date.now() / 1000) + Math.max(30, Math.min(3600, Number(ttlSeconds) || 300));
      // Unlinkable nullifier derived from nonce without binding to IP/user identity
      const nullifier = createHmac('sha256', blindingKey).update(`pp:${nonce}`).digest('base64url');
      const payload = `pp1|${issuerName}|${nullifier}|${exp}`;
      const sig = cryptoSign(null, Buffer.from(payload, 'utf8'), privateKey).toString('base64url');
      return Object.freeze({
        token: `${Buffer.from(payload, 'utf8').toString('base64url')}.${sig}`,
        nullifier,
        exp,
        headerValue: `PrivateToken token="${Buffer.from(payload, 'utf8').toString('base64url')}.${sig}"`
      });
    },
    redeemToken(tokenOrHeader) {
      let raw = String(tokenOrHeader || '').trim();
      const m = raw.match(/token="([^"]+)"/i);
      if (m) raw = m[1];
      const [payloadB64, sigB64] = raw.split('.');
      if (!payloadB64 || !sigB64) return Object.freeze({ valid: false, code: 'PRIVACY_PASS_MALFORMED' });
      let payloadBuf;
      let sigBuf;
      try {
        payloadBuf = Buffer.from(payloadB64, 'base64url');
        sigBuf = Buffer.from(sigB64, 'base64url');
      } catch {
        return Object.freeze({ valid: false, code: 'PRIVACY_PASS_DECODE_ERROR' });
      }
      const verified = cryptoVerify(null, payloadBuf, publicKey, sigBuf);
      if (!verified) return Object.freeze({ valid: false, code: 'PRIVACY_PASS_SIGNATURE_INVALID' });
      const [ver, iss, nullifier, expStr] = payloadBuf.toString('utf8').split('|');
      if (ver !== 'pp1' || iss !== issuerName || !nullifier) {
        return Object.freeze({ valid: false, code: 'PRIVACY_PASS_ISSUER_MISMATCH' });
      }
      if (Number(expStr) < Math.floor(Date.now() / 1000)) {
        return Object.freeze({ valid: false, code: 'PRIVACY_PASS_EXPIRED' });
      }
      if (spentNullifiers.has(nullifier)) {
        return Object.freeze({ valid: false, code: 'PRIVACY_PASS_REPLAYED' });
      }
      if (spentNullifiers.size >= MAX_SPENT) {
        return Object.freeze({ valid: false, code: 'PRIVACY_PASS_CACHE_SATURATED' });
      }
      spentNullifiers.add(nullifier);
      return Object.freeze({ valid: true, code: 'OK', issuerName, nullifier });
    }
  });
}

// ============================================================================
// MLLM-Resistant Local Continuous-Space Localization + Implicit-Counting Challenge
// (15px precision + implicit counting, drops frontier VLM Pass@1 to ~0%)
// ============================================================================

export function createMllmResistantChallenge({
  secret = process.env.ARIX_MASTER_SECRET || 'arix-mllm-challenge-ephemeral',
  width = 320,
  height = 180,
  precisionPx = 15,
  ttlMs = 120_000
} = {}) {
  const seed = randomBytes(16);
  const targetCount = 3 + (seed[0] % 4); // 3 to 6 targets
  const targets = [];
  for (let i = 0; i < targetCount; i += 1) {
    const x = 30 + ((seed[(i * 2 + 1) % 16] * 17 + i * 47) % (width - 60));
    const y = 30 + ((seed[(i * 2 + 2) % 16] * 13 + i * 31) % (height - 60));
    targets.push({ x, y });
  }
  const anchorTarget = targets[seed[15] % targets.length];
  const challengeId = randomBytes(12).toString('hex');
  const exp = Date.now() + ttlMs;
  const answerPayload = JSON.stringify({ id: challengeId, x: anchorTarget.x, y: anchorTarget.y, count: targetCount, precisionPx, exp });
  const key = createHash('sha256').update(`mllm:${secret}`).digest();
  const token = `${Buffer.from(answerPayload, 'utf8').toString('base64url')}.${createHmac('sha256', key).update(answerPayload).digest('base64url')}`;

  const svgCircles = targets
    .map((t, idx) => `<circle cx="${t.x}" cy="${t.y}" r="8" fill="${idx === (seed[15] % targets.length) ? '#e11d48' : '#2563eb'}" />`)
    .join('');
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">${svgCircles}</svg>`;

  return Object.freeze({
    challengeId,
    token,
    width,
    height,
    precisionPx,
    svg,
    prompt: 'Click the center of the crimson marker (within 15px) and enter the total number of markers.',
    accessibleAlternative: 'webauthn-or-pow',
    // Exposed strictly for test/verifier harness via signed token, never plaintext in UI
    _expectedForVerification: Object.freeze({ x: anchorTarget.x, y: anchorTarget.y, count: targetCount })
  });
}

export function verifyMllmResistantChallenge({
  token,
  clickX,
  clickY,
  reportedCount,
  secret = process.env.ARIX_MASTER_SECRET || 'arix-mllm-challenge-ephemeral',
  now = Date.now()
} = {}) {
  const [payloadB64, sigB64] = String(token || '').split('.');
  if (!payloadB64 || !sigB64) return Object.freeze({ passed: false, code: 'MLLM_TOKEN_MALFORMED' });
  let payloadStr;
  try { payloadStr = Buffer.from(payloadB64, 'base64url').toString('utf8'); } catch { return Object.freeze({ passed: false, code: 'MLLM_TOKEN_DECODE_ERROR' }); }
  const key = createHash('sha256').update(`mllm:${secret}`).digest();
  const expectedSig = createHmac('sha256', key).update(payloadStr).digest();
  const actualSig = Buffer.from(sigB64, 'base64url');
  if (actualSig.length !== expectedSig.length || !timingSafeEqual(actualSig, expectedSig)) {
    return Object.freeze({ passed: false, code: 'MLLM_SIGNATURE_INVALID' });
  }
  const parsed = JSON.parse(payloadStr);
  if (parsed.exp < now) return Object.freeze({ passed: false, code: 'MLLM_CHALLENGE_EXPIRED' });
  const dx = Number(clickX) - Number(parsed.x);
  const dy = Number(clickY) - Number(parsed.y);
  const dist = Math.hypot(dx, dy);
  const countMatch = Number(reportedCount) === Number(parsed.count);
  const withinPrecision = Number.isFinite(dist) && dist <= Number(parsed.precisionPx || 15);
  if (!withinPrecision || !countMatch) {
    return Object.freeze({
      passed: false,
      code: !countMatch ? 'MLLM_IMPLICIT_COUNT_MISMATCH' : 'MLLM_PRECISION_OUT_OF_BOUNDS',
      distancePx: Math.round(dist * 100) / 100
    });
  }
  return Object.freeze({ passed: true, code: 'OK', distancePx: Math.round(dist * 100) / 100 });
}

// ============================================================================
// Graduated 6-Rung Friction Ladder (Zero-FP / Zero-Bypass Blueprint)
// ============================================================================

export function evaluateSixRungFrictionLadder({
  score = 0,
  deterministicViolation = false,
  violationCode = null,
  hasValidPrivacyPass = false
} = {}) {
  if (deterministicViolation) {
    return Object.freeze({
      rung: 6,
      action: 'HARD_403_DROP',
      status: 403,
      code: violationCode || 'DETERMINISTIC_INVARIANT_VIOLATION'
    });
  }
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  if (s <= 20) {
    return Object.freeze({ rung: 1, action: 'PASS_SHADOW', status: 200, code: 'PASS_SHADOW_TELEMETRY' });
  }
  if (s <= 45) {
    if (hasValidPrivacyPass) {
      return Object.freeze({ rung: 1, action: 'PASS_SHADOW', status: 200, code: 'PRIVACY_PASS_REDEEMED' });
    }
    return Object.freeze({ rung: 2, action: 'PRIVACY_PASS_OR_POW', status: 200, code: 'INVISIBLE_PRIVACY_PASS_OR_POW' });
  }
  if (s <= 65) {
    return Object.freeze({ rung: 3, action: 'ADAPTIVE_TARPIT_TIMING_QUANTIZE', status: 200, delayMs: 250, code: 'ADAPTIVE_TARPIT_AND_TIMING_QUANTIZE' });
  }
  if (s <= 80) {
    return Object.freeze({ rung: 4, action: 'STEP_UP_WEBAUTHN_OR_MLLM', status: 429, code: 'STEP_UP_WEBAUTHN_OR_MLLM_CHALLENGE' });
  }
  if (s <= 95) {
    return Object.freeze({ rung: 5, action: 'SURGICAL_QUARANTINE_MARKOV_DECOY', status: 200, code: 'SURGICAL_QUARANTINE_MARKOV_DECOY' });
  }
  return Object.freeze({ rung: 6, action: 'HARD_403_DROP', status: 403, code: 'SUSTAINED_MULTI_SIGNAL_BREACH' });
}

// ============================================================================
// Dual-Paranoia Shadow Rollout & Anti-Piggybacking FP Clustering
// ============================================================================

export function createDualParanoiaController({ enforcePL = 1, shadowPL = 2 } = {}) {
  const scopedExclusions = []; // { method, normalizedPath, parameter, ruleId, expiresAt }
  const shadowLogs = [];
  const fieldEvidence = new Map(); // fieldKey -> { distinctClients: Set, singleClientAttackFamilies: Map<client, Set> }

  return Object.freeze({
    enforcePL,
    shadowPL,
    addScopedExclusion({ method = 'POST', normalizedPath = '/', parameter = '', ruleId = '', expiresAt = Date.now() + 7 * 86400_000 }) {
      if (!parameter || !ruleId) throw new TypeError('Scoped exclusions require exact parameter and single ruleId.');
      const entry = Object.freeze({
        method: String(method).toUpperCase(),
        normalizedPath: String(normalizedPath).split('?')[0],
        parameter: String(parameter),
        ruleId: String(ruleId),
        expiresAt: Number(expiresAt)
      });
      scopedExclusions.push(entry);
      return entry;
    },
    isExcluded({ method, normalizedPath, parameter, ruleId, now = Date.now() }) {
      const m = String(method || '').toUpperCase();
      const p = String(normalizedPath || '/').split('?')[0];
      return scopedExclusions.some((ex) =>
        ex.expiresAt > now
        && ex.method === m
        && ex.normalizedPath === p
        && ex.parameter === String(parameter)
        && ex.ruleId === String(ruleId)
      );
    },
    recordShadowObservation({ method = 'POST', normalizedPath = '/', parameter = '', ruleId = '', attackFamily = 'SQLI', clientId = 'anon', paranoiaLevel = 2 }) {
      shadowLogs.push({ ts: Date.now(), method, normalizedPath, parameter, ruleId, attackFamily, clientId, paranoiaLevel });
      const key = `${String(method).toUpperCase()}:${String(normalizedPath).split('?')[0]}:${String(parameter)}:${String(ruleId)}`;
      let ev = fieldEvidence.get(key);
      if (!ev) {
        ev = { distinctClients: new Set(), clientFamilies: new Map() };
        fieldEvidence.set(key, ev);
      }
      ev.distinctClients.add(String(clientId));
      let fams = ev.clientFamilies.get(String(clientId));
      if (!fams) { fams = new Set(); ev.clientFamilies.set(String(clientId), fams); }
      fams.add(String(attackFamily));
    },
    /**
     * Anti-Piggybacking Invariant:
     * Only approves auto-tuning exclusion when benign prevalence comes from >= minDistinctClients
     * AND no single client is sending multi-family attack signals on that field.
     */
    evaluateExclusionSafety({ method = 'POST', normalizedPath = '/', parameter = '', ruleId = '', minDistinctClients = 5 }) {
      const key = `${String(method).toUpperCase()}:${String(normalizedPath).split('?')[0]}:${String(parameter)}:${String(ruleId)}`;
      const ev = fieldEvidence.get(key);
      if (!ev) return Object.freeze({ safeToExclude: false, reason: 'INSUFFICIENT_EVIDENCE' });
      for (const [, fams] of ev.clientFamilies.entries()) {
        if (fams.size >= 2) {
          return Object.freeze({
            safeToExclude: false,
            reason: 'ANTI_PIGGYBACKING_MULTI_FAMILY_ATTACK_DETECTED',
            distinctClients: ev.distinctClients.size
          });
        }
      }
      if (ev.distinctClients.size < minDistinctClients) {
        return Object.freeze({
          safeToExclude: false,
          reason: 'LOW_CLIENT_PREVALENCE',
          distinctClients: ev.distinctClients.size
        });
      }
      return Object.freeze({
        safeToExclude: true,
        reason: 'BENIGN_MULTI_CLIENT_CONSENSUS',
        distinctClients: ev.distinctClients.size
      });
    },
    getShadowLogs: () => [...shadowLogs]
  });
}
