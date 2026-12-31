import { createHmac } from 'node:crypto';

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
