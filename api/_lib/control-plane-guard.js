import { createHash } from 'node:crypto';
import { getString, setString, incrementWithExpiry } from './redis.js';

/**
 * Control-Plane Bunker & Privacy-Safe Hive Immunity:
 * 1. Pre-Redis Gatekeeper: rejects malformed keys and over-budget noisy neighbors
 *    in local memory BEFORE making any Upstash Redis call.
 * 2. Privacy-Safe Hive Immunity: elevates anonymized hashed network/actor risk
 *    across opt-in ArixShield projects on high-certainty attacks (never hard-bans
 *    shared mobile CGNAT IPs; only triggers invisible Proof-of-Work friction).
 */

const PROJECT_BUDGET_WINDOW_MS = 60_000;
const DEFAULT_PROJECT_BUDGET_PER_MINUTE = 1500;
const MAX_TRACKED_PROJECTS = 5000;

const projectCounters = globalThis.__ARIX_CP_PROJECT_BUDGET__ ??= new Map();
const localBadKeyDeny = globalThis.__ARIX_CP_BAD_KEY_DENY__ ??= new Map();

export function preRedisKeyFormatValid(key, kind = 'any') {
  if (typeof key !== 'string' || key.length < 16 || key.length > 160) return false;
  if (/[\s\r\n\u0000]/.test(key)) return false;
  if (kind === 'live') return /^ARIX_LIVE_[A-Za-z0-9_-]{8,140}$/.test(key);
  if (kind === 'server') return /^ARIX_SECRET_[A-Za-z0-9_-]{8,140}$/.test(key);
  return /^ARIX_(?:LIVE|SECRET)_[A-Za-z0-9_-]{8,140}$/.test(key);
}

export function checkPreRedisProjectBudget(projectKey, { limit = DEFAULT_PROJECT_BUDGET_PER_MINUTE, now = Date.now() } = {}) {
  const id = String(projectKey || 'unknown').slice(0, 120);
  if (projectCounters.size > MAX_TRACKED_PROJECTS) {
    for (const [k, entry] of projectCounters) {
      if (entry.resetAt <= now) projectCounters.delete(k);
    }
    if (projectCounters.size > MAX_TRACKED_PROJECTS) {
      const oldest = projectCounters.keys().next().value;
      if (oldest) projectCounters.delete(oldest);
    }
  }
  let entry = projectCounters.get(id);
  if (!entry || entry.resetAt <= now) {
    entry = { count: 0, resetAt: now + PROJECT_BUDGET_WINDOW_MS };
    projectCounters.set(id, entry);
  }
  entry.count += 1;
  const max = Math.max(60, Math.min(100_000, Number(limit) || DEFAULT_PROJECT_BUDGET_PER_MINUTE));
  if (entry.count > max) {
    return Object.freeze({ allowed: false, count: entry.count, limit: max, retryAfterMs: Math.max(1000, entry.resetAt - now) });
  }
  return Object.freeze({ allowed: true, count: entry.count, limit: max, retryAfterMs: 0 });
}

export function noteInvalidKeyAttempt(fingerprint, { now = Date.now() } = {}) {
  const key = String(fingerprint || 'unknown').slice(0, 120);
  if (localBadKeyDeny.size > 5000) localBadKeyDeny.clear();
  const entry = localBadKeyDeny.get(key) || { count: 0, blockedUntil: 0, resetAt: now + 60_000 };
  if (entry.resetAt <= now) {
    entry.count = 0;
    entry.resetAt = now + 60_000;
  }
  entry.count += 1;
  if (entry.count >= 12) entry.blockedUntil = now + 120_000;
  localBadKeyDeny.set(key, entry);
  return entry.blockedUntil > now;
}

export function isLocallyBlockedInvalidKey(fingerprint, { now = Date.now() } = {}) {
  const entry = localBadKeyDeny.get(String(fingerprint || 'unknown').slice(0, 120));
  return Boolean(entry && entry.blockedUntil > now);
}

function hiveHash(indicator) {
  return createHash('sha256').update(`arix-hive-v1:${String(indicator || '').trim().toLowerCase()}`).digest('hex').slice(0, 32);
}

/**
 * Report a high-certainty attack indicator (honeypot hit, canary key use,
 * confirmed SQLi/smuggling exploit) to the privacy-safe Hive Immunity pool.
 * Never stores raw IPs; only stores a salted hash with a bounded 6-hour TTL.
 */
export async function reportHiveSignal(indicator, { weight = 25, category = 'HIGH_CERTAINTY_ATTACK' } = {}) {
  if (!indicator || typeof indicator !== 'string') return { recorded: false };
  const hash = hiveHash(indicator);
  const scoreKey = `arix:hive:risk:${hash}`;
  const delta = Math.max(5, Math.min(50, Math.floor(Number(weight) || 25)));
  try {
    const nextScore = await incrementWithExpiry(scoreKey, delta, 6 * 3600);
    await setString(`arix:hive:meta:${hash}`, JSON.stringify({ category: String(category).slice(0, 64), updatedAt: new Date().toISOString() }), 6 * 3600);
    return { recorded: true, hash, riskScore: Math.min(100, Number(nextScore) || delta) };
  } catch {
    return { recorded: false, hash };
  }
}

/**
 * Query anonymized Hive Immunity risk. By design, Hive Immunity NEVER triggers
 * a hard IP ban (to protect shared mobile CGNAT/office Wi-Fi users); it only
 * recommends graduated friction (invisible Proof-of-Work / step-up).
 */
export async function getHiveRisk(indicator) {
  if (!indicator || typeof indicator !== 'string') return Object.freeze({ riskScore: 0, recommendedAction: 'ALLOW' });
  const hash = hiveHash(indicator);
  try {
    const raw = await getString(`arix:hive:risk:${hash}`);
    const riskScore = Math.min(100, Math.max(0, Number(raw) || 0));
    const recommendedAction = riskScore >= 60 ? 'POW_CHALLENGE' : riskScore >= 25 ? 'PACE_AND_MONITOR' : 'ALLOW';
    return Object.freeze({ riskScore, recommendedAction, hash });
  } catch {
    return Object.freeze({ riskScore: 0, recommendedAction: 'ALLOW', hash });
  }
}
