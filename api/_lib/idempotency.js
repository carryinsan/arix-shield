import { createHash, randomUUID } from 'node:crypto';
import { setString, compareAndDeleteString } from './redis.js';

/**
 * Atomic Race-Condition & Double-Submit Idempotency Guard.
 * Uses Redis SET NX with a unique per-acquisition owner token and atomic
 * compareAndDeleteString on release() so a stale lock holder can never
 * unlock a newer active holder.
 */

export function buildIdempotencyKey({ projectId = 'default', actorId = 'anonymous', method = 'POST', path = '/', explicitKey = null, rawBody = '' } = {}) {
  const material = explicitKey
    ? `explicit:${String(explicitKey).slice(0, 180)}`
    : `body:${createHash('sha256').update(Buffer.isBuffer(rawBody) ? rawBody : String(rawBody || '')).digest('hex')}`;
  const digest = createHash('sha256')
    .update(`${projectId}|${actorId}|${String(method).toUpperCase()}|${path}|${material}`)
    .digest('hex');
  return `arix:idem:${digest}`;
}

export async function acquireIdempotencyLock(options = {}) {
  const ttlSeconds = Math.max(2, Math.min(300, Math.floor(Number(options.ttlSeconds) || 15)));
  const key = buildIdempotencyKey(options);
  const ownerToken = randomUUID();
  const acquired = await setString(key, ownerToken, ttlSeconds, true);
  if (acquired !== 'OK' && acquired !== true) {
    return Object.freeze({
      acquired: false,
      duplicate: true,
      key,
      retryAfterSeconds: ttlSeconds,
      release: async () => false
    });
  }
  return Object.freeze({
    acquired: true,
    duplicate: false,
    key,
    retryAfterSeconds: 0,
    release: async () => {
      try { return Boolean(await compareAndDeleteString(key, ownerToken)); } catch { return false; }
    }
  });
}
