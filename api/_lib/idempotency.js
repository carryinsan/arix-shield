import { createHash, randomUUID } from 'node:crypto';
import { setString, compareAndSetString, compareAndDeleteString } from './redis.js';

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

const inProcessMutex = new Map();

/**
 * Atomic single-packet HTTP/2 race barrier.
 * - When a SQL dbClient (pg-compatible .query) is supplied, runs an atomic
 *   SERIALIZABLE transaction with SELECT ... FOR UPDATE / INSERT ON CONFLICT DO NOTHING.
 * - Otherwise combines a synchronous in-process barrier (eliminating single-packet
 *   same-tick event-loop races) with atomic Redis/WAL SET NX / CAS.
 */
export async function acquireAtomicRaceLock(options = {}) {
  const { dbClient = null, tableName = 'arix_idempotency_locks', ttlSeconds = 15 } = options;
  const key = buildIdempotencyKey(options);
  const ownerToken = randomUUID();
  const boundedTtl = Math.max(2, Math.min(300, Math.floor(Number(ttlSeconds) || 15)));

  // Synchronous same-tick single-packet barrier (defeats 20-30 multiplexed H2 frames in one TCP packet)
  const now = Date.now();
  const existingLocal = inProcessMutex.get(key);
  if (existingLocal && existingLocal.expiresAt > now) {
    return Object.freeze({ acquired: false, duplicate: true, key, mode: 'atomic-memory-barrier', retryAfterSeconds: boundedTtl, release: async () => false });
  }
  inProcessMutex.set(key, { ownerToken, expiresAt: now + boundedTtl * 1000 });
  if (inProcessMutex.size > 20_000) {
    for (const [k, v] of inProcessMutex) if (v.expiresAt <= now) inProcessMutex.delete(k);
  }

  const releaseLocal = () => {
    const cur = inProcessMutex.get(key);
    if (cur && cur.ownerToken === ownerToken) inProcessMutex.delete(key);
  };

  // Optional DB-level SERIALIZABLE + SELECT ... FOR UPDATE barrier
  if (dbClient && typeof dbClient.query === 'function') {
    const safeTable = /^[a-z_][a-z0-9_]{0,62}$/i.test(tableName) ? tableName : 'arix_idempotency_locks';
    try {
      await dbClient.query('BEGIN ISOLATION LEVEL SERIALIZABLE');
      const existing = await dbClient.query(
        `SELECT owner_token, expires_at FROM ${safeTable} WHERE lock_key = $1 FOR UPDATE`,
        [key]
      );
      const row = existing?.rows?.[0];
      if (row && Number(row.expires_at) > Date.now()) {
        await dbClient.query('ROLLBACK');
        releaseLocal();
        return Object.freeze({ acquired: false, duplicate: true, key, mode: 'db-serializable-for-update', retryAfterSeconds: boundedTtl, release: async () => false });
      }
      await dbClient.query(
        `INSERT INTO ${safeTable} (lock_key, owner_token, expires_at) VALUES ($1, $2, $3) ON CONFLICT (lock_key) DO UPDATE SET owner_token = EXCLUDED.owner_token, expires_at = EXCLUDED.expires_at`,
        [key, ownerToken, Date.now() + boundedTtl * 1000]
      );
      await dbClient.query('COMMIT');
      return Object.freeze({
        acquired: true,
        duplicate: false,
        key,
        mode: 'db-serializable-for-update',
        retryAfterSeconds: 0,
        release: async () => {
          releaseLocal();
          try {
            await dbClient.query(`DELETE FROM ${safeTable} WHERE lock_key = $1 AND owner_token = $2`, [key, ownerToken]);
            return true;
          } catch { return false; }
        }
      });
    } catch {
      try { await dbClient.query('ROLLBACK'); } catch {}
      releaseLocal();
      return Object.freeze({ acquired: false, duplicate: true, key, mode: 'db-serializable-conflict', retryAfterSeconds: boundedTtl, release: async () => false });
    }
  }

  // Fallback to distributed/local WAL atomic SET NX / CAS
  const acquired = await setString(key, ownerToken, boundedTtl, true);
  if (acquired !== 'OK' && acquired !== true) {
    releaseLocal();
    return Object.freeze({ acquired: false, duplicate: true, key, mode: 'cas-lock', retryAfterSeconds: boundedTtl, release: async () => false });
  }
  return Object.freeze({
    acquired: true,
    duplicate: false,
    key,
    mode: 'cas-lock',
    retryAfterSeconds: 0,
    compareAndSwap: async (nextValue) => compareAndSetString(key, ownerToken, String(nextValue), boundedTtl),
    release: async () => {
      releaseLocal();
      try { return Boolean(await compareAndDeleteString(key, ownerToken)); } catch { return false; }
    }
  });
}
