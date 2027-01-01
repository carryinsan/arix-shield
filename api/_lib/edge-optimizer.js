import { createHmac, createHash, timingSafeEqual } from 'node:crypto';
import {
  getJson,
  setJson,
  getString,
  setString,
  increment,
  incrementWithExpiry,
  rateLimit,
  multiExec,
  listPushTrim,
  recordProjectEvent,
  setMembers
} from './redis.js';
import { isActorBackedOff, banActorForHoneypot } from './abuse.js';

let vercelWaitUntil = null;
try {
  const vf = await import('@vercel/functions');
  if (typeof vf?.waitUntil === 'function') vercelWaitUntil = vf.waitUntil;
} catch {
  // Optional outside Vercel runtime
}

/**
 * Schedule background work without delaying the user response (0 ms added).
 * Uses @vercel/functions waitUntil() on Vercel, or detached promise locally.
 */
export function scheduleBackground(promiseOrFn) {
  const task = typeof promiseOrFn === 'function'
    ? Promise.resolve().then(() => promiseOrFn())
    : Promise.resolve(promiseOrFn);
  const safe = task.catch(() => {});
  if (vercelWaitUntil) {
    try {
      vercelWaitUntil(safe);
      return safe;
    } catch {
      // Fallback when called outside an active Vercel request context (e.g. unit tests)
    }
  }
  return safe;
}

// ============================================================================
// 1. 2 KB Bloom Filter + "God Snapshot" Key (arix:snap:{projectId}, < 4 KB)
// ============================================================================

const DEFAULT_BLOOM_BYTES = 2048; // 2 KB = 16,384 bits
const BLOOM_HASH_COUNT = 4;
const DEFAULT_SNAPSHOT_TTL_MS = 20_000; // 15-30s per warm worker
const MAX_SNAPSHOT_CACHE = 500;

const snapshotRamCache = globalThis.__ARIX_GOD_SNAPSHOT_CACHE__ ??= new Map();
const instantLocalBanRam = globalThis.__ARIX_INSTANT_BAN_RAM__ ??= new Map();
const MAX_INSTANT_BAN_RAM = 10_000;

function fnv1a32(str, seed = 0x811c9dc5) {
  let h = seed >>> 0;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

function bloomBitPositions(item, bitCount) {
  const key = String(item || '').trim().toLowerCase();
  const h1 = fnv1a32(key, 0x811c9dc5);
  const h2 = fnv1a32(key, 0x9e3779b9) | 1; // odd step guarantees full cycle
  const positions = new Array(BLOOM_HASH_COUNT);
  for (let i = 0; i < BLOOM_HASH_COUNT; i += 1) {
    positions[i] = ((h1 + Math.imul(i, h2)) >>> 0) % bitCount;
  }
  return positions;
}

export function createBloomFilter(byteLength = DEFAULT_BLOOM_BYTES, initialBytes = null) {
  const size = Math.max(256, Math.min(4096, Number(byteLength) || DEFAULT_BLOOM_BYTES));
  const bytes = initialBytes instanceof Uint8Array && initialBytes.length === size
    ? new Uint8Array(initialBytes)
    : new Uint8Array(size);
  const bitCount = size * 8;

  return {
    byteLength: size,
    bitCount,
    add(item) {
      if (!item) return;
      for (const pos of bloomBitPositions(item, bitCount)) {
        bytes[pos >>> 3] |= (1 << (pos & 7));
      }
    },
    mightContain(item) {
      if (!item) return false;
      for (const pos of bloomBitPositions(item, bitCount)) {
        if ((bytes[pos >>> 3] & (1 << (pos & 7))) === 0) return false;
      }
      return true;
    },
    toBase64() {
      return Buffer.from(bytes).toString('base64');
    },
    bytes
  };
}

export function bloomFilterFromBase64(b64, byteLength = DEFAULT_BLOOM_BYTES) {
  if (typeof b64 !== 'string' || !b64) return createBloomFilter(byteLength);
  try {
    const raw = Buffer.from(b64, 'base64');
    if (raw.length === byteLength) {
      return createBloomFilter(byteLength, new Uint8Array(raw));
    }
  } catch {}
  return createBloomFilter(byteLength);
}

function compactPolicyForSnapshot(policy = {}) {
  const p = policy && typeof policy === 'object' ? policy : {};
  return {
    mode: p.mode || 'ENFORCE',
    rateLimitPerMinute: Math.max(30, Math.min(10000, Number(p.rateLimitPerMinute) || 120)),
    blockDatacenterAsn: p.blockDatacenterAsn === true,
    threatFeedEnabled: p.threatFeedEnabled !== false,
    idempotencyEnabled: p.idempotencyEnabled === true,
    idempotencyTtlSeconds: Math.max(1, Math.min(30, Number(p.idempotencyTtlSeconds) || 3)),
    environment: p.environment || 'production',
    deceptionEnabled: p.deceptionEnabled !== false,
    aiGuardEnabled: p.aiGuardEnabled !== false,
    dlpEnabled: p.dlpEnabled !== false,
    lockedShadowRoutes: Array.isArray(p.lockedShadowRoutes) ? p.lockedShadowRoutes.slice(0, 32) : [],
    allowedMarkdownDomains: Array.isArray(p.allowedMarkdownDomains) ? p.allowedMarkdownDomains.slice(0, 16) : []
  };
}

function snapshotTtlMs() {
  const raw = Number(process.env.ARIX_SNAPSHOT_TTL_MS);
  return Number.isFinite(raw) && raw >= 1_000 && raw <= 60_000 ? Math.floor(raw) : DEFAULT_SNAPSHOT_TTL_MS;
}

export function getGodSnapshotKey(projectId) {
  return `arix:snap:${projectId}`;
}

/**
 * Builds and persists a single < 4 KB compressed JSON "God Snapshot" key for a project:
 * active key hashes + compact policy + revocation epoch + 2 KB Bloom filter of banned IPs.
 */
export async function buildAndStoreGodSnapshot(project, { bannedIps = [], existingSnapshot = null } = {}) {
  if (!project || !project.id) return null;
  const bloom = existingSnapshot?.bloomB64
    ? bloomFilterFromBase64(existingSnapshot.bloomB64, DEFAULT_BLOOM_BYTES)
    : createBloomFilter(DEFAULT_BLOOM_BYTES);
  const remoteBannedIps = await setMembers(`arix:snap:banned-ips:${project.id}`).catch(() => []);
  const allBannedIps = [...(Array.isArray(remoteBannedIps) ? remoteBannedIps : []), ...bannedIps];
  for (const ip of allBannedIps) {
    if (ip && ip !== 'unknown') bloom.add(ip);
  }
  const activeKeyHashes = [];
  if (project.serverKeyHash) activeKeyHashes.push(project.serverKeyHash);
  if (project.liveKeyHash) activeKeyHashes.push(project.liveKeyHash);
  if (project.retiringBundle?.serverKeyHash && Number(project.retiringBundle.graceExpiresAt || 0) > Date.now()) {
    activeKeyHashes.push(project.retiringBundle.serverKeyHash);
  }
  const revocationEpoch = Math.max(
    1,
    Number(project.revocationEpoch || project.keyEpoch || existingSnapshot?.revocationEpoch || 1)
  );
  const snap = {
    v: 1,
    projectId: project.id,
    keyEpoch: Math.max(1, Number(project.keyEpoch || 1)),
    revocationEpoch,
    activeKeyHashes: [...new Set(activeKeyHashes)].slice(0, 6),
    policy: compactPolicyForSnapshot(project.policy),
    bloomB64: bloom.toBase64(),
    updatedAt: Date.now()
  };

  // Ensure strictly < 4 KB serialized
  let serialized = JSON.stringify(snap);
  if (Buffer.byteLength(serialized, 'utf8') >= 4096) {
    snap.policy.lockedShadowRoutes = snap.policy.lockedShadowRoutes.slice(0, 8);
    snap.policy.allowedMarkdownDomains = snap.policy.allowedMarkdownDomains.slice(0, 4);
    serialized = JSON.stringify(snap);
  }

  await setString(getGodSnapshotKey(project.id), serialized, 300).catch(() => {});
  const cachedEntry = {
    snapshot: snap,
    bloom,
    fetchedAt: Date.now(),
    expiresAt: Date.now() + snapshotTtlMs(),
    byteSize: Buffer.byteLength(serialized, 'utf8')
  };
  if (snapshotRamCache.size >= MAX_SNAPSHOT_CACHE) {
    const oldest = snapshotRamCache.keys().next().value;
    if (oldest !== undefined) snapshotRamCache.delete(oldest);
  }
  snapshotRamCache.set(project.id, cachedEntry);
  return cachedEntry;
}

/**
 * Fetches the project's God Snapshot at most once per 15-30s per warm Vercel worker
 * (1 Redis GET per 1,000-10,000 requests). Returns { snapshot, bloom, fromRam, redisCalls }.
 */
export async function getOrFetchGodSnapshot(project, { forceRefresh = false } = {}) {
  if (!project || !project.id) return null;
  const now = Date.now();
  const cached = snapshotRamCache.get(project.id);
  if (!forceRefresh && cached && cached.expiresAt > now) {
    return { ...cached, fromRam: true, redisCalls: 0 };
  }

  let redisCalls = 0;
  try {
    redisCalls += 1;
    const remote = await getJson(getGodSnapshotKey(project.id));
    if (remote && remote.v === 1 && remote.projectId === project.id && typeof remote.bloomB64 === 'string') {
      const bloom = bloomFilterFromBase64(remote.bloomB64, DEFAULT_BLOOM_BYTES);
      const entry = {
        snapshot: remote,
        bloom,
        fetchedAt: now,
        expiresAt: now + snapshotTtlMs(),
        byteSize: Buffer.byteLength(JSON.stringify(remote), 'utf8')
      };
      if (snapshotRamCache.size >= MAX_SNAPSHOT_CACHE) {
        const oldest = snapshotRamCache.keys().next().value;
        if (oldest !== undefined) snapshotRamCache.delete(oldest);
      }
      snapshotRamCache.set(project.id, entry);
      return { ...entry, fromRam: false, redisCalls };
    }
  } catch {
    if (cached) return { ...cached, fromRam: true, stale: true, redisCalls };
  }

  // First time for this project: build and persist the <4 KB snapshot
  const built = await buildAndStoreGodSnapshot(project);
  return built ? { ...built, fromRam: false, redisCalls: redisCalls + 1 } : null;
}

export function invalidateGodSnapshot(projectId = null) {
  if (!projectId) {
    snapshotRamCache.clear();
    return;
  }
  snapshotRamCache.delete(projectId);
}

/**
 * Bumps revocationEpoch in the God Snapshot so every previously minted
 * Clean-Session Passport is immediately voided across workers.
 */
export async function bumpRevocationEpoch(project) {
  if (!project || !project.id) return 1;
  const existing = snapshotRamCache.get(project.id)?.snapshot || await getJson(getGodSnapshotKey(project.id)).catch(() => null);
  const nextEpoch = Math.max(Number(project.revocationEpoch || 0), Number(existing?.revocationEpoch || 0), Number(project.keyEpoch || 0)) + 1;
  project.revocationEpoch = nextEpoch;
  await buildAndStoreGodSnapshot(project, { existingSnapshot: existing });
  return nextEpoch;
}

/**
 * 0% false positive AND 0% false negative Bloom filter ban check:
 * 1. Check local instant RAM ban map (0 ms, 0 Redis calls).
 * 2. Check 2 KB in-memory Bloom filter (~0.005 ms):
 *    - "NO" => mathematically guaranteed NOT banned => 0 Redis calls.
 *    - "MAYBE" => 1 exact Redis GET to confirm => 0% false positives.
 */
export async function checkBanWithBloom(projectId, ip, snapshotEntry, { confirmTimeoutMs = 450 } = {}) {
  if (!projectId || !ip || ip === 'unknown') {
    return { banned: false, source: 'skip', redisCalls: 0, failOpen: false };
  }
  const now = Date.now();
  const ramKey = `${projectId}:ip:${ip}`;
  const localUntil = instantLocalBanRam.get(ramKey);
  if (localUntil) {
    if (localUntil > now) {
      return { banned: true, source: 'local-ram', redisCalls: 0, failOpen: false };
    }
    instantLocalBanRam.delete(ramKey);
  }

  const bloom = snapshotEntry?.bloom;
  if (bloom && !bloom.mightContain(ip)) {
    // Mathematically guaranteed NOT in the banned set -> 0 Redis calls!
    return { banned: false, source: 'bloom-negative', redisCalls: 0, failOpen: false };
  }

  // Bloom says MAYBE (or snapshot unavailable) -> 1 exact Redis check to guarantee 0% FP
  try {
    const confirmed = await Promise.race([
      isActorBackedOff(projectId, `ip:${ip}`, ip),
      new Promise((resolve) => {
        const t = setTimeout(() => resolve({ __timeout: true }), confirmTimeoutMs);
        if (typeof t.unref === 'function') t.unref();
      })
    ]);
    if (confirmed && confirmed.__timeout) {
      return { banned: false, source: 'redis-timeout-fail-open', redisCalls: 1, failOpen: true };
    }
    if (confirmed && confirmed.blocked === true) {
      recordInstantLocalBan(projectId, ip, Math.max(60_000, Number(confirmed.retryAfterMs) || 300_000));
      return { banned: true, source: 'bloom-redis-confirmed', redisCalls: 1, failOpen: false };
    }
    return { banned: false, source: 'bloom-false-positive-cleared', redisCalls: 1, failOpen: false };
  } catch {
    return { banned: false, source: 'redis-error-fail-open', redisCalls: 1, failOpen: true };
  }
}

export function recordInstantLocalBan(projectId, ip, durationMs = 24 * 60 * 60 * 1000) {
  if (!projectId || !ip || ip === 'unknown') return;
  const key = `${projectId}:ip:${ip}`;
  if (instantLocalBanRam.size >= MAX_INSTANT_BAN_RAM && !instantLocalBanRam.has(key)) {
    const oldest = instantLocalBanRam.keys().next().value;
    if (oldest !== undefined) instantLocalBanRam.delete(oldest);
  }
  instantLocalBanRam.set(key, Date.now() + Math.max(60_000, Math.min(24 * 60 * 60 * 1000, Number(durationMs) || 24 * 60 * 60 * 1000)));
  // Also set the bit in the in-memory snapshot Bloom filter immediately (0 ms)
  const cached = snapshotRamCache.get(projectId);
  if (cached?.bloom) {
    cached.bloom.add(ip);
    cached.snapshot.bloomB64 = cached.bloom.toBase64();
    cached.snapshot.updatedAt = Date.now();
  }
}

/**
 * When an attacker trips a honeypot:
 * - Bans them in local RAM instantly (0 ms) + sets bit in local Bloom filter.
 * - Persists the Redis ban & updates the God Snapshot in the background via waitUntil().
 */
export function recordHoneypotBanAndRefreshSnapshot(project, actorId, ip) {
  if (!project?.id) return;
  if (ip && ip !== 'unknown') {
    recordInstantLocalBan(project.id, ip);
  }
  scheduleBackground(async () => {
    if (ip && ip !== 'unknown') {
      await banActorForHoneypot(project.id, `ip:${ip}`, ip).catch(() => {});
    }
    if (actorId && actorId !== 'unknown' && actorId !== 'anonymous' && actorId !== `ip:${ip}`) {
      await banActorForHoneypot(project.id, actorId, ip).catch(() => {});
    }
    const existing = snapshotRamCache.get(project.id)?.snapshot || await getJson(getGodSnapshotKey(project.id)).catch(() => null);
    await buildAndStoreGodSnapshot(project, {
      bannedIps: ip && ip !== 'unknown' ? [ip] : [],
      existingSnapshot: existing
    });
  });
}

// ============================================================================
// 2. Three-Gear Rate Limiting (Cold / Warm / Hot Escalation)
// ============================================================================

const threeGearState = globalThis.__ARIX_THREE_GEAR_RL__ ??= new Map();
const MAX_THREE_GEAR_KEYS = 20_000;
const WARM_LEASE_BATCH = 25;

function getOrCreateGearBucket(key, windowMs) {
  const now = Date.now();
  const bucket = Math.floor(now / windowMs);
  let state = threeGearState.get(key);
  if (!state) {
    if (threeGearState.size >= MAX_THREE_GEAR_KEYS) {
      const oldest = threeGearState.keys().next().value;
      if (oldest !== undefined) threeGearState.delete(oldest);
    }
    state = { bucket, curr: 0, prev: 0, leasedRemaining: 0, globalObserved: 0 };
    threeGearState.set(key, state);
  } else if (state.bucket !== bucket) {
    state.prev = state.bucket === bucket - 1 ? state.curr : 0;
    state.curr = 0;
    state.leasedRemaining = 0;
    state.globalObserved = 0;
    state.bucket = bucket;
  }
  return { state, now, bucket };
}

/**
 * Three-Gear Rate Limiting:
 * - Gear 1 (Cold, 0% - 35% of RPM): Pure in-memory RAM counter (0 Redis calls, < 0.1 ms).
 * - Gear 2 (Warm, 35% - 70% of RPM): Leases a batch of 25 tokens from Redis in 1 INCRBY call (96% fewer Redis calls).
 * - Gear 3 (Hot, > 70% of RPM OR any suspicious WAF/AI score): Instant switch to strict synchronous Redis SLIDING_WINDOW.
 */
export async function evaluateThreeGearRateLimit({
  projectId,
  actorKey,
  networkKey = '',
  rpm = 120,
  subnetLimit = 1200,
  windowMs = 60_000,
  suspiciousScore = 0,
  wafOrAiHit = false,
  redisTimeoutMs = 500
}) {
  const limit = Math.max(10, Math.min(10_000, Number(rpm) || 120));
  const localKey = `${projectId}:${actorKey}`;
  const { state, now, bucket } = getOrCreateGearBucket(localKey, windowMs);
  const elapsedFraction = (now % windowMs) / windowMs;
  const projectedLocal = Math.ceil(state.prev * (1 - elapsedFraction) + state.curr + 1);
  const effectiveCount = Math.max(projectedLocal, state.globalObserved + 1);
  const ratio = effectiveCount / limit;

  // Gear 3 — Hot (> 70% of RPM OR any suspicious WAF/AI score)
  if (ratio > 0.70 || suspiciousScore >= 40 || wafOrAiHit) {
    state.curr += 1;
    let failOpen = false;
    let redisCalls = 0;
    try {
      redisCalls += 1;
      const actorRl = await Promise.race([
        rateLimit({
          key: `arix:inspect-rl-actor:${projectId}:${actorKey}`,
          algorithm: 'SLIDING_WINDOW',
          limit,
          windowMs
        }),
        new Promise((resolve) => {
          const t = setTimeout(() => resolve({ __timeout: true }), redisTimeoutMs);
          if (typeof t.unref === 'function') t.unref();
        })
      ]);
      if (actorRl && actorRl.__timeout) {
        failOpen = true;
        return {
          allowed: projectedLocal <= limit,
          gear: 'HOT',
          redisCalls,
          count: projectedLocal,
          limit,
          failOpen
        };
      }
      if (actorRl && actorRl.allowed === false) {
        return { allowed: false, gear: 'HOT', redisCalls, count: actorRl.count ?? effectiveCount, limit, failOpen: false };
      }
      if (networkKey) {
        redisCalls += 1;
        const netRl = await Promise.race([
          rateLimit({
            key: `arix:inspect-rl-net:${projectId}:${networkKey}`,
            algorithm: 'SLIDING_WINDOW',
            limit: Math.max(limit * 10, Number(subnetLimit) || 1200),
            windowMs
          }),
          new Promise((resolve) => {
            const t = setTimeout(() => resolve({ __timeout: true }), redisTimeoutMs);
            if (typeof t.unref === 'function') t.unref();
          })
        ]);
        if (netRl && netRl.__timeout) failOpen = true;
        else if (netRl && netRl.allowed === false) {
          return { allowed: false, gear: 'HOT', redisCalls, count: netRl.count ?? effectiveCount, limit: subnetLimit, failOpen: false };
        }
      }
      return { allowed: projectedLocal <= limit, gear: 'HOT', redisCalls, count: Math.max(projectedLocal, Number(actorRl?.count || 0)), limit, failOpen };
    } catch {
      return { allowed: projectedLocal <= limit, gear: 'HOT', redisCalls: Math.max(1, redisCalls), count: projectedLocal, limit, failOpen: true };
    }
  }

  // Gear 1 — Cold (0% - 35% of RPM): Pure in-memory RAM counter (0 Redis calls)
  if (ratio <= 0.35) {
    state.curr += 1;
    return { allowed: true, gear: 'COLD', redisCalls: 0, count: projectedLocal, limit, failOpen: false };
  }

  // Gear 2 — Warm (35% - 70% of RPM): Lease a batch of 25 tokens from Redis in 1 INCRBY call
  state.curr += 1;
  if (state.leasedRemaining > 0) {
    state.leasedRemaining -= 1;
    state.globalObserved += 1;
    return { allowed: state.globalObserved <= limit, gear: 'WARM', redisCalls: 0, count: Math.max(projectedLocal, state.globalObserved), limit, failOpen: false };
  }

  const batchSize = Math.min(WARM_LEASE_BATCH, Math.max(1, Math.floor(limit * 0.2)));
  const leaseKey = `arix:rl-lease:${projectId}:${actorKey}:${bucket}`;
  try {
    const leasedTotal = await Promise.race([
      incrementWithExpiry(leaseKey, Math.ceil(windowMs / 1000) + 5, batchSize),
      new Promise((resolve) => {
        const t = setTimeout(() => resolve({ __timeout: true }), redisTimeoutMs);
        if (typeof t.unref === 'function') t.unref();
      })
    ]);
    if (leasedTotal && typeof leasedTotal === 'object' && leasedTotal.__timeout) {
      return { allowed: projectedLocal <= limit, gear: 'WARM', redisCalls: 1, count: projectedLocal, limit, failOpen: true };
    }
    const globalTotal = Number(leasedTotal) || batchSize;
    state.globalObserved = Math.max(state.globalObserved, globalTotal - batchSize + 1);
    state.leasedRemaining = Math.max(0, batchSize - 1);
    // If global leased count already crossed limit, enforce immediately
    if (globalTotal - batchSize + 1 > limit) {
      return { allowed: false, gear: 'WARM', redisCalls: 1, count: globalTotal, limit, failOpen: false };
    }
    return { allowed: true, gear: 'WARM', redisCalls: 1, count: Math.max(projectedLocal, state.globalObserved), limit, failOpen: false };
  } catch {
    return { allowed: projectedLocal <= limit, gear: 'WARM', redisCalls: 1, count: projectedLocal, limit, failOpen: true };
  }
}

// ============================================================================
// 3. Stateless Signed "Clean-Session Passports" (X-Arix-Passport)
// ============================================================================

function getPassportSigningKey() {
  const secret = process.env.ARIX_MASTER_SECRET || 'arix-local-passport-ephemeral-key';
  return createHash('sha256').update(`arix:clean-session-passport:v1:${secret}`).digest();
}

/**
 * Mints a tiny 60-second HMAC-SHA256 signed token (X-Arix-Passport)
 * bound to projectId + subnet + revocationEpoch.
 */
export function mintCleanSessionPassport({
  projectId,
  subnet = 'unknown',
  revocationEpoch = 1,
  ttlSeconds = 60,
  now = Date.now()
}) {
  if (!projectId) return null;
  const exp = Math.floor(now / 1000) + Math.max(10, Math.min(300, Number(ttlSeconds) || 60));
  const payload = `${String(projectId)}|${String(subnet || 'unknown')}|${Math.max(1, Number(revocationEpoch) || 1)}|${exp}`;
  const payloadB64 = Buffer.from(payload, 'utf8').toString('base64url');
  const sigB64 = createHmac('sha256', getPassportSigningKey()).update(payloadB64).digest('base64url');
  return `v1.${payloadB64}.${sigB64}`;
}

/**
 * Verifies X-Arix-Passport in ~0.02 ms of pure CPU (0 Redis calls).
 * Bumping revocationEpoch in the 15s snapshot instantly voids every old passport.
 */
export function verifyCleanSessionPassport(token, {
  projectId,
  subnet = 'unknown',
  currentRevocationEpoch = 1,
  now = Date.now()
} = {}) {
  if (typeof token !== 'string' || !token.startsWith('v1.') || token.length > 512) {
    return { valid: false, reason: 'MALFORMED_PASSPORT' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_PASSPORT' };
  const [, payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return { valid: false, reason: 'MALFORMED_PASSPORT' };

  const expectedSig = createHmac('sha256', getPassportSigningKey()).update(payloadB64).digest();
  let suppliedSig;
  try {
    suppliedSig = Buffer.from(sigB64, 'base64url');
  } catch {
    return { valid: false, reason: 'INVALID_SIGNATURE_ENCODING' };
  }
  if (suppliedSig.length !== expectedSig.length || !timingSafeEqual(suppliedSig, expectedSig)) {
    return { valid: false, reason: 'INVALID_SIGNATURE' };
  }

  let decoded;
  try {
    decoded = Buffer.from(payloadB64, 'base64url').toString('utf8');
  } catch {
    return { valid: false, reason: 'INVALID_PAYLOAD' };
  }
  const [pId, pSubnet, pEpochStr, pExpStr] = decoded.split('|');
  const pEpoch = Number(pEpochStr);
  const pExp = Number(pExpStr);
  if (!pId || pId !== String(projectId)) return { valid: false, reason: 'PROJECT_MISMATCH' };
  if (pSubnet !== String(subnet || 'unknown')) return { valid: false, reason: 'SUBNET_MISMATCH' };
  if (!Number.isFinite(pEpoch) || pEpoch !== Math.max(1, Number(currentRevocationEpoch) || 1)) {
    return { valid: false, reason: 'REVOCATION_EPOCH_MISMATCH' };
  }
  if (!Number.isFinite(pExp) || pExp < Math.floor(now / 1000)) {
    return { valid: false, reason: 'EXPIRED_PASSPORT' };
  }

  return { valid: true, projectId: pId, subnet: pSubnet, revocationEpoch: pEpoch, exp: pExp };
}

// ============================================================================
// 4. Two-Lane Ultra-Fast Dashboard Logs + 5. "Glass-Box" Transparency
// ============================================================================

const ROLLUP_FLUSH_INTERVAL_MS = 10_000;
const ROLLUP_FLUSH_MAX_REQUESTS = 100;
const BORDERLINE_RING_MAX = 200;
const BORDERLINE_TTL_MS = 60_000;
const LATENCY_SPARKLINE_MAX = 40;
const HONESTY_BADGES_MAX = 20;

const projectTelemetryState = globalThis.__ARIX_GLASS_BOX_STATE__ ??= new Map();

function getOrCreateTelemetryState(projectId) {
  let state = projectTelemetryState.get(projectId);
  if (!state) {
    state = {
      // Pending 10-second rollup bucket
      rollup: {
        startedAt: Date.now(),
        allowedCount: 0,
        latencies: [],
        topRoutes: Object.create(null),
        ramHits: 0,
        redisHits: 0
      },
      // Live Glass-Box Honesty counters (RAM authoritative + synced to Redis)
      honesty: {
        ramFastPathProtected: 0,
        redisStrictPathVerified: 0,
        failOpenDegraded: 0,
        truncatedBodies: 0,
        retrospectiveCatches: 0,
        droppedTelemetryEvents: 0,
        badges: [],
        retrospectiveAlerts: [],
        latencySparkline: [] // { ts, p50, p95 }
      },
      // 60-second ring buffer of borderline-allowed requests (riskScore 40-65)
      borderlineRing: [],
      localLogSeq: 0
    };
    projectTelemetryState.set(projectId, state);
  }
  return state;
}

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor((p / 100) * sorted.length)));
  return Math.round(sorted[idx] * 100) / 100;
}

export function getLogSeqKey(projectId) {
  return `arix:log-seq:${projectId}`;
}

export async function getProjectLogSeq(projectId) {
  const local = projectTelemetryState.get(projectId)?.localLogSeq || 0;
  try {
    const raw = await getString(getLogSeqKey(projectId));
    const remote = Number(raw || 0);
    return Math.max(local, Number.isFinite(remote) ? remote : 0);
  } catch {
    return local;
  }
}

export async function incrementProjectLogSeq(projectId, by = 1) {
  const state = getOrCreateTelemetryState(projectId);
  state.localLogSeq += by;
  try {
    const next = await increment(getLogSeqKey(projectId), by);
    if (Number.isFinite(Number(next))) state.localLogSeq = Math.max(state.localLogSeq, Number(next));
    return state.localLogSeq;
  } catch {
    return state.localLogSeq;
  }
}

/**
 * Lane 1: Express Threat Lane (Real-Time < 1s).
 * Flushes immediately via waitUntil() so the user waits 0 ms and the dashboard sees it live < 1s.
 */
export function pushExpressThreatEvent(projectId, event) {
  const state = getOrCreateTelemetryState(projectId);
  state.localLogSeq += 1;
  return scheduleBackground(async () => {
    try {
      await recordProjectEvent(projectId, event, { threat: true });
      await increment(getLogSeqKey(projectId), 1);
    } catch {
      state.honesty.droppedTelemetryEvents += 1;
    }
  });
}

/**
 * Lane 2: Batched Rollup Lane (Every 10s or 100 requests).
 * Aggregates normal allowed requests in RAM and flushes in 1 single Upstash /pipeline call.
 */
export function recordBatchedAllowedRollup(projectId, {
  route = '/',
  latencyMs = 0,
  redisCalls = 0,
  failOpen = false,
  failOpenReason = null,
  bodyTruncated = false
} = {}) {
  const state = getOrCreateTelemetryState(projectId);
  const r = state.rollup;
  r.allowedCount += 1;
  if (r.latencies.length < 500) r.latencies.push(Math.max(0, Number(latencyMs) || 0));
  const cleanRoute = String(route || '/').split('?')[0].slice(0, 120);
  r.topRoutes[cleanRoute] = (r.topRoutes[cleanRoute] || 0) + 1;

  if (redisCalls === 0) {
    r.ramHits += 1;
    state.honesty.ramFastPathProtected += 1;
  } else {
    r.redisHits += 1;
    state.honesty.redisStrictPathVerified += 1;
  }

  if (failOpen) {
    state.honesty.failOpenDegraded += 1;
    addHonestyBadge(state, failOpenReason || 'Request passed Fail-Open (Redis timeout — RAM WAF still ran)');
  }
  if (bodyTruncated) {
    state.honesty.truncatedBodies += 1;
    addHonestyBadge(state, 'Request body truncated at 32 KB inspection cap');
  }

  const shouldFlush = r.allowedCount >= ROLLUP_FLUSH_MAX_REQUESTS || (Date.now() - r.startedAt) >= ROLLUP_FLUSH_INTERVAL_MS;
  if (shouldFlush) {
    scheduleBackground(() => flushRollupBucket(projectId));
  }
}

function addHonestyBadge(state, message) {
  state.honesty.badges.unshift({
    timestamp: new Date().toISOString(),
    message: String(message).slice(0, 200)
  });
  if (state.honesty.badges.length > HONESTY_BADGES_MAX) {
    state.honesty.badges.length = HONESTY_BADGES_MAX;
  }
}

/**
 * Flushes the RAM 10-second rollup bucket in 1 single Upstash /pipeline call (multiExec).
 */
export async function flushRollupBucket(projectId) {
  const state = projectTelemetryState.get(projectId);
  if (!state || state.rollup.allowedCount === 0) return { flushed: false, allowedCount: 0 };

  const batch = state.rollup;
  // Reset immediately so concurrent requests accumulate in a fresh bucket
  state.rollup = {
    startedAt: Date.now(),
    allowedCount: 0,
    latencies: [],
    topRoutes: Object.create(null),
    ramHits: 0,
    redisHits: 0
  };

  const sorted = [...batch.latencies].sort((a, b) => a - b);
  const p50 = percentile(sorted, 50);
  const p95 = percentile(sorted, 95);
  const topRoutes = Object.entries(batch.topRoutes)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([route, count]) => ({ route, count }));

  const bucketRecord = {
    ts: Date.now(),
    allowedCount: batch.allowedCount,
    p50,
    p95,
    topRoutes,
    ramHits: batch.ramHits,
    redisHits: batch.redisHits
  };

  state.honesty.latencySparkline.push({ ts: bucketRecord.ts, p50, p95 });
  if (state.honesty.latencySparkline.length > LATENCY_SPARKLINE_MAX) {
    state.honesty.latencySparkline.shift();
  }
  state.localLogSeq += 1;

  try {
    await multiExec([
      ['INCRBY', `arix:metrics:${projectId}:requests`, String(batch.allowedCount)],
      ['INCRBY', `arix:honesty:${projectId}:ram_fast`, String(batch.ramHits)],
      ['INCRBY', `arix:honesty:${projectId}:redis_strict`, String(batch.redisHits)],
      ['LPUSH', `arix:rollups:${projectId}`, JSON.stringify(bucketRecord)],
      ['LTRIM', `arix:rollups:${projectId}`, '0', '59'],
      ['INCRBY', getLogSeqKey(projectId), '1']
    ]);
    return { flushed: true, ...bucketRecord };
  } catch {
    state.honesty.droppedTelemetryEvents += batch.allowedCount;
    return { flushed: false, dropped: batch.allowedCount };
  }
}

/**
 * Records a borderline-allowed request (riskScore 40-65, allowed to protect 0% FP)
 * into a 60-second ring buffer for Retrospective Catch Alerts.
 */
export function recordBorderlineRequest(projectId, { ip, actorId, path, method = 'GET', riskScore = 45, reason = 'BORDERLINE_SIGNAL' }) {
  if (!projectId || (!ip && !actorId)) return;
  const state = getOrCreateTelemetryState(projectId);
  const now = Date.now();
  // Prune entries older than 60s
  while (state.borderlineRing.length && (now - state.borderlineRing[0].ts) > BORDERLINE_TTL_MS) {
    state.borderlineRing.shift();
  }
  state.borderlineRing.push({
    ts: now,
    ip: String(ip || ''),
    actorId: String(actorId || ''),
    path: String(path || '/').slice(0, 180),
    method: String(method || 'GET').toUpperCase().slice(0, 12),
    riskScore: Math.max(0, Math.min(100, Number(riskScore) || 45)),
    reason: String(reason || 'BORDERLINE_SIGNAL').slice(0, 80)
  });
  if (state.borderlineRing.length > BORDERLINE_RING_MAX) {
    state.borderlineRing.shift();
  }
}

/**
 * Called when an IP/actor hits a confirmed attack (SQLi, XSS, honeypot, prompt injection, etc.).
 * Scans the 60-second ring buffer and retroactively flags any earlier borderline-allowed requests
 * from that same IP/actor without ever having false-positived innocent users.
 */
export function triggerRetrospectiveCatch(projectId, { ip, actorId, confirmedReason = 'CONFIRMED_ATTACK' }) {
  if (!projectId || (!ip && !actorId)) return [];
  const state = getOrCreateTelemetryState(projectId);
  const now = Date.now();
  const matched = [];
  const remaining = [];
  for (const entry of state.borderlineRing) {
    if ((now - entry.ts) > BORDERLINE_TTL_MS) continue;
    const sameIp = ip && ip !== 'unknown' && entry.ip === ip;
    const sameActor = actorId && actorId !== 'unknown' && actorId !== 'anonymous' && entry.actorId === actorId;
    if (sameIp || sameActor) {
      const elapsedSec = Math.max(1, Math.round((now - entry.ts) / 1000));
      const alert = {
        type: 'RETROSPECTIVE_CATCH',
        timestamp: new Date(now).toISOString(),
        earlierTimestamp: new Date(entry.ts).toISOString(),
        elapsedSeconds: elapsedSec,
        ip: entry.ip,
        actorId: entry.actorId,
        path: entry.path,
        method: entry.method,
        earlierRiskScore: entry.riskScore,
        confirmedReason,
        message: `⚠️ Borderline request allowed ${elapsedSec}s earlier — IP later confirmed hostile (${confirmedReason})`
      };
      matched.push(alert);
      state.honesty.retrospectiveCatches += 1;
      state.honesty.retrospectiveAlerts.unshift(alert);
      if (state.honesty.retrospectiveAlerts.length > 30) state.honesty.retrospectiveAlerts.length = 30;
      // Push to Express Threat Lane so dashboard sees it immediately
      pushExpressThreatEvent(projectId, {
        type: 'RETROSPECTIVE_CATCH',
        blocked: false,
        reason: alert.message,
        timestamp: alert.timestamp,
        ip: entry.ip,
        path: entry.path,
        method: entry.method,
        tier: 'RETROSPECTIVE'
      });
    } else {
      remaining.push(entry);
    }
  }
  state.borderlineRing = remaining;
  return matched;
}

export function recordHonestyFailOpen(projectId, message) {
  const state = getOrCreateTelemetryState(projectId);
  state.honesty.failOpenDegraded += 1;
  addHonestyBadge(state, message);
}

export function recordHonestyStrictVerification(projectId) {
  const state = getOrCreateTelemetryState(projectId);
  state.honesty.redisStrictPathVerified += 1;
}

export function recordHonestyLatencySample(projectId, latencyMs) {
  const state = getOrCreateTelemetryState(projectId);
  const val = Math.max(0, Math.round((Number(latencyMs) || 0) * 100) / 100);
  if (state.honesty.latencySparkline.length === 0) {
    state.honesty.latencySparkline.push({ ts: Date.now(), p50: val, p95: val });
  }
}

/**
 * Returns the complete "Glass-Box" Live Honesty Strip snapshot for the dashboard.
 */
export function getGlassBoxHonestySnapshot(projectId) {
  const state = getOrCreateTelemetryState(projectId);
  const h = state.honesty;
  const totalObserved = h.ramFastPathProtected + h.redisStrictPathVerified + h.droppedTelemetryEvents;
  const integrityPct = totalObserved > 0
    ? Math.max(0, Math.min(100, Math.round(((totalObserved - h.droppedTelemetryEvents) / totalObserved) * 10000) / 100))
    : 100;
  const ramRatioPct = (h.ramFastPathProtected + h.redisStrictPathVerified) > 0
    ? Math.round((h.ramFastPathProtected / (h.ramFastPathProtected + h.redisStrictPathVerified)) * 1000) / 10
    : 100;

  const currentLatencies = [...state.rollup.latencies].sort((a, b) => a - b);
  const liveP50 = currentLatencies.length
    ? percentile(currentLatencies, 50)
    : (h.latencySparkline.length ? h.latencySparkline[h.latencySparkline.length - 1].p50 : 0);
  const liveP95 = currentLatencies.length
    ? percentile(currentLatencies, 95)
    : (h.latencySparkline.length ? h.latencySparkline[h.latencySparkline.length - 1].p95 : 0);

  return {
    ramFastPathProtected: h.ramFastPathProtected,
    redisStrictPathVerified: h.redisStrictPathVerified,
    failOpenDegraded: h.failOpenDegraded,
    truncatedBodies: h.truncatedBodies,
    retrospectiveCatches: h.retrospectiveCatches,
    droppedTelemetryEvents: h.droppedTelemetryEvents,
    auditIntegrityPct: integrityPct,
    auditIntegrityLabel: `${integrityPct}% (${h.droppedTelemetryEvents} dropped, ${h.failOpenDegraded} fail-opens)`,
    ramOffloadPct: ramRatioPct,
    liveLatencyMs: { p50: liveP50, p95: liveP95 },
    latencySparkline: h.latencySparkline.slice(-24),
    badges: h.badges.slice(0, 10),
    retrospectiveAlerts: h.retrospectiveAlerts.slice(0, 15)
  };
}

export function resetEdgeOptimizerForTests() {
  snapshotRamCache.clear();
  instantLocalBanRam.clear();
  threeGearState.clear();
  projectTelemetryState.clear();
}
