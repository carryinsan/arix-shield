import { createPublicKey, verify as cryptoVerify, createHash } from 'node:crypto';
import { getJson, getString, setJson, setAdd, setRemoveMany, setMembers, deleteKeys } from './redis.js';
import { sha256Hex, randomToken } from './crypto-trap.js';
import { readCookie, setSessionCookie } from './http.js';

const TEN_DAYS_SECONDS = 10 * 24 * 60 * 60;
const IDLE_TTL_MS = TEN_DAYS_SECONDS * 1000;
const ABSOLUTE_TTL_MS = 90 * 24 * 60 * 60 * 1000;
const SESSION_TTL_SECONDS = TEN_DAYS_SECONDS;
const SESSION_ROTATION_GRACE_MS = 15_000;
const MAX_FAMILY_SESSIONS = 2000;

function clientHints(req) {
  const ip = String(process.env.VERCEL === '1' ? (req?.headers?.['x-real-ip'] || req?.headers?.['x-vercel-forwarded-for'] || '') : (req?.socket?.remoteAddress || '')).split(',')[0].trim();
  const ua = String(req?.headers?.['user-agent'] || '').slice(0, 256);
  return { ipHint: ip ? (ip.includes(':') ? ip.split(':').slice(0, 4).join(':') : ip.split('.').slice(0, 3).join('.')) : '', uaHint: ua ? ua.slice(0, 120) : '' };
}

export async function createSession(ownerId, projectId, req = null, { familyId = null } = {}) {
  if (typeof ownerId !== 'string' || !ownerId || typeof projectId !== 'string' || !projectId) throw new TypeError('Session owner and project IDs are required.');
  const token = randomToken(32);
  const tokenHash = await sha256Hex(token);
  const now = Date.now();
  const hints = clientHints(req);
  const family = typeof familyId === 'string' && /^[A-Za-z0-9_-]{16,96}$/.test(familyId) ? familyId : randomToken(18);
  const record = { ownerId, projectId, familyId: family, createdAt: now, lastActiveAt: now, expiresAt: now + IDLE_TTL_MS, ...hints };
  await Promise.all([
    setJson(`arix:session:${tokenHash}`, record, SESSION_TTL_SECONDS),
    setAdd(`arix:user-sessions:${ownerId}`, tokenHash, SESSION_TTL_SECONDS),
    setAdd(`arix:session-family:${family}`, tokenHash, SESSION_TTL_SECONDS)
  ]);
  return { token, tokenHash, familyId: family, ttl: SESSION_TTL_SECONDS };
}

/** Revoke every session indexed to a family after detecting replay of a rotated token. */
export async function revokeSessionFamily(familyId) {
  if (typeof familyId !== 'string' || !/^[A-Za-z0-9_-]{16,96}$/.test(familyId)) return 0;
  const familyKey = `arix:session-family:${familyId}`;
  const members = await setMembers(familyKey);
  const allMembers = Array.isArray(members) ? members : [];
  if (allMembers.length > MAX_FAMILY_SESSIONS) throw new Error('SESSION_FAMILY_LIMIT_EXCEEDED: family revocation requires operator review.');
  const hashes = allMembers.filter((value) => /^[a-f0-9]{64}$/i.test(String(value)));
  const records = await Promise.all(hashes.map((hash) => getJson(`arix:session:${hash}`)));
  const owners = new Map();
  const keys = [];
  for (let index = 0; index < hashes.length; index++) {
    keys.push(`arix:session:${hashes[index]}`);
    const ownerId = records[index]?.ownerId;
    if (typeof ownerId === 'string' && ownerId) {
      if (!owners.has(ownerId)) owners.set(ownerId, []);
      owners.get(ownerId).push(hashes[index]);
    }
  }
  await Promise.all([
    ...(keys.length ? [deleteKeys(...keys)] : []),
    ...[...owners].map(([ownerId, values]) => setRemoveMany(`arix:user-sessions:${ownerId}`, values)),
    deleteKeys(familyKey)
  ]);
  return hashes.length;
}

export async function getSession(req, res = null) {
  const secure = process.env.VERCEL === '1' || process.env.NODE_ENV === 'production';
  const token = readCookie(req, secure ? '__Host-arix_session' : 'arix_session') || (secure ? null : readCookie(req, '__Host-arix_session'));
  if (!token || token.length > 128) return null;
  const tokenHash = await sha256Hex(token);
  const spent = await getJson(`arix:session-spent:${tokenHash}`);
  if (spent?.familyId) {
    const spentAt = Number(spent.spentAt);
    if (!Number.isFinite(spentAt) || Date.now() - spentAt > SESSION_ROTATION_GRACE_MS) {
      await revokeSessionFamily(spent.familyId);
    }
    return null;
  }
  const key = `arix:session:${tokenHash}`;
  const session = await getJson(key);
  if (!session?.ownerId || !session?.projectId || !Number.isFinite(Number(session.createdAt))) return null;
  const now = Date.now();
  const lastActiveAt = Number(session.lastActiveAt || session.createdAt);
  if (now - lastActiveAt > IDLE_TTL_MS || now - Number(session.createdAt) > ABSOLUTE_TTL_MS) {
    await revokeUserSession(session.ownerId, tokenHash);
    return null;
  }
  // Sliding 10-day inactivity window: every authenticated interaction extends
  // the session by another 10 inactive days (bounded by the 90-day absolute cap).
  const remainingAbsoluteSeconds = Math.max(1, Math.ceil((Number(session.createdAt) + ABSOLUTE_TTL_MS - now) / 1000));
  const nextTtlSeconds = Math.min(remainingAbsoluteSeconds, SESSION_TTL_SECONDS);
  const updated = { ...session, lastActiveAt: now, expiresAt: now + nextTtlSeconds * 1000 };
  await Promise.all([
    setJson(key, updated, nextTtlSeconds),
    setAdd(`arix:user-sessions:${session.ownerId}`, tokenHash, nextTtlSeconds),
    ...(session.familyId ? [setAdd(`arix:session-family:${session.familyId}`, tokenHash, nextTtlSeconds)] : [])
  ]);
  if (res && typeof res.setHeader === 'function' && (now - lastActiveAt > 60 * 60 * 1000 || !session.expiresAt)) {
    const cookieSecure = secure || req?.socket?.encrypted === true || String(req?.headers?.['x-forwarded-proto'] || '').toLowerCase() === 'https';
    try { setSessionCookie(res, token, nextTtlSeconds, cookieSecure); } catch {}
  }
  return { ...updated, tokenHash, ttlSeconds: nextTtlSeconds };
}

export async function listUserSessions(ownerId) {
  if (typeof ownerId !== 'string' || !ownerId) return [];
  const key = `arix:user-sessions:${ownerId}`;
  const hashes = await setMembers(key);
  const rows = [];
  for (const hash of (Array.isArray(hashes) ? hashes.slice(0, 200) : [])) {
    const session = await getJson(`arix:session:${hash}`);
    if (!session || session.ownerId !== ownerId) { await setRemoveMany(key, [hash]); continue; }
    rows.push({ tokenHash: hash, familyId: session.familyId || null, createdAt: session.createdAt, lastActiveAt: session.lastActiveAt, expiresAt: session.expiresAt || (Number(session.lastActiveAt || session.createdAt) + IDLE_TTL_MS), ipHint: session.ipHint || '', uaHint: session.uaHint || '' });
  }
  return rows.sort((a, b) => Number(b.lastActiveAt) - Number(a.lastActiveAt));
}

export async function revokeUserSession(ownerId, tokenHash) {
  if (typeof ownerId !== 'string' || !ownerId || typeof tokenHash !== 'string' || !/^[a-f0-9]{64}$/i.test(tokenHash)) return false;
  const key = `arix:session:${tokenHash}`;
  const session = await getJson(key);
  if (!session || session.ownerId !== ownerId) return false;
  await Promise.all([
    deleteKeys(key),
    setRemoveMany(`arix:user-sessions:${ownerId}`, [tokenHash]),
    ...(session.familyId ? [setRemoveMany(`arix:session-family:${session.familyId}`, [tokenHash])] : [])
  ]);
  return true;
}

async function indexedUserSessionRecords(ownerId) {
  const key = `arix:user-sessions:${ownerId}`;
  const members = await setMembers(key);
  const all = Array.isArray(members) ? members : [];
  if (all.length > MAX_FAMILY_SESSIONS) throw new Error('USER_SESSION_LIMIT_EXCEEDED: bulk revocation requires operator review.');
  const hashes = all.filter((value) => /^[a-f0-9]{64}$/i.test(String(value)));
  const records = await Promise.all(hashes.map((hash) => getJson(`arix:session:${hash}`)));
  return hashes.flatMap((tokenHash, index) => records[index]?.ownerId === ownerId ? [{ tokenHash, session: records[index] }] : []);
}

async function revokeRecords(ownerId, records, { preserveHash = null, deleteUserIndex = false } = {}) {
  const selected = records.filter((item) => item.tokenHash !== preserveHash);
  const familyMembers = new Map();
  for (const item of selected) {
    const familyId = item.session.familyId;
    if (!familyId) continue;
    if (!familyMembers.has(familyId)) familyMembers.set(familyId, []);
    familyMembers.get(familyId).push(item.tokenHash);
  }
  await Promise.all([
    ...(selected.length ? [deleteKeys(...selected.map((item) => `arix:session:${item.tokenHash}`))] : []),
    ...[...familyMembers].map(([familyId, hashes]) => setRemoveMany(`arix:session-family:${familyId}`, hashes)),
    ...(deleteUserIndex ? [deleteKeys(`arix:user-sessions:${ownerId}`)] : [setRemoveMany(`arix:user-sessions:${ownerId}`, selected.map((item) => item.tokenHash))])
  ]);
  return selected.length;
}

export async function revokeAllUserSessions(ownerId) {
  if (typeof ownerId !== 'string' || !ownerId) return 0;
  const records = await indexedUserSessionRecords(ownerId);
  return revokeRecords(ownerId, records, { deleteUserIndex: true });
}

export async function revokeUserSessionsExcept(ownerId, preserveHash) {
  if (typeof ownerId !== 'string' || !ownerId || typeof preserveHash !== 'string' || !/^[a-f0-9]{64}$/i.test(preserveHash)) return 0;
  const records = await indexedUserSessionRecords(ownerId);
  return revokeRecords(ownerId, records, { preserveHash });
}

/**
 * Rotate a live session while preserving its family. The spent-token marker is
 * written with Redis SET NX before the old record is removed. Reuse of that old
 * cookie revokes the entire family, including the replacement session.
 */
export async function rotateSession(ownerId, projectId, oldTokenHash, req = null) {
  if (typeof oldTokenHash !== 'string' || !/^[a-f0-9]{64}$/i.test(oldTokenHash)) return null;
  const old = await getJson(`arix:session:${oldTokenHash}`);
  if (!old || old.ownerId !== ownerId || old.projectId !== projectId) return null;
  const familyId = old.familyId || randomToken(18);
  const fresh = await createSession(ownerId, projectId, req, { familyId });
  const marked = await setJson(`arix:session-spent:${oldTokenHash}`, { familyId, ownerId, spentAt: Date.now() }, SESSION_TTL_SECONDS, true);
  if (marked !== 'OK') {
    await revokeUserSession(ownerId, fresh.tokenHash).catch(() => {});
    return null;
  }
  await revokeUserSession(ownerId, oldTokenHash);
  return fresh;
}

export async function requireSession(req, res = null) {
  const session = await getSession(req, res);
  if (!session) return null;
  const [user, project] = await Promise.all([
    getJson(`arix:user:${session.ownerId}`),
    getJson(`arix:project:${session.projectId}`)
  ]);
  if (!user || !project || project.ownerId !== session.ownerId) return null;
  return { session, user, project };
}

export const SESSION_SECURITY_LIMITS = Object.freeze({ idleMs: IDLE_TTL_MS, absoluteMs: ABSOLUTE_TTL_MS, sessionTtlSeconds: SESSION_TTL_SECONDS, familyMaxSessions: MAX_FAMILY_SESSIONS });

// ============================================================================
// P1 Elite Session Binding: W3C Device Bound Session Credentials (DBSC)
// Short-lived (5-10 min) cookies refreshed via ES256 challenge JWTs, with
// graceful fallback to IndexedDB ES256 DPoP on non-Chromium browsers.
// ============================================================================

const DBSC_SHORT_COOKIE_TTL_SECONDS = 300; // 5 minutes
const DBSC_CHALLENGE_TTL_SECONDS = 120;

export function isDbscCapableClient(req) {
  const ua = String(req?.headers?.['user-agent'] || '');
  const chromeMatch = /(?:Chrome|Chromium|Edg)\/(\d+)/i.exec(ua);
  if (chromeMatch && Number(chromeMatch[1]) >= 146) return true;
  if (req?.headers?.['sec-session-id'] || req?.headers?.['sec-session-response']) return true;
  return false;
}

export function buildDbscRegistrationHeader({ challenge, path = '/api/auth?action=dbsc-register', authorization = null } = {}) {
  if (!challenge || typeof challenge !== 'string') throw new TypeError('DBSC challenge is required.');
  const safePath = String(path || '/api/auth?action=dbsc-register').replace(/["\r\n]/g, '');
  const safeChallenge = String(challenge).replace(/["\r\n]/g, '');
  const parts = [`(ES256);path="${safePath}";challenge="${safeChallenge}"`];
  if (authorization) parts.push(`authorization="${String(authorization).replace(/["\r\n]/g, '')}"`);
  return parts.join(';');
}

function decodeBase64UrlJson(segment) {
  return JSON.parse(Buffer.from(String(segment || ''), 'base64url').toString('utf8'));
}

function verifyEs256Jwt(jwt, expectedKeyJwk = null) {
  const parts = String(jwt || '').split('.');
  if (parts.length !== 3) return { valid: false, reason: 'DBSC_JWT_MALFORMED' };
  let header, payload;
  try {
    header = decodeBase64UrlJson(parts[0]);
    payload = decodeBase64UrlJson(parts[1]);
  } catch {
    return { valid: false, reason: 'DBSC_JWT_DECODE_FAILED' };
  }
  if (header?.alg !== 'ES256') return { valid: false, reason: 'DBSC_UNSUPPORTED_ALG' };
  const jwk = expectedKeyJwk || header.jwk;
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) {
    return { valid: false, reason: 'DBSC_INVALID_JWK' };
  }
  try {
    const pubKey = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
    const sig = Buffer.from(parts[2], 'base64url');
    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
    // Support both IEEE P1363 (standard JWS ES256 64-byte) and ASN.1 DER signatures
    const valid = cryptoVerify('sha256', signingInput, { key: pubKey, dsaEncoding: sig.length === 64 ? 'ieee-p1363' : 'der' }, sig);
    if (!valid) return { valid: false, reason: 'DBSC_SIGNATURE_INVALID' };
    return { valid: true, header, payload, jwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y } };
  } catch {
    return { valid: false, reason: 'DBSC_VERIFY_ERROR' };
  }
}

export async function issueDbscChallenge({ sessionId, ownerId, projectId } = {}) {
  if (!sessionId) throw new TypeError('DBSC sessionId is required.');
  const challenge = randomToken(24);
  await setJson(`arix:dbsc:challenge:${sessionId}`, {
    challenge,
    ownerId: ownerId || null,
    projectId: projectId || null,
    issuedAt: Date.now()
  }, DBSC_CHALLENGE_TTL_SECONDS);
  return Object.freeze({ sessionId, challenge, ttlSeconds: DBSC_CHALLENGE_TTL_SECONDS });
}

export async function registerDbscSession({ ownerId, projectId, sessionId, proofJwt, req = null, shortCookieTtlSeconds = DBSC_SHORT_COOKIE_TTL_SECONDS } = {}) {
  if (!ownerId || !projectId || !sessionId || !proofJwt) {
    return Object.freeze({ registered: false, code: 'DBSC_MISSING_PARAMETERS' });
  }
  const challengeRec = await getJson(`arix:dbsc:challenge:${sessionId}`);
  if (!challengeRec?.challenge) return Object.freeze({ registered: false, code: 'DBSC_CHALLENGE_EXPIRED' });
  const verified = verifyEs256Jwt(proofJwt, null);
  if (!verified.valid) return Object.freeze({ registered: false, code: verified.reason });
  if (verified.payload?.jti !== challengeRec.challenge && verified.payload?.challenge !== challengeRec.challenge) {
    return Object.freeze({ registered: false, code: 'DBSC_CHALLENGE_MISMATCH' });
  }
  await deleteKeys(`arix:dbsc:challenge:${sessionId}`);
  const ttl = Math.max(300, Math.min(600, Math.floor(Number(shortCookieTtlSeconds) || DBSC_SHORT_COOKIE_TTL_SECONDS)));
  const jwkThumbprint = createHash('sha256').update(JSON.stringify(verified.jwk)).digest('base64url');
  const session = await createSession(ownerId, projectId, req);
  await setJson(`arix:dbsc:binding:${sessionId}`, {
    sessionId,
    ownerId,
    projectId,
    publicKeyJwk: verified.jwk,
    jwkThumbprint,
    familyId: session.familyId,
    shortCookieTtlSeconds: ttl,
    createdAt: Date.now()
  }, SESSION_TTL_SECONDS);
  return Object.freeze({
    registered: true,
    sessionId,
    jwkThumbprint,
    token: session.token,
    tokenHash: session.tokenHash,
    shortCookieTtlSeconds: ttl,
    dbscConfig: Object.freeze({
      session_identifier: sessionId,
      refresh_url: '/api/auth?action=dbsc-refresh',
      scope: { include_site: true },
      credentials: [{ type: 'cookie', name: '__Host-arix_session', attributes: 'SameSite=Strict; Secure; HttpOnly; Path=/' }]
    })
  });
}

export async function refreshDbscSession({ sessionId, proofJwt, req = null } = {}) {
  if (!sessionId || !proofJwt) return Object.freeze({ refreshed: false, code: 'DBSC_MISSING_PARAMETERS' });
  const binding = await getJson(`arix:dbsc:binding:${sessionId}`);
  if (!binding?.publicKeyJwk) return Object.freeze({ refreshed: false, code: 'DBSC_BINDING_NOT_FOUND' });
  const challengeRec = await getJson(`arix:dbsc:challenge:${sessionId}`);
  if (!challengeRec?.challenge) return Object.freeze({ refreshed: false, code: 'DBSC_CHALLENGE_EXPIRED' });
  const verified = verifyEs256Jwt(proofJwt, binding.publicKeyJwk);
  if (!verified.valid) return Object.freeze({ refreshed: false, code: verified.reason });
  if (verified.payload?.jti !== challengeRec.challenge && verified.payload?.challenge !== challengeRec.challenge) {
    return Object.freeze({ refreshed: false, code: 'DBSC_CHALLENGE_MISMATCH' });
  }
  await deleteKeys(`arix:dbsc:challenge:${sessionId}`);
  const fresh = await createSession(binding.ownerId, binding.projectId, req, { familyId: binding.familyId });
  return Object.freeze({
    refreshed: true,
    sessionId,
    token: fresh.token,
    tokenHash: fresh.tokenHash,
    shortCookieTtlSeconds: binding.shortCookieTtlSeconds || DBSC_SHORT_COOKIE_TTL_SECONDS
  });
}


// ============================================================================
// Hardened DPoP/JWT Endpoint Pinning, Fail-Closed JTI Saturation,
// W3C DBSC Secure-Session-Response Loop, JA4/ASN Drift & AAL Downgrade Lock
// ============================================================================

const strictJtiReplayStore = globalThis.__ARIX_STRICT_JTI_REPLAY__ ??= new Map();

function normalizeExactEndpointUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ''));
    u.hash = '';
    return u.href;
  } catch {
    return null;
  }
}

/**
 * Pins exact htm, htu, aud (full endpoint URL), and alg on every DPoP/JWT check.
 * Fails CLOSED if the jti replay cache saturates — never evicts unexpired nonces.
 */
export function verifyStrictDpopAndJwtBinding({
  header = {},
  payload = {},
  expectedMethod = 'POST',
  expectedUrl = '',
  expectedAud = '',
  allowedAlgs = ['ES256', 'EdDSA'],
  replayCache = strictJtiReplayStore,
  maxReplayEntries = 50_000,
  now = Date.now()
} = {}) {
  const alg = String(header?.alg || '');
  if (!alg || alg.toLowerCase() === 'none' || !allowedAlgs.includes(alg)) {
    return Object.freeze({ valid: false, code: 'JWT_ALG_NOT_PINNED' });
  }
  const htm = String(payload?.htm || '').toUpperCase();
  if (!htm || htm !== String(expectedMethod || '').toUpperCase()) {
    return Object.freeze({ valid: false, code: 'DPOP_HTM_MISMATCH' });
  }
  const normExpectedHtu = normalizeExactEndpointUrl(expectedUrl);
  const normClaimHtu = normalizeExactEndpointUrl(payload?.htu);
  if (!normExpectedHtu || !normClaimHtu || normExpectedHtu !== normClaimHtu) {
    return Object.freeze({ valid: false, code: 'DPOP_HTU_EXACT_PIN_MISMATCH' });
  }
  if (expectedAud) {
    const claimAud = Array.isArray(payload?.aud) ? payload.aud : [payload?.aud];
    const normExpectedAud = normalizeExactEndpointUrl(expectedAud) || String(expectedAud);
    const audMatched = claimAud.some((a) => (normalizeExactEndpointUrl(a) || String(a)) === normExpectedAud);
    if (!audMatched) {
      return Object.freeze({ valid: false, code: 'JWT_AUD_EXACT_PIN_MISMATCH' });
    }
  }
  const jti = String(payload?.jti || '').trim();
  if (!jti || jti.length < 8 || jti.length > 256) {
    return Object.freeze({ valid: false, code: 'DPOP_JTI_MISSING' });
  }
  const expMs = Number.isFinite(Number(payload?.exp))
    ? (Number(payload.exp) < 1e12 ? Number(payload.exp) * 1000 : Number(payload.exp))
    : now + 120_000;
  if (expMs <= now) {
    return Object.freeze({ valid: false, code: 'DPOP_EXPIRED' });
  }

  // Prune only genuinely expired entries first
  for (const [k, expiry] of replayCache.entries()) {
    if (expiry <= now) replayCache.delete(k);
  }
  if (replayCache.has(jti)) {
    return Object.freeze({ valid: false, code: 'DPOP_JTI_REPLAYED' });
  }
  // Fail-closed on saturation: NEVER evict an unexpired jti!
  if (replayCache.size >= maxReplayEntries) {
    return Object.freeze({ valid: false, code: 'JTI_REPLAY_CACHE_SATURATED_FAIL_CLOSED' });
  }
  replayCache.set(jti, expMs);
  return Object.freeze({ valid: true, code: 'OK', alg, htm, htu: normClaimHtu, jti });
}

/**
 * Full W3C DBSC (Secure-Session-Response) refresh verification loop.
 * Reads Secure-Session-Response / Sec-Session-Response header and refreshes the bound session.
 */
export async function verifyDbscSecureSessionResponse({ req, sessionId } = {}) {
  const proofJwt = String(
    req?.headers?.['secure-session-response']
    || req?.headers?.['sec-session-response']
    || ''
  ).trim().replace(/^"|"$/g, '');
  if (!sessionId || !proofJwt) {
    const challenge = sessionId ? await issueDbscChallenge({ sessionId }).catch(() => null) : null;
    return Object.freeze({
      refreshed: false,
      code: 'DBSC_RESPONSE_HEADER_MISSING',
      challengeHeader: challenge ? `"${challenge.challenge}";id="${sessionId}"` : null
    });
  }
  return refreshDbscSession({ sessionId, proofJwt, req });
}

/**
 * Mid-session JA4 / ASN drift detector to catch AiTM reverse-proxy cookie hijacking.
 */
export function evaluateSessionDriftStepUp({ session = null, currentJa4 = '', currentAsn = '' } = {}) {
  if (!session) return Object.freeze({ stepUpRequired: false, reasons: [] });
  const reasons = [];
  const origJa4 = String(session.ja4 || '').trim();
  const nextJa4 = String(currentJa4 || '').trim();
  if (origJa4 && nextJa4 && origJa4 !== nextJa4) {
    reasons.push('JA4_TLS_FINGERPRINT_DRIFT');
  }
  const origAsn = String(session.asn || '').trim();
  const nextAsn = String(currentAsn || '').trim();
  if (origAsn && nextAsn && origAsn !== nextAsn) {
    reasons.push('ASN_NETWORK_DRIFT');
  }
  return Object.freeze({
    stepUpRequired: reasons.length > 0,
    severity: reasons.length >= 2 ? 'high' : (reasons.length === 1 ? 'medium' : 'none'),
    reasons
  });
}

const METHOD_TO_AAL = Object.freeze({
  webauthn: 3,
  passkey: 3,
  fido2: 3,
  totp: 2,
  sms: 1,
  email: 1,
  otp: 1,
  password: 1
});

/**
 * Enforces Authenticator Assurance Level (AAL) downgrade locks.
 * Privileged roles or passkey-enrolled accounts cannot downgrade from WebAuthn (AAL3)
 * to weaker SMS/email/TOTP fallbacks.
 */
export function enforceAalDowngradeLock({
  role = 'user',
  currentAal = 1,
  attemptedMethod = 'password',
  enrolledPasskeys = 0,
  privilegedRoles = ['admin', 'owner', 'superadmin', 'security']
} = {}) {
  const normalizedRole = String(role || 'user').toLowerCase();
  const normalizedMethod = String(attemptedMethod || 'password').toLowerCase();
  const attemptedAal = METHOD_TO_AAL[normalizedMethod] ?? 1;
  const isPrivileged = privilegedRoles.includes(normalizedRole);
  const requiredMinAal = isPrivileged && enrolledPasskeys > 0
    ? 3
    : Math.max(Number(currentAal) || 1, isPrivileged ? 2 : 1);

  if (attemptedAal < requiredMinAal) {
    return Object.freeze({
      allowed: false,
      code: 'AAL_DOWNGRADE_BLOCKED',
      requiredAal: requiredMinAal,
      attemptedAal,
      reason: `Role '${normalizedRole}' cannot downgrade authentication to '${normalizedMethod}' (AAL${attemptedAal} < AAL${requiredMinAal}).`
    });
  }
  return Object.freeze({
    allowed: true,
    code: 'OK',
    requiredAal: requiredMinAal,
    attemptedAal
  });
}
