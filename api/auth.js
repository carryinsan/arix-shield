import { invalidateProjectCache } from './_lib/cloud-inspect.js';
import { bumpRevocationEpoch, invalidateGodSnapshot } from './_lib/edge-optimizer.js';
import { classifyEmailAddress } from './_lib/disposable-email.js';
import { isDbscCapableClient, buildDbscRegistrationHeader, issueDbscChallenge, registerDbscSession, refreshDbscSession } from './_lib/session.js';
import { createPolymorphicCanaryEngine, createShadowTwinRouter, createMarkovTarpit } from './_lib/perimeter-layers.js';
import { requireTransactionPasskeyStepUp } from './_lib/step-up.js';
import { createCompatibleHandler } from './_lib/vercel-handler.js';
import { randomInt } from 'node:crypto';
import { sendJson, readJson, methodNotAllowed, setSessionCookie, clearSessionCookie, sameOriginRequest, normalizeOrigin, clientRateKey, trustedClientIp, trustedClientNetworkPrefix } from './_lib/http.js';
import { rateLimit, rateLimitMulti, getJson, getJsonOnce, getString, setJson, setString, compareAndSetString, compareAndDeleteString, deleteKeys, incrementWithExpiry, setMaxStringWithExpiry, advanceWebAuthnCounter } from './_lib/redis.js';
import { derivePassword, verifyPassword, randomToken, sha256Hex, hashCredential, createSignedToken, verifySignedToken, hmacSha256, constantTimeEqual, getMasterSecret } from './_lib/crypto-trap.js';
import { LEGACY_PBKDF2_ITERATIONS } from './_lib/security-constants.js';
import { createSession, getSession, listUserSessions, revokeUserSession, revokeAllUserSessions, revokeUserSessionsExcept, rotateSession } from './_lib/session.js';
import { invalidateCachedProject } from './_lib/cloud-inspect.js';
import { formatIpPrefix } from './_lib/cidr.js';
import { generateTotpSecret, decryptTotpSecret, matchTotpCounter, totpProvisioningUri } from './_lib/mfa.js';
import { validatePasswordPolicy } from './_lib/password-policy.js';
import { verifyStepUpCredentials } from './_lib/step-up.js';
import { evaluateLoginRisk } from './_lib/identity-risk.js';
import { checkBreachPolicy } from './_lib/breach-filter.js';
import { verifyWebAuthnRegistration, verifyWebAuthnAssertion, decodeWebAuthnBase64url } from './_lib/webauthn.js';
import { generateMfaRecoveryCodes, consumeMfaRecoveryCode } from './_lib/recovery-codes.js';

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;
const SESSION_TTL = 86400;
const DUMMY_PASSWORD = Object.freeze({ salt: 'MDEyMzQ1Njc4OWFiY2RlZg', hash: 'm5zv3v3aA0-2p-2D8uZpT_Es4q4QO1Jr5FS3YxTzTYA', iterations: LEGACY_PBKDF2_ITERATIONS });



const authCanaryEngine = createPolymorphicCanaryEngine();
const authShadowTwin = createShadowTwinRouter();
const authMarkovTarpit = createMarkovTarpit({ delayMs: 0 });

function extractAuthGeoTelemetry(req) {
  const asn = String(req?.headers?.['x-vercel-ip-as-number'] || '').trim().slice(0, 24);
  const country = String(req?.headers?.['x-vercel-ip-country'] || '').trim().toUpperCase().slice(0, 4);
  const lat = Number(req?.headers?.['x-vercel-ip-latitude']);
  const lon = Number(req?.headers?.['x-vercel-ip-longitude']);
  const hasCoords = Number.isFinite(lat) && Number.isFinite(lon) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180;
  return { asn, country, lat: hasCoords ? lat : null, lon: hasCoords ? lon : null, at: Date.now() };
}

function haversineKm(lat1, lon1, lat2, lon2) {
  const toRad = (deg) => (deg * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function computeGeoRiskSignals(priorGeo, currentGeo) {
  if (!priorGeo || !currentGeo) return { newAsn: false, newCountry: false, impossibleGeoVelocity: false };
  const newAsn = Boolean(priorGeo.asn && currentGeo.asn && priorGeo.asn !== currentGeo.asn);
  const newCountry = Boolean(priorGeo.country && currentGeo.country && priorGeo.country !== currentGeo.country);
  let impossibleGeoVelocity = false;
  if (priorGeo.lat !== null && priorGeo.lon !== null && currentGeo.lat !== null && currentGeo.lon !== null && Number.isFinite(priorGeo.at)) {
    const elapsedHours = Math.max(0.01, (currentGeo.at - priorGeo.at) / 3_600_000);
    if (elapsedHours <= 12) {
      const distKm = haversineKm(priorGeo.lat, priorGeo.lon, currentGeo.lat, currentGeo.lon);
      if (distKm > 500 && (distKm / elapsedHours) > 900) impossibleGeoVelocity = true;
    }
  }
  return { newAsn, newCountry, impossibleGeoVelocity };
}

function isSecure(req) { return process.env.VERCEL === '1' || process.env.NODE_ENV === 'production' || String(req.headers?.['x-forwarded-proto'] ?? '').split(',')[0] === 'https'; }
function validName(value) { return typeof value === 'string' && value.trim().length >= 2 && value.trim().length <= 80; }

async function verifyAndConsumeTotp(ownerId, secret, code) {
  const counter = matchTotpCounter(secret, code);
  if (!Number.isSafeInteger(counter) || counter < 0) return false;
  const result = await setString(`arix:totp-used:${ownerId}:${counter}`, '1', 120, true);
  return result === 'OK';
}

// Direct email + password registration (no external email provider or OTP required).

function signupResponse(ownerId, projectId, name, email, projectName, origin, keys) {
  return {
    ok: true,
    user: { id: ownerId, name, email },
    project: { id: projectId, name: projectName, origin },
    keys,
    keyNotice: 'ARIX_LIVE is a publishable project identifier. Store ARIX_SECRET only in server-side environment variables. These credentials are shown once.'
  };
}

async function persistNewAccount(registration, req, res, { reservation = null, pendingRegistrationId = null } = {}) {
  const { email, emailHash, name, projectName, origin, passwordRecord } = registration;
  const ownerId = registration.ownerId || `usr_${randomToken(12)}`;
  const projectId = registration.projectId || `prj_${randomToken(9)}`;
  const emailIndex = `arix:user-email:${emailHash}`;

  // Reserve the address before writing any account records. In production the
  // reservation came from email verification; development uses an NX owner ID.
  if (reservation) {
    if (await getString(emailIndex) !== reservation) return sendJson(res, 409, { error: 'This verification request is no longer valid. Start registration again.' });
  } else if (await setString(emailIndex, ownerId, null, true) !== 'OK') {
    return sendJson(res, 409, { error: 'An account with this email already exists. Sign in instead.' });
  }

  const liveKey = `ARIX_LIVE_${randomToken(18)}`;
  const serverKey = `ARIX_SECRET_${randomToken(32)}`;
  const canaryKey = `ARIX_CANARY_${randomToken(18)}`;
  const recordKeys = [
    `arix:user:${ownerId}`, `arix:project:${projectId}`, `arix:owner-project:${ownerId}`,
    // Key mappings are hashed below and appended after credential derivation.
  ];
  let published = false;
  try {
    const [liveHash, serverHash, canaryHash] = await Promise.all([
      hashCredential(liveKey), hashCredential(serverKey), hashCredential(canaryKey)
    ]);
    const now = new Date().toISOString();
    const user = { id: ownerId, name, email, password: passwordRecord, emailVerified: false, emailVerifiedAt: null, createdAt: now };
    const project = {
      id: projectId,
      ownerId,
      name: projectName,
      origin,
      allowedOrigins: [origin],
      liveKeyHash: liveHash,
      serverKeyHash: serverHash,
      canaryKeyHash: canaryHash,
      policy: { mode: 'ENFORCE', rateLimitPerMinute: 120, blockDatacenterAsn: false, canaryRowsEnabled: false, deceptionEnabled: true, abuseProtectionEnabled: false, geoVelocityEnabled: false, threatFeedEnabled: true, shadowApiCatalogEnabled: false, forensicReplayEnabled: false, alertWebhookUrl: null, autoContainmentEnabled: false },
      createdAt: now
    };
    const credentialKeys = [`arix:key:${liveHash}`, `arix:key:${serverHash}`, `arix:key:${canaryHash}`];
    recordKeys.push(...credentialKeys);
    await Promise.all([
      setJson(recordKeys[0], user),
      setJson(recordKeys[1], project),
      setString(recordKeys[2], projectId),
      setJson(credentialKeys[0], { projectId, type: 'live', createdAt: Date.now() }),
      setJson(credentialKeys[1], { projectId, type: 'server', createdAt: Date.now() }),
      setJson(credentialKeys[2], { projectId, type: 'canary', createdAt: Date.now() })
    ]);

    const session = await createSession(ownerId, projectId, req);
    if (reservation) {
      // Replace the pending reservation atomically. A read-then-SET sequence
      // could otherwise overwrite a newer registration after a TTL/race.
      if (!(await compareAndSetString(emailIndex, reservation, ownerId))) {
        throw Object.assign(new Error('Registration reservation changed during verification.'), { statusCode: 409 });
      }
    } else if (await getString(emailIndex) !== ownerId) {
      throw Object.assign(new Error('Account email reservation changed during registration.'), { statusCode: 409 });
    }

    // The permanent email index is now published and the session exists.
    published = true;
    if (pendingRegistrationId) {
      try { await deleteKeys(`arix:signup:pending:${pendingRegistrationId}`, `arix:signup:attempts:${pendingRegistrationId}`); }
      catch { /* Pending material has a short TTL and no longer owns the email index. */ }
    }
    setSessionCookie(res, session.token, session.ttl, isSecure(req));
  if (isDbscCapableClient(req)) {
    try {
      const dbsc = await issueDbscChallenge({ sessionId: session.familyId, ownerId: user.id, projectId: project.id });
      res.setHeader('Sec-Session-Registration', buildDbscRegistrationHeader({ challenge: dbsc.challenge, path: '/api/auth?action=dbsc-register' }));
    } catch {}
  }
    return sendJson(res, 201, signupResponse(ownerId, projectId, name, email, projectName, origin, { liveKey, serverKey, canaryKey }));
  } catch (error) {
    if (!published) {
      await Promise.allSettled([
        deleteKeys(...recordKeys),
        revokeAllUserSessions(ownerId),
        compareAndDeleteString(emailIndex, reservation || ownerId),
        ...(pendingRegistrationId ? [deleteKeys(`arix:signup:pending:${pendingRegistrationId}`, `arix:signup:attempts:${pendingRegistrationId}`)] : [])
      ]);
    }
    throw error;
  }
}

async function provisionAccount(body, req, res) {
  const email = String(body.email ?? '').trim().toLowerCase();
  const password = String(body.password ?? '');
  if (!EMAIL_RE.test(email) || email.length > 254) return sendJson(res, 400, { error: 'Enter a valid email address.' });
  const rawName = String(body.name ?? '').trim();
  const derivedName = email.split('@')[0].replace(/[^a-zA-Z0-9 ._-]/g, '').slice(0, 40);
  const name = rawName || (derivedName.length >= 2 ? derivedName : 'Account Owner');
  const projectName = String(body.projectName ?? '').trim() || 'My Project';
  const rawOrigin = String(body.origin ?? '').trim();
  const origin = rawOrigin ? normalizeOrigin(rawOrigin) : 'https://app.example.com';
  if (!validName(name) || !validName(projectName) || !origin) return sendJson(res, 400, { error: 'Provide a valid name, project name, and HTTPS site origin (localhost is allowed for development).' });
  const passwordCheck = await validatePasswordPolicy(password, { email, projectName });
  if (!passwordCheck.valid) return sendJson(res, 400, { error: passwordCheck.message, code: passwordCheck.code });
  const emailHash = await sha256Hex(email);
  const passwordRecord = await derivePassword(password);
  const registration = { email, emailHash, name, projectName, origin, passwordRecord };
  return persistNewAccount(registration, req, res);
}

async function issueLoginPowChallenge(res, emailHash, subnet) {
  const nonce = randomToken(24);
  const difficulty = 16;
  const challenge = await createSignedToken({ emailHash, subnet, nonce, difficulty, exp: Date.now() + 120000 }, 'arix-login-pow');
  return sendJson(res, 428, { error: 'Additional proof of work is required after repeated failed sign-in attempts.', challenge: { token: challenge, nonce, difficulty, expiresInSeconds: 120 } }, { 'Cache-Control': 'no-store' });
}

async function verifyLoginPow(body, emailHash, subnet) {
  const token = String(body.powToken || ''); const solution = String(body.powSolution || '');
  if (!token || !/^\d{1,16}$/.test(solution)) return false;
  const claims = await verifySignedToken(token, 'arix-login-pow');
  if (!claims || claims.emailHash !== emailHash || claims.subnet !== subnet || !claims.nonce) return false;
  const digest = await sha256Hex(`${claims.nonce}:${solution}`);
  if (!digest.startsWith('0000')) return false;
  const replayKey = `arix:auth:pow:${await sha256Hex(claims.nonce)}`;
  return (await setString(replayKey, '1', 120, true)) === 'OK';
}

async function recordAccountLoginFailure(emailHash) {
  const attempts = await incrementWithExpiry(`arix:auth:acct-failure-count:${emailHash}`, 15 * 60);
  const failures = await rateLimit({ key: `arix:auth:acct-failures:${emailHash}`, algorithm: 'SLIDING_WINDOW', limit: 5, windowMs: 15 * 60 * 1000 });
  if (attempts >= 5 || failures.remaining === 0 || !failures.allowed) {
    const delayMs = Math.min(30000, 1000 * (2 ** Math.min(5, Math.max(0, attempts - 5))));
    const backoffUntil = Date.now() + delayMs;
    await Promise.all([
      setString(`arix:auth:acct-lock:${emailHash}`, '1', 15 * 60),
      setMaxStringWithExpiry(`arix:auth:acct-backoff:${emailHash}`, backoffUntil, Math.ceil(delayMs / 1000) + 1)
    ]);
  }
}

function ensureMfaRecoveryCodes(user) {
  if (Array.isArray(user.recoveryCodes) && user.recoveryCodes.length > 0) return [];
  const generated = generateMfaRecoveryCodes();
  user.recoveryCodes = generated.hashes;
  user.recoveryCodesIssuedAt = Date.now();
  return [...generated.codes];
}

async function recoverMfaAccount(body, req, res) {
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  const recoveryCode = String(body.recoveryCode || '');
  if (!EMAIL_RE.test(email) || password.length < 1 || password.length > 128 || recoveryCode.length > 64) {
    return sendJson(res, 401, { error: 'Account credentials or recovery code are invalid.' });
  }
  const emailHash = await sha256Hex(email);
  const ownerId = await getString(`arix:user-email:${emailHash}`);
  const user = ownerId ? await getJson(`arix:user:${ownerId}`) : null;
  const passwordValid = await verifyPassword(password, user?.password || DUMMY_PASSWORD);
  if (!user || !passwordValid || !Array.isArray(user.recoveryCodes) || user.recoveryCodes.length === 0) {
    await recordAccountLoginFailure(emailHash);
    return sendJson(res, 401, { error: 'Account credentials or recovery code are invalid.' });
  }
  // Confirm a valid owned project before burning the user's only recovery code.
  const projectId = await findOwnedProject(ownerId);
  const project = projectId ? await getJson(`arix:project:${projectId}`) : null;
  if (!project || project.ownerId !== ownerId) return sendJson(res, 403, { error: 'This account has no active project.' });
  const consumed = await consumeMfaRecoveryCode(recoveryCode, {
    hashes: user.recoveryCodes,
    consumeDigest: async (digest) => {
      const digestHash = await sha256Hex(digest);
      return (await setString(`arix:mfa:recovery-used:${ownerId}:${digestHash}`, '1', 315360000, true)) === 'OK';
    }
  });
  if (!consumed.valid) {
    await recordAccountLoginFailure(emailHash);
    return sendJson(res, 401, { error: 'Account credentials or recovery code are invalid.' });
  }

  const credentialIds = (Array.isArray(user.passkeys) ? user.passkeys : []).map((item) => item?.credentialId).filter((value) => typeof value === 'string' && value.length <= 2048);
  delete user.totpSecret;
  delete user.totpEnabledAt;
  delete user.totpEnrolledAt;
  delete user.recoveryCodes;
  delete user.recoveryCodesIssuedAt;
  user.totpEnabled = false;
  user.passkeys = [];
  user.mfaRecoveredAt = new Date().toISOString();
  await setJson(`arix:user:${ownerId}`, user);
  if (credentialIds.length) {
    const keys = await Promise.all(credentialIds.map(async (id) => { const hash = await sha256Hex(id); return [`arix:webauthn:credential:${hash}`, `arix:webauthn:counter:${hash}`]; }));
    await deleteKeys(...keys.flat());
  }
  await revokeAllUserSessions(ownerId);
  const fresh = await createSession(ownerId, projectId, req);
  setSessionCookie(res, fresh.token, fresh.ttl, isSecure(req));
  return sendJson(res, 200, { ok: true, recovered: true, mfaReset: true, requireMfaReenrollment: true, message: 'MFA factors were reset, existing sessions were revoked, and this browser received a new session. Re-enroll a passkey or authenticator now.' });
}

export function accountLoginRequiresPow(accountLocked, backoffUntil, now = Date.now()) {
  return Boolean(accountLocked) || (Number.isFinite(Number(backoffUntil)) && Number(backoffUntil) > now);
}

async function loginAccount(body, req, res) {
  const email = String(body.email ?? '').trim().toLowerCase();
  const password = String(body.password ?? '');
  if (!EMAIL_RE.test(email) || password.length > 128 || password.length === 0) return sendJson(res, 401, { error: 'Email or password is incorrect.' });
  const emailHash = await sha256Hex(email);
  const rawIp = String(process.env.VERCEL === '1' ? (req.headers?.['x-real-ip'] || req.headers?.['x-vercel-forwarded-for'] || '') : (req.socket?.remoteAddress || '')).split(',')[0].trim();
  const subnet = formatIpPrefix(rawIp) || 'unknown-subnet';
  // A subnet is an aggregate abuse signal, not a single user's identity. Keep this
  // envelope intentionally broad; per-email failure counters provide the strict lockout.
  const subnetLimit = await rateLimit({ key: `arix:auth:subnet:${await sha256Hex(subnet)}`, algorithm: 'SLIDING_WINDOW', limit: 12000, windowMs: 15 * 60 * 1000 });
  if (!subnetLimit.allowed) return sendJson(res, 429, { error: 'Too many sign-in attempts from this network. Try again later.' }, { 'Retry-After': String(Math.ceil(subnetLimit.retryAfterMs / 1000)) });
  const accountLockKey = `arix:auth:acct-lock:${emailHash}`;
  const backoffUntil = Number(await getString(`arix:auth:acct-backoff:${emailHash}`) || 0);
  const accountLocked = await getString(accountLockKey);
  // Backoff must never hard-deny a correct password: an attacker can trigger
  // these counters anonymously. Require a one-use PoW instead of returning a
  // time-based 429 that lets the attacker hold the victim's account hostage.
  if (accountLoginRequiresPow(accountLocked, backoffUntil)) {
    const powValid = await verifyLoginPow(body, emailHash, subnet);
    if (!powValid) return issueLoginPowChallenge(res, emailHash, subnet);
  }
  const ownerId = await getString(`arix:user-email:${emailHash}`);
  const user = ownerId ? await getJson(`arix:user:${ownerId}`) : null;
  const passwordRecord = user?.password ?? DUMMY_PASSWORD;
  const valid = await verifyPassword(password, passwordRecord);
  if (!user?.password || !valid) {
     await recordAccountLoginFailure(emailHash);
    return sendJson(res, 401, { error: 'Email or password is incorrect.' });
  }
  let secondFactorVerified = false;
  if (user.totpEnabled === true) {
    let secret;
    try { secret = decryptTotpSecret(user.totpSecret); } catch { return sendJson(res, 503, { error: 'MFA configuration is unavailable. Contact the project administrator.' }); }
    if (!await verifyAndConsumeTotp(ownerId, secret, body.totpCode)) {
       await recordAccountLoginFailure(emailHash);
      return sendJson(res, 401, { error: 'Email or password is incorrect, or the authenticator code is invalid.' });
    }
    secondFactorVerified = true;
  }
  const recentFailures = Math.max(0, Math.min(5, Number(await getString(`arix:auth:acct-failure-count:${emailHash}`)) || 0));
  const currentGeo = extractAuthGeoTelemetry(req);
  const geoRisk = computeGeoRiskSignals(user.lastLoginGeo, currentGeo);
  const breachPolicy = checkBreachPolicy(password, { context: 'login' });
  const loginRisk = evaluateLoginRisk({
    failedLoginCount: recentFailures,
    newAsn: geoRisk.newAsn,
    newCountry: geoRisk.newCountry,
    impossibleGeoVelocity: geoRisk.impossibleGeoVelocity
  });
  const hasPasskey = Array.isArray(user.passkeys) && user.passkeys.length > 0;
  // newAsn, impossibleGeoVelocity, and breached-on-login act strictly as step-up MFA
  // triggers when an enrolled factor exists — never as an auto-ban or lockout.
  if ((loginRisk.decision !== 'allow' || breachPolicy.breached) && !secondFactorVerified && hasPasskey) {
    return sendJson(res, 428, {
      error: 'Additional passkey verification is required for this sign-in.',
      stepUpRequired: true,
      challengeType: 'passkey',
      riskScore: loginRisk.riskScore,
      reasons: [...loginRisk.reasons, ...(breachPolicy.breached ? ['BREACHED_PASSWORD_RESET_RECOMMENDED'] : [])]
    }, { 'Cache-Control': 'no-store' });
  }
  if (currentGeo.asn || currentGeo.country || currentGeo.lat !== null) {
    user.lastLoginGeo = currentGeo;
    await setJson(`arix:user:${ownerId}`, user);
  }
  // A validated TOTP/passkey is treated as the second-factor step-up proof.
  // Upgrade every historical PBKDF2 record only after the risk decision passes.
  if (passwordRecord.algorithm !== 'scrypt') {
    user.password = await derivePassword(password);
    await setJson(`arix:user:${ownerId}`, user);
  }
  const projectId = await findOwnedProject(ownerId);
  if (!projectId) return sendJson(res, 403, { error: 'This account has no active project.' });
  await deleteKeys(accountLockKey, `arix:auth:acct-failures:${emailHash}`, `arix:auth:acct-failure-count:${emailHash}`, `arix:auth:acct-backoff:${emailHash}`);
  const session = await createSession(ownerId, projectId, req);
  setSessionCookie(res, session.token, session.ttl, isSecure(req));
  return sendJson(res, 200, { ok: true, user: { id: user.id, name: user.name, email: user.email }, project: { id: projectId }, mfaRequired: false });
}

async function changePassword(body, req, res, session) {
  if (!session) return sendJson(res, 401, { error: 'Sign in again before changing your password.' });
  const [user, project] = await Promise.all([
    getJson(`arix:user:${session.ownerId}`),
    getJson(`arix:project:${session.projectId}`)
  ]);
  if (!user || !project || project.ownerId !== session.ownerId) return sendJson(res, 403, { error: 'Account ownership could not be verified.' });
  const currentPassword = String(body.currentPassword ?? '');
  const stepUp = await verifyStepUpCredentials({ ownerId: session.ownerId, projectId: session.projectId, password: currentPassword, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
  if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error });
  const newPassword = String(body.newPassword ?? '');
  if (body.confirmPassword !== undefined && body.confirmPassword !== newPassword) return sendJson(res, 400, { error: 'New password and confirmation do not match.' });
  if (newPassword === currentPassword) return sendJson(res, 400, { error: 'Choose a password different from your current password.' });
  const passwordCheck = await validatePasswordPolicy(newPassword, { email: user.email, projectName: project.name });
  if (!passwordCheck.valid) return sendJson(res, 400, { error: passwordCheck.message, code: passwordCheck.code });

  stepUp.user.password = await derivePassword(newPassword);
  stepUp.user.passwordChangedAt = new Date().toISOString();
  await setJson(`arix:user:${session.ownerId}`, stepUp.user);

  // Rotate the current session and revoke all other sessions. Reuse of the
  // spent cookie triggers a family-wide replay kill switch in getSession().
  const freshSession = await rotateSession(session.ownerId, session.projectId, session.tokenHash, req);
  if (!freshSession) return sendJson(res, 503, { error: 'Session rotation could not be completed. Sign in again and retry.' });
  await revokeUserSessionsExcept(session.ownerId, freshSession.tokenHash);
  setSessionCookie(res, freshSession.token, freshSession.ttl, isSecure(req));
  return sendJson(res, 200, { ok: true, changed: true, message: 'Password changed. Other sessions were revoked and this browser received a fresh session.' });
}

async function rotateServerKey(body, req, res, immediate = false) {
  const session = await getSession(req);
  if (!session) return sendJson(res, 401, { error: 'Sign in again before rotating server keys.' });
  const [user, project] = await Promise.all([getJson(`arix:user:${session.ownerId}`), getJson(`arix:project:${session.projectId}`)]);
  if (!user || !project || project.ownerId !== session.ownerId) return sendJson(res, 403, { error: 'Project ownership could not be verified.' });
  const stepUp = await verifyStepUpCredentials({ ownerId: session.ownerId, projectId: session.projectId, password: String(body.password || ''), totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
  if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, challengeType: stepUp.challengeType });
  const lockKey = `arix:project-key-rotation:${project.id}`;
  const lockToken = randomToken(18);
  const lock = await setString(lockKey, lockToken, 30, true);
  if (lock !== 'OK') return sendJson(res, 409, { error: 'A server-key rotation is already in progress.' });
  let newHash = null; let freshSession = null; let projectCommitted = false;
  let nextServerKey = '';
  let nextProject = null;
  let graceSeconds = 0;
  try {
    nextServerKey = `ARIX_SECRET_${randomToken(32)}`;
    newHash = await hashCredential(nextServerKey);
    const oldHash = String(project.serverKeyHash || '');
    graceSeconds = immediate ? 0 : Math.max(0, Math.min(86400, Math.floor(Number(body.graceSeconds ?? 3600))));
    nextProject = { ...project, serverKeyHash: newHash, keyEpoch: Math.max(0, Number(project.keyEpoch) || 0) + 1, serverKeyRotatedAt: Date.now() };

    // Prepare replacement credentials before committing the project pointer. If
    // either operation fails, the old server key remains authoritative.
    await setJson(`arix:key:${newHash}`, { projectId: project.id, type: 'server', createdAt: Date.now() });
    freshSession = await createSession(session.ownerId, session.projectId, req);
    await setJson(`arix:project:${project.id}`, nextProject);
    projectCommitted = true;

    // After the project pointer is committed, the control plane also checks
    // serverKeyHash on every request. Thus even a failed cleanup cannot revive
    // the old active key mapping.
    try {
      if (oldHash && /^[a-f0-9]{64}$/i.test(oldHash)) {
        invalidateCachedProject(oldHash);
        if (graceSeconds > 0) await setJson(`arix:key:${oldHash}`, { projectId: project.id, type: 'server-retiring', createdAt: Date.now(), retireAt: Date.now() + graceSeconds * 1000 }, graceSeconds);
        else await deleteKeys(`arix:key:${oldHash}`);
      }
      const sessions = await listUserSessions(session.ownerId);
      await Promise.all(sessions.filter((item) => item.tokenHash !== freshSession.tokenHash).map((item) => revokeUserSession(session.ownerId, item.tokenHash)));
    } catch (cleanupError) {
      console.error('[ArixShield] Key rotation committed; post-commit cleanup needs review:', cleanupError?.message || cleanupError);
    }
    setSessionCookie(res, freshSession.token, freshSession.ttl, isSecure(req));
    invalidateProjectCache(project.id); invalidateGodSnapshot(project.id); await bumpRevocationEpoch(nextProject).catch(() => {});
    return sendJson(res, 200, { ok: true, serverKey: nextServerKey, keyEpoch: nextProject.keyEpoch, oldKeyGraceSeconds: graceSeconds, message: 'The new server key is displayed once. Update your server environment variable; do not place it in browser code.' });
  } catch (error) {
    if (projectCommitted) {
      // Never delete the new key after the project record has committed: doing
      // so would strand the customer with an invalid server integration key.
      if (freshSession) setSessionCookie(res, freshSession.token, freshSession.ttl, isSecure(req));
      console.error('[ArixShield] Key rotation committed with a post-commit error:', error?.message || error);
      invalidateProjectCache(project.id); invalidateGodSnapshot(project.id); await bumpRevocationEpoch(nextProject).catch(() => {});
    return sendJson(res, 200, { ok: true, serverKey: nextServerKey, keyEpoch: nextProject.keyEpoch, oldKeyGraceSeconds: graceSeconds, cleanupWarning: true, message: 'The new key is active. Update your server environment immediately; review the security event log for post-rotation cleanup.' });
    }
    if (newHash) await deleteKeys(`arix:key:${newHash}`).catch(() => {});
    if (freshSession) await revokeUserSession(session.ownerId, freshSession.tokenHash).catch(() => {});
    throw error;
  } finally {
    await deleteKeys(lockKey).catch((error) => console.error('[ArixShield] Could not release key-rotation lock:', error?.message || error));
  }
}


async function rotateKeyBundle(body, req, res) {
  const session = await getSession(req, res);
  if (!session) return sendJson(res, 401, { error: 'Sign in again before generating a new key bundle.' });
  const [user, project] = await Promise.all([getJson(`arix:user:${session.ownerId}`), getJson(`arix:project:${session.projectId}`)]);
  if (!user || !project || project.ownerId !== session.ownerId) return sendJson(res, 403, { error: 'Project ownership could not be verified.' });
  const stepUp = await verifyStepUpCredentials({ ownerId: session.ownerId, projectId: session.projectId, password: String(body.password || ''), totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
  if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, challengeType: stepUp.challengeType });
  const lockKey = `arix:project-key-rotation:${project.id}`;
  const lockToken = randomToken(18);
  const lock = await setString(lockKey, lockToken, 30, true);
  if (lock !== 'OK') return sendJson(res, 409, { error: 'A key bundle rotation is already in progress.' });

  const emergencyRevoke = body.emergencyRevoke === true;
  const allowedGraces = new Set([0, 3600, 86400, 259200]);
  const requestedGrace = Math.floor(Number(body.graceSeconds ?? 86400));
  const graceSeconds = emergencyRevoke ? 0 : (allowedGraces.has(requestedGrace) ? requestedGrace : Math.max(0, Math.min(259200, requestedGrace || 86400)));

  let newLiveHash = null;
  let newServerHash = null;
  let newCanaryHash = null;
  let projectCommitted = false;
  try {
    const nextLiveKey = `ARIX_LIVE_${randomToken(18)}`;
    const nextServerKey = `ARIX_SECRET_${randomToken(32)}`;
    const nextCanaryKey = `ARIX_CANARY_${randomToken(18)}`;
    const nextCanarySeed = randomToken(16);
    [newLiveHash, newServerHash, newCanaryHash] = await Promise.all([
      hashCredential(nextLiveKey),
      hashCredential(nextServerKey),
      hashCredential(nextCanaryKey)
    ]);

    const oldLiveHash = String(project.liveKeyHash || '');
    const oldServerHash = String(project.serverKeyHash || '');
    const oldCanaryHash = String(project.canaryKeyHash || '');
    const prevRetiring = project.retiringBundle || null;
    const now = Date.now();
    const nextEpoch = Math.max(1, Number(project.keyEpoch) || 1) + 1;
    const nextMode = body.keepMode === true ? (project.policy?.mode || 'DRY_RUN') : 'DRY_RUN';
    const nextPolicy = { ...(project.policy || {}), mode: nextMode };
    const retiringBundle = graceSeconds > 0
      ? { oldLiveKeyHash: oldLiveHash || null, oldServerKeyHash: oldServerHash || null, graceSeconds, graceExpiresAt: now + graceSeconds * 1000, createdAt: now }
      : null;

    const nextProject = {
      ...project,
      liveKeyHash: newLiveHash,
      serverKeyHash: newServerHash,
      canaryKeyHash: newCanaryHash,
      canarySeed: nextCanarySeed,
      keyEpoch: nextEpoch,
      bundleRotatedAt: now,
      serverKeyRotatedAt: now,
      retiringBundle,
      policy: nextPolicy
    };

    await Promise.all([
      setJson(`arix:key:${newLiveHash}`, { projectId: project.id, type: 'live', keyEpoch: nextEpoch, createdAt: now }),
      setJson(`arix:key:${newServerHash}`, { projectId: project.id, type: 'server', keyEpoch: nextEpoch, createdAt: now }),
      setJson(`arix:key:${newCanaryHash}`, { projectId: project.id, type: 'canary', keyEpoch: nextEpoch, createdAt: now })
    ]);

    await setJson(`arix:project:${project.id}`, nextProject);
    projectCommitted = true;

    try {
      const cleanupOps = [
        deleteKeys(`arix:old-bundle-hits:${project.id}`, `arix:old-bundle-last:${project.id}`)
      ];
      if (prevRetiring?.oldLiveKeyHash && prevRetiring.oldLiveKeyHash !== oldLiveHash) cleanupOps.push(deleteKeys(`arix:key:${prevRetiring.oldLiveKeyHash}`));
      if (prevRetiring?.oldServerKeyHash && prevRetiring.oldServerKeyHash !== oldServerHash) cleanupOps.push(deleteKeys(`arix:key:${prevRetiring.oldServerKeyHash}`));
      if (oldCanaryHash && /^[a-f0-9]{64}$/i.test(oldCanaryHash)) cleanupOps.push(deleteKeys(`arix:key:${oldCanaryHash}`));
      const activeWatermarkCanary = await getString(`arix:canary:active:${project.id}`).catch(() => null);
      if (activeWatermarkCanary) {
        cleanupOps.push(deleteKeys(`arix:canary:active:${project.id}`));
        const activeWatermarkHash = await hashCredential(activeWatermarkCanary).catch(() => null);
        if (activeWatermarkHash) cleanupOps.push(deleteKeys(`arix:key:${activeWatermarkHash}`));
      }
      if (oldLiveHash && /^[a-f0-9]{64}$/i.test(oldLiveHash)) {
        if (graceSeconds > 0) cleanupOps.push(setJson(`arix:key:${oldLiveHash}`, { projectId: project.id, type: 'live-retiring', createdAt: now, retireAt: now + graceSeconds * 1000 }, graceSeconds));
        else cleanupOps.push(deleteKeys(`arix:key:${oldLiveHash}`));
      }
      if (oldServerHash && /^[a-f0-9]{64}$/i.test(oldServerHash)) {
        invalidateCachedProject(oldServerHash);
        if (graceSeconds > 0) cleanupOps.push(setJson(`arix:key:${oldServerHash}`, { projectId: project.id, type: 'server-retiring', createdAt: now, retireAt: now + graceSeconds * 1000 }, graceSeconds));
        else cleanupOps.push(deleteKeys(`arix:key:${oldServerHash}`));
      }
      await Promise.all(cleanupOps);
    } catch (cleanupError) {
      console.error('[ArixShield] Key bundle rotation committed; cleanup warning:', cleanupError?.message || cleanupError);
    }

    return sendJson(res, 200, {
      ok: true,
      liveKey: nextLiveKey,
      serverKey: nextServerKey,
      canaryKey: nextCanaryKey,
      keyEpoch: nextEpoch,
      mode: nextMode,
      graceSeconds,
      graceExpiresAt: retiringBundle ? retiringBundle.graceExpiresAt : null,
      emergencyRevoke,
      message: emergencyRevoke
        ? 'New key bundle active and old bundle immediately revoked. Copy your new keys now.'
        : 'New key bundle generated in OBSERVE mode. Both old and new bundles stay valid during the grace window.'
    });
  } catch (error) {
    if (!projectCommitted) {
      const rollback = [];
      if (newLiveHash) rollback.push(deleteKeys(`arix:key:${newLiveHash}`).catch(() => {}));
      if (newServerHash) rollback.push(deleteKeys(`arix:key:${newServerHash}`).catch(() => {}));
      if (newCanaryHash) rollback.push(deleteKeys(`arix:key:${newCanaryHash}`).catch(() => {}));
      await Promise.all(rollback);
    }
    throw error;
  } finally {
    await deleteKeys(lockKey).catch(() => {});
  }
}

async function revokeOldKeyBundle(body, req, res) {
  const session = await getSession(req, res);
  if (!session) return sendJson(res, 401, { error: 'Sign in again before revoking the old key bundle.' });
  const stepUp = await verifyStepUpCredentials({ ownerId: session.ownerId, projectId: session.projectId, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
  if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });
  const lockKey = `arix:project-key-rotation:${session.projectId}`;
  const lockToken = randomToken(16);
  if (await setString(lockKey, lockToken, 30, true) !== 'OK') {
    return sendJson(res, 409, { error: 'Another key rotation or revocation is already in progress. Retry shortly.' });
  }
  try {
    const [user, project] = await Promise.all([getJson(`arix:user:${session.ownerId}`), getJson(`arix:project:${session.projectId}`)]);
    if (!user || !project || project.ownerId !== session.ownerId) return sendJson(res, 403, { error: 'Project ownership could not be verified.' });
    const retiring = project.retiringBundle;
    const toDelete = [`arix:old-bundle-hits:${project.id}`, `arix:old-bundle-last:${project.id}`];
    if (retiring?.oldLiveKeyHash && /^[a-f0-9]{64}$/i.test(retiring.oldLiveKeyHash)) toDelete.push(`arix:key:${retiring.oldLiveKeyHash}`);
    if (retiring?.oldServerKeyHash && /^[a-f0-9]{64}$/i.test(retiring.oldServerKeyHash)) { invalidateCachedProject(retiring.oldServerKeyHash); toDelete.push(`arix:key:${retiring.oldServerKeyHash}`); }
    const nextEpoch = Math.max(1, Number(project.keyEpoch) || 1) + 1;
    const nextProject = { ...project, keyEpoch: nextEpoch, retiringBundle: null, updatedAt: new Date().toISOString() };
    await Promise.all([deleteKeys(...toDelete), setJson(`arix:project:${project.id}`, nextProject)]);
    invalidateProjectCache(project.id); invalidateGodSnapshot(project.id); await bumpRevocationEpoch(nextProject).catch(() => {});
    return sendJson(res, 200, { ok: true, keyEpoch: nextEpoch, message: 'Old key bundle immediately revoked and key epoch incremented.' });
  } finally {
    await compareAndDeleteString(lockKey, lockToken).catch(() => {});
  }
}

async function findOwnedProject(ownerId) {
  // Project IDs are stored in a small owner index when provisioned; avoid global Redis key scans.
  return (await import('./_lib/redis.js').then(({ getString }) => getString(`arix:owner-project:${ownerId}`))) || null;
}

function getWebAuthnOrigin(req) {
  const origin = String(req.headers?.origin || '');
  if (!origin || !sameOriginRequest(req)) return null;
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== 'https:' && !(parsed.hostname === 'localhost' && parsed.protocol === 'http:')) return null;
    return { origin: parsed.origin, rpId: parsed.hostname };
  } catch { return null; }
}

async function createWebAuthnChallenge({ purpose, origin, rpId, ownerId = null, projectId = null }) {
  const challenge = randomToken(32);
  const record = { purpose, challenge, origin, rpId, ownerId, projectId, expiresAt: Date.now() + 120000 };
  await setJson(`arix:webauthn:challenge:${await sha256Hex(challenge)}`, record, 120);
  return challenge;
}

async function registerPasskey(body, req, res) {
  const session = await getSession(req); if (!session) return sendJson(res, 401, { error: 'Sign in to register a passkey.' });
  const origin = getWebAuthnOrigin(req); if (!origin) return sendJson(res, 403, { error: 'WebAuthn origin is not allowed.' });
  const [currentUser, project] = await Promise.all([getJson(`arix:user:${session.ownerId}`), getJson(`arix:project:${session.projectId}`)]);
  if (!currentUser || !project || project.ownerId !== session.ownerId) return sendJson(res, 403, { error: 'Account ownership could not be verified.' });
  // A live session alone is not sufficient to add a persistent authenticator.
  // Require the current password plus an already-enrolled factor where present.
  const stepUp = await verifyStepUpCredentials({ ownerId: session.ownerId, projectId: session.projectId, password: String(body.password || ''), totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
  if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, challengeType: stepUp.challengeType });
  const user = stepUp.user;
  const challenge = String(body.challenge || '');
  const recordKey = `arix:webauthn:challenge:${await sha256Hex(challenge)}`;
  const challengeRecord = await getJsonOnce(recordKey);
  if (!challengeRecord || challengeRecord.purpose !== 'register' || challengeRecord.ownerId !== session.ownerId || challengeRecord.projectId !== session.projectId || challengeRecord.origin !== origin.origin || challengeRecord.rpId !== origin.rpId || challengeRecord.expiresAt < Date.now()) return sendJson(res, 400, { error: 'Passkey registration challenge expired or invalid.' });
  let credential;
  try { credential = verifyWebAuthnRegistration(body.credential, challengeRecord, { requireUserVerification: true }); }
  catch (error) { return sendJson(res, 400, { error: `Passkey registration could not be verified: ${String(error.message || 'invalid credential').slice(0, 120)}` }); }
  const credentials = Array.isArray(user.passkeys) ? user.passkeys.slice(0, 10) : [];
  if (credentials.length >= 10) return sendJson(res, 409, { error: 'A maximum of ten passkeys can be registered.' });
  const credentialHash = await sha256Hex(credential.credentialId);
  const existing = await getJson(`arix:webauthn:credential:${credentialHash}`);
  if (existing) return sendJson(res, 409, { error: 'This passkey is already registered.' });
  user.passkeys = [...credentials, credential];
  const recoveryCodes = ensureMfaRecoveryCodes(user);
  await Promise.all([
    setJson(`arix:user:${session.ownerId}`, user),
    setJson(`arix:webauthn:credential:${credentialHash}`, { ownerId: session.ownerId, projectId: session.projectId, credentialId: credential.credentialId, createdAt: Date.now() })
  ]);
  return sendJson(res, 201, { ok: true, credentialId: credential.credentialId, registeredAt: credential.registeredAt, ...(recoveryCodes.length ? { recoveryCodes, recoveryCodesNotice: 'Save these eight recovery codes now. They are shown only once.' } : {}) });
}

async function loginWithPasskey(body, req, res) {
  const origin = getWebAuthnOrigin(req); if (!origin) return sendJson(res, 403, { error: 'WebAuthn origin is not allowed.' });
  const challenge = String(body.challenge || '');
  const recordKey = `arix:webauthn:challenge:${await sha256Hex(challenge)}`;
  const challengeRecord = await getJsonOnce(recordKey);
  if (!challengeRecord || challengeRecord.purpose !== 'authenticate' || challengeRecord.origin !== origin.origin || challengeRecord.rpId !== origin.rpId || challengeRecord.expiresAt < Date.now()) return sendJson(res, 401, { error: 'Passkey authentication failed.' });
  let credentialId;
  try { credentialId = decodeWebAuthnBase64url(body.credential?.rawId || body.credential?.id, 1024).toString('base64url'); }
  catch { return sendJson(res, 401, { error: 'Passkey authentication failed.' }); }
  const credentialHash = await sha256Hex(credentialId);
  const mapping = await getJson(`arix:webauthn:credential:${credentialHash}`);
  if (!mapping?.ownerId || !mapping.projectId) return sendJson(res, 401, { error: 'Passkey authentication failed.' });
  const passkeyLimit = await rateLimit({ key: `arix:auth:passkey:${mapping.ownerId}`, algorithm: 'SLIDING_WINDOW', limit: 10, windowMs: 15 * 60 * 1000 });
  if (!passkeyLimit.allowed) return sendJson(res, 429, { error: 'Too many passkey sign-in attempts. Try again later.' }, { 'Retry-After': String(Math.ceil(passkeyLimit.retryAfterMs / 1000)) });
  const [user, project] = await Promise.all([getJson(`arix:user:${mapping.ownerId}`), getJson(`arix:project:${mapping.projectId}`)]);
  if (!user || !project || project.ownerId !== user.id) return sendJson(res, 401, { error: 'Passkey authentication failed.' });
  const credentials = Array.isArray(user.passkeys) ? user.passkeys : [];
  const index = credentials.findIndex((item) => item.credentialId === credentialId);
  if (index < 0) return sendJson(res, 401, { error: 'Passkey authentication failed.' });
  let assertion;
  try { assertion = verifyWebAuthnAssertion(body.credential, challengeRecord, credentials[index], { requireUserVerification: true, deferCounterCheck: true }); }
  catch { return sendJson(res, 401, { error: 'Passkey authentication failed.' }); }
  if (!await advanceWebAuthnCounter(credentialHash, credentials[index].signCount ?? 0, assertion.signCount)) return sendJson(res, 401, { error: 'Passkey authentication failed.' });
  credentials[index] = { ...credentials[index], signCount: Math.max(credentials[index].signCount ?? 0, assertion.signCount), lastUsedAt: Date.now() };
  const currentGeo = extractAuthGeoTelemetry(req);
  const geoRisk = computeGeoRiskSignals(user.lastLoginGeo, currentGeo);
  const passkeyRisk = evaluateLoginRisk({
    boundPasskey: true,
    newAsn: geoRisk.newAsn,
    newCountry: geoRisk.newCountry,
    impossibleGeoVelocity: geoRisk.impossibleGeoVelocity
  });
  if (currentGeo.asn || currentGeo.country || currentGeo.lat !== null) {
    user.lastLoginGeo = currentGeo;
  }
  user.passkeys = credentials;
  await setJson(`arix:user:${user.id}`, user);
  const emailHash = typeof user.email === 'string' ? await sha256Hex(user.email.toLowerCase()) : '';
  if (emailHash) await deleteKeys(`arix:auth:acct-lock:${emailHash}`, `arix:auth:acct-failures:${emailHash}`, `arix:auth:acct-failure-count:${emailHash}`, `arix:auth:acct-backoff:${emailHash}`);
  const session = await createSession(user.id, project.id, req);
  setSessionCookie(res, session.token, session.ttl, isSecure(req));
  return sendJson(res, 200, { ok: true, user: { id: user.id, name: user.name, email: user.email }, project: { id: project.id }, authentication: 'passkey', riskAdvisory: passkeyRisk.reasons });
}

async function handler(req, res) {
  if (req.method === 'GET') {
    try {
      const session = await getSession(req, res);
      if (!session) return sendJson(res, 200, { authenticated: false });
      const user = await getJson(`arix:user:${session.ownerId}`);
      const project = await getJson(`arix:project:${session.projectId}`);
      if (!user || !project) return sendJson(res, 200, { authenticated: false });
      return sendJson(res, 200, { authenticated: true, user: { id: user.id, name: user.name, email: user.email }, project: { id: project.id, name: project.name, origin: project.origin }, security: { totpEnabled: user.totpEnabled === true, passkeys: (Array.isArray(user.passkeys) ? user.passkeys : []).slice(0, 10).map((item) => ({ credentialId: item.credentialId, registeredAt: item.registeredAt, lastUsedAt: item.lastUsedAt || null, transports: Array.isArray(item.transports) ? item.transports.slice(0, 8) : [] })) } });
    } catch (error) {
      console.error('[ArixShield] /api/auth session lookup failed:', error?.stack || error);
      return sendJson(res, 503, { error: 'Account service unavailable. Check Upstash Redis configuration and function logs.' });
    }
  }
  if (req.method !== 'POST') return methodNotAllowed(res, ['GET', 'POST']);
  if (!sameOriginRequest(req)) return sendJson(res, 403, { error: 'Cross-origin request rejected.' });
  try {
    const body = await readJson(req, 12000);
    const action = String(body.action || 'unknown').slice(0, 48);
    const publicCredentialActions = new Set(['signup', 'login', 'passkey-login-options', 'passkey-login', 'recover-mfa', 'dbsc-refresh']);
    const session = publicCredentialActions.has(action) ? null : await getSession(req);
    let limitKey;
    let limitCount;
    let limitWindowMs;
    if (action === 'login' || action === 'signup' || action === 'recover-mfa') {
      // Signup/recovery remain tightly account-scoped. Login uses a broad account
      // ceiling plus the subnet envelope and one-use PoW after failed attempts;
      // a low per-email request ceiling would let an unauthenticated attacker
      // repeatedly deny the victim's own password sign-in.
      const email = String(body.email || '').trim().toLowerCase().slice(0, 254);
      const emailScope = EMAIL_RE.test(email) ? await sha256Hex(email) : await sha256Hex(`invalid:${clientRateKey(req)}`);
      limitKey = `${action}:email:${emailScope}`;
      limitCount = action === 'login' ? 12000 : 5;
      limitWindowMs = action === 'login' ? 15 * 60 * 1000 : 60 * 60 * 1000;
    } else if (session?.ownerId) {
      limitKey = `account:${session.ownerId}:${action}`;
      limitCount = 120;
      limitWindowMs = 60000;
    } else {
      // Unauthenticated WebAuthn bootstrap actions have no account identity yet;
      // retain a deliberately broad network safety envelope rather than an 8/min NAT lockout.
      limitKey = `public:${action}:${await sha256Hex(clientRateKey(req))}`;
      limitCount = 3000;
      limitWindowMs = 60000;
    }
    const limitDimensions = [{ key: `arix:auth:limit:${await sha256Hex(limitKey)}`, limit: limitCount, windowMs: limitWindowMs }];
    if (action === 'signup') {
      const trustedIp = trustedClientIp(req);
      const networkPrefix = trustedClientNetworkPrefix(req);
      if (trustedIp) limitDimensions.push({
        key: `arix:auth:network-ip:${action}:${await sha256Hex(trustedIp)}`,
        limit: action === 'signup' ? 20 : 30,
        windowMs: action === 'signup' ? 60 * 60 * 1000 : 10 * 60 * 1000
      });
      if (networkPrefix) limitDimensions.push({
        key: `arix:auth:network-prefix:${action}:${await sha256Hex(networkPrefix)}`,
        limit: action === 'signup' ? 60 : 120,
        windowMs: action === 'signup' ? 60 * 60 * 1000 : 10 * 60 * 1000
      });
      if (action === 'signup') {
        const configuredGlobalLimit = Number(process.env.ARIX_SIGNUP_GLOBAL_LIMIT_PER_HOUR);
        const globalLimit = Number.isSafeInteger(configuredGlobalLimit) && configuredGlobalLimit >= 1 && configuredGlobalLimit <= 100000 ? configuredGlobalLimit : 10000;
        limitDimensions.push({ key: 'arix:auth:global:signup', limit: globalLimit, windowMs: 60 * 60 * 1000 });
      }
    }
    const limit = await rateLimitMulti({ dimensions: limitDimensions });
    if (!limit.allowed) return sendJson(res, 429, { error: 'Too many account requests for this account or endpoint. Try again shortly.' }, { 'Retry-After': String(Math.ceil(limit.retryAfterMs / 1000)) });
    if (body.action === 'signup') return await provisionAccount(body, req, res);
    if (body.action === 'login') return await loginAccount(body, req, res);
    if (body.action === 'recover-mfa') return await recoverMfaAccount(body, req, res);
    if (body.action === 'change-password') return await changePassword(body, req, res, session);
    if (body.action === 'passkey-register-options') {
      const session = await getSession(req); if (!session) return sendJson(res, 401, { error: 'Sign in to register a passkey.' });
      const origin = getWebAuthnOrigin(req); if (!origin) return sendJson(res, 403, { error: 'WebAuthn origin is not allowed.' });
      const [user, project] = await Promise.all([getJson(`arix:user:${session.ownerId}`), getJson(`arix:project:${session.projectId}`)]);
      if (!user || !project || project.ownerId !== session.ownerId) return sendJson(res, 403, { error: 'Account ownership could not be verified.' });
      const challenge = await createWebAuthnChallenge({ purpose: 'register', ...origin, ownerId: user.id, projectId: project.id });
      const excludeCredentials = (Array.isArray(user.passkeys) ? user.passkeys : []).map((item) => ({ type: 'public-key', id: item.credentialId, transports: item.transports || [] }));
      return sendJson(res, 200, { ok: true, challenge, publicKey: { challenge, rp: { name: 'ArixShield', id: origin.rpId }, user: { id: Buffer.from(user.id).toString('base64url'), name: user.email, displayName: user.name }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 120000, attestation: 'none', authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' }, excludeCredentials } });
    }
    if (body.action === 'dbsc-challenge') {
      const s = await getSession(req);
      if (!s) return sendJson(res, 401, { error: 'Authentication required.' });
      const sessionId = String(body.sessionId || s.familyId || '').slice(0, 128);
      const issued = await issueDbscChallenge({ sessionId, ownerId: s.ownerId, projectId: s.projectId });
      res.setHeader('Sec-Session-Challenge', `"${issued.challenge}";id="${issued.sessionId}"`);
      return sendJson(res, 200, { ok: true, sessionId: issued.sessionId, challenge: issued.challenge, ttlSeconds: issued.ttlSeconds });
    }
    if (body.action === 'dbsc-register') {
      const s = await getSession(req);
      if (!s) return sendJson(res, 401, { error: 'Authentication required.' });
      const sessionId = String(body.sessionId || req.headers?.['sec-session-id'] || s.familyId || '').slice(0, 128);
      const proofJwt = String(body.proofJwt || req.headers?.['sec-session-response'] || '');
      const result = await registerDbscSession({ ownerId: s.ownerId, projectId: s.projectId, sessionId, proofJwt, req });
      if (!result.registered) return sendJson(res, 403, { error: 'DBSC registration failed.', code: result.code });
      setSessionCookie(res, result.token, result.shortCookieTtlSeconds, isSecure(req));
      return sendJson(res, 200, { ok: true, ...result.dbscConfig, jwkThumbprint: result.jwkThumbprint, shortCookieTtlSeconds: result.shortCookieTtlSeconds });
    }
    if (body.action === 'dbsc-refresh') {
      const sessionId = String(body.sessionId || req.headers?.['sec-session-id'] || '').slice(0, 128);
      const proofJwt = String(body.proofJwt || req.headers?.['sec-session-response'] || '');
      const result = await refreshDbscSession({ sessionId, proofJwt, req });
      if (!result.refreshed) return sendJson(res, 403, { error: 'DBSC session refresh failed.', code: result.code });
      setSessionCookie(res, result.token, result.shortCookieTtlSeconds, isSecure(req));
      return sendJson(res, 200, { ok: true, sessionId: result.sessionId, shortCookieTtlSeconds: result.shortCookieTtlSeconds });
    }
    if (body.action === 'verify-transaction-stepup') {
      const s = await getSession(req);
      if (!s) return sendJson(res, 401, { error: 'Authentication required.' });
      const originInfo = getWebAuthnOrigin(req);
      const check = requireTransactionPasskeyStepUp({
        action: body.transactionAction || 'admin_action',
        transactionData: body.transactionData || {},
        assertion: body.assertion || null,
        credential: body.credential || null,
        expectedOrigin: originInfo?.origin || '',
        expectedRpId: originInfo?.rpId || ''
      });
      return sendJson(res, check.verified ? 200 : 428, check);
    }
    if (body.action === 'signup' && typeof body.email === 'string') {
      const emailClass = classifyEmailAddress(body.email);
      if (emailClass.disposable && process.env.ARIX_ALLOW_DISPOSABLE_EMAIL !== 'true') {
        return sendJson(res, 400, { error: 'Disposable email addresses are not permitted for signup.', code: 'DISPOSABLE_EMAIL_BLOCKED' });
      }
    }
    if (body.action === 'passkey-register') return await registerPasskey(body, req, res);
    if (body.action === 'passkey-step-up-options') {
      if (!session) return sendJson(res, 401, { error: 'Sign in before requesting a passkey assertion.' });
      const origin = getWebAuthnOrigin(req); if (!origin) return sendJson(res, 403, { error: 'WebAuthn origin is not allowed.' });
      const [user, project] = await Promise.all([getJson(`arix:user:${session.ownerId}`), getJson(`arix:project:${session.projectId}`)]);
      if (!user || !project || project.ownerId !== session.ownerId || !Array.isArray(user.passkeys) || !user.passkeys.length) return sendJson(res, 409, { error: 'No passkey is available for this account.' });
      const challenge = await createWebAuthnChallenge({ purpose: 'step-up', ...origin, ownerId: session.ownerId, projectId: session.projectId });
      const allowCredentials = user.passkeys.slice(0, 10).map((item) => ({ type: 'public-key', id: item.credentialId, transports: Array.isArray(item.transports) ? item.transports.slice(0, 8) : [] }));
      return sendJson(res, 200, { ok: true, challenge, publicKey: { challenge, rpId: origin.rpId, timeout: 120000, userVerification: 'required', allowCredentials } });
    }
    if (body.action === 'passkey-login-options') {
      const origin = getWebAuthnOrigin(req); if (!origin) return sendJson(res, 403, { error: 'WebAuthn origin is not allowed.' });
      const challenge = await createWebAuthnChallenge({ purpose: 'authenticate', ...origin });
      return sendJson(res, 200, { ok: true, challenge, publicKey: { challenge, rpId: origin.rpId, timeout: 120000, userVerification: 'required' } });
    }
    if (body.action === 'passkey-login') return await loginWithPasskey(body, req, res);
    if (body.action === 'passkey-remove') {
      const session = await getSession(req); if (!session) return sendJson(res, 401, { error: 'Sign in to remove a passkey.' });
      const stepUp = await verifyStepUpCredentials({ ownerId: session.ownerId, projectId: session.projectId, password: String(body.password || ''), totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, challengeType: stepUp.challengeType });
      const user = stepUp.user;
      const id = String(body.credentialId || ''); const index = (Array.isArray(user.passkeys) ? user.passkeys : []).findIndex((item) => item.credentialId === id);
      if (index < 0) return sendJson(res, 404, { error: 'Passkey not found.' });
      const [removed] = user.passkeys.splice(index, 1);
      if (user.passkeys.length === 0 && user.totpEnabled !== true) { delete user.recoveryCodes; delete user.recoveryCodesIssuedAt; }
      const credentialHash = await sha256Hex(removed.credentialId);
      await Promise.all([setJson(`arix:user:${session.ownerId}`, user), deleteKeys(`arix:webauthn:credential:${credentialHash}`, `arix:webauthn:counter:${credentialHash}`)]);
      return sendJson(res, 200, { ok: true, removed: true });
    }
    if (body.action === 'totp-enroll') {
      const session = await getSession(req); if (!session) return sendJson(res, 401, { error: 'Sign in to enroll an authenticator.' });
      const currentUser = await getJson(`arix:user:${session.ownerId}`); if (!currentUser) return sendJson(res, 401, { error: 'Account not found.' });
      if (currentUser.totpEnabled === true) return sendJson(res, 409, { error: 'An authenticator is already enabled.' });
      const stepUp = await verifyStepUpCredentials({ ownerId: session.ownerId, projectId: session.projectId, password: String(body.password || ''), totpCode: body.stepUpTotpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, challengeType: stepUp.challengeType });
      const user = stepUp.user;
      const generated = generateTotpSecret(); user.totpSecret = generated.encrypted; user.totpEnabled = false; user.totpEnrolledAt = Date.now();
      await setJson(`arix:user:${session.ownerId}`, user);
      return sendJson(res, 200, { ok: true, secret: generated.secret, otpauthUri: totpProvisioningUri(generated.secret, user.email), expiresInSeconds: 600 });
    }
    if (body.action === 'totp-confirm') {
      const session = await getSession(req); if (!session) return sendJson(res, 401, { error: 'Sign in to confirm authenticator enrollment.' });
      const pendingUser = await getJson(`arix:user:${session.ownerId}`); if (!pendingUser?.totpSecret) return sendJson(res, 400, { error: 'Start authenticator enrollment first.' });
      const stepUp = await verifyStepUpCredentials({ ownerId: session.ownerId, projectId: session.projectId, password: String(body.password || ''), totpCode: body.stepUpTotpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, challengeType: stepUp.challengeType });
      const user = stepUp.user;
      if (Date.now() - Number(user.totpEnrolledAt || 0) > 10 * 60 * 1000) { delete user.totpSecret; delete user.totpEnrolledAt; await setJson(`arix:user:${session.ownerId}`, user); return sendJson(res, 410, { error: 'Authenticator enrollment expired. Start again.' }); }
      let secret; try { secret = decryptTotpSecret(user.totpSecret); } catch { return sendJson(res, 503, { error: 'Authenticator secret could not be opened.' }); }
      if (!await verifyAndConsumeTotp(session.ownerId, secret, body.totpCode)) return sendJson(res, 400, { error: 'Authenticator code is invalid or has already been used.' });
      user.totpEnabled = true; user.totpEnabledAt = Date.now(); delete user.totpEnrolledAt;
      const recoveryCodes = ensureMfaRecoveryCodes(user);
      await setJson(`arix:user:${session.ownerId}`, user);
      const fresh = await rotateSession(session.ownerId, session.projectId, session.tokenHash, req);
      if (!fresh) return sendJson(res, 503, { error: 'MFA was enabled, but session rotation failed. Sign in again with your authenticator.' });
      setSessionCookie(res, fresh.token, fresh.ttl, isSecure(req));
      return sendJson(res, 200, { ok: true, enabled: true, ...(recoveryCodes.length ? { recoveryCodes, recoveryCodesNotice: 'Save these eight recovery codes now. They are shown only once.' } : {}), message: 'Authenticator MFA is enabled.' });
    }
    if (body.action === 'totp-disable') {
      const session = await getSession(req); if (!session) return sendJson(res, 401, { error: 'Sign in to change MFA settings.' });
      const user = await getJson(`arix:user:${session.ownerId}`); if (!user) return sendJson(res, 401, { error: 'Account not found.' });
      if (!await verifyPassword(String(body.password || ''), user.password)) return sendJson(res, 401, { error: 'Re-authentication failed.' });
      if (user.totpEnabled === true) { let secret; try { secret = decryptTotpSecret(user.totpSecret); } catch { return sendJson(res, 503, { error: 'MFA configuration is unavailable.' }); } if (!await verifyAndConsumeTotp(session.ownerId, secret, body.totpCode)) return sendJson(res, 401, { error: 'Authenticator code is invalid or has already been used.' }); }
      delete user.totpSecret; delete user.totpEnrolledAt; delete user.totpEnabledAt; user.totpEnabled = false;
      if (!Array.isArray(user.passkeys) || user.passkeys.length === 0) { delete user.recoveryCodes; delete user.recoveryCodesIssuedAt; }
      await setJson(`arix:user:${session.ownerId}`, user);
      const fresh = await rotateSession(session.ownerId, session.projectId, session.tokenHash, req);
      if (!fresh) return sendJson(res, 503, { error: 'MFA was disabled, but session rotation failed. Sign in again.' });
      setSessionCookie(res, fresh.token, fresh.ttl, isSecure(req));
      return sendJson(res, 200, { ok: true, enabled: false });
    }
    if (body.action === 'list-sessions') {
      const session = await getSession(req); if (!session) return sendJson(res, 401, { error: 'Sign in to view active sessions.' });
      return sendJson(res, 200, { ok: true, sessions: await listUserSessions(session.ownerId) });
    }
    if (body.action === 'revoke-session') {
      const session = await getSession(req); if (!session) return sendJson(res, 401, { error: 'Sign in to revoke sessions.' });
      const revoked = await revokeUserSession(session.ownerId, String(body.tokenHash || ''));
      return sendJson(res, revoked ? 200 : 404, { ok: revoked, revoked });
    }
    if (body.action === 'rotate-server-key') return await rotateServerKey(body, req, res, false);
    if (body.action === 'revoke-server-key') return await rotateServerKey(body, req, res, true);
    if (body.action === 'rotate-key-bundle') return await rotateKeyBundle(body, req, res);
    if (body.action === 'revoke-old-bundle') return await revokeOldKeyBundle(body, req, res);
    if (body.action === 'logout') {
      const session = await getSession(req);
      if (session) await revokeUserSession(session.ownerId, session.tokenHash);
      clearSessionCookie(res, isSecure(req));
      return sendJson(res, 200, { ok: true });
    }
    return sendJson(res, 400, { error: 'Unknown account action.' });
  } catch (error) {
    console.error('[ArixShield] /api/auth request failed:', error?.stack || error);
    const status = Number(error.statusCode) || 503;
    return sendJson(res, status, { error: status === 503 ? 'Account service temporarily unavailable. Verify Upstash Redis REST URL/token and inspect Vercel Function logs.' : error.message });
  }
}

export default createCompatibleHandler(handler);

// Keep raw request bytes available for origin-proof verification in the shared adapter.
export const config = { api: { bodyParser: false } };

export const AUTH_WIRED_PRIMITIVES = Object.freeze({ authCanaryEngine, authShadowTwin, authMarkovTarpit, classifyEmailAddress, requireTransactionPasskeyStepUp });
