import { createAntibodyEngine, createSurgicalQuarantineEngine, createElasticBreathingShield, createZeroRedisPreFilter } from '../api/_lib/adaptive-defense.js';
import { verifyInboundWebhook } from '../api/_lib/surface-guards.js';
import { scanAndRedactPayload, scanAndRedactText } from '../api/_lib/dlp.js';
import { acquireIdempotencyLock, acquireAtomicRaceLock } from '../api/_lib/idempotency.js';
import { createEliteRuntimeBundle } from '../api/_lib/elite-runtime-bundle.js';
import { applyDynamicSecurityHeaders, applyBrowserIsolationHeaders, checkEarlyDataReplay, enforceSecFetchSite } from '../api/_lib/http.js';
import { randomUUID, createHash } from 'node:crypto';
import { sanitizeArixIdentity } from './identity.js';
import { shouldHideProductionSurface, stripFingerprintHeaders, scrubErrorResponse, containsLeakSignature } from '../api/_lib/error-surface.js';
import { runWithArixContext, hasScopedDataReceipt } from './context.js';
import { installProcessEgressFirewall } from './process-egress-firewall.js';

// Opt in before application handlers start; do not mutate global fetch by default.
if (process.env.ARIX_PROCESS_EGRESS_FIREWALL === 'true') installProcessEgressFirewall();
import { trustedClientIp } from '../api/_lib/http.js';
import { buildLocalQuotaDimensions, localNetworkPrefix, processLocalQuotaStore } from './local-rate-limit.js';
import { inspectRequest, redactSensitiveText } from '../api/_lib/waf-engine.js';
import { authorizeRequest, filterReadFields, filterWriteFields, normalizeSecurityPath, scopeQuery, createSaasAuthorizationPreset } from '../api/_lib/authorization.js';
import { validateOpenApiRequest } from '../api/_lib/schema.js';
import { rewriteCapabilityRequest, verifySignedToken, verifyRequestDpopProof, sha256Hex, createSignedToken } from '../api/_lib/crypto-trap.js';
import { formatIpPrefix } from '../api/_lib/cidr.js';
import { runWithCircuit } from '../api/_lib/circuit-breaker.js';
import { arixSafeFetch } from './safe-fetch.js';
import { validateClearanceRequest, routeRequiresClearance, quotaDimensions, makeOutageChallenge, verifyOutageProof, validateWorkflowRequest } from './security-runtime.js';
import { validatePayloadSchema, isOpenApiOperation } from '../api/_lib/schema.js';
import { watermarkPayloadWithMarker, spliceCanaryRow, getChameleonRowIdentifier } from '../api/_lib/watermark.js';
import { findOwnershipMismatch, sealResourceIdsInPayload } from '../api/_lib/crypto-trap.js';
import {
  createCapabilityMembrane,
  createWorkflowStateMachine,
  runWithTaintContext,
  getContextTaint,
  taint,
  assertUntaintedForSink,
  createSinkApprovalIssuer,
  createQueryAstPinner,
  createPrototypeGuard,
  validateInboundContentEncoding,
  validateCanonicalHttpHeaders,
  parseCanonicalJsonFrozen,
  parseCanonicalMultipartStrict,
  assertSafeRealpath,
  withFailClosedTransaction
} from '../api/_lib/runtime-membrane.js';
import { createMarkovTarpit, generateDecoySurface } from '../api/_lib/perimeter-layers.js';
import { enforceAalDowngradeLock } from '../api/_lib/session.js';
import { createGrpcGuard } from '../api/_lib/surface-guards.js';
import {
  createSecretBroker,
  inspectDnsLookup,
  createBlastRadiusCeiling,
  computeActionPayloadChallenge,
  createSyncMutexBarrier,
  assertAccountingConservation,
  quantizeResponseTiming,
  sealEastWestEnvelope,
  openEastWestEnvelope,
  createPersistedQueryGate
} from '../api/_lib/conservation-guard.js';
import {
  createRollingEpochSealer,
  createPolymorphicCanaryEngine,
  createVirtualPatchEngine,
  createSlowAndLowGraph,
  createShadowTwinRouter,
  createVendorMicroLeaseManager,
  createOAuthConsentFirewall,
  verifyClientOriginAttestation,
  evaluateSurfaceLifecycle,
  evaluateFleetPeerParity,
  createAiComputeGuard,
  createSignedPentestVerifier,
  evaluateThreeTierDecision,
  createMicroContainmentEngine,
  createOffHostAuditStream
} from '../api/_lib/perimeter-layers.js';

const quotaLeases = new Map(); const policyCache = new Map(); const lkgPolicyCache = new Map(); const LKG_POLICY_TTL_MS = 300_000; const securitySnapshotCache = new Map(); const reputationCache = new Map(); const keyEpochCache = new Map();
const DATA_CENTER_ASNS = new Set(['16509', '14618', '14061', '63949', '16276', '24940', '20473', '9009']);

async function remotePolicy(endpoint, serverKey) {
  if (!endpoint || !serverKey) return null;
  const cacheKey = `${endpoint}:${serverKey.slice(-10)}`; const cached = policyCache.get(cacheKey);
  if (cached && Date.now() - cached.at < 30000) return cached.policy;
  const response = await runWithCircuit(`sdk:${cacheKey}`, (signal) => fetch(`${endpoint.replace(/\/$/, '')}/api/shield`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Arix-Server-Key': serverKey }, body: JSON.stringify({ action: 'get-policy' }), signal }), { tripAfterMs: 450, timeoutMs: 450, openMs: 10000, failureThreshold: 3 });
  if (!response.ok) throw new Error(`ArixShield policy fetch failed (${response.status}).`);
  const data = await response.json(); const epoch = Number(data.keyEpoch) || 0; const previous = keyEpochCache.get(cacheKey); if (previous !== undefined && previous !== epoch) { policyCache.delete(cacheKey); securitySnapshotCache.delete(cacheKey); for (const id of quotaLeases.keys()) if (id.startsWith(`${cacheKey}:`)) quotaLeases.delete(id); } keyEpochCache.set(cacheKey, epoch); policyCache.set(cacheKey, { at: Date.now(), policy: data.policy ?? {} }); securitySnapshotCache.set(cacheKey, { at: Date.now(), projectId: data.projectId, keyEpoch: epoch, ...(data.snapshot || {}) }); return data.policy ?? {};
}
async function serverAction(endpoint, serverKey, payload, timeout = 3500) {
  const cacheKey = `${endpoint}:${serverKey.slice(-10)}`;
  const response = await runWithCircuit(`sdk:${cacheKey}`, (signal) => fetch(`${String(endpoint).replace(/\/$/, '')}/api/shield`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Arix-Server-Key': serverKey }, body: JSON.stringify(payload), signal }), { tripAfterMs: 450, timeoutMs: Math.max(450, Math.min(5000, Number(timeout) || 3500)), openMs: 10000, failureThreshold: 3 });
  const epoch = Number(response.headers.get('x-arix-epoch'));
  if (Number.isFinite(epoch)) { const previous = keyEpochCache.get(cacheKey); if (previous !== undefined && previous !== epoch) { policyCache.delete(cacheKey); securitySnapshotCache.delete(cacheKey); for (const id of quotaLeases.keys()) if (id.startsWith(`${cacheKey}:`)) quotaLeases.delete(id); } keyEpochCache.set(cacheKey, epoch); }
  if (!response.ok) throw new Error(`ArixShield ${payload.action} failed (${response.status}).`); return response.json();
}
function hashHex(value) { return createHash('sha256').update(String(value)).digest('hex'); }
function snapshotBlocks(endpoint, serverKey, identity, _ip) {
  const cacheKey = `${endpoint}:${serverKey.slice(-10)}`; const snapshot = securitySnapshotCache.get(cacheKey);
  if (!snapshot || Date.now() - snapshot.at >= 30000 || !snapshot.complete || !snapshot.projectId) return null;
  const actorHash = identity && identity !== 'anonymous' ? hashHex(`${snapshot.projectId}:${String(identity).slice(0, 180)}`) : null;
  return Boolean(actorHash && snapshot.actorHashes?.includes(actorHash));
}
async function distributedTokenBucket({ endpoint, serverKey, scope, algorithm = 'TOKEN_BUCKET', limit, windowMs = 60000, weight = 1, leaseSize = 15, dimensions = null }) {
  const leaseKey = `${endpoint}:${serverKey.slice(-10)}:${algorithm}:${windowMs}:${scope}`;
  const now = Date.now();
  let lease = quotaLeases.get(leaseKey);
  if (lease && lease.expiresAt > now && lease.remaining >= weight && lease.limit === limit) {
    lease.remaining -= weight;
    return { allowed: true, remaining: lease.remaining, retryAfterMs: 0, leased: true };
  }
  quotaLeases.delete(leaseKey);
  const grant = Math.min(limit, Math.max(weight, Math.min(15, Math.floor(Number(leaseSize) || 15))));
  const requestLease = async (amount) => {
    const data = await serverAction(endpoint, serverKey, { action: 'check-limit', scope, algorithm, limit, windowMs, weight: amount, ...(dimensions ? { dimensions } : {}) });
    if (!data?.decision || typeof data.decision.allowed !== 'boolean') throw new Error('ArixShield returned an invalid distributed quota decision.');
    return data.decision;
  };
  let charged = grant;
  let decision = await requestLease(grant);
  if (!decision.allowed && grant > weight) { charged = weight; decision = await requestLease(weight); }
  if (!decision.allowed) return decision;
  const remaining = charged - weight;
  if (remaining > 0) {
    quotaLeases.set(leaseKey, { remaining, expiresAt: now + Math.min(15000, windowMs), limit });
    if (quotaLeases.size > 10000) for (const [key, item] of quotaLeases) if (item.expiresAt <= now) quotaLeases.delete(key);
  }
  return { ...decision, remaining: remaining || decision.remaining, leased: grant > weight };
}
function sendDecision(res, status, payload) {
  if (res) res.__arixOwnDecision = true;
  stripFingerprintHeaders(res);
  if (typeof res.status === 'function' && typeof res.json === 'function') return res.status(status).json(payload);
  res.statusCode = status; res.setHeader?.('Content-Type', 'application/json; charset=utf-8'); res.setHeader?.('Cache-Control', 'no-store'); res.end?.(JSON.stringify(payload));
}
const BUILTIN_GHOST_PATHS = Object.freeze(['/.env', '/api/v1/admin/export', '/api/debug/config', '/graphql/schema']);
function isHoneypotPath(pathname, configured) {
  const routes = [...BUILTIN_GHOST_PATHS, ...(Array.isArray(configured) ? configured : [])];
  return routes.some((raw) => { if (typeof raw !== 'string' || raw.length > 220) return false; const path = raw.split('?')[0]; return path.endsWith('/*') ? pathname.startsWith(path.slice(0, -1)) : pathname === path; });
}
async function cachedReputation(endpoint, serverKey, ip, userAgent, provider, actorId = 'anonymous', asn = '', path = '/') {
  const uaClass = /googlebot/i.test(userAgent) ? 'googlebot' : /bingbot/i.test(userAgent) ? 'bingbot' : '';
  const key = `${ip}:${provider}:${uaClass}:${actorId}:${asn}:${path}`; const cached = reputationCache.get(key);
  if (cached && cached.expiresAt > Date.now()) return cached.value;
  const value = await serverAction(endpoint, serverKey, { action: 'check-reputation', ip, userAgent, provider, actorId, asn, path });
  reputationCache.set(key, { value, expiresAt: Date.now() + 10000 });
  if (reputationCache.size > 10000) for (const [id, item] of reputationCache) if (item.expiresAt <= Date.now()) reputationCache.delete(id);
  return value;
}
function resolveClientIp(req, options) {
  if (typeof options.getClientIp === 'function') { const value = options.getClientIp(req); return typeof value === 'string' && value.length <= 64 ? value : ''; }
  return trustedClientIp(req) || '';
}
function getGeoHints(req) {
  const latitude = Number(req.headers?.['x-vercel-ip-latitude']); const longitude = Number(req.headers?.['x-vercel-ip-longitude']);
  const valid = Number.isFinite(latitude) && Number.isFinite(longitude) && latitude >= -90 && latitude <= 90 && longitude >= -180 && longitude <= 180;
  return { country: String(req.headers?.['x-vercel-ip-country'] || '').slice(0, 2), city: String(req.headers?.['x-vercel-ip-city'] || '').slice(0, 80), asn: String(req.headers?.['x-vercel-ip-as-number'] || '').slice(0, 24), ...(valid ? { latitude: Math.round(latitude * 10) / 10, longitude: Math.round(longitude * 10) / 10 } : {}) };
}
function requestHeader(req, name) { return req.headers?.[name] ?? req.headers?.[name.toLowerCase()]; }
function safeHeaders(headers) { const result = {}; for (const name of ['accept', 'content-type', 'user-agent', 'x-request-id']) if (headers?.[name] !== undefined) result[name] = String(headers[name]).slice(0, 180); return result; }

export function installScopedResponseReceiptGate(res, { maxBufferedBytes: configuredMaxBytes = 32 * 1024 * 1024, mode: gateMode = 'enforce', onMissingReceipt = null, route = '' } = {}) {
  if (!res || typeof res.end !== 'function' || res.__arixScopedReceiptGate) return;
  Object.defineProperty(res, '__arixScopedReceiptGate', { value: true });
  const originalEnd = res.end;
  const originalWrite = typeof res.write === 'function' ? res.write : null;
  const originalWriteHead = typeof res.writeHead === 'function' ? res.writeHead : null;
  const originalFlushHeaders = typeof res.flushHeaders === 'function' ? res.flushHeaders : null;
  const queued = [];
  const maxBufferedBytes = Math.max(4 * 1024 * 1024, Math.min(256 * 1024 * 1024, Number(configuredMaxBytes) || 32 * 1024 * 1024));
  const receiptPresent = () => hasScopedDataReceipt() || res.__arixScopedReceiptRecorded === true;
  let bufferedBytes = 0;
  let pendingHead = null;
  let flushed = false;
  let overflow = false;

  const applyPendingHeadersForInspection = (args) => {
    const extra = typeof args[1] === 'string' ? args[2] : args[1];
    try {
      if (Array.isArray(extra)) {
        for (let index = 0; index + 1 < extra.length; index += 2) res.setHeader?.(String(extra[index]), extra[index + 1]);
      } else if (extra && typeof extra === 'object') {
        for (const [name, value] of Object.entries(extra)) res.setHeader?.(name, value);
      }
    } catch { /* The original writeHead call remains authoritative at flush time. */ }
  };
  const isProtectedJson = () => Number(res.statusCode || 200) === 200
    && /application\/(?:[a-z0-9.+-]+\+)?json/i.test(String(res.getHeader?.('content-type') || ''));
  const flushHead = () => {
    if (flushed || !originalWriteHead) return;
    flushed = true;
    if (pendingHead) originalWriteHead.apply(res, pendingHead);
    else originalWriteHead.call(res, Number(res.statusCode || 200));
  };
  const asBuffer = (chunk, encoding) => {
    if (chunk === undefined || chunk === null) return null;
    if (Buffer.isBuffer(chunk)) return chunk;
    if (ArrayBuffer.isView(chunk)) return Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    return Buffer.from(String(chunk), typeof encoding === 'string' ? encoding : 'utf8');
  };
  const queueChunk = (chunk, encoding, callback) => {
    const bytes = asBuffer(chunk, encoding);
    if (bytes?.length) {
      bufferedBytes += bytes.length;
      if (bufferedBytes > maxBufferedBytes) overflow = true;
      else queued.push(bytes);
    }
    if (typeof callback === 'function') queued.push(callback);
  };
  const flushQueued = () => {
    for (const item of queued) {
      if (typeof item === 'function') item();
      else if (item.length) originalWrite?.call(res, item);
    }
    queued.length = 0;
  };
  const reject = (callback) => {
    res.statusCode = 500;
    try { res.removeHeader?.('Content-Length'); res.removeHeader?.('content-length'); } catch { /* Optional framework API. */ }
    res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
    res.setHeader?.('Cache-Control', 'no-store, max-age=0');
    res.setHeader?.('X-Content-Type-Options', 'nosniff');
    pendingHead = null;
    flushed = false;
    flushHead();
    const body = JSON.stringify({ error: overflow ? 'Scoped Data Response Too Large' : 'Unscoped Data Access Blocked' });
    queued.length = 0;
    return originalEnd.call(res, body, callback);
  };

  if (originalWriteHead) {
    res.writeHead = function arixScopedDeferredWriteHead(...args) {
      if (flushed) return originalWriteHead.apply(res, args);
      pendingHead = args;
      if (Number(args[0]) > 0) res.statusCode = Number(args[0]);
      if (typeof args[1] === 'string') res.statusMessage = args[1];
      applyPendingHeadersForInspection(args);
      // Headers are intentionally deferred until the first non-JSON write or
      // end(), so an unscoped JSON status/body can still be replaced atomically.
      return res;
    };
  }
  if (originalFlushHeaders) {
    res.flushHeaders = function arixScopedDeferredFlushHeaders() {
      if (isProtectedJson() && !receiptPresent()) return res;
      flushHead();
      return originalFlushHeaders.call(res);
    };
  }
  if (originalWrite) {
    res.write = function arixScopedGuardedWrite(chunk, encoding, callback) {
      if (typeof encoding === 'function') { callback = encoding; encoding = undefined; }
      if (!flushed && isProtectedJson() && !receiptPresent()) {
        queueChunk(chunk, encoding, callback);
        return !overflow;
      }
      flushHead();
      flushQueued();
      return originalWrite.call(res, chunk, encoding, callback);
    };
  }
  res.end = function arixScopedGuardedEnd(chunk, encoding, callback) {
    if (typeof chunk === 'function') { callback = chunk; chunk = undefined; encoding = undefined; }
    else if (typeof encoding === 'function') { callback = encoding; encoding = undefined; }
    if (!flushed && isProtectedJson()) {
      if (receiptPresent()) {
        flushHead();
        flushQueued();
        return originalEnd.call(res, chunk, encoding, callback);
      }
      queueChunk(chunk, encoding, null);
      if (!receiptPresent() || overflow) {
        if (gateMode === 'observe' && !overflow) {
          try { res.setHeader?.('X-Arix-Receipt-Gate', 'observe-missing-receipt'); } catch {}
          if (typeof onMissingReceipt === 'function') { try { onMissingReceipt({ route, at: new Date().toISOString() }); } catch {} }
          flushHead();
          flushQueued();
          return originalEnd.call(res, undefined, callback);
        }
        return reject(callback);
      }
      flushHead();
      flushQueued();
      return originalEnd.call(res, undefined, callback);
    }
    flushHead();
    flushQueued();
    return originalEnd.call(res, chunk, encoding, callback);
  };
}

export function createArixShield(options = {}) {
  const mode = options.mode === 'DRY_RUN' ? 'DRY_RUN' : 'ENFORCE'; const limit = Math.max(10, Math.min(10000, Number(options.rateLimitPerMinute) || 120)); const endpoint = String(options.endpoint ?? '').replace(/\/$/, ''); const serverKey = options.serverKey;
  if (!serverKey || !serverKey.startsWith('ARIX_SECRET_')) throw new Error('createArixShield requires the server-only ARIX_SECRET_ key.');
  if (Array.isArray(options.honeypotPaths) && options.honeypotPaths.length && !endpoint) throw new Error('Configured honeypotPaths require an ArixShield endpoint.');
  const useGlobalRateLimit = options.globalRateLimit !== false && Boolean(endpoint);
  if (useGlobalRateLimit && !endpoint) throw new Error('globalRateLimit requires an ArixShield endpoint.');
  const localBlockCache = new Map();
  const elite = options.eliteBundle || createEliteRuntimeBundle({ projectId: options.projectId || 'default', serverKey, mode, paranoiaLevel: options.paranoiaLevel, positiveContracts: options.positiveContracts, securityConfig: options.securityConfig, trustedBotKeys: options.trustedBotKeys, graphqlQuotaOptions: options.graphqlQuotaOptions, mcpOptions: options.mcpOptions, drrQuantum: options.drrQuantum, hardenedPrototypeLockdown: options.hardenedPrototypeLockdown === true });
  const rememberBlock = (key, milliseconds) => { localBlockCache.set(key, Date.now() + Math.max(1000, Math.min(30000, milliseconds || 3000))); if (localBlockCache.size > 10000) for (const [id, expires] of localBlockCache) if (expires <= Date.now()) localBlockCache.delete(id); };

  async function arixShieldMiddleware(req, res, next) {
    const started = Date.now();
    const method = String(req.method || 'GET').toUpperCase();
    let url = String(req.originalUrl || req.url || '/');
    let pathname = normalizeSecurityPath(url);
    stripFingerprintHeaders(res);
    if (!pathname) return sendDecision(res, 400, { error: 'Invalid or ambiguous request path.' });
    // P0: Strip untrusted internal Next.js/framework headers & reject forged subrequest bypasses (CVE-2025-29927)
    const strippedHeaders = elite.stripUntrustedInternalHeaders(req.headers || {});
    if (strippedHeaders.stripped.length > 0) {
      for (const hName of strippedHeaders.stripped) { try { delete req.headers[hName]; } catch {} }
      if (strippedHeaders.stripped.includes('x-middleware-subrequest')) {
        void elite.recordThreat({ actorId: resolveClientIp(req, options) || 'anonymous', ip: resolveClientIp(req, options), path: pathname, method, riskScore: 95, reason: 'NEXTJS_MIDDLEWARE_SUBREQUEST_BYPASS' });
        return sendDecision(res, 403, { error: 'Untrusted internal middleware header blocked.', code: 'NEXTJS_MIDDLEWARE_SUBREQUEST_BYPASS' });
      }
    }
    // P0: Web Cache Deception delimiter check & dynamic no-store headers
    if (elite.hasWebCacheDeceptionDelimiter(url)) {
      void elite.recordThreat({ actorId: resolveClientIp(req, options) || 'anonymous', ip: resolveClientIp(req, options), path: pathname, method, riskScore: 85, reason: 'WEB_CACHE_DECEPTION_DELIMITER' });
      return sendDecision(res, 400, { error: 'Ambiguous cache-deception path delimiter blocked.', code: 'WEB_CACHE_DECEPTION_DELIMITER' });
    }
    if (options.dynamicCacheNoStore !== false) {
      applyDynamicSecurityHeaders(res, { trustedTypes: options.trustedTypesCsp === true, scriptNonce: options.scriptNonce || '' });
    }
    // Attach wired elite runtime bundle + DB RASP helpers
    req.arixElite = elite;
    req.arixDb = elite.db;
    if (options.hideProductionSurface !== false && shouldHideProductionSurface(pathname)) return sendDecision(res, 404, { error: 'Not found.' });
    if (!res.__arixErrorScrubWrapped && typeof res.end === 'function' && (options.scrubErrors === true || (options.scrubErrors !== false && process.env.NODE_ENV === 'production'))) {
      res.__arixErrorScrubWrapped = true;
      const _origEnd = res.end.bind(res);
      res.end = function arixScrubbedEnd(chunk, encoding, cb) {
        if (typeof chunk === 'function') { cb = chunk; chunk = undefined; encoding = undefined; }
        else if (typeof encoding === 'function') { cb = encoding; encoding = undefined; }
        stripFingerprintHeaders(res);
        const status = Number(res.statusCode || 200);
        if (status >= 400 && chunk !== undefined && chunk !== null && !res.__arixOwnDecision) {
          const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
          const scrubbed = scrubErrorResponse({ statusCode: status, bodyText: text, contentType: String(res.getHeader?.('content-type') || 'application/json') });
          if (scrubbed.scrubbed) {
            try { res.removeHeader?.('content-length'); res.removeHeader?.('Content-Length'); } catch {}
            if (!String(res.getHeader?.('content-type') || '').toLowerCase().includes('text/html')) res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
            return _origEnd(scrubbed.bodyText, 'utf8', cb);
          }
        }
        return _origEnd(chunk, encoding, cb);
      };
    }
    const clientIp = resolveClientIp(req, options);
    const identityValue = typeof options.getIdentity === 'function' ? await options.getIdentity(req, { ip: clientIp, method, path: pathname }) : (req.user?.id ?? req.auth?.userId ?? '');
    const identity = sanitizeArixIdentity(identityValue, clientIp) || 'anonymous';
    // Anonymous requests must not collapse into one project-wide `anonymous` bucket.
    // Use a per-request actor until an authenticated identity or verified DPoP key exists.
    let securityActor = identity === 'anonymous' ? `anonymous:${randomUUID()}` : identity;
    let dpopVerified = false;
    let resourceCapabilityVerified = false;
    const rawBody = Buffer.isBuffer(req.rawBody) || req.rawBody instanceof Uint8Array ? req.rawBody : Buffer.isBuffer(req.body) ? req.body : null;
    const body = Buffer.isBuffer(req.body) ? req.body : (req.body ?? null);
    const bodyBytes = rawBody ? Buffer.from(rawBody) : body == null ? Buffer.alloc(0) : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    const maxBodyBytes = Math.max(1024, Math.min(262144, Number(options.maxBodyBytes) || 32768));
    if (Number(req.headers?.['content-length'] || 0) > maxBodyBytes || bodyBytes.length > maxBodyBytes) return sendDecision(res, 413, { error: 'Request body too large.' });

    let authContext = {};
    const authProvider = options.getAuthorizationContext || options.getAuthContext;
    if (typeof authProvider === 'function') {
      try { authContext = await authProvider(req, { ip: clientIp, identity, method, pathname }) || {}; }
      catch (error) { options.onPolicyError?.(error); return sendDecision(res, 403, { error: 'Authorization context could not be established.' }); }
    }
    // Capture the authenticated context before filling policy-compatible identity fallbacks.
    // The automatic Prisma scope adapter deliberately uses only these trusted context fields.
    const verifiedContextUserId = String(authContext.userId || authContext.ownerId || '').trim();
    let tenantId = String(authContext.tenantId || authContext.projectId || options.tenantId || options.projectId || '').trim();
    if (!tenantId && typeof options.getTenantIdentity === 'function') {
      try { tenantId = String(await options.getTenantIdentity(req, authContext) || '').trim(); }
      catch (error) { options.onPolicyError?.(error); return sendDecision(res, 403, { error: 'Tenant context could not be established.' }); }
    }
    const userId = String(verifiedContextUserId || (identity !== 'anonymous' ? identity : '')).trim();
    if (userId) securityActor = `user:${userId}`;
    authContext = { ...authContext, userId, tenantId, projectId: authContext.projectId || tenantId };
    const authorizationConfig = options.authorization || {};
    const configuredAuthRoutes = authorizationConfig.routes || options.authorizationMap || options.authorizationRoutes;
    const prodDefaultDeny = process.env.NODE_ENV === 'production' && Array.isArray(configuredAuthRoutes) && configuredAuthRoutes.length > 0 && authorizationConfig.defaultDenyMutations !== false;
    const authz = await authorizeRequest({ method, pathname, routes: configuredAuthRoutes, context: authContext, defaultDenyMutations: authorizationConfig.defaultDenyMutations === true || options.mutationTripwire === true || prodDefaultDeny, requireScopedPrecheck: options.mutationTripwire === true, preCheck: authorizationConfig.preCheck || options.authorizationPreCheck, request: req });
    if (!authz.allowed) return sendDecision(res, 403, { error: `Request authorization denied (${authz.reason || 'POLICY'}).` });
    const roles = authz.context?.roles || (Array.isArray(authContext.roles) ? authContext.roles : authContext.role ? [authContext.role] : []);

    let ownershipIdentity = null;
    if (options.capabilitySealing === true || options.responseOwnershipGuard === true) {
      let ownerValue = userId;
      if (typeof options.getOwnershipIdentity === 'function') {
        try { ownerValue = options.getOwnershipIdentity(req, { authContext, identity, ip: clientIp }); }
        catch (error) { options.onPolicyError?.(error); return sendDecision(res, 500, { error: 'Ownership identity could not be established.' }); }
        if (ownerValue && typeof ownerValue.then === 'function') return sendDecision(res, 500, { error: 'getOwnershipIdentity must be synchronous in the Node SDK.' });
      }
      const ownerId = String(ownerValue || '').trim();
      if (!ownerId || ownerId === clientIp || ownerId.toLowerCase() === 'anonymous' || !tenantId) return sendDecision(res, 500, { error: 'Capability sealing requires authenticated user and tenant identities.' });
      ownershipIdentity = { tenantId, userId: ownerId };
    }

    const writePolicy = authorizationConfig.allowedWriteFields || options.allowedWriteFields;
    let workingBody = body;
    if (writePolicy && workingBody && typeof workingBody === 'object' && !Buffer.isBuffer(workingBody)) {
      workingBody = filterWriteFields(workingBody, writePolicy, roles); req.body = workingBody;
    }
    let arrayFields = [];
    if (options.openapiDocument) {
      const operation = options.openapiDocument.paths?.[pathname]?.[method.toLowerCase()];
      const params = [...(options.openapiDocument.paths?.[pathname]?.parameters || []), ...(operation?.parameters || [])];
      arrayFields = params.filter((param) => String(param.in).toLowerCase() === 'query' && param.schema?.type === 'array').map((param) => String(param.name).toLowerCase());
    }
    if (options.capabilitySealing === true) {
      const rewritten = rewriteCapabilityRequest(url, workingBody, ownershipIdentity, { idPattern: options.capabilityIdPattern, method, arrayQueryFields: arrayFields });
      resourceCapabilityVerified = rewritten.capabilityVerified === true;
      if (rewritten.invalid) return sendDecision(res, 403, { error: 'Invalid or user-mismatched resource capability.' });
      workingBody = rewritten.body; req.body = workingBody;
      url = rewritten.url; req.url = rewritten.url; req.originalUrl = rewritten.url; pathname = normalizeSecurityPath(url);
      if (!pathname) return sendDecision(res, 403, { error: 'Invalid resource path.' });
      try { req.query = Object.fromEntries(new URLSearchParams(url.split('?')[1] || '')); } catch { return sendDecision(res, 400, { error: 'Invalid query parameters.' }); }
    }
    // P0: Parse-once canonical frozen body (anti-WAFFLED parity)
    try {
      const canonicalParsed = elite.parseOnceCanonicalBody({ rawBody: rawBody || bodyBytes, body: workingBody, contentType: req.headers?.['content-type'] || '' });
      req.arixBody = canonicalParsed.value;
    } catch (canonErr) {
      void elite.recordThreat({ actorId: securityActor, ip: clientIp, path: pathname, method, riskScore: 85, reason: canonErr?.code || 'CANONICAL_PARSE_FAILED' });
      return sendDecision(res, 400, { error: 'Canonical request body parity check failed.', code: canonErr?.code || 'CANONICAL_PARSE_FAILED' });
    }
    // P0: Default-on Positive API Contracts before WAF (Tier 0) + Stability-gated Shadow Schema Learning
    const matchedContract = elite.matchPositiveContract(method, pathname);
    if (matchedContract) {
      const contractCheck = matchedContract.check({ method, url, headers: req.headers, body: req.arixBody ?? workingBody, rawBody: rawBody || bodyBytes, params: req.params || {} });
      if (!contractCheck.allowed) {
        void elite.recordThreat({ actorId: securityActor, ip: clientIp, path: pathname, method, riskScore: 80, reason: 'POSITIVE_CONTRACT_VIOLATION', findings: contractCheck.findings });
        return sendDecision(res, contractCheck.status || 400, { error: 'Request violates compiled positive API contract.', findings: contractCheck.findings });
      }
    } else if (req.arixBody && typeof req.arixBody === 'object') {
      elite.shadowSchemaLearner.observe({ method, path: pathname, body: req.arixBody, now: started });
    }
    // P0: RSC Flight payload inspection (CVE-2025-55182 / React2Shell)
    if (req.headers?.['next-action'] || /text\/x-component/i.test(String(req.headers?.['content-type'] || ''))) {
      const rscFindings = elite.inspectRscFlightPayload({ headers: req.headers, rawBody: rawBody || bodyBytes, body: workingBody });
      if (rscFindings.length > 0 && mode !== 'DRY_RUN') {
        void elite.recordThreat({ actorId: securityActor, ip: clientIp, path: pathname, method, riskScore: 98, reason: 'RSC_FLIGHT_EXPLOIT', findings: rscFindings });
        return sendDecision(res, 403, { error: 'Malicious React Server Components Flight payload blocked.', findings: rscFindings });
      }
    }
    // P1: GraphQL per-resolver & alias/batch operation quotas
    if (/\/graphql(?:\/|$)/i.test(pathname) && req.arixBody && typeof req.arixBody === 'object') {
      const gqlCheck = elite.graphqlQuotaGuard.evaluate(req.arixBody);
      if (!gqlCheck.allowed && mode !== 'DRY_RUN') {
        void elite.recordThreat({ actorId: securityActor, ip: clientIp, path: pathname, method, riskScore: 75, reason: gqlCheck.reason || 'GRAPHQL_QUOTA_EXCEEDED' });
        return sendDecision(res, 429, { error: 'GraphQL per-resolver or batch operation quota exceeded.', code: gqlCheck.reason });
      }
    }
    // P1: Uploaded file security inspection (image/zip/pdf/office) when binary upload present
    const ctLower = String(req.headers?.['content-type'] || '').toLowerCase();
    if (rawBody && rawBody.length > 0 && (ctLower.includes('application/pdf') || ctLower.includes('application/zip') || ctLower.startsWith('image/') || ctLower.includes('officedocument') || ctLower.includes('xml'))) {
      const fileVerdict = elite.inspectUploadedFile(rawBody, { contentType: ctLower, filename: String(req.headers?.['x-file-name'] || '') });
      if (!fileVerdict.allowed && mode !== 'DRY_RUN') {
        void elite.recordThreat({ actorId: securityActor, ip: clientIp, path: pathname, method, riskScore: 90, reason: 'MALICIOUS_FILE_UPLOAD' });
        return sendDecision(res, 400, { error: 'Uploaded file failed security inspection.', kind: fileVerdict.kind });
      }
    }
    // P1: Disposable email classification on signup/register routes when enabled or policy requires
    if (/\/(?:signup|register)(?:\/|$)/i.test(pathname) && req.arixBody && typeof req.arixBody.email === 'string') {
      const emailClass = elite.classifyEmailAddress(req.arixBody.email);
      req.arixEmailRisk = emailClass;
      if (options.blockDisposableEmail === true && emailClass.disposable && mode !== 'DRY_RUN') {
        return sendDecision(res, 400, { error: 'Disposable email addresses are not permitted.', code: 'DISPOSABLE_EMAIL_BLOCKED' });
      }
    }
    // P1: Fair tenant DRR scheduler & runtime guard
    const drrResult = elite.drrScheduler.schedule(tenantId || clientIp || 'anonymous', 1);
    if (!drrResult.allowed && options.enforceDrr === true) {
      return sendDecision(res, 429, { error: 'Tenant fair-scheduling burst budget exceeded.', code: 'DRR_QUOTA_EXCEEDED' });
    }
    // P1: AI Agent tempo & RFC 9421 cryptographic bot auth
    const botSigHeader = req.headers?.['signature'] && req.headers?.['signature-input'];
    if (botSigHeader) {
      const rfc9421 = elite.verifyRfc9421BotSignature({ method, url, headers: req.headers });
      req.arixVerifiedBot = rfc9421.verified ? rfc9421 : null;
    }
    req.arixAiTempo = elite.aiTempoDetector.record({ actorId: securityActor, userAgent: String(req.headers?.['user-agent'] || ''), path: pathname, now: started });
    const inspection = inspectRequest({ method, url, headers: req.headers, rawHeaders: req.rawHeaders, httpVersion: req.httpVersion, body: workingBody, rawBody: rawBody || bodyBytes, contentLength: req.headers?.['content-length'], maxBodyBytes, maxLeafBytes: options.maxLeafBytes ?? 4096, maxRichTextLeafBytes: options.maxRichTextLeafBytes ?? 262144, allowSafeDottedKeys: options.allowSafeDottedKeys === true, allowedLongFields: options.allowedLongFields ?? [], allowedQueryArrayFields: arrayFields, paranoiaLevel: options.paranoiaLevel, executionPL: options.executionPL, blockingPL: options.blockingPL, scopedExclusions: options.scopedExclusions, isShadowOnboarding: options.isShadowOnboarding === true, production: process.env.NODE_ENV === 'production' });
    const cgnatIdentity = elite.resolveCgnatSafeIdentityKey({ userId, dpopJkt: req.arixDpop?.jkt || '', sessionId: String(req.headers?.['x-session-id'] || ''), ip: clientIp });
    req.arixCgnatIdentity = cgnatIdentity;
    req.arixNormalizeError = elite.normalizeErrorOracleResponse;
    if (inspection.findings.some((item) => ['HTTP_SMUGGLING_HEADERS', 'HTTP_HEADER_INJECTION', 'HTTP2_CONNECTION_SPECIFIC_HEADER', 'DUPLICATE_HEADER', 'JSON_DUPLICATE_KEY', 'JSON_CASE_COLLISION_KEY', 'NFKC_IDENTIFIER_MUTATION', 'HTTP_PARAMETER_POLLUTION', 'URL_PATH_NORMALIZATION', 'JSON_MALFORMED', 'XML_DTD_XXE', 'GRAPHQL_CIRCULAR_FRAGMENT', 'GRAPHQL_PROTOTYPE_ALIAS'].includes(item.id))) return sendDecision(res, 400, { error: 'Request parser consistency check failed.' });
    if (options.strictOpenApi === true && options.openapiDocument) {
      const valid = validateOpenApiRequest(options.openapiDocument, { method, url, headers: req.headers, body: workingBody });
      if (!valid.valid) return sendDecision(res, 400, { error: 'Request does not match the declared OpenAPI contract.' });
    }
    const blockActor = identity === 'anonymous' && !userId ? cgnatIdentity.key : securityActor;
    const cacheKey = `${blockActor}:${method}:${pathname}`; const cachedUntil = localBlockCache.get(cacheKey) || 0;
    if (cachedUntil > Date.now()) return sendDecision(res, 429, { error: 'Request temporarily rate-limited by ArixShield.', retryAfterMs: cachedUntil - Date.now() });
    if (cachedUntil) localBlockCache.delete(cacheKey);
    let policy = { mode, rateLimitPerMinute: limit, blockDatacenterAsn: false, threatFeedEnabled: true };
    let policyDegraded = false;
    const lkgKey = endpoint ? `${endpoint}:${String(serverKey || '').slice(-10)}` : '';
    try {
      const fetched = await remotePolicy(endpoint, serverKey);
      if (fetched && lkgKey) {
        lkgPolicyCache.set(lkgKey, { policy: fetched, expiresAt: Date.now() + LKG_POLICY_TTL_MS });
      }
      policy = { ...policy, ...(fetched ?? {}) };
    }
    catch (error) {
      options.onTelemetryError?.(error);
      const lkg = lkgKey ? lkgPolicyCache.get(lkgKey) : null;
      const hasValidLkg = Boolean(lkg && lkg.expiresAt > Date.now());
      const safeReadMethod = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
      if (hasValidLkg && options.failClosedPolicy !== true) {
        policy = { ...policy, ...lkg.policy };
        policyDegraded = true;
        res.setHeader?.('X-Arix-Degraded-Mode', 'lkg-policy-cache');
      } else {
        const routeFailPolicy = elite.resolveRouteFailurePolicy({ method, path: pathname, explicitFailClosed: options.failClosedPolicy });
        const mustFailClosed = routeFailPolicy.failClosed;
        if (mustFailClosed) return sendDecision(res, 503, { error: 'ArixShield policy service is unavailable.' });
        policyDegraded = true;
        res.setHeader?.('X-Arix-Degraded-Mode', 'local-fallback');
      }
    }

    if (policy.deceptionEnabled !== false && isHoneypotPath(pathname, options.honeypotPaths)) {
      if (!endpoint || !serverKey) return sendDecision(res, 404, { error: 'Not found.' });
      try {
        const trap = await serverAction(endpoint, serverKey, { action: 'honeypot', path: pathname, method, actorId: securityActor, ip: clientIp, ja4: process.env.VERCEL === '1' ? String(req.headers?.['x-vercel-ja4-digest'] || '').slice(0, 160) : '' });
        return sendDecision(res, 200, trap);
      } catch (error) { options.onTelemetryError?.(error); return sendDecision(res, 404, { error: 'Not found.' }); }
    }

    let flowState = null;
    if (options.workflow?.enabled === true) {
      const snapshot = securitySnapshotCache.get(`${endpoint}:${serverKey.slice(-10)}`);
      const flowProjectId = String(options.projectId || snapshot?.projectId || authContext.projectId || tenantId || '');
      flowState = await validateWorkflowRequest({
        config: options.workflow, method, pathname, headers: req.headers,
        projectId: flowProjectId, tenantId, actorId: userId || identity,
        consumeNonce: async (nonce) => (await serverAction(endpoint, serverKey, { action: 'consume-flow', nonce })).consumed === true
      });
      if (!flowState.valid) return sendDecision(res, flowState.unavailable ? 503 : 403, { error: 'Signed workflow step validation failed.' });
      if (flowState.matched) {
        if (flowState.ticket) res.setHeader?.('X-Arix-Flow', flowState.ticket);
        else if (flowState.complete) res.setHeader?.('X-Arix-Flow', '');
      }
    }
    const clearanceActive = (options.botProtection?.enabled === true || (Boolean(endpoint) && options.botProtection !== false)) && routeRequiresClearance(pathname, options.botProtection);
    if (clearanceActive) {
      const snapshot = securitySnapshotCache.get(`${endpoint}:${serverKey.slice(-10)}`);
      const projectId = String(options.projectId || snapshot?.projectId || authContext.projectId || tenantId || (serverKey ? `prj_${hashHex(serverKey).slice(0, 16)}` : ''));
      const proto = String(req.headers?.['x-forwarded-proto'] || req.protocol || 'https').split(',')[0].trim() === 'http' ? 'http' : 'https';
      const host = String(req.headers?.host || req.headers?.[':authority'] || req.hostname || 'localhost').replace(/[\r\n]/g, '');
      if (!projectId || !host) return sendDecision(res, 503, { error: 'ArixShield project identity or request host is unavailable.' });
      if (Number(req.headers?.['content-length'] || 0) > 0 && !rawBody) return sendDecision(res, 400, { error: 'Request-bound DPoP requires a raw-body parser hook (req.rawBody).'});
      let absoluteUrl;
      try {
        absoluteUrl = new URL(req.originalUrl || req.url || '/', `${proto}://${host}`).href;
      } catch {
        return sendDecision(res, 400, { error: 'Invalid request host or URL.' });
      }
      const clearance = await validateClearanceRequest({ headers: req.headers, method, url: absoluteUrl, bodyBytes: rawBody || new Uint8Array(), projectId, clientIp, botProtection: options.botProtection || {}, consumeSingleUse: async (nonce) => (await serverAction(endpoint, serverKey, { action: 'consume-clearance', nonce })).consumed === true, consumeProofReplay: async (nonce) => (await serverAction(endpoint, serverKey, { action: 'consume-dpop', nonce })).consumed === true });
      if (!clearance.valid) return sendDecision(res, clearance.unavailable ? 503 : 403, { error: 'Valid single-use browser clearance and request-bound DPoP are required.' });
      dpopVerified = true;
      if (identity === 'anonymous' && !userId && clearance.thumbprint) securityActor = `device:${clearance.thumbprint}`;
    }

    const abuseEnabled = options.abuseProtection === true || (options.abuseProtection !== false && policy.abuseProtectionEnabled === true);
    const reputationEnabled = options.reputationProtection === true || (options.reputationProtection !== false && policy.threatFeedEnabled !== false);
    const shadowCatalogEnabled = options.shadowApiCatalog === true || (options.shadowApiCatalog !== false && policy.shadowApiCatalogEnabled === true);
    const geoVelocityEnabled = options.geoVelocityProtection === true || (options.geoVelocityProtection !== false && policy.geoVelocityEnabled === true);
    const forensicEnabled = options.forensicReplay === true || (options.forensicReplay !== false && policy.forensicReplayEnabled === true);
    if (endpoint && (abuseEnabled || (Array.isArray(options.honeypotPaths) && options.honeypotPaths.length > 0))) {
      const snapshotDenied = snapshotBlocks(endpoint, serverKey, securityActor, clientIp);
      if (snapshotDenied === true) { rememberBlock(cacheKey, 30000); return sendDecision(res, 429, { error: 'ArixShield credential-abuse backoff is active.', snapshot: true }); }
      if (snapshotDenied === null) {
        try { const abuse = await serverAction(endpoint, serverKey, { action: 'check-abuse', actorId: securityActor, ip: clientIp }); if (abuse.blocked) { rememberBlock(cacheKey, abuse.retryAfterMs); return sendDecision(res, 429, { error: 'ArixShield credential-abuse backoff is active.', retryAfterMs: abuse.retryAfterMs }); } }
        catch (error) { options.onTelemetryError?.(error); if (options.failClosedAbuse === true) return sendDecision(res, 503, { error: 'ArixShield abuse service is unavailable.' }); }
      }
    }
    if (endpoint && reputationEnabled && clientIp) {
      try {
        const asn = String(req.headers?.['x-vercel-ip-as-number'] || '').slice(0, 16);
        const result = await cachedReputation(endpoint, serverKey, clientIp, String(req.headers?.['user-agent'] || '').slice(0, 240), options.trustedProvider || '', securityActor, asn, pathname);
        const verifiedCrawler = result.crawler?.verified === true || result.configuredProvider?.verified === true;
        const enforce = policy.mode !== 'DRY_RUN' && mode !== 'DRY_RUN';
        if (!verifiedCrawler && enforce && result.action === 'block') { rememberBlock(cacheKey, 5000); return sendDecision(res, 403, { error: 'Request blocked by actor-specific ArixShield reputation policy.', threatConfidence: result.threatConfidence }); }
        if (!verifiedCrawler && enforce && result.action === 'challenge') return sendDecision(res, 428, { error: 'Additional verification is required.', stepUpRequired: true, challengeType: 'browser-clearance', threatConfidence: result.threatConfidence, staleFeedWarning: result.staleFeedWarning === true });
        const humanOnly = /\/(?:login|signup|checkout)(?:\/|$)/i.test(pathname);
        if (enforce && policy.blockDatacenterAsn && humanOnly && DATA_CENTER_ASNS.has(asn) && (!identity || identity.toLowerCase() === 'anonymous')) return sendDecision(res, 428, { error: 'Additional verification is required for this anonymous datacenter request.', stepUpRequired: true, challengeType: 'browser-clearance', threatConfidence: 20 });
        req.arixShieldGoodBot = verifiedCrawler ? (result.crawler?.provider || result.configuredProvider?.provider || null) : null;
        req.arixShieldThreatConfidence = Number(result.threatConfidence) || 0;
        req.arixShieldStaleThreatFeeds = result.staleFeedWarning === true ? (result.reputation?.staleFeeds || []) : [];
      } catch (error) { options.onTelemetryError?.(error); if (options.failClosedReputation === true) return sendDecision(res, 503, { error: 'ArixShield reputation service is unavailable.' }); }
    }
    const baseQuotaLimit = Math.max(10, Math.min(10000, Number(policy.rateLimitPerMinute) || limit));
    // DPoP is server-verified. Authenticated + device-bound sessions get the
    // highest elastic burst; anonymous device-bound sessions get a smaller burst.
    const trustMultiplier = dpopVerified ? (userId ? 4 : 2.5) : 1;
    const quotaLimit = Math.max(10, Math.min(10000, Math.floor(baseQuotaLimit * trustMultiplier)));
    let requestedWeight = options.rateLimitWeight ?? 1; const weightProvider = options.getRateLimitWeight || (typeof requestedWeight === 'function' ? requestedWeight : null);
    if (weightProvider) { try { requestedWeight = await weightProvider(req, { body: workingBody, identity, ip: clientIp, method, path: pathname, policy }); } catch (error) { options.onPolicyError?.(error); if (options.failClosedRateLimitWeight === true) return sendDecision(res, 503, { error: 'ArixShield quota weight could not be calculated.' }); requestedWeight = 1; } }
    const weight = Math.max(1, Math.min(quotaLimit, Math.ceil(Number(requestedWeight) || 1)));
    const dimensions = quotaDimensions({ actor: securityActor, subnet: formatIpPrefix(clientIp), tenant: tenantId || options.projectId || endpoint, method, pathname, limit: quotaLimit });
    const localDimensions = buildLocalQuotaDimensions({
      scope: `${endpoint}\0${String(serverKey || '')}\0${tenantId || options.projectId || options.tenantId || ''}`,
      identity, actorIdentity: securityActor, authenticated: Boolean(userId || identity !== 'anonymous'),
      networkIp: clientIp, method, pathname, dpopVerified, actorLimit: quotaLimit, routeLimit: quotaLimit,
      networkLimit: Math.max(quotaLimit, Math.min(100000, Math.floor(Number(options.anonymousNetworkRateLimitPerMinute) || baseQuotaLimit * 10)))
    });
    let quota;
    const isPriorityActor = Boolean(userId || dpopVerified);
    try { quota = (useGlobalRateLimit && !policyDegraded) ? await distributedTokenBucket({ endpoint, serverKey, scope: `${securityActor}:${method}:${pathname}`, algorithm: options.rateLimitAlgorithm ?? 'TOKEN_BUCKET', limit: quotaLimit, windowMs: options.rateLimitWindowMs ?? 60000, weight, dimensions }) : processLocalQuotaStore.consume(localDimensions, options.rateLimitWindowMs ?? 60000, weight, Date.now(), { priority: isPriorityActor }); }
    catch (error) {
      options.onTelemetryError?.(error);
      const safeReadMethod = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
      if (safeReadMethod && options.failClosedQuota !== true && options.requireOutagePow !== true) {
        res.setHeader?.('X-Arix-Degraded-Mode', 'local-fallback');
        quota = processLocalQuotaStore.consume(localDimensions, options.rateLimitWindowMs ?? 60000, weight, Date.now(), { priority: isPriorityActor });
      } else {
      const lowRiskRead = method === 'GET' && /\/(?:docs|catalog)(?:\/|$)/i.test(pathname);
      if (!lowRiskRead) return sendDecision(res, 503, { error: 'ArixShield distributed quota service is unavailable.' });
      const challenge = requestHeader(req, 'x-arix-outage-pow');
      const outageProject = String(options.projectId || `${endpoint}:${hashHex(serverKey).slice(0, 24)}` || 'default');
      const outageRequester = formatIpPrefix(clientIp) || 'unknown';
      const outageWindowMs = options.rateLimitWindowMs ?? 60000;
      const outageProof = await verifyOutageProof(challenge, method, pathname, {
        projectId: outageProject,
        requesterKey: outageRequester,
        quotaKey: `${outageProject}:${outageRequester}:${identity}:degraded-read`,
        limit: quotaLimit,
        windowMs: outageWindowMs
      });
      if (!outageProof.valid) {
        if (outageProof.reason === 'OUTAGE_LOCAL_QUOTA') return sendDecision(res, 429, { error: 'Degraded-mode read quota exceeded.' });
        if (['OUTAGE_REPLAY_CAPACITY', 'OUTAGE_QUOTA_STORE_CAPACITY'].includes(outageProof.reason)) return sendDecision(res, 503, { error: 'Degraded-mode local protection is at capacity.' });
        if (outageProof.reason === 'OUTAGE_POW_REPLAY') return sendDecision(res, 429, { error: 'The degraded-mode proof has already been used.' });
        const issued = await makeOutageChallenge({ method, pathname, difficulty: options.outagePowDifficulty ?? 12, projectId: outageProject, requesterKey: outageRequester });
        return sendDecision(res, 428, { error: 'Control plane unavailable; proof-of-work required.', challenge: issued });
      }
      quota = outageProof.quota;
      }
    }
    const findings = [...inspection.findings];
    if (shadowCatalogEnabled && options.openapiDocument && !isOpenApiOperation(options.openapiDocument, method, pathname)) findings.push({ id: 'SHADOW_API_ROUTE', category: 'SHADOW_API', severity: 'medium', detail: `Observed route is not declared in the supplied OpenAPI document: ${method} ${pathname}`.slice(0, 180) });
    if (options.schema && !['GET', 'HEAD'].includes(method)) { const validation = validatePayloadSchema(workingBody, options.schema); if (!validation.valid) findings.unshift({ id: 'SCHEMA_VALIDATION', category: 'SCHEMA', severity: 'high', detail: validation.errors.slice(0, 3).join('; ').slice(0, 180) }); }
    if (options.requestDlp === true && workingBody && typeof workingBody === 'object' && !Buffer.isBuffer(workingBody) && /application\/json/i.test(String(req.headers?.['content-type'] || ''))) {
      try { const redacted = redactSensitiveText(JSON.stringify(workingBody)); if (redacted.detected.length) { req.body = JSON.parse(redacted.text); findings.unshift({ id: 'REQUEST_DLP_REDACTED', category: 'DLP', severity: 'info', detail: `Redacted request fields matching: ${redacted.detected.slice(0, 8).join(', ')}.` }); } }
      catch (error) { options.onDlpError?.(error); }
    }
    if (!quota.allowed) findings.unshift({ id: 'LOCAL_RATE_LIMIT', category: 'RATE_LIMIT', severity: 'high', detail: 'Configured per-identity quota exceeded.' });
    const humanOnly = /\/(?:login|signup|checkout)(?:\/|$)/i.test(pathname); const asn = String(req.headers?.['x-vercel-ip-as-number'] ?? '');

    const effectiveMode = policy.mode === 'DRY_RUN' || mode === 'DRY_RUN' ? 'DRY_RUN' : 'ENFORCE';
    const enforceableFindings = findings.filter((finding) => !['SHADOW_API', 'DLP', 'OBSERVED_RICH_TEXT'].includes(finding.category));
    if (enforceableFindings.length > 0 && effectiveMode === 'ENFORCE') {
      const primaryRuleId = enforceableFindings[0]?.id || 'WAF_BLOCK';
      const blockStatus = findings.some((finding) => finding.category === 'RATE_LIMIT') ? 429 : 403;
      const registeredCanary = blockStatus !== 429 && elite.canaryRollbackController.getRuleState(primaryRuleId);
      const canaryState = registeredCanary
        ? elite.canaryRollbackController.recordOutcome(primaryRuleId, { authenticated: Boolean(userId), blocked: true, statusCode: blockStatus, now: Date.now() })
        : { mode: 'ENFORCE' };
      if (canaryState.mode !== 'SHADOW') {
        const retry = findings.some((finding) => finding.category === 'RATE_LIMIT') ? (quota.retryAfterMs || 3000) : 0; if (retry) rememberBlock(cacheKey, retry);
        if (endpoint) serverAction(endpoint, serverKey, { action: 'server-event', type: 'SDK_THREAT_BLOCK', blocked: true, path: pathname, method, riskScore: inspection.riskScore, findings: findings.slice(0, 20), userId: securityActor }).catch((error) => options.onTelemetryError?.(error));
        void elite.recordThreat({ actorId: securityActor, ip: clientIp, path: pathname, method, riskScore: inspection.riskScore, findings: findings.slice(0, 20), reason: 'WAF_BLOCK' });
        const burstVerdict = elite.mutationBurstDetector.record({ actorId: cgnatIdentity.key, method, route: pathname, statusCode: blockStatus, payload: rawBody ? rawBody.toString('utf8') : workingBody, findings: enforceableFindings, now: Date.now() });
        if (burstVerdict.action === 'QUARANTINE_SHADOW_TWIN' && options.enableOracleDenial !== false) {
          res.setHeader?.('X-Arix-Oracle-Mode', 'shadow-twin');
          const synthStatus = burstVerdict.syntheticStatus === 200 ? 200 : 404;
          return sendDecision(res, synthStatus, synthStatus === 200 ? { ok: true, items: [] } : { error: 'Not found.' });
        }
        if (retry) res.setHeader?.('Retry-After', String(Math.max(1, Math.ceil(retry / 1000))));
        return sendDecision(res, blockStatus, { error: 'Request blocked by ArixShield local policy.', riskScore: inspection.riskScore, findings: findings.slice(0, 20) });
      }
    }

    let concurrencyLease = null;
    const expensiveRoute = options.concurrency === true || (Array.isArray(options.concurrencyPaths) && isHoneypotPath(pathname, options.concurrencyPaths)) || /\/(?:ai|video|research|llm)(?:\/|$)/i.test(pathname);
    if (expensiveRoute && endpoint) {
      const requestId = randomUUID(); const actorHash = hashHex(`${tenantId || endpoint}:${securityActor}`);
      try { const acquired = await serverAction(endpoint, serverKey, { action: 'acquire-concurrency', actorHash, requestId, maximum: Math.max(1, Math.min(20, Number(options.maxConcurrency) || 3)), ttlMs: options.concurrencyTtlMs || 120000 }); if (!acquired.ok) return sendDecision(res, 429, { error: 'ArixShield concurrent request limit exceeded.' }); concurrencyLease = { actorHash, requestId }; }
      catch (error) { options.onPolicyError?.(error); return sendDecision(res, 503, { error: 'ArixShield concurrency control is unavailable.' }); }
    }
    let released = false;
    const release = async () => { if (released || !concurrencyLease) return; released = true; try { await serverAction(endpoint, serverKey, { action: 'release-concurrency', ...concurrencyLease }, 1200); } catch (error) { options.onPolicyError?.(error); } };
    if (concurrencyLease && typeof res.once === 'function') { res.once('finish', () => { void release(); }); res.once('close', () => { void release(); }); }

    if ((options.responseDlp === true || options.responseOwnershipGuard === true || options.capabilitySealing === true || options.restrictedReadFields || authorizationConfig.restrictedReadFields) && typeof res.json === 'function') {
      const originalJson = res.json.bind(res);
      res.json = function arixSecureJson(payload) {
        let output = payload;
        try {
          if (options.responseOwnershipGuard === true && ownershipIdentity) {
            const mismatch = findOwnershipMismatch(output, ownershipIdentity, options.ownershipFields);
            if (mismatch) { res.statusCode = 403; if (endpoint) serverAction(endpoint, serverKey, { action: 'honeypot', path: pathname, method, actorId: securityActor, ip: clientIp }).catch((error) => options.onTelemetryError?.(error)); return originalJson({ error: 'ArixShield blocked a response with mismatched resource ownership.' }); }
          }
          const readFieldPolicy = authorizationConfig.restrictedReadFields || options.restrictedReadFields;
          if (readFieldPolicy) output = filterReadFields(output, readFieldPolicy, roles);
          if (options.capabilitySealing === true && output && typeof output === 'object') output = sealResourceIdsInPayload(output, ownershipIdentity, 0, options.capabilityReadMode || 'read');
          if (options.responseDlp === true) { const redacted = redactSensitiveText(JSON.stringify(output)); if (redacted.detected.length) output = JSON.parse(redacted.text); }
        } catch (error) { options.onPolicyError?.(error); res.statusCode = 500; return originalJson({ error: 'ArixShield response security processing failed.' }); }
        return originalJson(output);
      };
    }
    req.arixShield = { allowed: true, mode: effectiveMode, riskScore: inspection.riskScore, findings, remaining: quota.remaining, goodBot: req.arixShieldGoodBot ?? null };
    req.arixContext = {
      userId, tenantId, roles,
      authorize: async (args = {}) => (await authorizeRequest({ method: args.method || method, pathname: args.pathname || pathname, routes: args.routes || authorizationConfig.routes || options.authorizationMap || options.authorizationRoutes, context: authContext, defaultDenyMutations: options.mutationTripwire === true, requireScopedPrecheck: options.mutationTripwire === true, preCheck: args.preCheck || authorizationConfig.preCheck || options.authorizationPreCheck, request: req })).allowed,
      scopeQuery: (query, args = {}) => {
        const scoped = scopeQuery(query, authContext, args);
        res.__arixScopedReceiptRecorded = true;
        return scoped;
      }
    };
    req.arixShieldQuota = { estimatedWeight: weight, limit: quotaLimit, baseLimit: baseQuotaLimit, trustMultiplier, remaining: quota.remaining, dimensions };
    res.setHeader?.('X-RateLimit-Limit', String(quotaLimit));
    res.setHeader?.('X-RateLimit-Remaining', String(Math.max(0, Number(quota.remaining) || 0)));
    res.setHeader?.('X-RateLimit-Reset', String(Math.ceil((Number(quota.resetAt) || (Date.now() + (quota.retryAfterMs || 0))) / 1000)));
    res.setHeader?.('X-Arix-Trust-Multiplier', String(trustMultiplier));
    if (flowState?.matched) req.arixFlow = { workflowId: flowState.workflowId, step: flowState.complete ? 'complete' : 'issued' };
    const shouldRecordOutcome = endpoint && (options.reportAllRequests === true || abuseEnabled || shadowCatalogEnabled || geoVelocityEnabled || forensicEnabled || findings.length > 0);
    if (shouldRecordOutcome && typeof res.once === 'function') res.once('finish', () => {
      const geo = getGeoHints(req); const actualCost = Number(res.getHeader?.('x-arix-actual-cost') || 0);
      if (Number.isFinite(actualCost) && actualCost > 0 && actualCost <= 1000000) {
        const delta = Math.max(0, Math.ceil(actualCost - Number(weight || 0)));
        if (delta > 0) serverAction(endpoint, serverKey, { action: 'check-limit', scope: `${identity}:${method}:${pathname}:actual-cost`, algorithm: options.rateLimitAlgorithm || 'TOKEN_BUCKET', limit: quotaLimit, windowMs: options.rateLimitWindowMs || 60000, weight: Math.min(delta, 10000), dimensions }).catch((error) => options.onPolicyError?.(error));
        serverAction(endpoint, serverKey, { action: 'record-cost', actualCost }).catch((error) => options.onPolicyError?.(error));
      }
      const event = { action: 'record-outcome', actorId: securityActor, userId: securityActor, ip: clientIp, path: pathname, method, status: res.statusCode, latencyMs: Date.now() - started, resourceCapabilityVerified, ...geo, safeHeaders: safeHeaders(req.headers), findings: findings.slice(0, 20) };
      serverAction(endpoint, serverKey, event, 2500).catch((error) => options.onTelemetryError?.(error));
    });
    const scopedReceiptExempt = authz.rule?.authenticated === false || authz.rule?.public === true || authz.rule?.scopedReceiptExempt === true;
    return runWithArixContext({ userId: verifiedContextUserId, tenantId, roles, permissions: authz.context?.permissions || [], method, path: pathname }, () => {
      if (options.requireScopedDataReceipt === true && !scopedReceiptExempt) {
        installScopedResponseReceiptGate(res, {
          maxBufferedBytes: options.maxScopedResponseBytes,
          mode: options.receiptGateMode === 'observe' ? 'observe' : 'enforce',
          onMissingReceipt: options.onMissingReceipt || null,
          route: pathname
        });
      }
      return next();
    });
  }
  arixShieldMiddleware.elite = elite;
  return arixShieldMiddleware;
}

export async function reportEvent({ endpoint, serverKey, type = 'APP_EVENT', path = '/', method = 'GET', blocked = false, riskScore = 0, findings = [], userId = 'anonymous' }) {
  if (!endpoint || !serverKey?.startsWith('ARIX_SECRET_')) throw new Error('ArixShield endpoint and server key are required.'); return serverAction(endpoint, serverKey, { action: 'server-event', type, path, method, blocked, riskScore, findings, userId }, 4000);
}
export async function reportResponseOutcome({ endpoint, serverKey, actorId = 'anonymous', ip = '', path = '/', method = 'GET', status = 200, latencyMs = 0, geo = {}, findings = [] }) {
  if (!endpoint || !serverKey?.startsWith('ARIX_SECRET_')) throw new Error('ArixShield endpoint and server key are required.'); return serverAction(endpoint, serverKey, { action: 'record-outcome', actorId, ip, path, method, status, latencyMs, ...geo, findings }, 4000);
}
export async function watermarkResponseData(payload, context = {}, options = {}) {
  if (!options.endpoint || !options.serverKey) throw new Error('watermarkResponseData requires the ArixShield endpoint and server key.');
  if (!context.sessionId) throw new Error('watermarkResponseData requires context.sessionId for attribution.');
  const material = await serverAction(options.endpoint, options.serverKey, { action: 'watermark-material', sessionId: String(context.sessionId).slice(0, 100), userId: String(context.userId || 'anonymous').slice(0, 100), ip: String(context.ip || '').slice(0, 64), ...(typeof options.canaryRowsEnabled === 'boolean' ? { canaryRowsEnabled: options.canaryRowsEnabled } : {}) }, 5000);
  const originalLength = Array.isArray(payload?.data) ? payload.data.length : 0;
  const output = await spliceCanaryRow(payload, { projectId: material.projectId || '' }, Boolean(material.canaryId), material.canaryId);
  if (material.canaryId && Array.isArray(output?.data) && output.data.length === originalLength + 1) {
    const insertedIndex = Math.floor(originalLength / 2);
    const identifier = getChameleonRowIdentifier(output.data[insertedIndex]);
    if (identifier) {
      try { await serverAction(options.endpoint, options.serverKey, { action: 'register-chameleon-id', canaryId: material.canaryId, exposedId: String(identifier.value) }, 3500); }
      catch { output.data.splice(insertedIndex, 1); }
    }
  }
  return watermarkPayloadWithMarker(output, material.marker);
}
export async function getArixPolicy({ endpoint, serverKey, fallback = {} } = {}) { try { return { ...fallback, ...(await remotePolicy(endpoint, serverKey) ?? {}) }; } catch { return fallback; } }
export function redactResponseText(text) { return redactSensitiveText(text); }
export { inspectRequest, redactSensitiveText, validatePayloadSchema, scopeQuery, arixSafeFetch, createSaasAuthorizationPreset };
export { compileOpenApiRequestSchema } from '../api/_lib/schema.js';

export { getArixContext, protectPrismaClient } from './context.js';
export { runWithArixContext };

export { installProcessEgressFirewall } from './process-egress-firewall.js';
export { withPostgresTenantTransaction, provisionPostgresTenantRls } from '../api/_lib/postgres-rls.js';


const SENSITIVE_AUTO_ROUTE_PATTERN = /\/(?:login|signin|signup|register|checkout|pay|payment|otp|reset-password|admin|export|ai|chat)(?:\/|$)/i;

/**
 * 1-Line Universal Zero-Friction Wrapper for Express/Node apps.
 * Automatically captures req.rawBody when absent, detects sensitive routes,
 * enforces optional atomic double-submit idempotency locks, and runs outbound
 * Response DLP to prevent accidental secret/card leaks.
 */
export function arixProtect(options = {}) {
  const {
    autoRawBody = true,
    idempotency = false,
    idempotencyTtlSeconds = 15,
    responseDlp = true,
    strictProductionDefaults = false,
    preset = 'standard',
    allowBrotli = false,
    canonicalJson = true,
    ...middlewareOptions
  } = options;

  const presetDefaults = preset === 'cms'
    ? { maxBodyBytes: 262144, maxRichTextLeafBytes: 262144, allowSafeDottedKeys: true }
    : {};

  const defaultReceiptMode = (strictProductionDefaults && process.env.NODE_ENV === 'production') ? 'enforce' : 'observe';
  const baseMiddleware = createArixShield({
    ...presetDefaults,
    receiptGateMode: defaultReceiptMode,
    ...(strictProductionDefaults && process.env.NODE_ENV === 'production' ? { mutationTripwire: true } : {}),
    ...middlewareOptions
  });
  const antibodyEngine = options.antibodyEngine || createAntibodyEngine();
  const quarantineEngine = options.quarantineEngine || createSurgicalQuarantineEngine();
  const breathingShield = options.breathingShield || createElasticBreathingShield();
  const zeroRedisPreFilter = createZeroRedisPreFilter({ antibodyEngine, quarantineEngine });

  // Auto-wired 26-Layer Invariant Engines (0% FP: shadow-by-default for learnable manifests, deterministic Tier-1 blocks)
  const layerSecret = typeof options.layerSecret === 'string' && options.layerSecret.length >= 32
    ? options.layerSecret
    : (typeof options.serverKey === 'string' && options.serverKey.length >= 32 ? options.serverKey : null);
  const capabilityMembrane = options.capabilityMembrane || createCapabilityMembrane({
    mode: options.capabilityMode === 'enforce' ? 'enforce' : 'shadow',
    secret: layerSecret,
    manifest: options.capabilityManifest || {}
  });
  const rollingEpochSealer = options.rollingEpochSealer || createRollingEpochSealer({ secret: layerSecret, epochWindowMs: options.epochWindowMs || 900_000 });
  const workflowStateMachine = options.workflowStateMachine || createWorkflowStateMachine({ secret: layerSecret, transitions: options.workflowTransitions || {} });
  const sinkApprovalIssuer = options.sinkApprovalIssuer || createSinkApprovalIssuer({ secret: layerSecret });
  const queryAstPinner = options.queryAstPinner || createQueryAstPinner({
    mode: options.sqlAstMode === 'enforce' ? 'enforce' : 'shadow',
    allowedShapes: options.allowedSqlShapes || [],
    secret: layerSecret
  });
  const prototypeGuard = options.prototypeGuard || createPrototypeGuard({ mode: options.prototypeGuardMode === 'enforce' ? 'enforce' : 'observe' });
  const canaryEngine = options.canaryEngine || createPolymorphicCanaryEngine({ secret: layerSecret, epochWindowMs: options.epochWindowMs || 900_000 });
  const virtualPatchEngine = options.virtualPatchEngine || createVirtualPatchEngine({ secret: layerSecret });
  const secretBroker = options.secretBroker || createSecretBroker({ bindings: options.secretBindings || {} });
  const blastRadiusCeiling = options.blastRadiusCeiling || createBlastRadiusCeiling(options.blastRadiusLimits ? { limits: options.blastRadiusLimits } : {});
  const syncMutex = options.syncMutex || createSyncMutexBarrier();
  const persistedQueryGate = options.persistedQueryGate || createPersistedQueryGate({
    mode: options.graphqlMode === 'enforce' ? 'enforce' : 'shadow',
    allowedHashes: options.allowedGraphqlHashes || []
  });
  const slowAndLowGraph = options.slowAndLowGraph || createSlowAndLowGraph();
  const shadowTwin = options.shadowTwin || createShadowTwinRouter({ secret: layerSecret });
  const vendorLeaseManager = options.vendorLeaseManager || createVendorMicroLeaseManager({ secret: layerSecret, mode: options.vendorLeaseMode || 'enforce' });
  const oauthFirewall = options.oauthFirewall || createOAuthConsentFirewall({ approvedClientIds: options.approvedOAuthClients || [] });
  const aiComputeGuard = options.aiComputeGuard || createAiComputeGuard(options.aiComputeConfig || {});
  const pentestVerifier = options.pentestVerifier || createSignedPentestVerifier({ secret: layerSecret });
  const containmentEngine = options.containmentEngine || createMicroContainmentEngine();
  const auditStream = options.auditStream || createOffHostAuditStream({ secret: layerSecret, sink: options.auditSink || null });

  const layers = Object.freeze({
    capabilityMembrane,
    rollingEpochSealer,
    workflowStateMachine,
    sinkApprovalIssuer,
    taint,
    assertUntaintedForSink,
    getContextTaint,
    queryAstPinner,
    prototypeGuard,
    canaryEngine,
    virtualPatchEngine,
    secretBroker,
    inspectDnsLookup,
    blastRadiusCeiling,
    computeActionPayloadChallenge,
    syncMutex,
    assertAccountingConservation,
    quantizeResponseTiming,
    parseCanonicalJsonFrozen,
    parseCanonicalMultipartStrict,
    markovTarpit: createMarkovTarpit(),
    generateDecoySurface,
    enforceAalDowngradeLock,
    assertSafeRealpath,
    withFailClosedTransaction,
    grpcGuard: createGrpcGuard(),
    validateCanonicalHttpHeaders,
    sealEastWestEnvelope,
    openEastWestEnvelope,
    persistedQueryGate,
    slowAndLowGraph,
    shadowTwin,
    vendorLeaseManager,
    oauthFirewall,
    verifyClientOriginAttestation,
    evaluateSurfaceLifecycle,
    evaluateFleetPeerParity,
    aiComputeGuard,
    pentestVerifier,
    evaluateThreeTierDecision,
    containmentEngine,
    auditStream
  });

  async function arixUniversalProtection(req, res, next) {
    let syncLock = null;
    const releaseSyncLock = () => {
      if (syncLock) {
        syncLock.release();
        syncLock = null;
      }
    };
    try {
      if (autoRawBody && !Buffer.isBuffer(req.rawBody) && req.body !== undefined && req.body !== null) {
        req.rawBody = Buffer.from(typeof req.body === 'string' ? req.body : JSON.stringify(req.body), 'utf8');
      }

      const method = String(req.method || 'GET').toUpperCase();
      const pathname = String(req.url || '/').split('?')[0];
      const headers = req.headers || {};
      const clientIp = trustedClientIp(req) || '';
      const actorId = String(req.user?.id || headers['x-arix-actor'] || clientIp || 'anonymous');
      const sessionId = String(req.session?.id || headers['x-arix-session'] || actorId);
      let lock = null;

      // Expose all 26-layer live primitives on every request
      req.arix26 = layers;

      // L7: Inbound Content-Encoding decoder guard (blocks inbound Brotli by default)
      const encCheck = validateInboundContentEncoding(headers['content-encoding'], { allowBrotli: Boolean(allowBrotli) });
      if (!encCheck.allowed) {
        res.statusCode = 415;
        res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
        res.end?.(JSON.stringify({ error: 'Unsupported or disabled Content-Encoding.', code: encCheck.reason }));
        return;
      }

      // L15: Canonical HTTP header framing guard (blocks CL+TE smuggling, duplicate CL, NUL/CRLF)
      const hdrCheck = validateCanonicalHttpHeaders(Object.entries(headers));
      if (!hdrCheck.allowed) {
        res.statusCode = 400;
        res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
        res.end?.(JSON.stringify({ error: 'Malformed or ambiguous HTTP framing headers.', code: hdrCheck.code }));
        return;
      }

      // Browser Isolation (COOP/COEP/CORP) headers on every protected response
      if (options.browserIsolation !== false) {
        applyBrowserIsolationHeaders(res, { authenticated: Boolean(headers.authorization || headers.cookie) });
      }
      // HTTP/3 / TLS 1.3 0-RTT Early-Data replay gate (425 Too Early)
      const earlyDataCheck = checkEarlyDataReplay(req);
      if (!earlyDataCheck.allowed) {
        res.statusCode = 425;
        res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
        res.end?.(JSON.stringify({ error: earlyDataCheck.error, code: earlyDataCheck.code }));
        return;
      }
      // Fetch Metadata Sec-Fetch-Site CSRF / XS-Leak gate
      if (options.enforceSecFetchSite !== false) {
        const secFetchCheck = enforceSecFetchSite(req, { allowedOrigins: options.allowedOrigins || [] });
        if (!secFetchCheck.allowed) {
          res.statusCode = 403;
          res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
          res.end?.(JSON.stringify({ error: 'Cross-site request rejected.', code: secFetchCheck.code }));
          return;
        }
      }
      // L15: Canonical parse-once-and-freeze JSON & Multipart gate (WAFFLED Killer)
      const contentType = String(headers['content-type'] || '').toLowerCase();
      const rawBodyBuf = Buffer.isBuffer(req.rawBody) ? req.rawBody : (typeof req.body === 'string' ? Buffer.from(req.body, 'utf8') : null);
      const rawBodyText = rawBodyBuf ? rawBodyBuf.toString('utf8') : '';
      if (canonicalJson && rawBodyText && contentType.includes('json')) {
        try {
          req.arixCanonicalBody = parseCanonicalJsonFrozen(rawBodyText);
          req.arixParsedBody = req.arixCanonicalBody;
        } catch (canonErr) {
          if (String(canonErr?.code || '').startsWith('ARIX_CANONICAL_')) {
            res.statusCode = 400;
            res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
            res.end?.(JSON.stringify({ error: 'Canonical JSON invariant violated.', code: canonErr.code }));
            return;
          }
        }
      } else if (rawBodyBuf && contentType.startsWith('multipart/form-data')) {
        try {
          req.arixCanonicalMultipart = parseCanonicalMultipartStrict(headers['content-type'], rawBodyBuf);
          req.arixParsedBody = req.arixCanonicalMultipart;
        } catch (mpErr) {
          res.statusCode = 400;
          res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
          res.end?.(JSON.stringify({ error: 'Canonical multipart invariant violated.', code: mpErr?.code || 'ARIX_CANONICAL_MULTIPART_INVALID' }));
          return;
        }
      }

      // L10: Live Signed Virtual Patching Engine (0 rules until operator pushes signed patch manifest)
      const vpatch = virtualPatchEngine.evaluateRequest({
        method,
        pathname,
        headers,
        contentEncoding: headers['content-encoding'] || '',
        bodyText: rawBodyText
      });
      if (!vpatch.allowed) {
        res.statusCode = 403;
        res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
        res.end?.(JSON.stringify({ error: 'Blocked by signed virtual patch.', code: vpatch.reason, ruleId: vpatch.ruleId }));
        return;
      }

      // L22: Auto-dark production schema endpoints & staging lock (when enabled or strictProductionDefaults in prod)
      if (options.surfaceLifecycle === true || (strictProductionDefaults && process.env.NODE_ENV === 'production')) {
        const surface = evaluateSurfaceLifecycle({
          nodeEnv: process.env.NODE_ENV || 'production',
          pathname,
          isGraphqlIntrospection: pathname === '/graphql' && rawBodyText.includes('__schema'),
          hasSignedDevSession: Boolean(req.user?.role === 'developer' || req.user?.role === 'admin')
        });
        if (!surface.allowed) {
          res.statusCode = surface.statusCode || 404;
          res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
          res.end?.(JSON.stringify({ error: 'Surface gated by ArixShield lifecycle policy.', code: surface.reason }));
          return;
        }
      }

      // L21: Client-side Origin Attestation against AiTM reverse proxies (when allowedOrigins configured)
      if (Array.isArray(options.allowedOrigins) && options.allowedOrigins.length && headers.origin) {
        const originCheck = verifyClientOriginAttestation(headers.origin, options.allowedOrigins);
        if (!originCheck.allowed) {
          res.statusCode = 403;
          res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
          res.end?.(JSON.stringify({ error: 'Origin attestation failed.', code: originCheck.reason }));
          return;
        }
      }

      // L23 + L19: Unsigned/spoofed pentest headers engage Shadow-Twin trap
      const pentestCheck = pentestVerifier.verify(headers, clientIp);
      if (pentestCheck.spoofed) {
        shadowTwin.engageTrap(sessionId, 'spoofed_pentest_header');
        auditStream.append({ type: 'spoofed_pentest_header', sessionId, actorId, pathname });
      }

      // L9 + L19 + L24: Polymorphic canary replay triggers deterministic Tier-1 containment + Shadow-Twin
      if (canaryEngine.size() > 0) {
        const canaryHit = canaryEngine.inspectForCanaryReplay({ url: req.url, headers, body: rawBodyText }, { currentSessionId: sessionId });
        if (canaryHit.hit) {
          shadowTwin.engageTrap(sessionId, 'canary_token_hit');
          containmentEngine.contain({ invariant: 'canary_token_hit', scope: 'session', targetId: sessionId, actor: actorId, route: pathname });
          auditStream.append({ type: 'canary_token_hit', sessionId, sourceSessionId: canaryHit.sourceSessionId, pathname });
        }
      }

      // L19: Serve deterministic Shadow-Twin decoy ONLY for Tier-1 trapped sessions
      if (shadowTwin.isTrapped(sessionId)) {
        const decoy = shadowTwin.serveIfTrapped(sessionId, pathname);
        if (decoy) {
          res.statusCode = decoy.statusCode;
          res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
          res.end?.(JSON.stringify(decoy.body));
          return;
        }
      }

      // L24: Enforce active surgical micro-containment (session revoke or route kill switch)
      if (containmentEngine.isSessionRevoked(sessionId)) {
        res.statusCode = 403;
        res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
        res.end?.(JSON.stringify({ error: 'Session revoked by surgical containment.', code: 'ARIX_SESSION_CONTAINED' }));
        return;
      }
      if (containmentEngine.isRouteTripped(pathname)) {
        res.statusCode = 503;
        res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
        res.end?.(JSON.stringify({ error: 'Route temporarily isolated by surgical containment.', code: 'ARIX_ROUTE_CONTAINED' }));
        return;
      }

      // 1. Inbound Payment & SaaS Webhook Fortress (bypass WAF/bot checks ONLY after cryptographic verification)
      if (options.webhooks && typeof options.webhooks === 'object' && options.webhooks[pathname]) {
        const whCfg = options.webhooks[pathname];
        const wh = verifyInboundWebhook({
          provider: whCfg.provider,
          rawBody: req.rawBody ?? req.body ?? '',
          headers,
          secret: whCfg.secret,
          url: req.url
        });
        if (!wh.verified) {
          res.statusCode = 401;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.end(JSON.stringify({ error: 'Webhook signature verification failed.', code: wh.reason }));
          return;
        }
        req.arixWebhook = wh;
        return typeof next === 'function' ? next() : undefined;
      }

      // 2. Zero-Redis Pre-Filter (Attack DNA Antibodies + Surgical Quarantine in local RAM)
      const pre = zeroRedisPreFilter.inspectBeforeRedis({
        headers,
        route: pathname,
        body: req.body || null,
        isAdmin: Boolean(req.user?.role === 'admin'),
        mfaVerified: Boolean(req.user?.mfaVerified)
      });
      if (pre.dropBeforeRedis) {
        res.statusCode = pre.status || 403;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ error: 'Request blocked by ArixShield adaptive defense.', code: pre.reason, ...(pre.divertTo ? { divertTo: pre.divertTo } : {}) }));
        return;
      }
      req.arixAdaptive = { antibodyEngine, quarantineEngine, breathingShield };

      // L14: Synchronous single-packet race barrier BEFORE async idempotency/DB awaits
      if (idempotency && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && (options.idempotencyAllMutations || SENSITIVE_AUTO_ROUTE_PATTERN.test(pathname))) {
        const explicitKey = headers['idempotency-key'] || headers['x-idempotency-key'] || null;
        const syncKey = `${options.projectId || 'default'}:${actorId}:${method}:${pathname}:${explicitKey || hashHex(rawBodyText)}`;
        const acquiredSync = syncMutex.acquire(syncKey);
        if (!acquiredSync.acquired) {
          res.statusCode = 409;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.setHeader('Retry-After', '1');
          res.end(JSON.stringify({ error: 'Duplicate concurrent request already in progress.', code: 'DUPLICATE_IN_FLIGHT_REQUEST' }));
          return;
        }
        syncLock = acquiredSync;
        if (typeof res.once === 'function') {
          res.once('finish', releaseSyncLock);
          res.once('close', releaseSyncLock);
        }

        lock = await acquireAtomicRaceLock({
          dbClient: options.dbClient || null,
          projectId: options.projectId || 'default',
          actorId,
          method,
          path: pathname,
          explicitKey,
          rawBody: req.rawBody || ''
        });
        if (!lock.acquired) {
          releaseSyncLock();
          res.statusCode = 409;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.setHeader('Retry-After', String(lock.retryAfterSeconds));
          res.end(JSON.stringify({ error: 'Duplicate concurrent request already in progress.', code: 'DUPLICATE_IN_FLIGHT_REQUEST' }));
          return;
        }
        if (typeof res.once === 'function') res.once('finish', () => { lock.release().catch(() => {}); });
      }

      if (responseDlp && typeof res.json === 'function' && !res.__arixDlpWrapped) {
        const originalJson = res.json.bind(res);
        res.json = function arixDlpJson(payload) {
          const scanned = scanAndRedactPayload(payload, { redactCreditCards: true, redactSecrets: true, redactErrors: true });
          if (scanned.redacted && typeof res.setHeader === 'function') res.setHeader('X-Arix-DLP-Redacted', '1');
          return originalJson(scanned.value);
        };
        res.__arixDlpWrapped = true;
      }

      // L1+L11 Capability Membrane + L4 Dual-Plane Taint ALS Context wrap the downstream handler
      const result = await capabilityMembrane.runWithRouteCapabilities(pathname, () =>
        runWithTaintContext(() => baseMiddleware(req, res, next))
      );
      if (typeof res.once !== 'function') releaseSyncLock();
      return result;
    } catch (error) {
      releaseSyncLock();
      if (typeof next === 'function') return next(error);
      throw error;
    }
  }

  arixUniversalProtection.layers = layers;
  arixUniversalProtection.elite = baseMiddleware.elite;
  return arixUniversalProtection;
}
export { scanAndRedactPayload, scanAndRedactText, acquireIdempotencyLock, acquireAtomicRaceLock, createEliteRuntimeBundle };

export { shouldHideProductionSurface, stripFingerprintHeaders, scrubErrorResponse, containsLeakSignature };

export { parseCanonicalJsonFrozen, parseCanonicalMultipartStrict, assertSafeRealpath, withFailClosedTransaction, createMarkovTarpit, generateDecoySurface, enforceAalDowngradeLock, createGrpcGuard, applyBrowserIsolationHeaders, checkEarlyDataReplay, enforceSecFetchSite };
