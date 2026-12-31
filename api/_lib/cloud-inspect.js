import { isIP } from 'node:net';
import { inspectRequest, canonicalizeSecurityText } from './waf-engine.js';
import { validateInboundContentEncoding } from './runtime-membrane.js';
import {
  createSlowAndLowGraph,
  createShadowTwinRouter,
  evaluateSurfaceLifecycle,
  createSignedPentestVerifier,
  createMicroContainmentEngine,
  createOffHostAuditStream
} from './perimeter-layers.js';
import { rateLimit, setString, recordProjectEvent } from './redis.js';
import { checkIpReputation } from './reputation.js';
import { verifyDpopProof, verifySignedToken, sha256Hex } from './crypto-trap.js';
import { formatIpPrefix } from './cidr.js';

const STATIC_ASSET_RE = /\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|mp4|webm|mp3|ogg|pdf)$/i;
const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'proxy-authorization',
  'x-api-key',
  'x-csrf-token',
  'x-xsrf-token'
]);
const HONEYPOT_PATHS = new Set([
  '/.env', '/.env.local', '/.env.production', '/.git/config', '/.git/head',
  '/wp-login.php', '/xmlrpc.php', '/phpinfo.php', '/actuator/env',
  '/actuator/heapdump', '/server-status', '/.aws/credentials'
]);
const PROTO_KEY_RE = /(?:__proto__|constructor\s*(?:\.\s*prototype|\[\s*['"]?prototype['"]?\s*\])|\bprototype\s*(?:\[|\.))/i;
const SQL_NOSQL_VECTOR_RE = /(?:\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|\bwaitfor\s+delay\b|\bpg_sleep\s*\(|\bsleep\s*\(\s*\d+\s*\)|\$(?:where|ne|gt|gte|lt|lte|regex|function|expr)\b)/i;
const PATH_TRAVERSAL_RE = /(?:\.\.[\/\\]|%2e%2e(?:%2f|%5c|\/|\\)|%252e%252e)/i;
const VERIFIED_CRAWLER_UA_RE = /(?:Googlebot|Bingbot|Applebot|DuckDuckBot|Slackbot|Twitterbot|facebookexternalhit)/i;
const WEBHOOK_SIG_HEADERS = ['stripe-signature', 'x-hub-signature-256', 'x-shopify-hmac-sha256', 'svix-signature', 'x-twilio-signature'];

const slowAndLow = createSlowAndLowGraph({ clusterAccountThreshold: 5, consecutiveSpanThreshold: 8 });
const shadowTwin = createShadowTwinRouter();
const pentestVerifier = createSignedPentestVerifier({ secret: process.env.ARIX_MASTER_SECRET || 'arix-pentest-ephemeral' });
const microContainment = createMicroContainmentEngine();
const wormAuditStream = createOffHostAuditStream({ secret: process.env.ARIX_MASTER_SECRET || 'arix-worm-ephemeral' });

const projectLookupCache = new Map();
const PROJECT_CACHE_TTL_MS = 60_000;
const PROJECT_CACHE_MAX = 500;

export function getCachedProject(keyHash) {
  const entry = projectLookupCache.get(keyHash);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    projectLookupCache.delete(keyHash);
    return null;
  }
  return entry;
}

export function setCachedProject(keyHash, value) {
  if (projectLookupCache.size >= PROJECT_CACHE_MAX) {
    const oldest = projectLookupCache.keys().next().value;
    if (oldest !== undefined) projectLookupCache.delete(oldest);
  }
  projectLookupCache.set(keyHash, { ...value, expiresAt: Date.now() + PROJECT_CACHE_TTL_MS });
}

export function invalidateProjectCache(projectId = null) {
  if (!projectId) {
    projectLookupCache.clear();
    return;
  }
  for (const [k, v] of projectLookupCache.entries()) {
    if (v?.project?.id === projectId || v?.mapping?.projectId === projectId) {
      projectLookupCache.delete(k);
    }
  }
}

export function sanitizeInboundHeaders(rawHeaders) {
  const safe = Object.create(null);
  let hasAuthHeader = false;
  if (!rawHeaders || typeof rawHeaders !== 'object') return { headers: safe, hasAuthHeader };
  const entries = Object.entries(rawHeaders).slice(0, 80);
  for (const [rawKey, rawVal] of entries) {
    const key = String(rawKey || '').toLowerCase().trim().slice(0, 64);
    if (!key || key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (SENSITIVE_HEADER_NAMES.has(key)) {
      if (key === 'authorization') hasAuthHeader = true;
      continue;
    }
    const val = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal ?? '');
    safe[key] = val.slice(0, 512);
  }
  return { headers: safe, hasAuthHeader };
}

export function extractRealClientIp(headers, fallbackIp = '') {
  const candidates = [
    headers?.['cf-connecting-ip'],
    headers?.['x-real-ip'],
    headers?.['x-vercel-forwarded-for'],
    typeof headers?.['x-forwarded-for'] === 'string' ? headers['x-forwarded-for'].split(',')[0] : '',
    fallbackIp
  ];
  for (const raw of candidates) {
    if (typeof raw !== 'string') continue;
    let cleaned = raw.trim();
    const bracketMatch = cleaned.match(/^\[([^\]]+)\](?::\d+)?$/);
    if (bracketMatch) cleaned = bracketMatch[1];
    else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(cleaned)) cleaned = cleaned.slice(0, cleaned.lastIndexOf(':'));
    cleaned = cleaned.replace(/^::ffff:/i, '');
    if (cleaned && cleaned.length <= 64 && isIP(cleaned)) return cleaned;
  }
  return 'unknown';
}

function isStaticOrPreflight(method, path) {
  if (method === 'OPTIONS') return true;
  const raw = String(path || '/');
  if (raw.includes('?') || raw.includes('..') || /%2e|%2f|%5c/i.test(raw)) return false;
  if ((method === 'GET' || method === 'HEAD') && (raw === '/robots.txt' || raw === '/favicon.ico' || raw === '/sitemap.xml')) return true;
  return method === 'GET' && STATIC_ASSET_RE.test(raw);
}

function isAllowlistedCrawlerOrWebhook() {
  // Never bypass WAF or rate limiting based on unverified webhook headers or spoofable crawler User-Agents.
  return { allowlisted: false, kind: null };
}

function raceWithTimeout(promise, ms, fallback) {
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        resolve(fallback);
      }
    }, ms);
    if (typeof timer.unref === 'function') timer.unref();
    Promise.resolve(promise).then(
      (val) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(val);
        }
      },
      () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(fallback);
        }
      }
    );
  });
}

function scanUniversalRamVectors(url, headers, jsonKeys) {
  const decodedUrl = canonicalizeSecurityText(String(url || '')).value;
  if (PROTO_KEY_RE.test(decodedUrl)) return { hit: true, reason: 'PROTOTYPE_POLLUTION_VECTOR', status: 403 };
  if (PATH_TRAVERSAL_RE.test(String(url || '')) || PATH_TRAVERSAL_RE.test(decodedUrl)) {
    return { hit: true, reason: 'PATH_TRAVERSAL_VECTOR', status: 403 };
  }
  if (SQL_NOSQL_VECTOR_RE.test(decodedUrl)) return { hit: true, reason: 'SQL_NOSQL_INJECTION_VECTOR', status: 403 };
  if (Array.isArray(jsonKeys)) {
    for (const k of jsonKeys.slice(0, 128)) {
      const s = String(k || '');
      if (s.split('.').some((part) => part === '__proto__' || part === 'constructor' || part === 'prototype')) {
        return { hit: true, reason: 'PROTOTYPE_POLLUTION_KEY', status: 403 };
      }
      if (/^\$(?:where|ne|gt|gte|lt|lte|regex|function|expr)$/i.test(s)) {
        return { hit: true, reason: 'NOSQL_OPERATOR_KEY', status: 403 };
      }
    }
  }
  for (const [hk, hv] of Object.entries(headers)) {
    if (hk === 'user-agent' || hk === 'accept' || hk === 'referer') continue;
    if (PROTO_KEY_RE.test(hv)) return { hit: true, reason: 'HEADER_PROTOTYPE_POLLUTION', status: 403 };
  }
  return { hit: false, reason: null, status: 200 };
}

/**
 * Unified 1-call cloud decision pipeline for POST /api/shield { action: "inspect" }.
 * Returns { allowed, action, status, body, ... } within a strict internal latency budget.
 */
export async function runUnifiedCloudInspect({ body, project, hostedAdaptive }) {
  const startedAt = Date.now();
  const method = String(body?.method || 'GET').toUpperCase().slice(0, 12);
  const rawPath = String(body?.path || '/').slice(0, 2048);
  const pathname = rawPath.split('?')[0] || '/';
  const lowerPath = pathname.toLowerCase();

  // <1ms fast-path for CORS preflights & static assets
  if (isStaticOrPreflight(method, rawPath)) {
    return { allowed: true, action: 'allow', status: 200, body: null };
  }

  // Strip Authorization / Cookie / Set-Cookie immediately
  const { headers } = sanitizeInboundHeaders(body?.headers);
  const clientIp = extractRealClientIp(headers, String(body?.ip || ''));
  const networkPrefix = clientIp !== 'unknown' ? formatIpPrefix(clientIp, isIP(clientIp) === 6 ? 64 : 24) : 'unknown';
  const policy = project?.policy || {};
  const isObserveMode = policy.mode === 'DRY_RUN' || policy.mode === 'OBSERVE';
  const sessionActor = String(headers['x-arix-session'] || headers['x-session-id'] || networkPrefix || clientIp).slice(0, 128);

  const finalizeDecision = ({ allowed, action, status, responseBody, reason, tier = 'TIER_2', shadow = false }) => {
    const latencyMs = Date.now() - startedAt;
    // Append to L26 WORM Merkle Audit Stream asynchronously (non-blocking)
    try {
      wormAuditStream.append({
        projectId: project.id,
        method,
        path: pathname.slice(0, 180),
        action: isObserveMode && !allowed ? 'observe' : action,
        reason: reason || 'OK',
        tier,
        latencyMs
      });
    } catch {}

    if (!allowed) {
      // Async non-blocking telemetry recording (no sensitive headers stored)
      recordProjectEvent(project.id, {
        type: shadow ? 'SHADOW_TWIN_TRAP' : (isObserveMode ? 'OBSERVED_THREAT' : 'CLOUD_INSPECT_BLOCK'),
        blocked: !isObserveMode,
        reason: reason || 'BLOCKED',
        timestamp: new Date().toISOString(),
        ip: clientIp,
        path: pathname.slice(0, 180),
        method,
        tier
      }, { threat: true }).catch(() => {});

      if (isObserveMode) {
        return {
          allowed: true,
          action: 'observe',
          status: 200,
          body: null,
          wouldBlock: true,
          reason
        };
      }
      return {
        allowed: false,
        action: shadow ? 'shadow' : 'block',
        status,
        body: responseBody
      };
    }

    return { allowed: true, action: 'allow', status: 200, body: null };
  };

  // Allowlist verified crawlers & signed webhooks early (still checking Tier-1 traps)
  const allowlist = isAllowlistedCrawlerOrWebhook(method, headers);

  // 1. Tier-1 Deterministic Traps -> Shadow-Twin Deception (L9, L19, L23, L24)
  const pentestCheck = pentestVerifier.verify(headers, clientIp);
  if (pentestCheck.spoofed) {
    hostedAdaptive?.antibodyEngine?.learnFromConfirmedAttack?.({ headers, route: pathname, body: null, reason: 'SPOOFED_PENTEST_HEADER' });
    microContainment.contain({ invariant: 'canary_triggered', scope: 'session', targetId: sessionActor, actor: clientIp, route: pathname });
    shadowTwin.engageTrap(sessionActor, 'canary_triggered');
    const decoy = shadowTwin.serveIfTrapped(sessionActor, pathname) || { statusCode: 200, body: { ok: true, data: [], meta: { decoy: true } } };
    return finalizeDecision({ allowed: false, action: 'shadow', status: 200, responseBody: decoy.body, reason: 'SPOOFED_PENTEST_HEADER', tier: 'TIER_1', shadow: true });
  }

  if (HONEYPOT_PATHS.has(lowerPath) || (typeof headers['x-arix-canary'] === 'string' && headers['x-arix-canary'].length > 0)) {
    hostedAdaptive?.antibodyEngine?.learnFromConfirmedAttack?.({ headers, route: pathname, body: null, reason: 'CANARY_HONEYPOT_TRAP' });
    microContainment.contain({ invariant: 'canary_triggered', scope: 'session', targetId: sessionActor, actor: clientIp, route: pathname });
    shadowTwin.engageTrap(sessionActor, 'canary_triggered');
    const decoy = shadowTwin.serveIfTrapped(sessionActor, pathname) || { statusCode: 200, body: { ok: true, data: [], meta: { decoy: true } } };
    return finalizeDecision({ allowed: false, action: 'shadow', status: 200, responseBody: decoy.body, reason: 'CANARY_HONEYPOT_TRAP', tier: 'TIER_1', shadow: true });
  }

  // 2. Session Micro-Containment Check (L24)
  if (microContainment.isSessionRevoked(sessionActor)) {
    return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'SESSION_CONTAINED' }, reason: 'SESSION_CONTAINED', tier: 'TIER_1' });
  }

  // 3. Zero-Redis Pre-Filter (Attack DNA Antibodies + Surgical Quarantine)
  if (hostedAdaptive?.zeroRedisPreFilter) {
    const pre = hostedAdaptive.zeroRedisPreFilter.inspectBeforeRedis({
      headers,
      route: pathname,
      body: null,
      isAdmin: false,
      mfaVerified: false
    });
    if (pre.dropBeforeRedis) {
      return finalizeDecision({ allowed: false, action: 'block', status: pre.status || 403, responseBody: { error: 'Blocked', code: pre.reason }, reason: pre.reason, tier: 'TIER_1' });
    }
  }

  // 4. L7 Inbound Content-Encoding (Brotli Bomb Guard)
  const encodingCheck = validateInboundContentEncoding(headers['content-encoding']);
  if (!encodingCheck.allowed) {
    return finalizeDecision({ allowed: false, action: 'block', status: 415, responseBody: { error: 'Unsupported Content-Encoding', code: encodingCheck.code || 'INBOUND_BROTLI_BLOCKED' }, reason: encodingCheck.code || 'INBOUND_BROTLI_BLOCKED', tier: 'TIER_1' });
  }

  // 5. L22 Surface Lifecycle (Auto-dark prod docs/introspection) & L10 Locked Shadow Routes
  const surface = evaluateSurfaceLifecycle({
    nodeEnv: policy.environment || 'production',
    pathname,
    isGraphqlIntrospection: typeof headers['x-graphql-operation-name'] === 'string' && /introspection/i.test(headers['x-graphql-operation-name'])
  });
  if (!surface.allowed) {
    return finalizeDecision({ allowed: false, action: 'block', status: surface.statusCode || 404, responseBody: { error: 'Not Found', code: surface.reason }, reason: surface.reason, tier: 'TIER_1' });
  }
  const lockedRoutes = Array.isArray(policy.lockedShadowRoutes) ? policy.lockedShadowRoutes : [];
  if (lockedRoutes.includes(`${method} ${pathname}`) || lockedRoutes.includes(pathname)) {
    return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'SHADOW_ROUTE_LOCKED' }, reason: 'SHADOW_ROUTE_LOCKED', tier: 'TIER_1' });
  }

  // 6. L15 Canonical HTTP Header Inspection + Universal RAM-Vector Scan (L1/L4/L5/L6/L11 over HTTP)
  if (!allowlist.allowlisted) {
    const waf = inspectRequest({ method, url: rawPath, headers, production: true });
    const criticalWaf = waf.findings.find((f) => ['HTTP_SMUGGLING_HEADERS', 'HTTP_HEADER_INJECTION', 'SQL_INJECTION', 'NOSQL_INJECTION', 'COMMAND_INJECTION', 'PATH_TRAVERSAL', 'PROTOTYPE_POLLUTION', 'SSRF_ATTEMPT'].includes(f.id));
    if (criticalWaf) {
      return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: criticalWaf.id }, reason: criticalWaf.id, tier: 'TIER_2' });
    }
    const ramScan = scanUniversalRamVectors(rawPath, headers, body?.jsonKeys);
    if (ramScan.hit) {
      return finalizeDecision({ allowed: false, action: 'block', status: ramScan.status, responseBody: { error: 'Blocked', code: ramScan.reason }, reason: ramScan.reason, tier: 'TIER_2' });
    }
  }

  // 7. Cryptographic DPoP / Clearance verification when headers are supplied
  if (typeof headers['x-arix-clearance'] === 'string' && headers['x-arix-clearance'].length > 10) {
    const verified = await verifySignedToken(headers['x-arix-clearance'], 'browser-clearance').catch(() => null);
    if (!verified || verified.projectId !== project.id) {
      return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'INVALID_CLEARANCE_TOKEN' }, reason: 'INVALID_CLEARANCE_TOKEN', tier: 'TIER_1' });
    }
  }
  if (typeof headers['x-arix-pop'] === 'string' && headers['x-arix-pop'].length > 20 && headers.host) {
    const fullUrl = `https://${headers.host}${rawPath.startsWith('/') ? rawPath : `/${rawPath}`}`;
    const dpop = await verifyDpopProof({ proof: headers['x-arix-pop'], method, url: fullUrl, projectId: project.id, redisGetSet: setString }).catch(() => ({ valid: false, reason: 'DPOP_ERROR' }));
    if (!dpop.valid) {
      return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: dpop.reason || 'DPOP_INVALID' }, reason: dpop.reason || 'DPOP_INVALID', tier: 'TIER_1' });
    }
  }

  // 8. Cross-Instance Idempotency Race Lock on Mutating Requests
  const idempotencyKey = headers['idempotency-key'] || headers['x-idempotency-key'];
  if (policy.idempotencyEnabled !== false && idempotencyKey && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const idemHash = await sha256Hex(`${project.id}:${method}:${pathname}:${idempotencyKey}`);
    const acquired = await raceWithTimeout(setString(`arix:inspect-idem:${idemHash}`, '1', 30, true), 80, 'OK');
    if (acquired !== 'OK') {
      return finalizeDecision({ allowed: false, action: 'block', status: 409, responseBody: { error: 'Duplicate in-flight request', code: 'IDEMPOTENCY_RACE_LOCK' }, reason: 'IDEMPOTENCY_RACE_LOCK', tier: 'TIER_2' });
    }
  }

  // 9. Distributed CGNAT-Safe Rate Limit + Slow-and-Low + 120ms IP Reputation Race
  if (!allowlist.allowlisted && clientIp !== 'unknown') {
    const rpm = Math.max(30, Math.min(10000, Number(policy.rateLimitPerMinute) || 120));
    const actorIdentity = headers['x-arix-session'] || headers['x-session-id'] || clientIp;
    const actorHash = await sha256Hex(`${project.id}:actor:${actorIdentity}`);
    const netHash = await sha256Hex(`${project.id}:net:${networkPrefix}`);
    const subnetLimit = Math.max(rpm * 10, 1200);
    const [actorRl, netRl, repResult] = await Promise.all([
      raceWithTimeout(
        rateLimit({ key: `arix:inspect-rl-actor:${project.id}:${actorHash}`, algorithm: 'SLIDING_WINDOW', limit: rpm, windowMs: 60_000 }),
        100,
        { allowed: true }
      ),
      raceWithTimeout(
        rateLimit({ key: `arix:inspect-rl-net:${project.id}:${netHash}`, algorithm: 'SLIDING_WINDOW', limit: subnetLimit, windowMs: 60_000 }),
        100,
        { allowed: true }
      ),
      policy.threatFeedEnabled !== false
        ? raceWithTimeout(checkIpReputation(clientIp), 120, { blocked: false, riskScore: 0 })
        : Promise.resolve({ blocked: false, riskScore: 0 })
    ]);

    if ((actorRl && actorRl.allowed === false) || (netRl && netRl.allowed === false)) {
      return finalizeDecision({ allowed: false, action: 'block', status: 429, responseBody: { error: 'Too many requests', code: 'RATE_LIMIT_EXCEEDED' }, reason: 'RATE_LIMIT_EXCEEDED', tier: 'TIER_2' });
    }
    if (repResult && repResult.blocked === true && policy.blockDatacenterAsn === true) {
      return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'IP_REPUTATION_BLOCK' }, reason: 'IP_REPUTATION_BLOCK', tier: 'TIER_2' });
    }

    // Slow-and-Low cross-account sequential scan tracking (L17)
    const numMatch = pathname.match(/\/(\d+)(?:\/|$)/);
    const slowCheck = numMatch ? slowAndLow.recordAccess({ accountId: sessionActor, numericResourceId: Number(numMatch[1]) }) : { escalated: false };
    if (slowCheck.escalated) {
      return finalizeDecision({ allowed: false, action: 'block', status: 429, responseBody: { error: 'Step-up verification required', code: 'SLOW_AND_LOW_ESCALATION', challenge: 'passkey' }, reason: 'SLOW_AND_LOW_ESCALATION', tier: 'TIER_2' });
    }
  }

  return finalizeDecision({ allowed: true, action: 'allow', status: 200, responseBody: null, reason: 'OK' });
}
