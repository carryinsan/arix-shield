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
import { isActorBackedOff, banActorForHoneypot } from './abuse.js';
import {
  inspectPromptInjection,
  scanToolArgumentsForEncodedSecrets,
  sanitizeAgentMarkdownOutput,
  enforceLethalTrifecta
} from './ai-guard.js';
import { checkEarlyDataReplay, enforceSecFetchSite } from './http.js';
import {
  getOrFetchGodSnapshot,
  checkBanWithBloom,
  recordHoneypotBanAndRefreshSnapshot,
  evaluateThreeGearRateLimit,
  mintCleanSessionPassport,
  verifyCleanSessionPassport,
  pushExpressThreatEvent,
  recordBatchedAllowedRollup,
  recordBorderlineRequest,
  triggerRetrospectiveCatch,
  recordHonestyFailOpen,
  recordHonestyStrictVerification,
  recordHonestyLatencySample
} from './edge-optimizer.js';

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
const LONG_SECURITY_HEADERS = new Set(['x-arix-pop', 'x-arix-clearance', 'x-arix-flow']);
const HONEYPOT_PATHS = new Set([
  '/.env', '/.env.local', '/.env.production', '/.git/config', '/.git/head',
  '/wp-login.php', '/xmlrpc.php', '/phpinfo.php', '/actuator/env',
  '/actuator/heapdump', '/server-status', '/.aws/credentials'
]);
const PROTO_KEY_RE = /(?:__proto__|constructor\s*(?:\.\s*prototype|\[\s*['"]?prototype['"]?\s*\])|\bprototype\s*(?:\[|\.))/i;
const SQL_NOSQL_VECTOR_RE = /(?:\bunion\s+(?:all\s+)?select\b|'\s*or\s*'[^']*'\s*=\s*'|\bor\s+1\s*=\s*1\b|;\s*(?:drop|truncate|alter)\s+(?:table|database|schema)\b|;\s*delete\s+from\s+[a-z_]|;\s*insert\s+into\s+[a-z_]|\bwith\s+[a-z_][a-z0-9_]*\s+as\s*\(\s*(?:delete|update|insert)\s+|\b(?:query_to_xml|dblink(?:_connect|_exec)?|pg_read_file|lo_(?:import|export)|xp_cmdshell|load_file|into\s+outfile)\s*\(|\bwaitfor\s+delay\b|\bpg_sleep\s*\(|\bsleep\s*\(\s*\d+\s*\)|\$(?:where|ne|gt|gte|lt|lte|regex|function|expr)\b)/i;
const COOKIE_XSS_RE = /(?:<\s*script\b|javascript\s*:|\bon(?:error|load|toggle|click|mouseover)\s*=)/i;
const PATH_TRAVERSAL_RE = /(?:\.\.[\/\\]|%2e%2e(?:%2f|%5c|\/|\\)|%252e%252e)/i;
const CMDI_VECTOR_RE = /(?:;\s*(?:cat|curl|wget|bash|sh|python|nc|id|whoami|uname)\b|\$\(\s*(?:whoami|id|uname|cat|curl|wget|bash|sh|ls|nc|python|perl|php)\b|`\s*(?:whoami|id|uname|cat|curl|wget|bash|sh|ls|nc|python|perl|php)\b[^`]*`)/i;
const SSTI_VECTOR_RE = /(?:\{\{\s*\d+\s*[*+\-/]\s*\d+\s*\}\}|\$\{\s*\d+\s*[*+\-/]\s*\d+\s*\}|\{\{[^}]{0,120}(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|cycler|joiner|lipsum|config\.items)[^}]*\}\})/i;
const XXE_VECTOR_RE = /(?:<!\s*DOCTYPE\b[^>]*<!\s*ENTITY\b|<!\s*ENTITY\b[^>]*\b(?:SYSTEM|PUBLIC)\b)/i;
const AI_ROUTE_RE = /(?:^|\/)(?:ai|llm|agent|chat|assistant|prompt|completions?)(?:\/|$)/i;

const BLOCK_WAF_CATEGORIES = new Set([
  'SQL_INJECTION',
  'NOSQL_INJECTION',
  'XSS',
  'COMMAND_INJECTION',
  'PATH_TRAVERSAL',
  'PROTOTYPE_POLLUTION',
  'SSRF',
  'SSTI',
  'XXE',
  'LDAP_INJECTION',
  'UNSAFE_DESERIALIZATION',
  'PROMPT_INJECTION'
]);
const BLOCK_WAF_IDS = new Set([
  'HTTP_SMUGGLING_HEADERS',
  'HTTP_HEADER_INJECTION',
  'SQL_INJECTION',
  'SQLI_GRAMMAR',
  'SQLI_BOOLEAN',
  'SQLI_VERSIONED_COMMENT',
  'NOSQL_INJECTION',
  'NOSQL_OPERATOR',
  'COMMAND_INJECTION',
  'PATH_TRAVERSAL',
  'PROTOTYPE_POLLUTION',
  'SSRF_ATTEMPT',
  'SSRF_METADATA',
  'SSRF_LOCAL',
  'XSS_SCRIPT',
  'XSS_HTML',
  'SSTI_TEMPLATE',
  'XML_DTD_XXE',
  'PROMPT_INJECTION',
  'WAFFLED_RFC2231_CONTINUATION',
  'WAFFLED_HEADER_NULL_BYTE',
  'WAFFLED_MULTIPART_NULL_BYTE',
  'WAFFLED_NON_UTF8_CHARSET',
  'WAFFLED_TRUNCATED_MULTIPART_EOF',
  'WAFFLED_BROTLI_BLOCKED',
  'WAFFLED_STACKED_CONTENT_ENCODING'
]);

const slowAndLow = createSlowAndLowGraph({ clusterAccountThreshold: 5, consecutiveSpanThreshold: 8 });
const shadowTwin = createShadowTwinRouter();
const pentestVerifier = createSignedPentestVerifier({ secret: process.env.ARIX_MASTER_SECRET || 'arix-pentest-ephemeral' });
const microContainment = createMicroContainmentEngine();
const wormAuditStream = createOffHostAuditStream({ secret: process.env.ARIX_MASTER_SECRET || 'arix-worm-ephemeral' });

const projectLookupCache = new Map();
const PROJECT_CACHE_TTL_MS = 30_000;
const PROJECT_CACHE_STALE_TTL_MS = 300_000;
const PROJECT_CACHE_MAX = 500;

const localHoneypotBans = globalThis.__ARIX_LOCAL_HONEYPOT_BANS__ ??= new Map();
const LOCAL_HONEYPOT_MAX = 5000;

const localInspectCounters = globalThis.__ARIX_LOCAL_INSPECT_RL__ ??= new Map();
const LOCAL_RL_MAX = 5000;

export function getCachedProject(keyHash, { allowStale = false } = {}) {
  const entry = projectLookupCache.get(keyHash);
  if (!entry) return null;
  const now = Date.now();
  if (entry.expiresAt > now) return entry;
  if (allowStale && entry.staleUntil > now) return entry;
  if (entry.staleUntil <= now) projectLookupCache.delete(keyHash);
  return null;
}

export function setCachedProject(keyHash, value) {
  if (projectLookupCache.size >= PROJECT_CACHE_MAX) {
    const oldest = projectLookupCache.keys().next().value;
    if (oldest !== undefined) projectLookupCache.delete(oldest);
  }
  const now = Date.now();
  projectLookupCache.set(keyHash, {
    ...value,
    expiresAt: now + PROJECT_CACHE_TTL_MS,
    staleUntil: now + PROJECT_CACHE_STALE_TTL_MS
  });
}

export function invalidateCachedProject(keyHash) {
  if (!keyHash) {
    projectLookupCache.clear();
    return;
  }
  projectLookupCache.delete(keyHash);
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

export function recordLocalHoneypotBan(projectId, actorId, ip = '', durationMs = 24 * 60 * 60 * 1000) {
  if (!projectId) return;
  const until = Date.now() + Math.max(60_000, Math.min(24 * 60 * 60 * 1000, Number(durationMs) || 24 * 60 * 60 * 1000));
  const keys = [];
  const cleanActor = String(actorId || '').trim();
  if (cleanActor && cleanActor !== 'anonymous' && cleanActor !== 'unknown') {
    keys.push(`${projectId}:${cleanActor.slice(0, 180)}`);
  }
  const cleanIp = String(ip || '').trim();
  if (cleanIp && cleanIp !== 'unknown') {
    keys.push(`${projectId}:ip:${cleanIp.slice(0, 64)}`);
  }
  for (const key of keys) {
    if (localHoneypotBans.size >= LOCAL_HONEYPOT_MAX && !localHoneypotBans.has(key)) {
      const oldest = localHoneypotBans.keys().next().value;
      if (oldest !== undefined) localHoneypotBans.delete(oldest);
    }
    localHoneypotBans.set(key, until);
  }
}

function isLocallyHoneypotBanned(projectId, identities) {
  const now = Date.now();
  for (const id of identities) {
    if (!id || id === 'unknown' || id === 'anonymous') continue;
    const key = `${projectId}:${id}`;
    const until = localHoneypotBans.get(key);
    if (!until) continue;
    if (until > now) return true;
    localHoneypotBans.delete(key);
  }
  return false;
}

function checkLocalInspectRateLimit(key, limit, windowMs = 60_000) {
  const now = Date.now();
  const bucket = Math.floor(now / windowMs);
  let state = localInspectCounters.get(key);
  if (!state) {
    if (localInspectCounters.size >= LOCAL_RL_MAX) {
      const oldest = localInspectCounters.keys().next().value;
      if (oldest !== undefined) localInspectCounters.delete(oldest);
    }
    state = { bucket, curr: 0, prev: 0 };
    localInspectCounters.set(key, state);
  } else if (state.bucket !== bucket) {
    state.prev = state.bucket === bucket - 1 ? state.curr : 0;
    state.curr = 0;
    state.bucket = bucket;
  }
  const elapsedFraction = (now % windowMs) / windowMs;
  const effective = state.prev * (1 - elapsedFraction) + state.curr + 1;
  if (effective > limit) {
    return { allowed: false, count: Math.ceil(effective) };
  }
  state.curr += 1;
  return { allowed: true, count: Math.ceil(effective) };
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
    const maxLen = LONG_SECURITY_HEADERS.has(key) ? 4096 : 512;
    safe[key] = val.slice(0, maxLen);
  }
  return { headers: safe, hasAuthHeader };
}

function normalizeCandidateIp(raw) {
  if (typeof raw !== 'string') return null;
  let cleaned = raw.trim();
  if (!cleaned) return null;
  const bracketMatch = cleaned.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracketMatch) cleaned = bracketMatch[1];
  else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(cleaned)) cleaned = cleaned.slice(0, cleaned.lastIndexOf(':'));
  cleaned = cleaned.replace(/^::ffff:/i, '');
  if (cleaned && cleaned.length <= 64 && isIP(cleaned)) return cleaned;
  return null;
}

function isNonPublicProxyIp(ip) {
  if (!ip) return true;
  if (ip === '::1' || ip === '::') return true;
  const lower = ip.toLowerCase();
  if (lower.startsWith('fc') || lower.startsWith('fd') || /^fe[89ab][0-9a-f]:/.test(lower)) return true;
  if (/^(?:127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(ip)) return true;
  const m172 = ip.match(/^172\.(\d{1,3})\./);
  if (m172 && Number(m172[1]) >= 16 && Number(m172[1]) <= 31) return true;
  return false;
}

export function extractRealClientIp(headers, fallbackIp = '') {
  // Prefer the explicit, server-key-authenticated body.ip whenever it is a valid
  // public/routable address so spoofed CF-Connecting-IP/X-Real-IP headers or
  // shared serverless egress proxy headers cannot override or poison actor keys.
  const explicitIp = normalizeCandidateIp(fallbackIp);
  if (explicitIp && !isNonPublicProxyIp(explicitIp)) {
    return explicitIp;
  }
  const headerCandidates = [
    headers?.['cf-connecting-ip'],
    headers?.['x-real-ip'],
    headers?.['x-vercel-forwarded-for'],
    typeof headers?.['x-forwarded-for'] === 'string' ? headers['x-forwarded-for'].split(',')[0] : ''
  ];
  for (const raw of headerCandidates) {
    const cleaned = normalizeCandidateIp(raw);
    if (cleaned) return cleaned;
  }
  return explicitIp || 'unknown';
}

function hasAnyHeader(headers, names) {
  if (!headers || typeof headers !== 'object') return false;
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined || v === null || String(v).trim() === '') continue;
    if (names.includes(String(k).toLowerCase())) return true;
  }
  return false;
}

function hasNonEmptyBody(rawBody) {
  if (rawBody === undefined || rawBody === null || rawBody === '') return false;
  if (typeof rawBody === 'string') return rawBody.trim().length > 0;
  if (typeof rawBody === 'object') return Object.keys(rawBody).length > 0;
  return true;
}

function isStaticOrPreflight(method, path, headers = null, rawBody = null) {
  const raw = String(path || '/');
  const pathname = (raw.split('?')[0] || '/').toLowerCase();
  if (raw.includes('?') || raw.includes('..') || /%2e|%2f|%5c/i.test(raw)) return false;
  if (hasNonEmptyBody(rawBody)) return false;
  if (hasAnyHeader(headers, ['content-encoding', 'x-arix-canary'])) return false;
  if (method === 'OPTIONS') {
    if (hasAnyHeader(headers, ['x-arix-pop', 'x-arix-clearance'])) return false;
    if (HONEYPOT_PATHS.has(pathname) || pathname.startsWith('/.env') || pathname.startsWith('/.git')) return false;
    return true;
  }
  if ((method === 'GET' || method === 'HEAD') && (raw === '/robots.txt' || raw === '/favicon.ico' || raw === '/sitemap.xml')) return true;
  if (pathname.startsWith('/api/')) return false;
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

const RAM_RICH_TEXT_FIELDS = new Set([
  'content', 'markdown', 'bio', 'description', 'article', 'post', 'tutorial',
  'docs', 'doc', 'document', 'notes', 'summary', 'body', 'comment', 'commenttext',
  'review', 'reviewtext', 'review_text', 'reviewbody', 'feedback', 'message',
  'supportnote', 'support_note'
]);

function collectNonRichTextStrings(obj, out = [], depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 8 || out.length >= 256) return out;
  if (Array.isArray(obj)) {
    for (const item of obj.slice(0, 64)) {
      if (typeof item === 'string') out.push(item);
      else if (item && typeof item === 'object') collectNonRichTextStrings(item, out, depth + 1);
    }
    return out;
  }
  for (const [k, v] of Object.entries(obj)) {
    if (RAM_RICH_TEXT_FIELDS.has(String(k).toLowerCase())) continue;
    if (typeof v === 'string') out.push(v);
    else if (v && typeof v === 'object') collectNonRichTextStrings(v, out, depth + 1);
  }
  return out;
}

function scanUniversalRamVectors(url, headers, jsonKeys, rawBodyStr = '', parsedBody = null) {
  const decodedUrl = canonicalizeSecurityText(String(url || '')).value;
  if (PROTO_KEY_RE.test(decodedUrl)) return { hit: true, reason: 'PROTOTYPE_POLLUTION_VECTOR', status: 403 };
  if (PATH_TRAVERSAL_RE.test(String(url || '')) || PATH_TRAVERSAL_RE.test(decodedUrl)) {
    return { hit: true, reason: 'PATH_TRAVERSAL_VECTOR', status: 403 };
  }
  if (SQL_NOSQL_VECTOR_RE.test(decodedUrl)) return { hit: true, reason: 'SQL_NOSQL_INJECTION_VECTOR', status: 403 };
  if (String(url || '').includes('/*')) {
    const collapsedUrl = canonicalizeSecurityText(String(url || '').replace(/\/\*[\s\S]*?\*\//g, '')).value;
    if (SQL_NOSQL_VECTOR_RE.test(collapsedUrl)) return { hit: true, reason: 'SQL_NOSQL_INJECTION_VECTOR', status: 403 };
  }
  if (CMDI_VECTOR_RE.test(decodedUrl)) return { hit: true, reason: 'COMMAND_INJECTION_VECTOR', status: 403 };
  if (SSTI_VECTOR_RE.test(decodedUrl)) return { hit: true, reason: 'SSTI_VECTOR', status: 403 };
  if (XXE_VECTOR_RE.test(decodedUrl)) return { hit: true, reason: 'XXE_VECTOR', status: 403 };

  if (rawBodyStr) {
    const boundedBody = rawBodyStr.slice(0, 32768);
    if (XXE_VECTOR_RE.test(boundedBody)) return { hit: true, reason: 'XXE_VECTOR', status: 403 };
    const isPlainObj = parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody);
    const scanTarget = isPlainObj
      ? collectNonRichTextStrings(parsedBody).join('\n').slice(0, 32768)
      : boundedBody;
    if (scanTarget) {
      const decodedBody = canonicalizeSecurityText(scanTarget).value;
      if (SQL_NOSQL_VECTOR_RE.test(decodedBody)) return { hit: true, reason: 'SQL_NOSQL_INJECTION_VECTOR', status: 403 };
      if (scanTarget.includes('/*')) {
        const collapsedBody = canonicalizeSecurityText(scanTarget.replace(/\/\*[\s\S]*?\*\//g, '')).value;
        if (SQL_NOSQL_VECTOR_RE.test(collapsedBody)) return { hit: true, reason: 'SQL_NOSQL_INJECTION_VECTOR', status: 403 };
      }
      if (CMDI_VECTOR_RE.test(decodedBody)) return { hit: true, reason: 'COMMAND_INJECTION_VECTOR', status: 403 };
      if (SSTI_VECTOR_RE.test(decodedBody)) return { hit: true, reason: 'SSTI_VECTOR', status: 403 };
    }
    const decodedRawForXxe = canonicalizeSecurityText(boundedBody).value;
    if (XXE_VECTOR_RE.test(decodedRawForXxe)) return { hit: true, reason: 'XXE_VECTOR', status: 403 };
  }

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

function extractAiInspectionText(parsedBody, rawBodyStr) {
  if (parsedBody && typeof parsedBody === 'object') {
    const parts = [];
    if (typeof parsedBody.prompt === 'string') parts.push(parsedBody.prompt);
    if (typeof parsedBody.message === 'string') parts.push(parsedBody.message);
    if (typeof parsedBody.markdown === 'string') parts.push(parsedBody.markdown);
    if (Array.isArray(parsedBody.messages)) {
      for (const m of parsedBody.messages.slice(0, 32)) {
        if (typeof m === 'string') parts.push(m);
        else if (m && typeof m.content === 'string') parts.push(m.content);
      }
    }
    if (parts.length > 0) return parts.join('\n');
  }
  return rawBodyStr;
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
  if (isStaticOrPreflight(method, rawPath, body?.headers, body?.body)) {
    return { allowed: true, action: 'allow', status: 200, body: null };
  }

  // Ephemeral cookie value scan (high-confidence SQLi/XSS only) before stripping Cookie header
  const rawCookieHeader = typeof body?.headers?.cookie === 'string'
    ? body.headers.cookie
    : (typeof body?.headers?.Cookie === 'string' ? body.headers.Cookie : '');

  // Strip Authorization / Cookie / Set-Cookie immediately
  const { headers } = sanitizeInboundHeaders(body?.headers);
  const clientIp = extractRealClientIp(headers, String(body?.ip || ''));
  const networkPrefix = clientIp !== 'unknown' ? formatIpPrefix(clientIp, isIP(clientIp) === 6 ? 64 : 24) : 'unknown';
  const policy = project?.policy || {};
  const isObserveMode = policy.mode === 'DRY_RUN' || policy.mode === 'OBSERVE';
  const sessionActor = String(headers['x-arix-session'] || headers['x-session-id'] || clientIp || networkPrefix).slice(0, 128);

  let totalRedisCalls = 0;
  let failOpenOccurred = false;
  let failOpenReason = null;
  let bodyTruncated = false;
  let issuedPassport = null;
  let rateLimitGear = 'COLD';
  let snapshotEntry = null;

  // Fetch <4 KB God Snapshot once every 15-30s per warm worker (0 Redis calls on warm hit)
  snapshotEntry = await getOrFetchGodSnapshot(project).catch(() => null);
  if (snapshotEntry?.redisCalls) totalRedisCalls += snapshotEntry.redisCalls;
  const currentRevocationEpoch = Math.max(
    1,
    Number(snapshotEntry?.snapshot?.revocationEpoch || project?.revocationEpoch || project?.keyEpoch || 1)
  );

  const finalizeDecision = ({ allowed, action, status, responseBody, reason, tier = 'TIER_2', shadow = false, riskScore = 0 }) => {
    const latencyMs = Date.now() - startedAt;
    recordHonestyLatencySample(project.id, latencyMs);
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
      // Retrospective Catch: if this IP/actor had borderline-allowed requests in the last 60s, flag them now!
      triggerRetrospectiveCatch(project.id, {
        ip: clientIp,
        actorId: sessionActor,
        confirmedReason: reason || 'BLOCKED'
      });

      if (totalRedisCalls > 0) recordHonestyStrictVerification(project.id);

      // Express Threat Lane (Real-Time < 1s via waitUntil, 0 ms user wait)
      pushExpressThreatEvent(project.id, {
        type: shadow ? 'SHADOW_TWIN_TRAP' : (isObserveMode ? 'OBSERVED_THREAT' : 'CLOUD_INSPECT_BLOCK'),
        blocked: !isObserveMode,
        reason: reason || 'BLOCKED',
        timestamp: new Date().toISOString(),
        ip: clientIp,
        path: pathname.slice(0, 180),
        method,
        tier
      });

      if (isObserveMode) {
        return {
          allowed: true,
          action: 'observe',
          status: 200,
          body: null,
          wouldBlock: true,
          reason,
          telemetry: { redisCalls: totalRedisCalls, gear: rateLimitGear, latencyMs }
        };
      }
      return {
        allowed: false,
        action: shadow ? 'shadow' : 'block',
        status,
        body: responseBody,
        telemetry: { redisCalls: totalRedisCalls, gear: rateLimitGear, latencyMs }
      };
    }

    // Borderline-allowed request (riskScore 40-65): allow to preserve 0% FP, record in 60s ring buffer
    if (riskScore >= 40 && riskScore <= 65) {
      recordBorderlineRequest(project.id, {
        ip: clientIp,
        actorId: sessionActor,
        path: pathname,
        method,
        riskScore,
        reason: reason || 'BORDERLINE_ALLOWED'
      });
    }

    // Batched Rollup Lane (10s / 100-req RAM aggregation -> 1 Upstash /pipeline call)
    recordBatchedAllowedRollup(project.id, {
      route: pathname,
      latencyMs,
      redisCalls: totalRedisCalls,
      failOpen: failOpenOccurred,
      failOpenReason,
      bodyTruncated
    });

    // Mint a 60s HMAC-SHA256 Clean-Session Passport bound to projectId + subnet + revocationEpoch
    if (!issuedPassport && riskScore < 40) {
      issuedPassport = mintCleanSessionPassport({
        projectId: project.id,
        subnet: networkPrefix,
        revocationEpoch: currentRevocationEpoch,
        ttlSeconds: 60
      });
    }

    return {
      allowed: true,
      action: 'allow',
      status: 200,
      body: null,
      ...(issuedPassport ? { passport: issuedPassport } : {}),
      telemetry: { redisCalls: totalRedisCalls, gear: rateLimitGear, latencyMs, failOpen: failOpenOccurred, bodyTruncated }
    };
  };

  // Allowlist verified crawlers & signed webhooks early (still checking Tier-1 traps)
  const allowlist = isAllowlistedCrawlerOrWebhook(method, headers);

  // 0. Protocol-level Early-Data 0-RTT & Sec-Fetch-Site structural gates
  const earlyDataCheck = checkEarlyDataReplay({ method, headers });
  if (!earlyDataCheck.allowed) {
    return finalizeDecision({
      allowed: false,
      action: 'block',
      status: 425,
      responseBody: { error: earlyDataCheck.error, code: earlyDataCheck.code },
      reason: earlyDataCheck.code,
      tier: 'TIER_1'
    });
  }
  const secFetchCheck = enforceSecFetchSite({ method, headers }, {
    allowedOrigins: Array.isArray(project?.allowedOrigins) ? project.allowedOrigins : []
  });
  if (!secFetchCheck.allowed) {
    return finalizeDecision({
      allowed: false,
      action: 'block',
      status: 403,
      responseBody: { error: 'Cross-site request rejected', code: secFetchCheck.code },
      reason: secFetchCheck.code,
      tier: 'TIER_1'
    });
  }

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
    recordLocalHoneypotBan(project.id, sessionActor, clientIp);
    // Instant RAM ban (0 ms) + background Bloom snapshot & Redis update via waitUntil()
    recordHoneypotBanAndRefreshSnapshot(project, sessionActor, clientIp);
    shadowTwin.engageTrap(sessionActor, 'canary_triggered');
    const decoy = shadowTwin.serveIfTrapped(sessionActor, pathname) || { statusCode: 200, body: { ok: true, data: [], meta: { decoy: true } } };
    return finalizeDecision({ allowed: false, action: 'shadow', status: 200, responseBody: decoy.body, reason: 'CANARY_HONEYPOT_TRAP', tier: 'TIER_1', shadow: true });
  }

  // 2. Session Micro-Containment & Fast Local Honeypot Ban Check (L24)
  if (microContainment.isSessionRevoked(sessionActor)) {
    return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'SESSION_CONTAINED' }, reason: 'SESSION_CONTAINED', tier: 'TIER_1' });
  }
  if (isLocallyHoneypotBanned(project.id, [sessionActor, clientIp, `ip:${clientIp}`])) {
    return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'HONEYPOT_BANNED' }, reason: 'HONEYPOT_BANNED', tier: 'TIER_1' });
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
  let decodedPathname = pathname;
  try { decodedPathname = decodeURIComponent(pathname); } catch {}
  const surface = evaluateSurfaceLifecycle({
    nodeEnv: policy.environment || 'production',
    pathname: decodedPathname,
    isGraphqlIntrospection: typeof headers['x-graphql-operation-name'] === 'string' && /introspection/i.test(headers['x-graphql-operation-name'])
  });
  if (!surface.allowed) {
    return finalizeDecision({ allowed: false, action: 'block', status: surface.statusCode || 404, responseBody: { error: 'Not Found', code: surface.reason }, reason: surface.reason, tier: 'TIER_1' });
  }
  const lockedRoutes = Array.isArray(policy.lockedShadowRoutes) ? policy.lockedShadowRoutes : [];
  if (lockedRoutes.includes(`${method} ${pathname}`) || lockedRoutes.includes(pathname)) {
    return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'SHADOW_ROUTE_LOCKED' }, reason: 'SHADOW_ROUTE_LOCKED', tier: 'TIER_1' });
  }

  // 6. L15 Canonical HTTP Header + Body Inspection + Universal RAM-Vector Scan + AI Guard + Lethal Trifecta
  const rawBodyFullStr = typeof body?.body === 'string'
    ? body.body
    : (body?.body && typeof body.body === 'object' ? JSON.stringify(body.body) : '');
  if (Buffer.byteLength(rawBodyFullStr, 'utf8') > 32768) {
    bodyTruncated = true;
  }
  const rawBodyStr = rawBodyFullStr.slice(0, 65536);
  let parsedBody = null;
  if (rawBodyStr) {
    const trimmed = rawBodyStr.trim();
    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      try { parsedBody = JSON.parse(trimmed); } catch { parsedBody = rawBodyStr; }
    } else {
      parsedBody = rawBodyStr;
    }
  }

  let observedRiskScore = Math.max(0, Math.min(100, Number(body?.riskScore) || 0));
  let wafOrAiSuspicious = false;

  if (!allowlist.allowlisted) {
    const waf = inspectRequest({
      method,
      url: rawPath,
      headers,
      body: parsedBody,
      rawBody: rawBodyStr || null,
      production: true
    });
    observedRiskScore = Math.max(observedRiskScore, Number(waf.riskScore) || 0);
    if (waf.findings.length > 0) wafOrAiSuspicious = true;
    const criticalWaf = waf.findings.find((f) => BLOCK_WAF_IDS.has(f.id) || BLOCK_WAF_CATEGORIES.has(f.category));
    if (criticalWaf) {
      return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: criticalWaf.id }, reason: criticalWaf.id, tier: 'TIER_2', riskScore: 100 });
    }
    const ramScan = scanUniversalRamVectors(rawPath, headers, body?.jsonKeys, rawBodyStr, parsedBody);
    if (ramScan.hit) {
      return finalizeDecision({ allowed: false, action: 'block', status: ramScan.status, responseBody: { error: 'Blocked', code: ramScan.reason }, reason: ramScan.reason, tier: 'TIER_2', riskScore: 100 });
    }
    if (rawCookieHeader) {
      const cookieSample = rawCookieHeader.slice(0, 4096);
      const decodedCookie = canonicalizeSecurityText(cookieSample).value;
      const collapsedCookie = cookieSample.includes('/*')
        ? canonicalizeSecurityText(cookieSample.replace(/\/\*[\s\S]*?\*\//g, '')).value
        : decodedCookie;
      if (SQL_NOSQL_VECTOR_RE.test(decodedCookie) || SQL_NOSQL_VECTOR_RE.test(collapsedCookie) || COOKIE_XSS_RE.test(decodedCookie)) {
        return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'COOKIE_INJECTION_VECTOR' }, reason: 'COOKIE_INJECTION_VECTOR', tier: 'TIER_2', riskScore: 100 });
      }
    }

    // AI / LLM Prompt Injection, Encoded Secret Exfil, Markdown Exfil & Lethal Trifecta Guard
    const isAiPayload = rawBodyStr.length > 0 && (
      AI_ROUTE_RE.test(pathname) ||
      (parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody) && ('prompt' in parsedBody || 'messages' in parsedBody || 'toolArgs' in parsedBody || 'agentContext' in parsedBody))
    );
    if (isAiPayload) {
      if (parsedBody && typeof parsedBody === 'object' && parsedBody.agentContext) {
        const trifecta = enforceLethalTrifecta(parsedBody.agentContext);
        if (!trifecta.allowed) {
          return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: trifecta.code }, reason: trifecta.code, tier: 'TIER_1', riskScore: 100 });
        }
      }
      const aiText = extractAiInspectionText(parsedBody, rawBodyStr);
      const piCheck = inspectPromptInjection(aiText);
      if (piCheck.score >= 30) {
        observedRiskScore = Math.max(observedRiskScore, piCheck.score);
        wafOrAiSuspicious = true;
      }
      if (piCheck.blocked) {
        return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'AI_PROMPT_INJECTION' }, reason: 'AI_PROMPT_INJECTION', tier: 'TIER_2', riskScore: 100 });
      }
      const secretScan = scanToolArgumentsForEncodedSecrets(parsedBody ?? rawBodyStr);
      if (!secretScan.safe) {
        return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'AI_ENCODED_SECRET_EXFIL' }, reason: 'AI_ENCODED_SECRET_EXFIL', tier: 'TIER_2', riskScore: 100 });
      }
      const mdCheck = sanitizeAgentMarkdownOutput(aiText, { allowedDomains: Array.isArray(policy.allowedMarkdownDomains) ? policy.allowedMarkdownDomains : null });
      if (mdCheck.modified) {
        return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'AI_MARKDOWN_EXFIL' }, reason: 'AI_MARKDOWN_EXFIL', tier: 'TIER_2', riskScore: 100 });
      }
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
    const proto = String(headers['x-forwarded-proto'] || 'https').split(',')[0].trim() === 'http' ? 'http' : 'https';
    let fullUrl = `${proto}://${headers.host}${rawPath.startsWith('/') ? rawPath : `/${rawPath}`}`;
    try {
      const normalized = new URL(rawPath.startsWith('/') ? rawPath : `/${rawPath}`, `${proto}://${headers.host}`);
      normalized.hash = '';
      fullUrl = normalized.href;
    } catch {}
    totalRedisCalls += 1;
    const safeRedisGetSet = (k, v, ttl, nx) => raceWithTimeout(setString(k, v, ttl, nx), 400, 'OK');
    const dpop = await verifyDpopProof({ proof: headers['x-arix-pop'], method, url: fullUrl, projectId: project.id, redisGetSet: safeRedisGetSet }).catch(() => ({ valid: false, reason: 'DPOP_ERROR' }));
    if (!dpop.valid) {
      return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: dpop.reason || 'DPOP_INVALID' }, reason: dpop.reason || 'DPOP_INVALID', tier: 'TIER_1' });
    }
  }

  // 8. Cross-Instance Idempotency Race Lock on Mutating Requests
  const idempotencyKey = headers['idempotency-key'] || headers['x-idempotency-key'];
  if (policy.idempotencyEnabled === true && idempotencyKey && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const idemHash = await sha256Hex(`${project.id}:${method}:${pathname}:${idempotencyKey}`);
    const idemTtl = Math.max(1, Math.min(30, Number(policy.idempotencyTtlSeconds) || 3));
    totalRedisCalls += 1;
    const acquired = await raceWithTimeout(setString(`arix:inspect-idem:${idemHash}`, '1', idemTtl, true), 400, 'OK');
    if (acquired !== 'OK') {
      return finalizeDecision({ allowed: false, action: 'block', status: 409, responseBody: { error: 'Duplicate in-flight request', code: 'IDEMPOTENCY_RACE_LOCK' }, reason: 'IDEMPOTENCY_RACE_LOCK', tier: 'TIER_2' });
    }
  }

  // 9. Clean-Session Passport (0.02 ms CPU) + Bloom Filter Ban Check (0.005 ms) + Three-Gear Rate Limiting
  const passportHeader = headers['x-arix-passport'];
  const passportCheck = typeof passportHeader === 'string' && passportHeader.length > 10
    ? verifyCleanSessionPassport(passportHeader, {
        projectId: project.id,
        subnet: networkPrefix,
        currentRevocationEpoch
      })
    : { valid: false };
  if (passportCheck.valid) {
    issuedPassport = passportHeader;
  }

  if (!allowlist.allowlisted && clientIp !== 'unknown') {
    // 9a. Bloom Filter Ban Check (skipped ONLY if valid Clean-Session Passport is bound to current epoch)
    if (!passportCheck.valid) {
      const banCheck = await checkBanWithBloom(project.id, clientIp, snapshotEntry);
      totalRedisCalls += banCheck.redisCalls;
      if (banCheck.failOpen) {
        failOpenOccurred = true;
        failOpenReason = 'Request passed Fail-Open (Redis ban check timeout — RAM WAF still ran)';
        recordHonestyFailOpen(project.id, failOpenReason);
      }
      if (banCheck.banned) {
        recordLocalHoneypotBan(project.id, `ip:${clientIp}`, clientIp, 300_000);
        return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'HONEYPOT_BANNED' }, reason: 'HONEYPOT_BANNED', tier: 'TIER_1' });
      }
    }

    // 9b. Three-Gear Rate Limiting (Cold RAM -> Warm 25-token lease -> Hot strict Redis)
    const rpm = Math.max(30, Math.min(10000, Number(policy.rateLimitPerMinute) || 120));
    const actorIdentity = headers['x-arix-session'] || headers['x-session-id'] || clientIp;
    const actorHash = await sha256Hex(`${project.id}:actor:${actorIdentity}`);
    const netHash = await sha256Hex(`${project.id}:net:${networkPrefix}`);
    const subnetLimit = Math.max(rpm * 10, 1200);

    const rlDecision = await evaluateThreeGearRateLimit({
      projectId: project.id,
      actorKey: actorHash,
      networkKey: netHash,
      rpm,
      subnetLimit,
      windowMs: 60_000,
      suspiciousScore: observedRiskScore,
      wafOrAiHit: wafOrAiSuspicious
    });
    rateLimitGear = rlDecision.gear;
    totalRedisCalls += rlDecision.redisCalls;
    if (rlDecision.failOpen) {
      failOpenOccurred = true;
      failOpenReason = 'Request passed Fail-Open (Redis rate-limit timeout — RAM WAF & local RL still ran)';
      recordHonestyFailOpen(project.id, failOpenReason);
    }
    if (!rlDecision.allowed) {
      return finalizeDecision({ allowed: false, action: 'block', status: 429, responseBody: { error: 'Too many requests', code: 'RATE_LIMIT_EXCEEDED' }, reason: 'RATE_LIMIT_EXCEEDED', tier: 'TIER_2' });
    }

    // 9c. Optional IP Reputation (skipped when Clean-Session Passport is valid)
    if (!passportCheck.valid && policy.threatFeedEnabled !== false && policy.blockDatacenterAsn === true) {
      totalRedisCalls += 1;
      const repResult = await raceWithTimeout(checkIpReputation(clientIp), 250, { blocked: false, riskScore: 0 });
      if (repResult && repResult.blocked === true) {
        return finalizeDecision({ allowed: false, action: 'block', status: 403, responseBody: { error: 'Blocked', code: 'IP_REPUTATION_BLOCK' }, reason: 'IP_REPUTATION_BLOCK', tier: 'TIER_2' });
      }
    }

    // 9d. Slow-and-Low cross-account sequential scan tracking (L17)
    const numMatch = pathname.match(/\/(\d+)(?:\/|$)/);
    const slowCheck = numMatch ? slowAndLow.recordAccess({ accountId: sessionActor, numericResourceId: Number(numMatch[1]) }) : { escalated: false };
    if (slowCheck.escalated) {
      return finalizeDecision({ allowed: false, action: 'block', status: 429, responseBody: { error: 'Step-up verification required', code: 'SLOW_AND_LOW_ESCALATION', challenge: 'passkey' }, reason: 'SLOW_AND_LOW_ESCALATION', tier: 'TIER_2' });
    }
  }

  return finalizeDecision({ allowed: true, action: 'allow', status: 200, responseBody: null, reason: 'OK', riskScore: observedRiskScore });
}
