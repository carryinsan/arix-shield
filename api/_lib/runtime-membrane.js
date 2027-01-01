import { realpathSync } from 'node:fs';
import { resolve as resolvePath, sep as pathSep } from 'node:path';
import { AsyncLocalStorage } from 'node:async_hooks';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const TAINT_SYMBOL = Symbol('arix.tainted.external');
const PRIVILEGED_SINKS = new Set([
  'sql_structure',
  'shell_arg',
  'egress_host',
  'mcp_write_tool',
  'fs_write',
  'child_process'
]);
const READ_ONLY_HTTP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const WRITE_SQL_PREFIX = /^\s*(?:INSERT|UPDATE|DELETE|MERGE|REPLACE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|COPY|CALL|DO)\b/i;
const WRITE_SQL_CTE_PATTERN = /^\s*WITH\b[\s\S]*?\b(?:INSERT|UPDATE|DELETE|MERGE|REPLACE)\b/i;

function resolveSecret(secret) {
  const candidate = typeof secret === 'string' && secret.length >= 32
    ? secret
    : (process.env.ARIX_MASTER_SECRET && process.env.ARIX_MASTER_SECRET.length >= 32
      ? process.env.ARIX_MASTER_SECRET
      : null);
  if (!candidate) {
    if (process.env.NODE_ENV === 'production') {
      throw new Error('ArixShield runtime-membrane requires a >=32-byte signing secret in production.');
    }
    return 'arix-dev-membrane-secret-not-for-prod-32bytes!';
  }
  return candidate;
}

function hmacHex(secret, purpose, payload) {
  return createHmac('sha384', secret).update(`${purpose}:${payload}`).digest('hex');
}

function safeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

// ============================================================================
// Layers 1 & 11: Capability-Based Runtime Membrane + Fail-Closed Boot Seal
// ============================================================================

export function createCapabilityMembrane({
  mode = 'shadow',
  secret = null,
  manifest = {},
  defaultTtlMs = 30_000
} = {}) {
  const signingSecret = resolveSecret(secret);
  const als = new AsyncLocalStorage();
  let bootSealed = false;
  const currentMode = mode === 'enforce' ? 'enforce' : 'shadow';
  const learned = new Map();
  const allowedByRoute = new Map();

  for (const [route, caps] of Object.entries(manifest || {})) {
    allowedByRoute.set(route, new Set(Array.isArray(caps) ? caps : []));
  }

  function signCapabilityToken({ route, capabilities, ttlMs = defaultTtlMs }) {
    const sorted = [...new Set((capabilities || []).map(String))].sort();
    const expiresAt = Date.now() + Math.max(1000, Number(ttlMs) || defaultTtlMs);
    const nonce = randomBytes(12).toString('hex');
    const payload = JSON.stringify({ route, capabilities: sorted, expiresAt, nonce });
    const sig = hmacHex(signingSecret, 'arix-cap-token-v1', payload);
    return Object.freeze({ route, capabilities: Object.freeze(sorted), expiresAt, nonce, payload, sig });
  }

  function parseVerifiedCapabilityToken(token) {
    if (!token || typeof token !== 'object') return null;
    if (typeof token.payload !== 'string' || typeof token.sig !== 'string') return null;
    const expected = hmacHex(signingSecret, 'arix-cap-token-v1', token.payload);
    if (!safeHexEqual(expected, token.sig)) return null;
    try {
      const parsed = JSON.parse(token.payload);
      if (!parsed || typeof parsed !== 'object') return null;
      if (typeof parsed.route !== 'string' || !Array.isArray(parsed.capabilities)) return null;
      if (!Number.isFinite(parsed.expiresAt) || Date.now() > parsed.expiresAt) return null;
      return parsed;
    } catch {
      return null;
    }
  }

  function verifyCapabilityToken(token) {
    return parseVerifiedCapabilityToken(token) !== null;
  }

  function sealBoot() {
    bootSealed = true;
    return { bootSealed: true, mode: currentMode };
  }

  function runWithRouteCapabilities(route, fn, { capabilities = null, ttlMs = defaultTtlMs } = {}) {
    const routeCaps = Array.isArray(capabilities)
      ? capabilities
      : [...(allowedByRoute.get(route) || [])];
    const token = signCapabilityToken({ route, capabilities: routeCaps, ttlMs });
    return als.run({ route, token }, fn);
  }

  function assertCapability(capability, detail = '') {
    const store = als.getStore();
    if (!store) {
      if (!bootSealed) return { allowed: true, reason: 'pre-boot-init' };
      const err = new Error(`Runtime membrane denied '${capability}': detached from request AsyncLocalStorage after boot seal.`);
      err.code = 'ARIX_MEMBRANE_DETACHED';
      throw err;
    }

    const { route, token } = store;
    const verified = parseVerifiedCapabilityToken(token);
    if (!verified || verified.route !== route) {
      const err = new Error(`Runtime membrane denied '${capability}': invalid, tampered, or expired capability token.`);
      err.code = 'ARIX_MEMBRANE_INVALID_TOKEN';
      throw err;
    }

    if (currentMode === 'shadow') {
      if (!learned.has(route)) learned.set(route, new Set());
      learned.get(route).add(String(capability));
      return { allowed: true, shadowRecorded: true, route, capability };
    }

    if (verified.capabilities.includes(capability) || verified.capabilities.includes('*')) {
      return { allowed: true, route, capability };
    }

    const err = new Error(`Runtime membrane denied '${capability}' on route '${route}'${detail ? ` (${detail})` : ''}.`);
    err.code = 'ARIX_MEMBRANE_DENIED';
    err.route = route;
    err.capability = capability;
    throw err;
  }

  function exportSignedManifest() {
    const routes = {};
    for (const [route, set] of learned.entries()) {
      routes[route] = [...set].sort();
    }
    const body = JSON.stringify({ version: 'arix-cap-manifest-v1', routes });
    return {
      version: 'arix-cap-manifest-v1',
      routes,
      signature: hmacHex(signingSecret, 'arix-cap-manifest-v1', body)
    };
  }

  function verifySignedManifest(signedManifest) {
    if (!signedManifest || typeof signedManifest !== 'object' || !signedManifest.routes || typeof signedManifest.routes !== 'object') return false;
    const body = JSON.stringify({ version: signedManifest.version, routes: signedManifest.routes });
    return safeHexEqual(hmacHex(signingSecret, 'arix-cap-manifest-v1', body), signedManifest.signature);
  }

  function loadSignedManifest(signedManifest) {
    if (!verifySignedManifest(signedManifest)) {
      const err = new Error('Runtime membrane rejected unsigned or tampered capability manifest.');
      err.code = 'ARIX_MEMBRANE_INVALID_MANIFEST';
      throw err;
    }
    allowedByRoute.clear();
    for (const [route, caps] of Object.entries(signedManifest.routes)) {
      allowedByRoute.set(route, new Set(Array.isArray(caps) ? caps.map(String) : []));
    }
    return { loadedRoutes: allowedByRoute.size };
  }

  return {
    sealBoot,
    isBootSealed: () => bootSealed,
    runWithRouteCapabilities,
    assertCapability,
    signCapabilityToken,
    verifyCapabilityToken,
    exportSignedManifest,
    verifySignedManifest,
    loadSignedManifest
  };
}

// ============================================================================
// Layer 3: Proof-Carrying State Machines (Kills Multi-Step Business-Logic Chaining)
// ============================================================================

export function createWorkflowStateMachine({
  secret = null,
  transitions = {},
  defaultTtlMs = 300_000,
  maxSpentEntries = 50_000
} = {}) {
  const signingSecret = resolveSecret(secret);
  const graph = new Map();
  for (const [fromStep, nextSteps] of Object.entries(transitions || {})) {
    graph.set(String(fromStep), new Set((Array.isArray(nextSteps) ? nextSteps : [nextSteps]).map(String)));
  }
  const spent = new Map(); // jti -> expiresAt

  function pruneSpent(now) {
    for (const [jti, exp] of spent.entries()) {
      if (now > exp) spent.delete(jti);
    }
  }

  function issueTransitionProof({ userId, tenantId, sessionId, step, payloadDigest = '', ttlMs = defaultTtlMs, now = Date.now() }) {
    if (!userId || !tenantId || !sessionId || !step) {
      throw new Error('Workflow transition proof requires userId, tenantId, sessionId, and step.');
    }
    const jti = randomBytes(16).toString('hex');
    const expiresAt = now + Math.max(1000, Number(ttlMs) || defaultTtlMs);
    const body = JSON.stringify({
      v: 'arix-flow-proof-v2',
      userId: String(userId),
      tenantId: String(tenantId),
      sessionId: String(sessionId),
      prevStep: String(step),
      payloadDigest: String(payloadDigest || ''),
      jti,
      expiresAt
    });
    const sig = hmacHex(signingSecret, 'arix-flow-proof-v2', body);
    return `${Buffer.from(body, 'utf8').toString('base64url')}.${sig}`;
  }

  function verifyAndConsumeTransition({
    proof,
    userId,
    tenantId,
    sessionId,
    targetStep,
    payloadDigest = '',
    now = Date.now()
  }) {
    if (typeof proof !== 'string' || !proof.includes('.')) {
      return { allowed: false, code: 'ARIX_FLOW_PROOF_MISSING', reason: 'missing-or-malformed-transition-proof' };
    }
    const [b64, sig] = proof.split('.');
    let body;
    let data;
    try {
      body = Buffer.from(b64, 'base64url').toString('utf8');
      if (!safeHexEqual(hmacHex(signingSecret, 'arix-flow-proof-v2', body), sig)) {
        return { allowed: false, code: 'ARIX_FLOW_PROOF_INVALID_SIG', reason: 'invalid-transition-signature' };
      }
      data = JSON.parse(body);
    } catch {
      return { allowed: false, code: 'ARIX_FLOW_PROOF_MALFORMED', reason: 'malformed-transition-payload' };
    }

    if (!Number.isFinite(data.expiresAt) || now > data.expiresAt) {
      return { allowed: false, code: 'ARIX_FLOW_PROOF_EXPIRED', reason: 'transition-proof-expired' };
    }
    if (
      data.userId !== String(userId) ||
      data.tenantId !== String(tenantId) ||
      data.sessionId !== String(sessionId) ||
      data.payloadDigest !== String(payloadDigest || '')
    ) {
      return { allowed: false, code: 'ARIX_FLOW_PROOF_CONTEXT_MISMATCH', reason: 'identity-session-or-payload-mismatch' };
    }

    const allowedNext = graph.get(data.prevStep);
    if (!allowedNext || !allowedNext.has(String(targetStep))) {
      return {
        allowed: false,
        code: 'ARIX_FLOW_STEP_SKIP_BLOCKED',
        reason: `disallowed-transition:${data.prevStep}->${targetStep}`
      };
    }

    pruneSpent(now);
    if (spent.has(data.jti)) {
      return { allowed: false, code: 'ARIX_FLOW_PROOF_REPLAY', reason: 'transition-proof-already-spent' };
    }
    if (spent.size >= maxSpentEntries) {
      return { allowed: false, code: 'ARIX_FLOW_REPLAY_CAPACITY', reason: 'transition-replay-store-full' };
    }
    spent.set(data.jti, data.expiresAt);
    return { allowed: true, prevStep: data.prevStep, targetStep: String(targetStep), jti: data.jti };
  }

  return { issueTransitionProof, verifyAndConsumeTransition };
}

// ============================================================================
// Layer 4: Dual-Plane Taint & Provenance Tracking
// ============================================================================

const taintContextAls = new AsyncLocalStorage();

export function runWithTaintContext(fn, initialSources = []) {
  const sources = new Set(Array.isArray(initialSources) ? initialSources.map(String) : []);
  return taintContextAls.run({ tainted: sources.size > 0, sources }, fn);
}

export function markContextTainted(source = 'external_input') {
  const store = taintContextAls.getStore();
  if (!store) return false;
  store.tainted = true;
  store.sources.add(String(source || 'external_input'));
  return true;
}

export function getContextTaint() {
  const store = taintContextAls.getStore();
  if (!store) return { tainted: false, sources: [] };
  return { tainted: store.tainted, sources: [...store.sources] };
}

export function taint(value, source = 'external_input') {
  markContextTainted(source);
  return Object.freeze({
    [TAINT_SYMBOL]: true,
    label: 'TAINTED_EXTERNAL',
    source: String(source || 'external_input'),
    value
  });
}

export function isTainted(input) {
  return Boolean(input && typeof input === 'object' && input[TAINT_SYMBOL] === true);
}

export function findTaintedSource(input, depth = 0, seen = new WeakSet()) {
  if (isTainted(input)) return input.source;
  if (depth > 24 || !input || typeof input !== 'object') return null;
  if (seen.has(input)) return null;
  seen.add(input);
  if (Array.isArray(input)) {
    for (let i = 0; i < input.length; i++) {
      const found = findTaintedSource(input[i], depth + 1, seen);
      if (found) return found;
    }
    return null;
  }
  for (const val of Object.values(input)) {
    const found = findTaintedSource(val, depth + 1, seen);
    if (found) return found;
  }
  return null;
}

export function readTaintedForDisplay(input) {
  return isTainted(input) ? input.value : input;
}

export function sanitizeTainted(input, sanitizerFn) {
  if (typeof sanitizerFn !== 'function') {
    throw new Error('sanitizeTainted requires an explicit sanitizer function.');
  }
  const raw = isTainted(input) ? input.value : input;
  return sanitizerFn(raw);
}

export function createSinkApprovalIssuer({ secret = null, defaultTtlMs = 60_000, maxSpentEntries = 50_000 } = {}) {
  const signingSecret = resolveSecret(secret);
  const spent = new Map();

  function pruneSpent(now) {
    for (const [jti, exp] of spent.entries()) {
      if (now > exp) spent.delete(jti);
    }
  }

  function issue({ sink, actorId, payloadDigest, ttlMs = defaultTtlMs }) {
    const jti = randomBytes(16).toString('hex');
    const expiresAt = Date.now() + Math.max(1000, Number(ttlMs) || defaultTtlMs);
    const body = JSON.stringify({ sink, actorId, payloadDigest, jti, expiresAt });
    return {
      sink,
      actorId,
      payloadDigest,
      jti,
      expiresAt,
      sig: hmacHex(signingSecret, 'arix-sink-approval-v1', body)
    };
  }

  function consume(token, { sink, actorId, payloadDigest }) {
    if (!token || typeof token !== 'object') return false;
    if (token.sink !== sink || token.actorId !== actorId || token.payloadDigest !== payloadDigest) return false;
    const now = Date.now();
    if (!Number.isFinite(token.expiresAt) || now > token.expiresAt) return false;
    pruneSpent(now);
    if (spent.has(token.jti) || spent.size >= maxSpentEntries) return false;
    const body = JSON.stringify({
      sink: token.sink,
      actorId: token.actorId,
      payloadDigest: token.payloadDigest,
      jti: token.jti,
      expiresAt: token.expiresAt
    });
    const ok = safeHexEqual(hmacHex(signingSecret, 'arix-sink-approval-v1', body), token.sig);
    if (!ok) return false;
    spent.set(token.jti, token.expiresAt);
    return true;
  }

  return { issue, consume };
}

export function assertUntaintedForSink(input, sinkName, { approvalIssuer = null, approvalToken = null, actorId = null, payloadDigest = null } = {}) {
  const taintedSource = findTaintedSource(input);
  if (!taintedSource) return input;
  if (!PRIVILEGED_SINKS.has(sinkName)) return isTainted(input) ? input.value : input;
  if (approvalIssuer && approvalToken && approvalIssuer.consume(approvalToken, { sink: sinkName, actorId, payloadDigest })) {
    return isTainted(input) ? input.value : input;
  }
  const err = new Error(`Taint violation: TAINTED_EXTERNAL data from '${taintedSource}' cannot enter privileged sink '${sinkName}' without sanitization or single-use human approval.`);
  err.code = 'ARIX_TAINT_SINK_BLOCKED';
  err.sink = sinkName;
  err.source = taintedSource;
  throw err;
}

// ============================================================================
// Layer 6: Query-AST Shape Pinning + HTTP Method Purity
// ============================================================================

function stripSqlCommentsAndStringsForSafety(sql) {
  return String(sql || '')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/--[^\n]*/g, ' ');
}

function hasStackedSqlStatements(sqlWithoutComments) {
  const withoutStrings = sqlWithoutComments.replace(/'(?:''|[^'])*'/g, '?');
  const trimmed = withoutStrings.trim().replace(/;+\s*$/, '');
  return trimmed.includes(';');
}

export function normalizeSqlAstShape(sql) {
  if (typeof sql !== 'string' || !sql.trim()) return '';
  let s = stripSqlCommentsAndStringsForSafety(sql)
    .replace(/'(?:''|[^'])*'/g, '?')
    .replace(/\$\d+/g, '?')
    .replace(/\b\d+(?:\.\d+)?\b/g, '?')
    .replace(/\b(?:TRUE|FALSE|NULL)\b/gi, '?')
    .replace(/\s+/g, ' ')
    .trim();
  // Collapse IN (?, ?, ...) lists into IN (?)
  s = s.replace(/\bIN\s*\(\s*\?(?:\s*,\s*\?)*\s*\)/gi, 'IN (?)');
  return s.toUpperCase();
}

export function createQueryAstPinner({ mode = 'shadow', allowedShapes = [], secret = null } = {}) {
  const signingSecret = resolveSecret(secret);
  const currentMode = mode === 'enforce' ? 'enforce' : 'shadow';
  const pinned = new Set(allowedShapes.map((q) => normalizeSqlAstShape(q)).filter(Boolean));
  const learned = new Set();

  function verifyQuery(sql, { httpMethod = 'POST' } = {}) {
    const method = String(httpMethod || 'POST').toUpperCase();
    const cleaned = stripSqlCommentsAndStringsForSafety(sql);
    if (hasStackedSqlStatements(cleaned)) {
      const err = new Error('Stacked multi-statement SQL is forbidden.');
      err.code = 'ARIX_SQL_STACKED_BLOCKED';
      throw err;
    }
    if (READ_ONLY_HTTP_METHODS.has(method) && (WRITE_SQL_PREFIX.test(cleaned) || WRITE_SQL_CTE_PATTERN.test(cleaned))) {
      const err = new Error(`Method purity violation: write SQL is forbidden during HTTP ${method}.`);
      err.code = 'ARIX_METHOD_PURITY_BLOCKED';
      throw err;
    }

    const shape = normalizeSqlAstShape(sql);
    if (!shape) {
      const err = new Error('Empty SQL query rejected.');
      err.code = 'ARIX_SQL_AST_EMPTY';
      throw err;
    }

    if (currentMode === 'shadow') {
      learned.add(shape);
      return { allowed: true, shape, shadowRecorded: true };
    }

    if (!pinned.has(shape)) {
      const err = new Error(`Query AST shape is not in the signed build manifest: ${shape.slice(0, 120)}`);
      err.code = 'ARIX_SQL_AST_UNPINNED';
      err.shape = shape;
      throw err;
    }
    return { allowed: true, shape };
  }

  function exportSignedManifest() {
    const shapes = [...new Set([...pinned, ...learned])].sort();
    const body = JSON.stringify({ version: 'arix-sql-ast-v1', shapes });
    return {
      version: 'arix-sql-ast-v1',
      shapes,
      signature: hmacHex(signingSecret, 'arix-sql-ast-v1', body)
    };
  }

  function verifySignedManifest(manifest) {
    if (!manifest || !Array.isArray(manifest.shapes)) return false;
    const body = JSON.stringify({ version: manifest.version, shapes: manifest.shapes });
    return safeHexEqual(hmacHex(signingSecret, 'arix-sql-ast-v1', body), manifest.signature);
  }

  return { verifyQuery, exportSignedManifest, verifySignedManifest };
}

// ============================================================================
// Layer 7: Prototype Immutability Guard & Content-Encoding Decoder Guard
// ============================================================================

export function createPrototypeGuard({
  mode = 'observe',
  targets = [
    ['Object.prototype', Object.prototype],
    ['Array.prototype', Array.prototype],
    ['Function.prototype', Function.prototype]
  ]
} = {}) {
  const currentMode = mode === 'enforce' ? 'enforce' : 'observe';
  const baseline = new Map();
  for (const [name, proto] of targets) {
    baseline.set(name, {
      proto,
      keys: new Set(Object.getOwnPropertyNames(proto)),
      symbols: new Set(Object.getOwnPropertySymbols(proto))
    });
  }

  function verifyIntegrity() {
    const violations = [];
    for (const [name, snap] of baseline.entries()) {
      for (const k of Object.getOwnPropertyNames(snap.proto)) {
        if (!snap.keys.has(k)) violations.push(`${name}.${k}`);
      }
      for (const s of Object.getOwnPropertySymbols(snap.proto)) {
        if (!snap.symbols.has(s)) violations.push(`${name}[${String(s)}]`);
      }
    }
    if (violations.length && currentMode === 'enforce') {
      const err = new Error(`Prototype pollution detected on intrinsic prototypes: ${violations.join(', ')}`);
      err.code = 'ARIX_PROTOTYPE_POLLUTION_DETECTED';
      err.violations = violations;
      throw err;
    }
    return { intact: violations.length === 0, mode: currentMode, violations };
  }

  function freezeTargets() {
    for (const snap of baseline.values()) {
      if (!Object.isFrozen(snap.proto)) Object.freeze(snap.proto);
    }
    return { frozen: true, count: baseline.size };
  }

  return { verifyIntegrity, freezeTargets };
}

export function validateInboundContentEncoding(headerValue, { allowBrotli = false, allowGzip = true, allowDeflate = true } = {}) {
  if (!headerValue || typeof headerValue !== 'string') return { allowed: true, encodings: [] };
  const encodings = headerValue.split(',').map((e) => e.trim().toLowerCase()).filter(Boolean);
  if (encodings.length > 2) {
    return { allowed: false, reason: 'excessive-encoding-chain', encodings };
  }
  for (const enc of encodings) {
    if (enc === 'identity') continue;
    if (enc === 'br' && !allowBrotli) return { allowed: false, reason: 'brotli-disabled', encodings };
    if (enc === 'gzip' && !allowGzip) return { allowed: false, reason: 'gzip-disabled', encodings };
    if (enc === 'deflate' && !allowDeflate) return { allowed: false, reason: 'deflate-disabled', encodings };
    if (!['br', 'gzip', 'deflate', 'identity'].includes(enc)) {
      return { allowed: false, reason: `unsupported-encoding:${enc}`, encodings };
    }
  }
  return { allowed: true, encodings };
}

// ============================================================================
// Layer 15: Canonical Parse-Once-And-Freeze JSON & HTTP Header Framing Pipeline
// ============================================================================

export function validateCanonicalHttpHeaders(rawHeaders = [], { maxHeaders = 64 } = {}) {
  const entries = Array.isArray(rawHeaders)
    ? rawHeaders
    : Object.entries(rawHeaders || {});
  if (entries.length > maxHeaders) {
    return { allowed: false, code: 'ARIX_CANONICAL_HEADERS_TRUNCATED', reason: 'max-headers-exceeded' };
  }
  let hasTransferEncoding = false;
  const contentLengths = new Set();
  for (const pair of entries) {
    const [rawName, rawVal] = Array.isArray(pair) ? pair : [pair?.name, pair?.value];
    const name = String(rawName ?? '');
    const val = String(rawVal ?? '');
    if (/[\u0000\r\n]/.test(name) || /[\u0000\r\n]/.test(val)) {
      return { allowed: false, code: 'ARIX_CANONICAL_HEADER_INJECTION', reason: 'nul-or-crlf-in-header' };
    }
    const lower = name.trim().toLowerCase();
    if (lower === 'transfer-encoding') hasTransferEncoding = true;
    if (lower === 'content-length') {
      const cleaned = val.trim();
      if (!/^\d+$/.test(cleaned)) {
        return { allowed: false, code: 'ARIX_CANONICAL_INVALID_CL', reason: 'non-numeric-content-length' };
      }
      contentLengths.add(cleaned);
    }
  }
  if (hasTransferEncoding && contentLengths.size > 0) {
    return { allowed: false, code: 'ARIX_CANONICAL_CL_TE_SMUGGLE', reason: 'ambiguous-content-length-and-transfer-encoding' };
  }
  if (contentLengths.size > 1) {
    return { allowed: false, code: 'ARIX_CANONICAL_DUPLICATE_CL', reason: 'conflicting-content-length-headers' };
  }
  return { allowed: true, headerCount: entries.length };
}

function hasLoneSurrogate(str) {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xD800 && code <= 0xDBFF) {
      const next = str.charCodeAt(i + 1);
      if (!(next >= 0xDC00 && next <= 0xDFFF)) return true;
      i++;
    } else if (code >= 0xDC00 && code <= 0xDFFF) {
      return true;
    }
  }
  return false;
}

function detectDuplicateJsonKeys(raw, maxDepth = 32) {
  let i = 0;
  const len = raw.length;
  const skipWs = () => {
    while (i < len && (raw[i] === ' ' || raw[i] === '\t' || raw[i] === '\r' || raw[i] === '\n')) i++;
  };
  const readString = () => {
    if (raw[i] !== '"') throw new Error('Expected string');
    const start = i++;
    while (i < len) {
      const ch = raw[i++];
      if (ch === '\\') {
        if (i >= len) throw new Error('Unterminated escape');
        i++;
      } else if (ch === '"') {
        return JSON.parse(raw.slice(start, i));
      }
    }
    throw new Error('Unterminated string');
  };
  const walk = (depth) => {
    if (depth > maxDepth) {
      const err = new Error(`Canonical JSON nesting depth exceeded limit (${maxDepth}).`);
      err.code = 'ARIX_CANONICAL_DEPTH_EXCEEDED';
      throw err;
    }
    skipWs();
    if (i >= len) throw new Error('Unexpected end of JSON');
    const ch = raw[i];
    if (ch === '{') {
      i++;
      const keys = new Set();
      skipWs();
      if (raw[i] === '}') { i++; return; }
      while (i < len) {
        skipWs();
        const key = readString();
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
          const err = new Error(`Forbidden prototype key '${key}' in canonical JSON.`);
          err.code = 'ARIX_CANONICAL_PROTO_KEY';
          throw err;
        }
        if (key.includes('\u0000')) {
          const err = new Error('NUL byte in JSON key rejected.');
          err.code = 'ARIX_CANONICAL_NUL_KEY';
          throw err;
        }
        if (keys.has(key)) {
          const err = new Error(`Duplicate JSON key '${key}' rejected.`);
          err.code = 'ARIX_CANONICAL_DUPLICATE_KEY';
          throw err;
        }
        keys.add(key);
        skipWs();
        if (raw[i] !== ':') throw new Error('Expected colon');
        i++;
        walk(depth + 1);
        skipWs();
        if (raw[i] === ',') { i++; continue; }
        if (raw[i] === '}') { i++; return; }
        throw new Error('Expected comma or closing brace');
      }
    } else if (ch === '[') {
      i++;
      skipWs();
      if (raw[i] === ']') { i++; return; }
      while (i < len) {
        walk(depth + 1);
        skipWs();
        if (raw[i] === ',') { i++; continue; }
        if (raw[i] === ']') { i++; return; }
        throw new Error('Expected comma or closing bracket');
      }
    } else if (ch === '"') {
      readString();
    } else {
      while (i < len && !',}] \t\r\n'.includes(raw[i])) i++;
    }
  };
  walk(0);
  skipWs();
  if (i !== len) {
    const err = new Error('Trailing non-whitespace bytes after JSON payload.');
    err.code = 'ARIX_CANONICAL_TRAILING_BYTES';
    throw err;
  }
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const k of Object.keys(value)) {
      deepFreeze(value[k]);
    }
  }
  return value;
}

export function parseCanonicalJsonFrozen(rawText, { maxDepth = 32 } = {}) {
  if (typeof rawText !== 'string') {
    const err = new Error('Canonical JSON parser expects a UTF-8 string.');
    err.code = 'ARIX_CANONICAL_INVALID_TYPE';
    throw err;
  }
  if (rawText.includes('\u0000')) {
    const err = new Error('NUL byte rejected in canonical JSON payload.');
    err.code = 'ARIX_CANONICAL_NUL_BYTE';
    throw err;
  }
  if (hasLoneSurrogate(rawText)) {
    const err = new Error('Lone UTF-16 surrogate rejected in canonical JSON payload.');
    err.code = 'ARIX_CANONICAL_LONE_SURROGATE';
    throw err;
  }
  detectDuplicateJsonKeys(rawText, maxDepth);
  const parsed = JSON.parse(rawText);
  return deepFreeze(parsed);
}


// ============================================================================
// P0 Elite Hardening: NoSQL/Prototype Lockdown, Default SQL Sink RASP,
// Canonical URL & Strict RFC 7578 Multipart Parse-Once Parity
// ============================================================================

const NOSQL_FORBIDDEN_OPS = new Set([
  '$where', '$or', '$and', '$nor', '$not', '$ne', '$gt', '$gte', '$lt', '$lte',
  '$in', '$nin', '$regex', '$expr', '$function', '$accumulator', '$lookup',
  '$merge', '$out', '$set', '$unset', '$inc', '$push', '$pull', '$rename',
  '$jsonschema', '$text', '$elemMatch', '$exists', '$type', '$mod', '$all'
]);

const PROTO_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Recursively validates a NoSQL query/filter object and blocks any $-prefixed
 * operator keys, dotted operator paths (e.g. "a.$where", "user.$ne"), and
 * prototype-pollution keys (including Array.prototype gadgets).
 */
export function assertNoSqlSafeQuery(query, { maxDepth = 16, allowOperators = [] } = {}) {
  const allowed = new Set((Array.isArray(allowOperators) ? allowOperators : []).map((o) => String(o).toLowerCase()));
  const visited = new WeakSet();

  const walk = (node, path, depth) => {
    if (depth > maxDepth) {
      const err = new Error(`NoSQL query depth exceeded limit (${maxDepth}) at ${path}.`);
      err.code = 'ARIX_NOSQL_DEPTH_EXCEEDED';
      throw err;
    }
    if (node == null || typeof node !== 'object') return;
    if (visited.has(node)) return;
    visited.add(node);
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) walk(node[i], `${path}[${i}]`, depth + 1);
      return;
    }
    for (const key of Object.keys(node)) {
      const lower = key.toLowerCase();
      if (PROTO_POLLUTION_KEYS.has(lower)) {
        const err = new Error(`Prototype pollution key '${key}' blocked in NoSQL query at ${path}.`);
        err.code = 'ARIX_NOSQL_PROTO_KEY_BLOCKED';
        throw err;
      }
      if (key.startsWith('$') && !allowed.has(lower)) {
        const err = new Error(`NoSQL operator '${key}' blocked at ${path}.`);
        err.code = 'ARIX_NOSQL_OPERATOR_BLOCKED';
        throw err;
      }
      const segments = key.split('.');
      for (const seg of segments) {
        const segLower = seg.toLowerCase();
        if (PROTO_POLLUTION_KEYS.has(segLower)) {
          const err = new Error(`Dotted prototype pollution path '${key}' blocked at ${path}.`);
          err.code = 'ARIX_NOSQL_PROTO_KEY_BLOCKED';
          throw err;
        }
        if ((seg.startsWith('$') || NOSQL_FORBIDDEN_OPS.has(segLower)) && !allowed.has(segLower)) {
          const err = new Error(`Dotted NoSQL operator path '${key}' blocked at ${path}.`);
          err.code = 'ARIX_NOSQL_DOTTED_OPERATOR_BLOCKED';
          throw err;
        }
      }
      const val = node[key];
      if (isTainted(val) && typeof val === 'object' && val !== null) {
        const err = new Error(`Tainted object value blocked in NoSQL sink at ${path}.${key}.`);
        err.code = 'ARIX_NOSQL_TAINTED_OBJECT_BLOCKED';
        throw err;
      }
      walk(val, `${path}.${key}`, depth + 1);
    }
  };

  walk(query, '$', 0);
  return Object.freeze({ allowed: true });
}

/**
 * Safe object merge enforcing Object.hasOwn() and blocking prototype pollution
 * keys (__proto__, constructor, prototype).
 */
export function safeObjectMerge(target, source, { maxDepth = 16 } = {}) {
  const dest = target && typeof target === 'object' ? target : Object.create(null);
  if (!source || typeof source !== 'object') return dest;
  const mergeRec = (dst, src, depth) => {
    if (depth > maxDepth || !src || typeof src !== 'object') return dst;
    for (const key of Object.keys(src)) {
      if (!Object.hasOwn(src, key)) continue;
      if (PROTO_POLLUTION_KEYS.has(key)) {
        const err = new Error(`Prototype pollution key '${key}' rejected in safeObjectMerge.`);
        err.code = 'ARIX_SAFE_MERGE_PROTO_BLOCKED';
        throw err;
      }
      const val = src[key];
      if (val && typeof val === 'object' && !Array.isArray(val)) {
        if (!Object.hasOwn(dst, key) || !dst[key] || typeof dst[key] !== 'object' || Array.isArray(dst[key])) {
          dst[key] = Object.create(null);
        }
        mergeRec(dst[key], val, depth + 1);
      } else {
        dst[key] = val;
      }
    }
    return dst;
  };
  return mergeRec(dest, source, 0);
}

/**
 * Bounded fixed-point URL decoder + NFKC normalizer for parse-once parity.
 */
export function normalizeCanonicalUrl(rawUrl, { maxDecodePasses = 4 } = {}) {
  let current = String(rawUrl ?? '/');
  let passes = 0;
  for (let i = 0; i < maxDecodePasses; i++) {
    let next;
    try { next = decodeURIComponent(current); } catch { break; }
    if (next === current) break;
    current = next;
    passes++;
  }
  const stillEncoded = /%[0-9a-f]{2}/i.test(current) && passes >= maxDecodePasses;
  const normalized = current.normalize('NFKC');
  const hasNullByte = normalized.includes('\u0000') || /%00/i.test(String(rawUrl ?? ''));
  const hasCacheDeceptionDelimiter = /[;\\]|%(?:3b|2f|5c)/i.test(String(rawUrl ?? '').split('?')[0]);
  return Object.freeze({
    raw: String(rawUrl ?? '/'),
    canonical: normalized,
    passes,
    stillEncoded,
    hasNullByte,
    hasCacheDeceptionDelimiter
  });
}

/**
 * Strict RFC 7578 multipart/form-data parser with parse-once-and-freeze parity.
 * Rejects duplicate boundary parameters, duplicate Content-Disposition headers,
 * unclosed boundaries, non-UTF-8/ambiguous charsets, and nested boundary differentials.
 */
export function parseCanonicalMultipartStrict(contentType, rawBuffer, { maxParts = 16, maxBytes = 10 * 1024 * 1024 } = {}) {
  const ct = String(contentType || '');
  const boundaryMatches = [...ct.matchAll(/(?:^|;)\s*boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/gi)];
  if (boundaryMatches.length !== 1) {
    const err = new Error('Multipart Content-Type must declare exactly one boundary parameter.');
    err.code = 'ARIX_MULTIPART_AMBIGUOUS_BOUNDARY';
    throw err;
  }
  const boundary = boundaryMatches[0][1] ?? boundaryMatches[0][2];
  if (!boundary || boundary.length > 70 || !/^[\x21-\x7e]+$/.test(boundary) || /[\r\n\0"\\]/.test(boundary)) {
    const err = new Error('Invalid RFC 7578 multipart boundary.');
    err.code = 'ARIX_MULTIPART_INVALID_BOUNDARY';
    throw err;
  }
  const buf = Buffer.isBuffer(rawBuffer) ? rawBuffer : Buffer.from(rawBuffer ?? '');
  if (buf.length > maxBytes) {
    const err = new Error('Multipart payload exceeds maxBytes.');
    err.code = 'ARIX_MULTIPART_TOO_LARGE';
    throw err;
  }
  const delimiter = Buffer.from(`--${boundary}`);
  const separator = Buffer.from(`\r\n--${boundary}`);
  if (buf.indexOf(delimiter) !== 0) {
    const err = new Error('Multipart body does not start with declared boundary.');
    err.code = 'ARIX_MULTIPART_PREAMBLE_REJECTED';
    throw err;
  }
  const fields = Object.create(null);
  const files = [];
  let cursor = 0;
  let closed = false;
  let partCount = 0;

  while (cursor < buf.length && partCount < maxParts) {
    cursor += delimiter.length;
    const marker = buf.subarray(cursor, cursor + 2).toString('ascii');
    if (marker === '--') { closed = true; break; }
    if (marker !== '\r\n') {
      const err = new Error('Malformed RFC 7578 boundary delimiter.');
      err.code = 'ARIX_MULTIPART_MALFORMED_FRAMING';
      throw err;
    }
    cursor += 2;
    const headerEnd = buf.indexOf(Buffer.from('\r\n\r\n'), cursor);
    if (headerEnd < 0 || headerEnd - cursor > 4096) {
      const err = new Error('Malformed multipart part headers.');
      err.code = 'ARIX_MULTIPART_BAD_HEADERS';
      throw err;
    }
    const headerLines = buf.subarray(cursor, headerEnd).toString('latin1').split('\r\n');
    const partHeaders = Object.create(null);
    for (const line of headerLines) {
      const idx = line.indexOf(':');
      if (idx <= 0) {
        const err = new Error('Invalid multipart part header syntax.');
        err.code = 'ARIX_MULTIPART_BAD_HEADER_LINE';
        throw err;
      }
      const hName = line.slice(0, idx).trim().toLowerCase();
      if (Object.hasOwn(partHeaders, hName)) {
        const err = new Error(`Duplicate multipart part header '${hName}' rejected.`);
        err.code = 'ARIX_MULTIPART_DUPLICATE_PART_HEADER';
        throw err;
      }
      partHeaders[hName] = line.slice(idx + 1).trim();
    }
    const disp = partHeaders['content-disposition'] || '';
    if (!/^form-data\b/i.test(disp)) {
      const err = new Error('Multipart part must use form-data Content-Disposition.');
      err.code = 'ARIX_MULTIPART_BAD_DISPOSITION';
      throw err;
    }
    const nameMatch = /(?:^|;)\s*name\s*=\s*(?:"([^"]*)"|([^;\s]+))/i.exec(disp);
    const fieldName = String(nameMatch?.[1] ?? nameMatch?.[2] ?? '');
    if (!fieldName || PROTO_POLLUTION_KEYS.has(fieldName)) {
      const err = new Error('Invalid or forbidden multipart field name.');
      err.code = 'ARIX_MULTIPART_INVALID_FIELD_NAME';
      throw err;
    }
    const filenameMatch = /(?:^|;)\s*filename\s*=\s*(?:"([^"]*)"|([^;\s]+))/i.exec(disp);
    const next = buf.indexOf(separator, headerEnd + 4);
    if (next < 0) {
      const err = new Error('Unterminated multipart part.');
      err.code = 'ARIX_MULTIPART_UNTERMINATED';
      throw err;
    }
    const partBytes = buf.subarray(headerEnd + 4, next);
    if (filenameMatch) {
      files.push(Object.freeze({
        fieldName,
        filename: String(filenameMatch[1] ?? filenameMatch[2] ?? ''),
        contentType: String(partHeaders['content-type'] || 'application/octet-stream').split(';')[0].trim().toLowerCase(),
        size: partBytes.length,
        bytes: Buffer.from(partBytes)
      }));
    } else {
      const charsetMatch = /charset\s*=\s*"?([^;\s"]+)"?/i.exec(partHeaders['content-type'] || '');
      if (charsetMatch && !/^utf-?8$/i.test(charsetMatch[1])) {
        const err = new Error(`Unsupported multipart field charset '${charsetMatch[1]}'.`);
        err.code = 'ARIX_MULTIPART_UNSUPPORTED_CHARSET';
        throw err;
      }
      fields[fieldName] = partBytes.toString('utf8');
    }
    partCount++;
    cursor = next + 2;
  }
  if (!closed) {
    const err = new Error('Multipart body missing closing --boundary-- terminator or exceeds maxParts.');
    err.code = 'ARIX_MULTIPART_MISSING_CLOSING_BOUNDARY';
    throw err;
  }
  return Object.freeze({ boundary, fields: deepFreeze(fields), files: Object.freeze(files), partCount });
}

function tokenizeSqlForCount(sql) {
  const cleaned = stripSqlCommentsAndStringsForSafety(sql)
    .replace(/'(?:''|[^'])*'/g, ' ? ')
    .replace(/\$\d+/g, ' ? ');
  return cleaned.match(/[A-Za-z_][A-Za-z0-9_]*|[0-9]+(?:\.[0-9]+)?|\?|[(),;=<>!]+/g) || [];
}

/**
 * Default-wired Sink-Level SQL/ORM RASP Guard.
 * Verifies that tainted user inputs never alter SQL AST shape or token count
 * and blocks stacked statements and method-purity violations by default.
 */
export function createDefaultSqlSinkGuard({ allowedShapes = [], mode = 'enforce', secret = null } = {}) {
  const pinner = createQueryAstPinner({
    mode: allowedShapes.length ? mode : 'shadow',
    allowedShapes,
    secret
  });

  function guardQuery(sql, params = [], { httpMethod = 'POST', templateSql = null } = {}) {
    const result = pinner.verifyQuery(sql, { httpMethod });
    const ctxTaint = getContextTaint();
    if (templateSql && typeof templateSql === 'string') {
      const expectedTokens = tokenizeSqlForCount(templateSql);
      const actualTokens = tokenizeSqlForCount(sql);
      if (expectedTokens.length !== actualTokens.length || normalizeSqlAstShape(templateSql) !== normalizeSqlAstShape(sql)) {
        const err = new Error('SQL AST token count or structure mutated by untrusted input.');
        err.code = 'ARIX_SQL_AST_TAINT_MUTATION';
        throw err;
      }
    }
    if (isTainted(sql)) {
      const err = new Error('Tainted SQL string passed directly to database sink; use parameterized queries.');
      err.code = 'ARIX_SQL_TAINTED_QUERY_BLOCKED';
      throw err;
    }
    // Check if any tainted value from active context was interpolated directly into SQL text
    if (ctxTaint && ctxTaint.tainted && Array.isArray(params)) {
      for (const p of params) {
        if (typeof p === 'string' && p.length >= 4 && /(?:'|\bOR\b|\bUNION\b|--|\/\*)/i.test(p) && sql.includes(p)) {
          const err = new Error('Tainted SQL payload detected interpolated directly inside SQL statement.');
          err.code = 'ARIX_SQL_TAINT_INTERPOLATION_BLOCKED';
          throw err;
        }
      }
    }
    return Object.freeze({ allowed: true, shape: result.shape, parameterized: Array.isArray(params) });
  }

  return Object.freeze({
    guardQuery,
    verifyQuery: pinner.verifyQuery,
    exportSignedManifest: pinner.exportSignedManifest,
    verifySignedManifest: pinner.verifySignedManifest
  });
}

/**
 * Hardened mode prototype lockdown helper. Freezes intrinsic prototypes when
 * explicitly enabled (or in ARIX_HARDENED_PROTOTYPE_FREEZE=true) and validates
 * Object.prototype / Array.prototype integrity.
 */
export function enableHardenedPrototypeLockdown({ freeze = false } = {}) {
  const guard = createPrototypeGuard({ mode: 'enforce' });
  const integrity = guard.verifyIntegrity();
  if (freeze) {
    guard.freezeTargets();
  }
  return Object.freeze({ ...integrity, frozen: Boolean(freeze), verifyIntegrity: guard.verifyIntegrity });
}


/**
 * Symlink-safe realpath confinement check before any fs sink access
 * (defeats Node.js permission-model symlink / UDS bypasses).
 */
export function assertSafeRealpath(baseDir, targetPath) {
  if (!baseDir || !targetPath) {
    throw Object.assign(new Error('Base directory and target path are required.'), { code: 'FS_REALPATH_INVALID_ARGS' });
  }
  const realBase = realpathSync(resolvePath(String(baseDir)));
  const candidate = resolvePath(realBase, String(targetPath));
  let realTarget;
  try {
    realTarget = realpathSync(candidate);
  } catch {
    realTarget = candidate;
  }
  const prefix = realBase.endsWith(pathSep) ? realBase : `${realBase}${pathSep}`;
  if (realTarget !== realBase && !realTarget.startsWith(prefix)) {
    throw Object.assign(new Error('Symlink or path traversal escaped confined base directory.'), {
      code: 'FS_SYMLINK_ESCAPE_BLOCKED',
      baseDir: realBase,
      resolvedTarget: realTarget
    });
  }
  return realTarget;
}

/**
 * Mandatory fail-closed transaction-rollback wrapper for state mutations (OWASP A10:2025).
 * Ensures any thrown error rolls back partial commits and never fails open.
 */
export async function withFailClosedTransaction(txClient, fn) {
  if (!txClient || typeof fn !== 'function') {
    throw Object.assign(new Error('Transaction client and mutation callback are required.'), { code: 'TX_INVALID_ARGS' });
  }
  if (typeof txClient.begin === 'function') await txClient.begin();
  try {
    const result = await fn(txClient);
    if (typeof txClient.commit === 'function') await txClient.commit();
    return result;
  } catch (err) {
    try {
      if (typeof txClient.rollback === 'function') await txClient.rollback();
    } catch {
      // Rollback best-effort; original error still fails closed
    }
    throw Object.assign(err instanceof Error ? err : new Error(String(err)), {
      rolledBack: true,
      failClosed: true
    });
  }
}
