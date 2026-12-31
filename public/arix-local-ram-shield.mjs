/**
 * ArixShield Local-RAM Deep Shield (v1.4.4)
 * Self-contained, zero-dependency Node.js module covering the 5 in-process RAM layers
 * that physically require direct access to your server's memory & DB driver:
 *   - Layer 11: Bootstrap Lock (freezes critical JS intrinsics & seals startup)
 *   - Layer  1: Capability Membrane (AsyncLocalStorage HMAC-SHA-384 capability tokens)
 *   - Layer  4: Dual-Plane Taint Tracking (Symbol-tagged provenance at privileged sinks)
 *   - Layer  5: SQL AST Pinner + GET Method Purity (shadow-learn -> enforce SQL shapes)
 *   - Layer  6: Prototype Guard + Canonical Parse-Once-and-Freeze JSON
 *
 * Works alongside the 4-line ArixShield Cloud Inspect snippet (https://arix-shield.vercel.app).
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

// ============================================================================
// LAYER 11 + LAYER 6: Bootstrap Lock & Prototype Guard
// ============================================================================
let bootstrapLocked = false;

export function guardPrototypes() {
  for (const proto of [Object.prototype, Array.prototype, Function.prototype]) {
    try {
      if (!Object.isFrozen(proto)) Object.freeze(proto);
    } catch {
      // Ignore if environment already locked intrinsics
    }
  }
  return { locked: true };
}

export function lockBootstrap({ freezeIntrinsics = true } = {}) {
  if (bootstrapLocked) return { alreadyLocked: true };
  if (freezeIntrinsics) guardPrototypes();
  bootstrapLocked = true;
  return { locked: true, lockedAt: new Date().toISOString() };
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function deepFreeze(value, seen = new WeakSet()) {
  if (!value || typeof value !== 'object') return value;
  if (seen.has(value)) return value;
  seen.add(value);
  for (const key of Object.keys(value)) deepFreeze(value[key], seen);
  return Object.freeze(value);
}

/**
 * Layer 6/15: Canonical parse-once-and-freeze JSON.
 * Rejects __proto__/constructor/prototype keys, NUL bytes, and lone UTF-16 surrogates,
 * then deep-freezes the parsed object so downstream code cannot mutate it.
 */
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
    if (raw[i] !== '"') throw Object.assign(new Error('Expected JSON string.'), { code: 'INVALID_JSON', statusCode: 400 });
    const start = i++;
    while (i < len) {
      const ch = raw[i++];
      if (ch === '\\') {
        if (i >= len) throw Object.assign(new Error('Unterminated escape.'), { code: 'INVALID_JSON', statusCode: 400 });
        i++;
      } else if (ch === '"') {
        const decoded = JSON.parse(raw.slice(start, i));
        if (hasLoneSurrogate(decoded)) {
          throw Object.assign(new Error('Lone UTF-16 surrogate rejected in canonical JSON.'), { code: 'INVALID_JSON_SURROGATE', statusCode: 400 });
        }
        return decoded;
      }
    }
    throw Object.assign(new Error('Unterminated string.'), { code: 'INVALID_JSON', statusCode: 400 });
  };
  const walk = (depth) => {
    if (depth > maxDepth) {
      throw Object.assign(new Error(`Canonical JSON nesting depth exceeded limit (${maxDepth}).`), { code: 'CANONICAL_DEPTH_EXCEEDED', statusCode: 400 });
    }
    skipWs();
    if (i >= len) throw Object.assign(new Error('Unexpected end of JSON.'), { code: 'INVALID_JSON', statusCode: 400 });
    const ch = raw[i];
    if (ch === '{') {
      i++;
      const keys = new Set();
      skipWs();
      if (raw[i] === '}') { i++; return; }
      while (i < len) {
        skipWs();
        const key = readString();
        if (FORBIDDEN_KEYS.has(key)) {
          throw Object.assign(new Error(`Prototype pollution key "${key}" rejected.`), { code: 'PROTOTYPE_POLLUTION', statusCode: 403 });
        }
        if (key.includes('\u0000')) {
          throw Object.assign(new Error('NUL byte rejected in canonical JSON key.'), { code: 'INVALID_JSON_NUL', statusCode: 400 });
        }
        if (keys.has(key)) {
          throw Object.assign(new Error(`Duplicate JSON key "${key}" rejected.`), { code: 'DUPLICATE_JSON_KEY', statusCode: 400 });
        }
        keys.add(key);
        skipWs();
        if (raw[i] !== ':') throw Object.assign(new Error('Expected colon.'), { code: 'INVALID_JSON', statusCode: 400 });
        i++;
        walk(depth + 1);
        skipWs();
        if (raw[i] === ',') { i++; continue; }
        if (raw[i] === '}') { i++; return; }
        throw Object.assign(new Error('Expected comma or closing brace.'), { code: 'INVALID_JSON', statusCode: 400 });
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
        throw Object.assign(new Error('Expected comma or closing bracket.'), { code: 'INVALID_JSON', statusCode: 400 });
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
    throw Object.assign(new Error('Trailing non-whitespace bytes after JSON payload.'), { code: 'INVALID_JSON_TRAILING', statusCode: 400 });
  }
}

export function parseCanonicalJsonFrozen(rawText, { maxBytes = 1024 * 1024 } = {}) {
  if (typeof rawText !== 'string') throw new TypeError('Expected JSON string.');
  if (Buffer.byteLength(rawText, 'utf8') > maxBytes) {
    throw Object.assign(new Error('JSON payload exceeds maxBytes.'), { code: 'PAYLOAD_TOO_LARGE', statusCode: 413 });
  }
  if (rawText.includes('\u0000')) {
    throw Object.assign(new Error('NUL byte rejected in canonical JSON.'), { code: 'INVALID_JSON_NUL', statusCode: 400 });
  }
  if (hasLoneSurrogate(rawText)) {
    throw Object.assign(new Error('Lone UTF-16 surrogate rejected in canonical JSON.'), { code: 'INVALID_JSON_SURROGATE', statusCode: 400 });
  }
  detectDuplicateJsonKeys(rawText);
  const parsed = JSON.parse(rawText, (key, value) => {
    if (FORBIDDEN_KEYS.has(key)) {
      throw Object.assign(new Error(`Prototype pollution key "${key}" rejected.`), { code: 'PROTOTYPE_POLLUTION', statusCode: 403 });
    }
    return value;
  });
  return deepFreeze(parsed);
}

// ============================================================================
// LAYER 1: Runtime Capability Membrane (AsyncLocalStorage + Boot Seal)
// ============================================================================
export function createCapabilityMembrane({ secret = process.env.ARIX_MASTER_SECRET || randomBytes(32).toString('hex'), mode = 'shadow' } = {}) {
  const als = new AsyncLocalStorage();
  const learnedManifest = new Map();
  let currentMode = mode;
  let bootSealed = false;

  const signToken = (route, capabilities, exp) => {
    const payload = JSON.stringify({ route, capabilities: [...capabilities].sort(), exp });
    const sig = createHmac('sha384', secret).update(payload).digest('hex');
    return { payload, sig, route, capabilities: new Set(capabilities), exp };
  };

  const verifyToken = (token) => {
    if (!token || typeof token.payload !== 'string' || typeof token.sig !== 'string') return false;
    if (Date.now() > Number(token.exp || 0)) return false;
    const expected = createHmac('sha384', secret).update(token.payload).digest('hex');
    const a = Buffer.from(expected, 'hex');
    const b = Buffer.from(token.sig, 'hex');
    return a.length === b.length && timingSafeEqual(a, b);
  };

  return {
    runWithCapabilities(route, capabilities, fn, { ttlMs = 30_000 } = {}) {
      const token = signToken(route, capabilities, Date.now() + ttlMs);
      return als.run(token, fn);
    },
    assertCapability(capability) {
      const token = als.getStore();
      if (!token || !verifyToken(token)) {
        if (currentMode === 'shadow' && !bootSealed) return { allowed: true, learned: false };
        throw Object.assign(new Error(`Missing valid capability token for "${capability}".`), { code: 'CAPABILITY_DENIED', statusCode: 403 });
      }
      if (currentMode === 'shadow') {
        if (!learnedManifest.has(token.route)) learnedManifest.set(token.route, new Set());
        learnedManifest.get(token.route).add(capability);
        return { allowed: true, learned: true };
      }
      if (!token.capabilities.has(capability)) {
        throw Object.assign(new Error(`Route "${token.route}" lacks capability "${capability}".`), { code: 'CAPABILITY_DENIED', statusCode: 403 });
      }
      return { allowed: true };
    },
    sealBoot() {
      bootSealed = true;
      currentMode = 'enforce';
      return { sealed: true, mode: currentMode };
    },
    exportManifest() {
      const out = {};
      for (const [route, caps] of learnedManifest.entries()) out[route] = [...caps].sort();
      return out;
    }
  };
}

// ============================================================================
// LAYER 4: Dual-Plane Taint Tracking (0% FP on prose/display, strict on sinks)
// ============================================================================
const TAINT_SYMBOL = Symbol.for('arix.tainted.external');

export function taint(value, source = 'http_input') {
  if (value === null || value === undefined) return value;
  return Object.freeze({ [TAINT_SYMBOL]: true, source, value: String(value) });
}

export function isTainted(value) {
  return Boolean(value && typeof value === 'object' && value[TAINT_SYMBOL] === true);
}

export function readTaintedForDisplay(value) {
  return isTainted(value) ? value.value : String(value ?? '');
}

export function sanitizeTainted(value, sanitizerFn) {
  const raw = readTaintedForDisplay(value);
  if (typeof sanitizerFn !== 'function') throw new TypeError('A sanitizer function is required.');
  return sanitizerFn(raw);
}

export function assertUntaintedForSink(value, sinkName = 'privileged_sink') {
  if (isTainted(value)) {
    throw Object.assign(
      new Error(`Tainted external input from "${value.source}" blocked at sink "${sinkName}". Sanitize explicitly first.`),
      { code: 'TAINTED_SINK_BLOCKED', statusCode: 403, sink: sinkName }
    );
  }
  return value;
}

// ============================================================================
// LAYER 5: SQL AST Pinner + GET/HEAD/OPTIONS Read-Only Method Purity
// ============================================================================
export function normalizeSqlAstShape(sql) {
  return String(sql || '')
    .replace(/--[^\n]*/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/'(?:''|[^'])*'/g, '?')
    .replace(/\$\d+/g, '?')
    .replace(/\b\d+(?:\.\d+)?\b/g, '?')
    .replace(/\bIN\s*\(\s*\?(?:\s*,\s*\?)*\s*\)/gi, 'IN (?)')
    .replace(/\s+/g, ' ')
    .trim()
    .toUpperCase();
}

const SQL_MUTATION_RE = /^\s*(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|MERGE|REPLACE)\b/i;
const SQL_CTE_MUTATION_RE = /\bWITH\b[\s\S]*?\b(?:INSERT|UPDATE|DELETE|MERGE|CREATE|ALTER|DROP|TRUNCATE)\b/i;

function hasStackedSqlStatements(normalizedSql) {
  const trimmed = String(normalizedSql || '').replace(/;+\s*$/, '');
  return trimmed.includes(';');
}

export function createSqlAstPinner({ mode = 'shadow', allowedShapes = [] } = {}) {
  const pinned = new Set(allowedShapes.map(normalizeSqlAstShape));
  let currentMode = mode;

  return {
    checkQuery(sql, { httpMethod = 'POST' } = {}) {
      const normalized = normalizeSqlAstShape(sql);
      const method = String(httpMethod || 'POST').toUpperCase();
      if (['GET', 'HEAD', 'OPTIONS'].includes(method) && (SQL_MUTATION_RE.test(normalized) || SQL_CTE_MUTATION_RE.test(normalized) || hasStackedSqlStatements(normalized))) {
        throw Object.assign(
          new Error(`SQL write blocked during ${method} request (Method Purity violation).`),
          { code: 'GET_SQL_MUTATION_BLOCKED', statusCode: 403 }
        );
      }
      if (currentMode === 'shadow') {
        pinned.add(normalized);
        return { allowed: true, learned: true, shape: normalized };
      }
      if (!pinned.has(normalized)) {
        throw Object.assign(
          new Error('Unpinned SQL AST shape blocked in enforce mode.'),
          { code: 'UNPINNED_SQL_AST_BLOCKED', statusCode: 403, shape: normalized }
        );
      }
      return { allowed: true, shape: normalized };
    },
    wrapDbClient(client, { getHttpMethod = () => 'POST' } = {}) {
      if (!client || typeof client.query !== 'function') throw new TypeError('DB client must expose .query(sql, params).');
      const originalQuery = client.query.bind(client);
      const pinner = this;
      return new Proxy(client, {
        get(target, prop, receiver) {
          if (prop === 'query') {
            return async function arixPinnedQuery(sqlOrConfig, ...rest) {
              const sql = typeof sqlOrConfig === 'string' ? sqlOrConfig : sqlOrConfig?.text;
              pinner.checkQuery(sql, { httpMethod: getHttpMethod() });
              return originalQuery(sqlOrConfig, ...rest);
            };
          }
          return Reflect.get(target, prop, receiver);
        }
      });
    },
    enforce() { currentMode = 'enforce'; },
    exportPinnedShapes() { return [...pinned].sort(); }
  };
}

// ============================================================================
// ONE-LINE DROP-IN FACTORY FOR EXPRESS / NEXT.JS / NODE HTTP
// ============================================================================
export function createLocalRamShield({ mode = 'shadow', allowedSqlShapes = [], freezeIntrinsics = true } = {}) {
  lockBootstrap({ freezeIntrinsics });
  const membrane = createCapabilityMembrane({ mode });
  const sqlPinner = createSqlAstPinner({ mode, allowedShapes: allowedSqlShapes });
  const methodStore = new AsyncLocalStorage();

  const middleware = (req, res, next) => {
    const method = String(req?.method || 'GET').toUpperCase();
    const route = String(req?.url || '/').split('?')[0];
    methodStore.run(method, () => {
      membrane.runWithCapabilities(route, ['http:handle', 'db:query'], () => {
        if (typeof next === 'function') next();
      });
    });
  };

  return {
    middleware,
    membrane,
    sqlPinner,
    wrapDb: (client) => sqlPinner.wrapDbClient(client, { getHttpMethod: () => methodStore.getStore() || 'POST' }),
    taint,
    isTainted,
    readTaintedForDisplay,
    sanitizeTainted,
    assertUntaintedForSink,
    parseCanonicalJsonFrozen,
    sealAndEnforce() {
      membrane.sealBoot();
      sqlPinner.enforce();
      return {
        mode: 'enforce',
        capabilities: membrane.exportManifest(),
        sqlShapes: sqlPinner.exportPinnedShapes()
      };
    }
  };
}
