import { validateJsonSchema, getDataBytes } from './waf-engine.js';

export function compilePositiveRouteContract(contract) {
  if (!contract || typeof contract !== 'object' || Array.isArray(contract)) throw new TypeError('Route contract must be an object');
  const methods = new Set((contract.methods || []).map((method) => String(method).toUpperCase()));
  if (!methods.size || [...methods].some((method) => !/^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)$/.test(method))) throw new TypeError('Contract requires an explicit supported methods list');
  const contentTypes = new Set((contract.contentTypes || []).map((type) => String(type).split(';')[0].trim().toLowerCase()));
  const allowedQueryKeys = new Set((contract.allowedQueryKeys || []).map(String));
  const paramPatterns = new Map();
  for (const [name, source] of Object.entries(contract.paramPatterns || {})) {
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/.test(name) || String(source).length > 256) throw new TypeError('Invalid route parameter pattern');
    paramPatterns.set(name, new RegExp(`^(?:${source})$`));
  }
  const maxBytes = Math.min(10 * 1024 * 1024, Math.max(0, Number(contract.maxBytes ?? 32_768)));
  if (!Number.isFinite(maxBytes)) throw new TypeError('maxBytes must be finite');
  return Object.freeze({
    check(request) {
      const findings = [];
      const method = String(request?.method || 'GET').toUpperCase();
      if (!methods.has(method)) findings.push({ code: 'METHOD_NOT_ALLOWED', status: 405 });
      const headers = request?.headers || {};
      const contentType = String(headers['content-type'] || headers['Content-Type'] || '').split(';')[0].trim().toLowerCase();
      if (contentTypes.size && request?.body != null && !contentTypes.has(contentType)) findings.push({ code: 'CONTENT_TYPE_NOT_ALLOWED', status: 415 });
      let url;
      try { url = new URL(String(request?.url || '/'), 'http://arix.invalid'); } catch { findings.push({ code: 'URL_INVALID', status: 400 }); }
      if (url) {
        for (const key of new Set(url.searchParams.keys())) if (!allowedQueryKeys.has(key)) findings.push({ code: 'QUERY_KEY_NOT_ALLOWED', key, status: 400 });
        for (const key of allowedQueryKeys) if (url.searchParams.getAll(key).length > 1) findings.push({ code: 'QUERY_KEY_DUPLICATE', key, status: 400 });
      }
      let bodySize = 0;
      try { bodySize = request?.rawBody != null ? Buffer.byteLength(request.rawBody) : request?.body == null ? 0 : getDataBytes(request.body); }
      catch { findings.push({ code: 'BODY_UNSERIALIZABLE', status: 400 }); }
      if (bodySize > maxBytes) findings.push({ code: 'BODY_TOO_LARGE', status: 413 });
      if (contract.bodyRequired === true && request?.body == null && request?.rawBody == null) findings.push({ code: 'BODY_REQUIRED', status: 400 });
      if (contract.bodySchema && request?.body != null) {
        const validation = validateJsonSchema(request.body, contract.bodySchema);
        if (!validation.valid) findings.push({ code: 'BODY_SCHEMA_INVALID', errors: validation.errors, status: 400 });
      }
      const params = request?.params || {};
      for (const [name, pattern] of paramPatterns) if (params[name] == null || !pattern.test(String(params[name]))) findings.push({ code: 'PATH_PARAM_INVALID', name, status: 400 });
      const status = findings.reduce((highest, item) => Math.max(highest, item.status), 200);
      return Object.freeze({ allowed: findings.length === 0, status, findings: Object.freeze(findings), bodySize });
    }
  });
}


/**
 * Tier 0 Stability-Gated Shadow Schema Learner:
 * Observes live traffic endpoints and body fields across multiple discrete time
 * windows, and ONLY promotes endpoints/fields seen > minFrequency (default 1%)
 * across >= minWindows (default 2) distinct time windows—preventing attacker
 * poisoning of auto-learned positive contracts.
 */
export function createShadowSchemaLearner({
  windowMs = 3_600_000,
  minWindows = 2,
  minFrequency = 0.01,
  minRequestsPerWindow = 10,
  maxRoutes = 512
} = {}) {
  const routes = new Map(); // "METHOD /path" -> { windows: Map<windowId, { total, fields: Map<name, { count, types: Set, maxLen }> }> }

  function inferType(val) {
    if (val === null) return 'null';
    if (Array.isArray(val)) return 'array';
    if (typeof val === 'number') return Number.isInteger(val) ? 'integer' : 'number';
    return typeof val;
  }

  function observe({ method = 'POST', path = '/', body = null, contentType = 'application/json', now = Date.now() } = {}) {
    const m = String(method || 'GET').toUpperCase();
    const p = String(path || '/').split('?')[0].slice(0, 256);
    const routeKey = `${m} ${p}`;
    const windowId = Math.floor(now / windowMs);

    let r = routes.get(routeKey);
    if (!r) {
      if (routes.size >= maxRoutes) {
        const oldest = routes.keys().next().value;
        if (oldest !== undefined) routes.delete(oldest);
      }
      r = { method: m, path: p, contentTypes: new Set(), windows: new Map() };
      routes.set(routeKey, r);
    }
    if (contentType) r.contentTypes.add(String(contentType).split(';')[0].trim().toLowerCase());

    let w = r.windows.get(windowId);
    if (!w) {
      w = { total: 0, fields: new Map() };
      r.windows.set(windowId, w);
      if (r.windows.size > 24) {
        const oldestWin = Math.min(...r.windows.keys());
        r.windows.delete(oldestWin);
      }
    }
    w.total += 1;

    if (body && typeof body === 'object' && !Array.isArray(body)) {
      for (const [k, v] of Object.entries(body)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype' || k.startsWith('$')) continue;
        let f = w.fields.get(k);
        if (!f) { f = { count: 0, types: new Set(), maxLen: 0 }; w.fields.set(k, f); }
        f.count += 1;
        f.types.add(inferType(v));
        if (typeof v === 'string') f.maxLen = Math.max(f.maxLen, v.length);
      }
    }
    return Object.freeze({ routeKey, windowId, windowTotal: w.total });
  }

  function evaluatePromotion(method, path) {
    const routeKey = `${String(method || 'GET').toUpperCase()} ${String(path || '/').split('?')[0]}`;
    const r = routes.get(routeKey);
    if (!r) return Object.freeze({ promoted: false, reason: 'ROUTE_UNOBSERVED', promotedFields: Object.freeze([]) });

    const qualifiedWindows = [...r.windows.values()].filter((w) => w.total >= minRequestsPerWindow);
    if (qualifiedWindows.length < minWindows) {
      return Object.freeze({
        promoted: false,
        reason: 'INSUFFICIENT_STABLE_WINDOWS',
        observedWindows: qualifiedWindows.length,
        requiredWindows: minWindows,
        promotedFields: Object.freeze([])
      });
    }

    const candidateNames = new Set();
    for (const w of qualifiedWindows) for (const k of w.fields.keys()) candidateNames.add(k);

    const properties = {};
    const promotedFields = [];
    for (const field of candidateNames) {
      let stableAcrossAll = true;
      const types = new Set();
      let maxLen = 0;
      for (const w of qualifiedWindows) {
        const stat = w.fields.get(field);
        const freq = stat ? stat.count / w.total : 0;
        if (freq <= minFrequency) {
          stableAcrossAll = false;
          break;
        }
        for (const t of stat.types) types.add(t);
        maxLen = Math.max(maxLen, stat.maxLen);
      }
      if (stableAcrossAll) {
        promotedFields.push(field);
        const typeArr = [...types];
        const propSchema = { type: typeArr.length === 1 ? typeArr[0] : typeArr };
        if (typeArr.includes('string') && maxLen > 0) propSchema.maxLength = Math.min(65_536, Math.max(64, maxLen * 4));
        properties[field] = propSchema;
      }
    }

    const bodySchema = { type: 'object', additionalProperties: false, properties };
    const contractSpec = {
      methods: [r.method],
      contentTypes: [...r.contentTypes],
      bodySchema
    };
    const compiled = compilePositiveRouteContract(contractSpec);
    return Object.freeze({
      promoted: true,
      routeKey,
      observedWindows: qualifiedWindows.length,
      promotedFields: Object.freeze(promotedFields),
      bodySchema,
      compiled
    });
  }

  return Object.freeze({ observe, evaluatePromotion, clear: () => routes.clear() });
}
