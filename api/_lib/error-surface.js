import { randomBytes } from 'node:crypto';

const PRODUCTION_DARK_PATH_RE = /^(?:\/swagger(?:\/|$)|\/openapi\.json(?:\/|$)|\/api-docs(?:\/|$)|\/graphql\/playground(?:\/|$))|\.map$/i;

const LEAK_SIGNATURES = [
  /\bat\s+(?:async\s+)?[\w.$<>]+\s+\((?:\/|[A-Za-z]:\\|file:\/\/\/)[^)]+:\d+:\d+\)/,
  /\bat\s+(?:\/|[A-Za-z]:\\|file:\/\/\/)[^\s)]+:\d+:\d+/,
  /\bSQLSTATE\[[0-9A-Z]{5}\]/i,
  /\bsyntax error at or near\b/i,
  /\brelation\s+"[^"]+"\s+does not exist\b/i,
  /\bduplicate key value violates unique constraint\b/i,
  /\byou have an error in your sql syntax\b/i,
  /\bPrismaClient(?:KnownRequest|UnknownRequest|Validation|Initialization)Error\b/,
  /\b(?:pg_catalog|information_schema|ORA-\d{5}|MySQL server version for the right syntax|SQLITE_ERROR)\b/i,
  /\bnode_modules\/[\w@/-]+\.(?:js|mjs|cjs):\d+/
];

export const FINGERPRINT_HEADERS_TO_STRIP = Object.freeze([
  'server',
  'x-powered-by',
  'x-aspnet-version',
  'x-aspnetmvc-version',
  'x-runtime',
  'x-generator'
]);

export function shouldHideProductionSurface(pathname, { nodeEnv = process.env.NODE_ENV || 'production' } = {}) {
  if (String(nodeEnv).toLowerCase() === 'development') return false;
  let clean = String(pathname || '/').split('?')[0];
  for (let pass = 0; pass < 2; pass++) {
    try {
      const decoded = decodeURIComponent(clean);
      if (decoded === clean) break;
      clean = decoded;
    } catch {
      break;
    }
  }
  clean = clean.replace(/\\/g, '/');
  try {
    clean = new URL(clean, 'https://arix.invalid').pathname;
  } catch {}
  clean = clean.replace(/\/{2,}/g, '/');
  return PRODUCTION_DARK_PATH_RE.test(clean);
}

export function stripFingerprintHeaders(headersOrRes) {
  if (!headersOrRes) return;
  if (typeof headersOrRes.removeHeader === 'function') {
    for (const h of FINGERPRINT_HEADERS_TO_STRIP) {
      try { headersOrRes.removeHeader(h); } catch {}
    }
    return;
  }
  if (typeof headersOrRes === 'object') {
    for (const key of Object.keys(headersOrRes)) {
      if (FINGERPRINT_HEADERS_TO_STRIP.includes(key.toLowerCase())) {
        delete headersOrRes[key];
      }
    }
  }
}

export function containsLeakSignature(bodyText) {
  if (typeof bodyText !== 'string' || !bodyText) return false;
  for (const re of LEAK_SIGNATURES) {
    if (re.test(bodyText)) return true;
  }
  return false;
}

/**
 * Scrubs 5xx responses and any 4xx body containing stack-trace / SQL / ORM leak signatures.
 * Preserves clean intentional client validation messages (e.g. 422 { error: "Email is required" }).
 */
export function scrubErrorResponse({ statusCode, bodyText, contentType = 'application/json', correlationId = null } = {}) {
  const status = Number(statusCode) || 200;
  if (status < 400) return { scrubbed: false, bodyText, correlationId: null };
  const is5xx = status >= 500;
  const hasLeak = containsLeakSignature(String(bodyText || ''));
  if (!is5xx && !hasLeak) {
    return { scrubbed: false, bodyText, correlationId: null };
  }
  const cid = correlationId || `arix_${randomBytes(8).toString('hex')}`;
  const isHtml = String(contentType || '').toLowerCase().includes('text/html');
  const scrubbedBody = isHtml
    ? `<!doctype html><html><head><meta charset="utf-8"><title>Error</title></head><body><h1>Request could not be processed</h1><p>Reference: ${cid}</p></body></html>`
    : JSON.stringify({ error: 'Request could not be processed', correlationId: cid });
  return { scrubbed: true, bodyText: scrubbedBody, correlationId: cid };
}

/**
 * Creates a per-connection HTTP/2 RST_STREAM sliding-window guard (Rapid Reset / MadeYouReset).
 */
export function createHttp2ResetGuard({ maxResets = 50, windowMs = 10_000, maxConcurrentStreams = 100 } = {}) {
  const connections = new Map();
  return {
    recordStreamReset(connId, now = Date.now()) {
      const id = String(connId || 'default');
      let entry = connections.get(id);
      if (!entry) {
        if (connections.size > 10_000) connections.delete(connections.keys().next().value);
        entry = { resets: [] };
        connections.set(id, entry);
      }
      const cutoff = now - windowMs;
      while (entry.resets.length && entry.resets[0] < cutoff) entry.resets.shift();
      entry.resets.push(now);
      if (entry.resets.length > maxResets) {
        return { action: 'GOAWAY', reason: 'HTTP2_RAPID_RESET_EXCEEDED', resetCount: entry.resets.length };
      }
      return { action: 'ALLOW', resetCount: entry.resets.length };
    },
    checkConcurrentStreams(activeCount) {
      if (Number(activeCount) > maxConcurrentStreams) {
        return { action: 'GOAWAY', reason: 'HTTP2_MAX_CONCURRENT_STREAMS' };
      }
      return { action: 'ALLOW' };
    },
    release(connId) { connections.delete(String(connId || 'default')); }
  };
}

/**
 * Scores TLS/JA4 fingerprint mismatch against claimed User-Agent (+30 risk weight, NEVER blind 403).
 */
export function scoreTlsUserAgentMismatch({ userAgent = '', ja4 = '', alpn = '', tlsVersion = '' } = {}) {
  const ua = String(userAgent || '');
  const j4 = String(ja4 || '');
  const claimsModernBrowser = /(?:Chrome\/1[1-4]\d|Firefox\/1[1-4]\d|Safari\/605)/i.test(ua);
  if (!claimsModernBrowser) return { mismatch: false, riskWeight: 0, reason: null };
  if (tlsVersion && /^TLSv1(?:\.[01])?$/i.test(tlsVersion)) {
    return { mismatch: true, riskWeight: 30, reason: 'TLS_VERSION_UA_MISMATCH' };
  }
  if (j4 && /^t1[01]/.test(j4)) {
    return { mismatch: true, riskWeight: 30, reason: 'JA4_TLS_UA_MISMATCH' };
  }
  if (alpn && alpn === 'http/1.1' && /Chrome\/1[2-4]\d/i.test(ua) && j4 && j4.includes('0000')) {
    return { mismatch: true, riskWeight: 30, reason: 'ALPN_CHROME_MISMATCH' };
  }
  return { mismatch: false, riskWeight: 0, reason: null };
}
