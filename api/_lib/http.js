import { runtimeSecretLiterals } from './dlp.js';
import { timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { formatIpPrefix } from './cidr.js';

export function sendJson(res, status, body, extraHeaders = {}) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  for (const [key, value] of Object.entries(extraHeaders)) res.setHeader(key, value);
  let serialized = JSON.stringify(body);
  if (typeof serialized === 'string' && serialized.length > 0) {
    for (const secret of runtimeSecretLiterals()) {
      if (serialized.includes(secret)) serialized = serialized.split(secret).join('[REDACTED_RUNTIME_SECRET]');
    }
  }
  res.end(serialized);
}

export async function readJson(req, maxBytes = 32768) {
  const length = Number(req.headers?.['content-length'] ?? 0);
  if (length > maxBytes) throw Object.assign(new Error('Request body too large.'), { statusCode: 413 });
  if (req.body !== undefined && req.body !== null) {
    const raw = typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
    if (Buffer.byteLength(raw) > maxBytes) throw Object.assign(new Error('Request body too large.'), { statusCode: 413 });
    try { return typeof req.body === 'object' ? req.body : JSON.parse(raw); }
    catch { throw Object.assign(new Error('Invalid JSON body.'), { statusCode: 400 }); }
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) throw Object.assign(new Error('Request body too large.'), { statusCode: 413 });
    chunks.push(chunk);
  }
  if (!size) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw Object.assign(new Error('Invalid JSON body.'), { statusCode: 400 }); }
}

export function methodNotAllowed(res, allowed) {
  sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: allowed.join(', ') });
}

export function setSessionCookie(res, token, maxAgeSeconds, secure = true) {
  const prefix = secure ? '__Host-' : '';
  const name = `${prefix}arix_session`;
  const value = encodeURIComponent(String(token));
  if (Buffer.byteLength(`${name}=${value}`, 'utf8') > 4096) {
    throw new RangeError('Session cookie name and value must not exceed 4096 bytes.');
  }
  if (!Number.isFinite(Number(maxAgeSeconds))) throw new TypeError('Session cookie Max-Age must be a finite number.');
  const cookie = `${name}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}${secure ? '; Secure' : ''}`;
  if (/\r|\n/.test(cookie)) throw new TypeError('Session cookie contains an invalid header character.');
  res.setHeader('Set-Cookie', cookie);
}

export function clearSessionCookie(res, secure = true) {
  const prefix = secure ? '__Host-' : '';
  res.setHeader('Set-Cookie', `${prefix}arix_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? '; Secure' : ''}`);
}

export function readCookie(req, name) {
  const header = String(req.headers?.cookie ?? '');
  for (const part of header.split(';')) {
    const [key, ...value] = part.trim().split('=');
    if (key === name) {
      try { return decodeURIComponent(value.join('=')); } catch { return null; }
    }
  }
  return null;
}

export function sameOriginRequest(req) {
  const origin = req.headers?.origin;
  // Host is the request authority. Forwarded-Host is not accepted here: unless
  // a proxy contract is enforced outside this process, it can be client supplied.
  const rawHost = req.headers?.host;
  if (typeof origin !== 'string' || typeof rawHost !== 'string' || rawHost.length > 255 || /[\s,\/@?#\\\r\n]/.test(rawHost)) return false;

  const trustProxyHeaders = process.env.VERCEL === '1' || process.env.ARIX_TRUST_PROXY_HEADERS === 'true';
  let requestProtocol;
  if (trustProxyHeaders) {
    const forwardedProto = req.headers?.['x-forwarded-proto'];
    if (typeof forwardedProto !== 'string' || forwardedProto.includes(',')) return false;
    requestProtocol = forwardedProto.trim().toLowerCase();
  } else {
    requestProtocol = req.socket?.encrypted === true ? 'https' : 'http';
  }
  if (!['https', 'http'].includes(requestProtocol)) return false;

  try {
    const authority = new URL(`https://${rawHost}`);
    if (authority.username || authority.password || authority.pathname !== '/' || authority.search || authority.hash) return false;
    const parsedOrigin = new URL(origin);
    if (!['https:', 'http:'].includes(parsedOrigin.protocol) || parsedOrigin.username || parsedOrigin.password || parsedOrigin.pathname !== '/' || parsedOrigin.search || parsedOrigin.hash) return false;
    return parsedOrigin.origin === `${requestProtocol}://${authority.host}`;
  } catch { return false; }
}

export function getNetworkHints(req) {
  // These headers are display/telemetry hints only. They are never used as proof of identity.
  const ip = typeof req.headers?.['x-real-ip'] === 'string' ? req.headers['x-real-ip'].slice(0, 64) : 'unavailable';
  const country = typeof req.headers?.['x-vercel-ip-country'] === 'string' ? req.headers['x-vercel-ip-country'].slice(0, 2) : '—';
  const city = typeof req.headers?.['x-vercel-ip-city'] === 'string' ? decodeURIComponentSafe(req.headers['x-vercel-ip-city']).slice(0, 80) : '—';
  const asn = typeof req.headers?.['x-vercel-ip-as-number'] === 'string' ? req.headers['x-vercel-ip-as-number'].slice(0, 16) : '—';
  const ja3 = typeof req.headers?.['x-vercel-ja3-digest'] === 'string' ? req.headers['x-vercel-ja3-digest'].slice(0, 128) : '—';
  const ja4 = typeof req.headers?.['x-vercel-ja4-digest'] === 'string' ? req.headers['x-vercel-ja4-digest'].slice(0, 128) : '—';
  const latValue = Number(req.headers?.['x-vercel-ip-latitude']);
  const lonValue = Number(req.headers?.['x-vercel-ip-longitude']);
  const hasCoordinates = Number.isFinite(latValue) && Number.isFinite(lonValue) && latValue >= -90 && latValue <= 90 && lonValue >= -180 && lonValue <= 180;
  return { ip, country, city, asn, ja3, ja4, ...(hasCoordinates ? { latitude: latValue, longitude: lonValue } : {}) };
}

/**
 * Return the network peer supplied by the hosting ingress, never an arbitrary
 * forwarding header from an untrusted direct caller. Vercel overwrites these
 * ingress headers; self-hosted deployments use the socket peer unless they
 * terminate behind a separately trusted proxy and explicitly adapt this helper.
 */
export function trustedClientIp(req) {
  if (process.env.VERCEL === '1') {
    // Vercel documents x-real-ip as the platform-overwritten client address.
    // Require one bare IP: accepting a comma-separated list and choosing its
    // first item would reintroduce spoofing ambiguity through proxy chains.
    const raw = req?.headers?.['x-real-ip'];
    if (typeof raw === 'string' && raw.length <= 64 && raw === raw.trim() && !raw.includes(',')) {
      const candidate = raw.replace(/^\[|\]$/g, '');
      if (candidate && isIP(candidate)) return candidate;
    }
    // On Vercel, the socket peer is platform infrastructure, not the end user.
    // Return unknown rather than collapsing unrelated clients into one proxy IP.
    return null;
  }
  // Do not trust X-Forwarded-For or x-vercel-forwarded-for on non-Vercel
  // deployments. Self-hosted proxies must adapt this helper at their trusted edge.
  const peer = String(req?.socket?.remoteAddress || '').trim().replace(/^\[|\]$/g, '');
  return peer && isIP(peer) ? peer : null;
}

/**
 * Privacy-preserving shared rate-limit identity. IPv4 uses /24; IPv6 uses /64
 * so temporary privacy addresses from one ordinary subnet share one budget.
 */
export function trustedClientNetworkPrefix(req) {
  const ip = trustedClientIp(req);
  if (!ip) return null;
  return formatIpPrefix(ip, isIP(ip) === 6 ? 64 : 24);
}

function decodeURIComponentSafe(value) {
  try { return decodeURIComponent(value); } catch { return value; }
}

export function clientRateKey(req) {
  // Trust IP headers only when the request is known to have crossed Vercel's
  // ingress. Everywhere else, use the direct socket peer and ignore forwarding
  // headers that a client can forge.
  const ip = trustedClientIp(req) || 'unknown';
  const agent = typeof req.headers?.['user-agent'] === 'string' ? req.headers['user-agent'].slice(0, 160) : 'unknown';
  return `${ip.slice(0, 64)}:${agent}`;
}

export function safeConstantStringEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  if (left.length !== right.length) {
    timingSafeEqual(left, Buffer.alloc(left.length));
    return false;
  }
  return timingSafeEqual(left, right);
}

export function normalizeOrigin(value) {
  if (typeof value !== 'string' || value.length > 240) return null;
  try {
    const url = new URL(value);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) return null;
    if (url.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(url.hostname)) return null;
    return url.origin;
  } catch { return null; }
}

/**
 * Builds a W3C Trusted Types + nonce script-src Content-Security-Policy header
 * (cross-browser Baseline since Feb 2026) with SRI enforcement.
 */
export function buildTrustedTypesCsp({
  nonce = '',
  scriptSrc = ["'self'"],
  connectSrc = ["'self'"],
  reportUri = '/api/csp-report',
  requireSriForScript = true
} = {}) {
  const safeNonce = String(nonce || '').replace(/[^A-Za-z0-9+/_=-]/g, '').slice(0, 128);
  const scripts = [...(Array.isArray(scriptSrc) ? scriptSrc : ["'self'"])];
  if (safeNonce) scripts.push(`'nonce-${safeNonce}'`, "'strict-dynamic'");
  const connects = Array.isArray(connectSrc) && connectSrc.length ? connectSrc : ["'self'"];
  const directives = [
    "default-src 'self'",
    `script-src ${scripts.join(' ')}`,
    `connect-src ${connects.join(' ')}`,
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "require-trusted-types-for 'script'",
    "trusted-types arix-default"
  ];
  if (requireSriForScript) directives.push("require-sri-for script");
  if (reportUri && /^\/[a-zA-Z0-9/_-]+$/.test(reportUri)) directives.push(`report-uri ${reportUri}`);
  return directives.join('; ');
}

export function applyBrowserIsolationHeaders(res, { authenticated = false } = {}) {
  if (!res || typeof res.setHeader !== 'function') return;
  const has = (name) => typeof res.getHeader === 'function' && res.getHeader(name) != null;
  if (!has('X-Frame-Options')) res.setHeader('X-Frame-Options', 'DENY');
  if (!has('X-Content-Type-Options')) res.setHeader('X-Content-Type-Options', 'nosniff');
  if (!has('Referrer-Policy')) res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  if (!has('Permissions-Policy')) res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (authenticated) {
    res.setHeader('Cache-Control', 'private, no-store');
  }
}

export function applyDynamicSecurityHeaders(res, { nonce = '', trustedTypes = true, reportUri = '/api/csp-report', isolation = true, authenticated = true } = {}) {
  if (!res || typeof res.setHeader !== 'function') return;
  res.setHeader('Cache-Control', authenticated ? 'private, no-store' : 'no-store, private');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (isolation) {
    applyBrowserIsolationHeaders(res, { authenticated });
  }
  if (trustedTypes) {
    res.setHeader('Content-Security-Policy', buildTrustedTypesCsp({ nonce, reportUri }));
  }
}

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Structurally kills CSRF and XS-Leaks on state-changing routes using Fetch Metadata.
 */
export function enforceSecFetchSite(req, { allowedOrigins = [], allowSameSite = false } = {}) {
  const method = String(req?.method || 'GET').toUpperCase();
  if (!STATE_CHANGING_METHODS.has(method)) {
    return { allowed: true, reason: 'SAFE_METHOD' };
  }
  const secFetchSite = String(req?.headers?.['sec-fetch-site'] || '').trim().toLowerCase();
  if (!secFetchSite) {
    return { allowed: true, reason: 'HEADER_ABSENT' };
  }
  if (secFetchSite === 'same-origin' || secFetchSite === 'none') {
    return { allowed: true, reason: secFetchSite.toUpperCase() };
  }
  if (allowSameSite && secFetchSite === 'same-site') {
    return { allowed: true, reason: 'SAME_SITE_ALLOWED' };
  }
  const origin = typeof req?.headers?.origin === 'string' ? req.headers.origin.trim() : '';
  if (origin && Array.isArray(allowedOrigins) && allowedOrigins.includes(origin)) {
    return { allowed: true, reason: 'EXPLICIT_ALLOWED_ORIGIN' };
  }
  return {
    allowed: false,
    status: 403,
    code: 'SEC_FETCH_SITE_CROSS_SITE_BLOCKED',
    reason: `Cross-site ${method} blocked by Sec-Fetch-Site: ${secFetchSite}`
  };
}

/**
 * HTTP/3 / TLS 1.3 0-RTT Early-Data replay gate (RFC 8470).
 * Rejects Early-Data: 1 on non-idempotent or authenticated requests with 425 Too Early.
 */
export function checkEarlyDataReplay(req, { authenticated = false } = {}) {
  const earlyData = String(req?.headers?.['early-data'] || '').trim();
  if (earlyData !== '1') {
    return { allowed: true, earlyData: false };
  }
  const method = String(req?.method || 'GET').toUpperCase();
  const hasAuth = authenticated
    || Boolean(req?.headers?.authorization)
    || Boolean(req?.headers?.cookie)
    || Boolean(req?.headers?.['x-arix-pop'])
    || Boolean(req?.headers?.['x-arix-server-key']);
  if (STATE_CHANGING_METHODS.has(method) || hasAuth) {
    return {
      allowed: false,
      earlyData: true,
      status: 425,
      code: 'EARLY_DATA_0RTT_REJECTED',
      error: 'Too Early: 0-RTT Early-Data is not permitted on mutating or authenticated requests.'
    };
  }
  return { allowed: true, earlyData: true };
}
