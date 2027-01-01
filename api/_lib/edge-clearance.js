import { createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';

const DOMAIN = 'arixshield-edge-clearance-v1';
const SALT = Buffer.from('ArixShield Edge Clearance Salt v1', 'utf8');
const INFO = Buffer.from('edge-middleware-hmac-sha256', 'utf8');

function signingKey(secret) {
  if (typeof secret !== 'string' || Buffer.byteLength(secret) < 32) throw new Error('ARIX_MASTER_SECRET must contain at least 32 bytes for edge clearance signing.');
  return Buffer.from(hkdfSync('sha256', Buffer.from(secret, 'utf8'), SALT, INFO, 32));
}
function b64url(bytes) { return Buffer.from(bytes).toString('base64url'); }
function safeAudience(value) {
  const url = new URL(String(value));
  if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new TypeError('Edge clearance audience must be a credential-free origin.');
  return url.origin;
}


export function computeH2TransportHash({ settings = {}, pseudoHeaderOrder = [':method', ':authority', ':scheme', ':path'] } = {}) {
  const canonicalSettings = Object.keys(settings || {}).sort().map((k) => `${k}=${settings[k]}`).join(';');
  const order = Array.isArray(pseudoHeaderOrder) ? pseudoHeaderOrder.join(',') : String(pseudoHeaderOrder || '');
  return createHash('sha256').update(`h2:${canonicalSettings}|${order}`).digest('hex').slice(0, 24);
}

function computeTransportBindingDigest(binding) {
  if (!binding || typeof binding !== 'object') return null;
  const ja4 = String(binding.ja4 || '').slice(0, 128);
  const h2Hash = String(binding.h2SettingsHash || '').slice(0, 64);
  const ja4h = String(binding.ja4h || '').slice(0, 128);
  const ipPrefix = String(binding.ipPrefix || '').slice(0, 64);
  if (!ja4 && !h2Hash && !ja4h && !ipPrefix) return null;
  return createHash('sha256').update(`${ja4}|${h2Hash}|${ja4h}|${ipPrefix}`).digest('base64url').slice(0, 32);
}

/** Create a short-lived stateless ticket for the framework-independent Vercel Routing Middleware. */
export function createEdgeClearanceTicket({ audience, pathPrefix = '/', methods = null, ttlMs = 120_000, transportBinding = null, now = Date.now(), secret = process.env.ARIX_EDGE_CLEARANCE_KEY || process.env.ARIX_MASTER_SECRET } = {}) {
  const aud = safeAudience(audience);
  const prefix = String(pathPrefix);
  if (!prefix.startsWith('/') || prefix.startsWith('//') || prefix.length > 512 || /[\r\n\u0000-\u001f]/.test(prefix)) throw new TypeError('Edge clearance pathPrefix must be a safe absolute path.');
  const ttl = Number(ttlMs);
  if (!Number.isSafeInteger(ttl) || ttl < 1000 || ttl > 300_000 || !Number.isSafeInteger(now)) throw new RangeError('Edge clearance TTL must be 1–300 seconds.');
  const allowedMethods = methods == null ? null : [...new Set(methods.map((method) => String(method).toUpperCase()))];
  if (allowedMethods && (!allowedMethods.length || allowedMethods.length > 8 || allowedMethods.some((method) => !/^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/.test(method)))) throw new TypeError('Edge clearance methods contain an unsupported method.');
  const tb = computeTransportBindingDigest(transportBinding);
  const payload = { v: 1, iat: now, exp: now + ttl, aud, pathPrefix: prefix, methods: allowedMethods, nonce: randomBytes(16).toString('base64url'), ...(tb ? { tb } : {}) };
  const encoded = b64url(Buffer.from(JSON.stringify(payload)));
  const signingInput = `${DOMAIN}.${encoded}`;
  const signature = createHmac('sha256', signingKey(secret)).update(signingInput).digest();
  return `${encoded}.${b64url(signature)}`;
}

export function verifyEdgeClearanceTicket(ticket, { audience, path, method, transportBinding = null, revocationRegistry = null, now = Date.now(), secret = process.env.ARIX_EDGE_CLEARANCE_KEY || process.env.ARIX_MASTER_SECRET } = {}) {
  if (typeof ticket !== 'string' || ticket.length > 4096 || !ticket.includes('.')) return false;
  const [encoded, supplied, extra] = ticket.split('.');
  if (!encoded || !/^[A-Za-z0-9_-]+$/.test(encoded) || !supplied || extra !== undefined || !/^[A-Za-z0-9_-]{43}$/.test(supplied)) return false;
  try {
    // Buffer's base64url decoder accepts non-canonical encodings whose unused
    // trailing pad bits differ. Require a byte-for-byte canonical round trip
    // for BOTH signed components to prevent multiple textual ticket aliases.
    const payloadBytes = Buffer.from(encoded, 'base64url');
    const actual = Buffer.from(supplied, 'base64url');
    if (payloadBytes.toString('base64url') !== encoded || actual.toString('base64url') !== supplied) return false;
    const expected = createHmac('sha256', signingKey(secret)).update(`${DOMAIN}.${encoded}`).digest();
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return false;
    const payload = JSON.parse(payloadBytes.toString('utf8'));
    if (payload?.v !== 1 || !Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp) || payload.exp <= now || payload.iat > now + 30_000 || payload.exp - payload.iat > 300_000) return false;
    if (safeAudience(audience) !== payload.aud) return false;
    const requestedPath = String(path || '/');
    const prefix = String(payload.pathPrefix || '');
    if (!requestedPath.startsWith(prefix) || (prefix !== '/' && requestedPath.length > prefix.length && !prefix.endsWith('/') && requestedPath[prefix.length] !== '/')) return false;
    if (Array.isArray(payload.methods) && !payload.methods.includes(String(method || 'GET').toUpperCase())) return false;
    if (!/^[A-Za-z0-9_-]{22}$/.test(String(payload.nonce || ''))) return false;
    if (payload.tb) {
      const observedTb = computeTransportBindingDigest(transportBinding);
      if (!observedTb || observedTb !== payload.tb) return false;
    }
    if (revocationRegistry && typeof revocationRegistry.isRevoked === 'function' && revocationRegistry.isRevoked(payload.nonce)) {
      return false;
    }
    return true;
  } catch { return false; }
}


/**
 * Anti-Harvesting Clearance Ticket Revocation & Probabilistic Secondary Screening Registry.
 * Automatically revokes clearance nonces on request-velocity or endpoint-graph anomalies.
 */
export function createClearanceRevocationRegistry({
  maxRequestsPerMinute = 90,
  maxDistinctRoutesPerMinute = 35,
  secondaryScreenProbability = 0.05,
  maxTracked = 50_000
} = {}) {
  const revoked = new Map(); // nonce -> { revokedAt, reason }
  const usage = new Map();   // nonce -> { windowStart, count, routes: Set }

  function revoke(nonce, reason = 'manual_revocation', now = Date.now()) {
    if (!nonce) return false;
    if (revoked.size >= maxTracked) {
      const oldest = revoked.keys().next().value;
      if (oldest !== undefined) revoked.delete(oldest);
    }
    revoked.set(String(nonce), { revokedAt: now, reason: String(reason) });
    return true;
  }

  function isRevoked(nonce) {
    return revoked.has(String(nonce || ''));
  }

  function recordUse({ nonce, route = '/', now = Date.now(), randomValue = Math.random() } = {}) {
    const id = String(nonce || '');
    if (!id) return Object.freeze({ allowed: false, revoked: true, reason: 'NONCE_MISSING' });
    if (revoked.has(id)) {
      return Object.freeze({ allowed: false, revoked: true, reason: revoked.get(id).reason });
    }
    let u = usage.get(id);
    if (!u || now - u.windowStart >= 60_000) {
      if (!u && usage.size >= maxTracked) {
        const oldest = usage.keys().next().value;
        if (oldest !== undefined) usage.delete(oldest);
      }
      u = { windowStart: now, count: 0, routes: new Set() };
      usage.set(id, u);
    }
    u.count += 1;
    u.routes.add(String(route || '/').split('?')[0].slice(0, 128));
    if (u.count > maxRequestsPerMinute) {
      revoke(id, 'CLEARANCE_VELOCITY_ANOMALY', now);
      return Object.freeze({ allowed: false, revoked: true, reason: 'CLEARANCE_VELOCITY_ANOMALY', count: u.count });
    }
    if (u.routes.size > maxDistinctRoutesPerMinute) {
      revoke(id, 'CLEARANCE_ENDPOINT_GRAPH_ANOMALY', now);
      return Object.freeze({ allowed: false, revoked: true, reason: 'CLEARANCE_ENDPOINT_GRAPH_ANOMALY', distinctRoutes: u.routes.size });
    }
    const secondaryScreen = Number(randomValue) < secondaryScreenProbability;
    return Object.freeze({ allowed: true, revoked: false, secondaryScreen, count: u.count, distinctRoutes: u.routes.size });
  }

  return Object.freeze({ revoke, isRevoked, recordUse, clear: () => { revoked.clear(); usage.clear(); } });
}
