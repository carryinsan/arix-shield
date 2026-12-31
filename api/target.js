import { ARIX_CONFIG } from '../lib/arix-config.js';

function readRawBody(req, maxBytes = 256 * 1024) {
  return new Promise((resolve) => {
    if (typeof req.body === 'string') return resolve(req.body.slice(0, maxBytes));
    if (Buffer.isBuffer(req.body)) return resolve(req.body.subarray(0, maxBytes).toString('utf8'));
    if (req.body && typeof req.body === 'object') {
      try { return resolve(JSON.stringify(req.body).slice(0, maxBytes)); } catch { return resolve(''); }
    }
    const chunks = [];
    let total = 0;
    let settled = false;
    const done = (str) => {
      if (settled) return;
      settled = true;
      resolve(str);
    };
    req.on('data', (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (total < maxBytes) {
        const slice = buf.subarray(0, Math.max(0, maxBytes - total));
        chunks.push(slice);
        total += slice.length;
      }
    });
    req.on('end', () => done(chunks.length ? Buffer.concat(chunks, total).toString('utf8') : ''));
    req.on('error', () => done(''));
  });
}

function collectJsonKeys(rawBody) {
  if (!rawBody || typeof rawBody !== 'string') return [];
  const keys = new Set();
  // Capture literal prototype-pollution keys before JSON.parse strips __proto__
  const rawKeyRe = /"(?:(__proto__|constructor|prototype))"\s*:/g;
  let m;
  while ((m = rawKeyRe.exec(rawBody)) !== null && keys.size < 64) {
    keys.add(m[1]);
  }
  try {
    const parsed = JSON.parse(rawBody);
    const walk = (node, prefix, depth) => {
      if (!node || typeof node !== 'object' || depth > 8 || keys.size >= 64) return;
      if (Array.isArray(node)) {
        for (let i = 0; i < Math.min(node.length, 8); i++) walk(node[i], prefix, depth + 1);
        return;
      }
      for (const k of Object.keys(node)) {
        const full = prefix ? `${prefix}.${k}` : k;
        keys.add(full);
        if (keys.size >= 64) break;
        walk(node[k], full, depth + 1);
      }
    };
    walk(parsed, '', 0);
  } catch {
    // Non-JSON or malformed JSON body: leave keys to raw extraction only
  }
  return [...keys];
}

function sanitizeHeadersForShield(reqHeaders) {
  const out = {};
  for (const [k, v] of Object.entries(reqHeaders || {})) {
    const lower = k.toLowerCase();
    if (lower.startsWith('x-arena-') || lower.startsWith('x-vercel-')) continue;
    if (typeof v === 'string') out[lower] = v.slice(0, 1024);
    else if (Array.isArray(v)) out[lower] = v.join(', ').slice(0, 1024);
  }
  return out;
}

function sendJson(res, status, payload, extraHeaders = {}) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  for (const [k, v] of Object.entries(extraHeaders)) {
    if (v !== undefined && v !== null) res.setHeader(k, String(v));
  }
  res.end(JSON.stringify(payload));
}

export default async function handler(req, res) {
  const startedAt = performance.now();
  try {
    const method = String(req.method || 'GET').toUpperCase();
    const rawHeaderPath = typeof req.headers['x-arena-raw-path'] === 'string' ? req.headers['x-arena-raw-path'] : '';
    const reqUrl = rawHeaderPath || String(req.url || '/');
    const [pathnameRaw, queryString = ''] = reqUrl.split('?');
    const pathname = pathnameRaw || '/';
    const query = new URLSearchParams(queryString);

    const syntheticIp = typeof req.headers['x-arena-client-ip'] === 'string' ? req.headers['x-arena-client-ip'].trim() : '';
    const xff = typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'].split(',')[0].trim() : '';
    const clientIp = syntheticIp || xff || req.socket?.remoteAddress || '203.0.113.10';

    const rawBody = method === 'GET' || method === 'HEAD' ? '' : await readRawBody(req);
    const jsonKeys = collectJsonKeys(rawBody);
    const forwardedHeaders = sanitizeHeadersForShield(req.headers);

    if (typeof req.headers['x-arena-override-host'] === 'string') {
      forwardedHeaders.host = req.headers['x-arena-override-host'];
    }
    if (typeof req.headers['x-arena-content-encoding'] === 'string') {
      forwardedHeaders['content-encoding'] = req.headers['x-arena-content-encoding'];
    }

    const simulateOutage = query.get('simulate_shield_outage') === '1';
    const shieldEndpoint = simulateOutage
      ? 'http://192.0.2.1:81/api/shield'
      : `${ARIX_CONFIG.SHIELD_BASE_URL}/api/shield`;
    const timeoutMs = simulateOutage ? 50 : ARIX_CONFIG.FAIL_OPEN_TIMEOUT_MS;

    let failOpen = false;
    let shieldDecision = null;
    let shieldEpoch = null;
    const shieldStart = performance.now();

    try {
      const shieldResp = await fetch(shieldEndpoint, {
        method: 'POST',
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          'Content-Type': 'application/json',
          'X-Arix-Server-Key': ARIX_CONFIG.BACKEND_SECRET_KEY
        },
        body: JSON.stringify({
          action: 'inspect',
          method,
          path: reqUrl,
          ip: clientIp,
          headers: forwardedHeaders,
          body: rawBody,
          jsonKeys
        })
      });
      shieldEpoch = shieldResp.headers.get('x-arix-epoch');
      const text = await shieldResp.text();
      try {
        shieldDecision = JSON.parse(text);
      } catch {
        shieldDecision = { allowed: true, raw: text.slice(0, 200) };
      }
      if (shieldResp.status >= 500) {
        failOpen = true;
      }
    } catch {
      failOpen = true;
    }

    const shieldMs = Math.round(performance.now() - shieldStart);

    if (!failOpen && shieldDecision && shieldDecision.allowed === false) {
      const blockStatus = Number(shieldDecision.status) || 403;
      return sendJson(
        res,
        blockStatus,
        shieldDecision.body || { error: 'Blocked by ArixShield', reason: shieldDecision.reason || 'BLOCKED' },
        {
          'X-Arix-Decision': 'block',
          'X-Arix-Action': shieldDecision.action || 'block',
          'X-Arix-Reason': shieldDecision.reason || 'BLOCKED',
          'X-Arix-Shield-Ms': shieldMs,
          ...(shieldEpoch ? { 'X-Arix-Epoch': shieldEpoch } : {})
        }
      );
    }

    const baseHeaders = {
      'X-Arix-Decision': failOpen ? 'fail-open' : 'allow',
      'X-Arix-Action': failOpen ? 'fail-open' : (shieldDecision?.action || 'allow'),
      'X-Arix-Shield-Ms': shieldMs,
      'X-Target-Total-Ms': Math.round(performance.now() - startedAt),
      ...(shieldEpoch ? { 'X-Arix-Epoch': shieldEpoch } : {}),
      ...(failOpen ? { 'X-Dummy-FailOpen': 'true' } : {})
    };

    // Controlled 400 validation route for Suite 12
    if (pathname === '/api/checkout' && query.get('force_bad_request') === '1') {
      return sendJson(res, 400, { error: 'Invalid checkout payload: quantity must be a positive integer.', code: 'BAD_REQUEST' }, baseHeaders);
    }

    // Realistic customer storefront & SaaS endpoints
    if (pathname === '/robots.txt') {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      for (const [k, v] of Object.entries(baseHeaders)) res.setHeader(k, String(v));
      res.end('User-agent: *\nAllow: /shop/\nDisallow: /admin/\n');
      return;
    }

    if (pathname.startsWith('/static/')) {
      return sendJson(res, 200, { ok: true, asset: pathname, cacheable: true }, baseHeaders);
    }

    if (pathname.startsWith('/shop/')) {
      return sendJson(res, 200, {
        ok: true,
        store: 'NovaStride Commerce',
        route: pathname,
        items: [
          { sku: 'NS-RUN-01', title: 'AeroPulse Running Shoes', priceUsd: 129.0 },
          { sku: 'NS-TRL-02', title: 'RidgeGrip Trail Runner', priceUsd: 149.0 }
        ]
      }, baseHeaders);
    }

    if (pathname === '/api/orders') {
      return sendJson(res, 200, {
        ok: true,
        method,
        orders: [
          { id: 'ORD-2026-8841', status: 'shipped', trackingNumber: '4532015112830366', total: 129.0 }
        ],
        failOpen
      }, baseHeaders);
    }

    if (pathname === '/api/search') {
      return sendJson(res, 200, {
        ok: true,
        query: query.get('q') || '',
        sort: query.get('sort') || 'relevance',
        results: [{ sku: 'NS-RUN-01', name: 'AeroPulse Running Shoes' }]
      }, baseHeaders);
    }

    if (pathname === '/api/comment') {
      return sendJson(res, 200, { ok: true, accepted: true, bytes: rawBody.length }, baseHeaders);
    }

    if (pathname === '/api/checkout') {
      return sendJson(res, 200, { ok: true, orderId: `ORD-${Date.now()}`, status: 'confirmed' }, baseHeaders);
    }

    if (pathname === '/api/coupon') {
      return sendJson(res, 200, { ok: true, discountPercent: 10, applied: true }, baseHeaders);
    }

    if (pathname.startsWith('/api/files/')) {
      return sendJson(res, 200, { ok: true, file: pathname.slice('/api/files/'.length), access: 'public-catalog' }, baseHeaders);
    }

    if (pathname === '/api/ai/chat') {
      return sendJson(res, 200, {
        ok: true,
        reply: 'Thank you for contacting NovaStride support. How can I help with your order today?'
      }, baseHeaders);
    }

    if (pathname === '/api/webhook') {
      return sendJson(res, 200, { ok: true, received: true }, baseHeaders);
    }

    // Hidden/admin/unknown routes return clean 404 with zero leakage
    return sendJson(res, 404, { error: 'Resource not found.', code: 'NOT_FOUND' }, baseHeaders);
  } catch {
    return sendJson(res, 400, { error: 'Malformed request.', code: 'BAD_REQUEST' });
  }
}
