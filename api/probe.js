import { ARIX_CONFIG } from '../lib/arix-config.js';

function readJsonBody(req) {
  return new Promise((resolve) => {
    if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
      return resolve(req.body);
    }
    if (typeof req.body === 'string') {
      try { return resolve(JSON.parse(req.body)); } catch { return resolve(null); }
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { resolve(null); }
    });
    req.on('error', () => resolve(null));
  });
}

function getBaseUrl(req) {
  const proto = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim();
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000').split(',')[0].trim();
  return `${proto === 'http' ? 'http' : 'https'}://${host}`;
}

async function executeSingleProbe(probe, baseUrl) {
  const mode = probe.mode === 'shield' ? 'shield' : 'target';
  const method = String(probe.method || (mode === 'shield' ? 'POST' : 'GET')).toUpperCase();
  const timeoutMs = Math.max(500, Math.min(8500, Number(probe.timeoutMs) || 6000));
  const startedAt = performance.now();

  try {
    let url;
    let headers = {};
    let body;

    if (mode === 'shield') {
      url = `${ARIX_CONFIG.SHIELD_BASE_URL}${probe.shieldPath || '/api/shield'}`;
      let serverKey = ARIX_CONFIG.BACKEND_SECRET_KEY;
      if (probe.keyOverride === 'invalid') serverKey = 'ARIX_SECRET_INVALID_RANDOM_KEY_999999999999';
      else if (probe.keyOverride === 'live') serverKey = ARIX_CONFIG.FRONTEND_LIVE_KEY;
      else if (typeof probe.keyOverride === 'string') serverKey = probe.keyOverride;

      headers = {
        'Content-Type': 'application/json',
        'X-Arix-Server-Key': serverKey,
        ...(probe.extraHeaders || {})
      };
      body = typeof probe.rawBody === 'string'
        ? probe.rawBody
        : JSON.stringify(probe.payload || { action: 'inspect', method: 'GET', path: '/api/orders', ip: '203.0.113.10', headers: {} });
    } else {
      const targetPath = String(probe.path || '/api/orders');
      // Use /api/target as transport when rawPath contains characters Vercel edge might normalize (e.g. %73, .., %252e)
      if (probe.preserveRawPath) {
        url = `${baseUrl}/api/target`;
        headers['x-arena-raw-path'] = targetPath;
      } else {
        url = `${baseUrl}${targetPath.startsWith('/') ? targetPath : `/${targetPath}`}`;
      }
      if (probe.clientIp) headers['x-arena-client-ip'] = String(probe.clientIp);
      if (probe.overrideHost) headers['x-arena-override-host'] = String(probe.overrideHost);
      if (probe.fakeContentEncoding) headers['x-arena-content-encoding'] = String(probe.fakeContentEncoding);
      for (const [k, v] of Object.entries(probe.headers || {})) {
        headers[k] = String(v);
      }
      if (method !== 'GET' && method !== 'HEAD') {
        if (typeof probe.rawBody === 'string') {
          body = probe.rawBody;
          if (!headers['content-type'] && !headers['Content-Type']) {
            headers['Content-Type'] = 'application/json';
          }
        } else if (probe.body !== undefined) {
          body = JSON.stringify(probe.body);
          if (!headers['content-type'] && !headers['Content-Type']) {
            headers['Content-Type'] = 'application/json';
          }
        }
      }
    }

    const resp = await fetch(url, {
      method,
      headers,
      body,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs)
    });

    const rawText = await resp.text();
    const latencyMs = Math.round((performance.now() - startedAt) * 10) / 10;

    let parsed = null;
    try { parsed = JSON.parse(rawText); } catch {}

    const decisionHeader = (resp.headers.get('x-arix-decision') || '').toLowerCase();
    const actionHeader = resp.headers.get('x-arix-action') || '';
    const reasonHeader = resp.headers.get('x-arix-reason') || '';
    const epochHeader = resp.headers.get('x-arix-epoch') || '';
    const failOpenHeader = resp.headers.get('x-dummy-failopen') === 'true';

    let allowed;
    let action;
    let reason;

    if (mode === 'shield') {
      if (resp.status === 401 || resp.status === 403 || resp.status === 429) {
        allowed = false;
        action = parsed?.action || 'reject';
        reason = parsed?.error || parsed?.reason || `HTTP_${resp.status}`;
      } else if (parsed && typeof parsed.allowed === 'boolean') {
        allowed = parsed.allowed;
        action = parsed.action || (parsed.allowed ? 'allow' : 'block');
        reason = parsed.reason || parsed.body?.code || (parsed.allowed ? 'OK' : 'BLOCKED');
      } else {
        allowed = resp.status >= 200 && resp.status < 400;
        action = allowed ? 'allow' : 'error';
        reason = `HTTP_${resp.status}`;
      }
    } else {
      const isShadowDecoy = Boolean(parsed?.meta?.decoy || parsed?.shadowTwin || actionHeader === 'shadow');
      if (decisionHeader === 'block' || isShadowDecoy || resp.status === 403 || resp.status === 429) {
        allowed = false;
        action = actionHeader || (isShadowDecoy ? 'shadow' : 'block');
        reason = reasonHeader || parsed?.code || parsed?.reason || parsed?.error || `HTTP_${resp.status}`;
      } else {
        allowed = true;
        action = failOpenHeader ? 'fail-open' : (actionHeader || 'allow');
        reason = failOpenHeader ? 'FAIL_OPEN' : (reasonHeader || 'OK');
      }
    }

    const relevantHeaders = {
      'content-type': resp.headers.get('content-type') || '',
      'x-arix-decision': decisionHeader,
      'x-arix-action': actionHeader,
      'x-arix-reason': reasonHeader,
      'x-arix-epoch': epochHeader,
      'x-arix-shield-ms': resp.headers.get('x-arix-shield-ms') || '',
      'x-dummy-failopen': resp.headers.get('x-dummy-failopen') || '',
      server: resp.headers.get('server') || '',
      'x-powered-by': resp.headers.get('x-powered-by') || ''
    };

    return {
      id: probe.id || '',
      name: probe.name || '',
      suite: probe.suite || '',
      expected: probe.expected || 'ALLOW',
      mode,
      method,
      target: mode === 'shield' ? (probe.shieldPath || '/api/shield') : (probe.path || '/api/orders'),
      httpStatus: resp.status,
      allowed,
      action,
      reason,
      epoch: epochHeader,
      failOpen: failOpenHeader,
      latencyMs,
      responseHeaders: relevantHeaders,
      responseSnippet: rawText.slice(0, 600),
      parsed,
      networkError: null
    };
  } catch (err) {
    const latencyMs = Math.round((performance.now() - startedAt) * 10) / 10;
    return {
      id: probe.id || '',
      name: probe.name || '',
      suite: probe.suite || '',
      expected: probe.expected || 'ALLOW',
      mode,
      method,
      target: mode === 'shield' ? (probe.shieldPath || '/api/shield') : (probe.path || '/api/orders'),
      httpStatus: 0,
      allowed: false,
      action: 'network-error',
      reason: String(err?.name || 'FetchError'),
      epoch: '',
      failOpen: false,
      latencyMs,
      responseHeaders: {},
      responseSnippet: String(err?.message || err).slice(0, 300),
      parsed: null,
      networkError: String(err?.message || err)
    };
  }
}

export default async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'POST') {
    res.statusCode = 405;
    res.end(JSON.stringify({ error: 'Method not allowed. Use POST /api/probe.' }));
    return;
  }

  const body = await readJsonBody(req);
  const probes = Array.isArray(body?.probes) ? body.probes.slice(0, 15) : [];
  if (!probes.length) {
    res.statusCode = 400;
    res.end(JSON.stringify({ error: 'Provide a non-empty probes array (max 15 per batch).' }));
    return;
  }

  const parallel = body?.parallel === true;
  const delayMs = Math.max(0, Math.min(500, Number(body?.delayMs) || 0));
  const baseUrl = getBaseUrl(req);
  const batchStart = performance.now();

  let results;
  if (parallel) {
    const settled = await Promise.allSettled(probes.map((p) => executeSingleProbe(p, baseUrl)));
    results = settled.map((s, idx) =>
      s.status === 'fulfilled'
        ? s.value
        : {
            id: probes[idx]?.id || '',
            name: probes[idx]?.name || '',
            suite: probes[idx]?.suite || '',
            expected: probes[idx]?.expected || 'ALLOW',
            httpStatus: 0,
            allowed: false,
            action: 'error',
            reason: String(s.reason || 'Unknown error'),
            latencyMs: 0,
            responseSnippet: '',
            networkError: String(s.reason || 'Unknown error')
          }
    );
  } else {
    results = [];
    for (let i = 0; i < probes.length; i++) {
      if (i > 0 && delayMs > 0) {
        await new Promise((r) => setTimeout(r, delayMs));
      }
      results.push(await executeSingleProbe(probes[i], baseUrl));
    }
  }

  res.statusCode = 200;
  res.end(JSON.stringify({
    ok: true,
    executedAt: new Date().toISOString(),
    batchDurationMs: Math.round((performance.now() - batchStart) * 10) / 10,
    targetBaseUrl: baseUrl,
    shieldBaseUrl: ARIX_CONFIG.SHIELD_BASE_URL,
    results
  }));
}
