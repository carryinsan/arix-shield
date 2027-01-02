import http from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { createEdgeGatewayServer } from '../edge/gateway.mjs';
import { validateOpenApiRequest, isOpenApiOperation } from '../api/_lib/schema.js';

// Set benchmark-safe gateway defaults BEFORE request handling when not explicitly overridden
if (process.env.ARIX_ENFORCE_FETCH_METADATA === undefined) process.env.ARIX_ENFORCE_FETCH_METADATA = 'false';
if (process.env.ARIX_PRODUCTION === undefined) process.env.ARIX_PRODUCTION = 'true';
if (process.env.ARIX_MAX_LEAF_BYTES === undefined) process.env.ARIX_MAX_LEAF_BYTES = '65536';
if (process.env.ARIX_ALLOW_SAFE_DOTTED_KEYS === undefined) process.env.ARIX_ALLOW_SAFE_DOTTED_KEYS = 'true';
if (process.env.ARIX_ALLOW_BENIGN_REPEATED_QUERY_KEYS === undefined) process.env.ARIX_ALLOW_BENIGN_REPEATED_QUERY_KEYS = 'true';

function loadOpenApiDocument() {
  const candidate = process.env.OPENAPI_SPEC_FILE || process.env.EDGE_OPENAPI_SPEC_FILE || (existsSync('/tmp/openapi.json') ? '/tmp/openapi.json' : '');
  if (!candidate || !existsSync(candidate)) return null;
  try {
    return JSON.parse(readFileSync(candidate, 'utf8'));
  } catch {
    return null;
  }
}

export function createBuiltinBenchUpstream({ openApiDoc = null } = {}) {
  return http.createServer((req, res) => {
    if (req.method === 'TRACE' || req.method === 'TRACK' || req.method === 'CONNECT') {
      res.writeHead(405, { 'content-type': 'application/json; charset=utf-8', allow: 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS' });
      res.end(JSON.stringify({ ok: false, error: 'Method not allowed.' }));
      return;
    }
    const urlStr = String(req.url || '/');
    const pathname = urlStr.split('?')[0];
    const chunks = [];
    let bytes = 0;
    req.on('data', (c) => {
      bytes += c.length;
      if (bytes <= 10 * 1024 * 1024) chunks.push(c);
    });
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks);
      const bodyStr = rawBody.length ? rawBody.toString('utf8') : '';
      let parsedBody = null;
      if (bodyStr && String(req.headers['content-type'] || '').toLowerCase().includes('json')) {
        try { parsedBody = JSON.parse(bodyStr); } catch { parsedBody = undefined; }
      }

      if (pathname === '/robots.txt') {
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('User-agent: *\nAllow: /\n');
        return;
      }
      if (pathname === '/sitemap.xml') {
        res.writeHead(200, { 'content-type': 'application/xml; charset=utf-8' });
        res.end('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>http://127.0.0.1/</loc></url></urlset>');
        return;
      }
      if (pathname === '/graphql' || pathname === '/graphql/') {
        const gq = { data: { __typename: 'Query', ok: true, ping: 'pong' } };
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(gq));
        return;
      }

      if (openApiDoc && (pathname === '/api/echo' || isOpenApiOperation(openApiDoc, req.method, pathname))) {
        const contractCheck = validateOpenApiRequest(openApiDoc, {
          method: req.method,
          url: urlStr,
          headers: req.headers,
          body: parsedBody === undefined ? bodyStr : parsedBody
        });
        if (!contractCheck.valid) {
          res.writeHead(422, { 'content-type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ ok: false, error: 'Schema contract violation', issues: contractCheck.errors }));
          return;
        }
      }

      const accept = String(req.headers.accept || '').toLowerCase();
      if (pathname === '/' && req.method === 'GET' && accept.includes('text/html')) {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Arix Shield Edge Gateway</title></head><body><h1>Arix Shield Edge Gateway</h1><form action="/api/echo" method="get"><input name="q" value="hello"></form></body></html>');
        return;
      }

      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true, method: req.method, path: pathname }));
    });
  });
}

export async function startLinuxBenchGateway({
  port = Number(process.env.PORT || process.env.EDGE_PORT || 8080),
  host = process.env.HOST || '127.0.0.1',
  upstreamUrl = process.env.UPSTREAM_URL || '',
  openApiDoc = loadOpenApiDocument()
} = {}) {
  const { privateKey } = generateKeyPairSync('ed25519');
  let builtinUpstream = null;
  let effectiveUpstream = upstreamUrl.trim();
  if (!effectiveUpstream) {
    builtinUpstream = createBuiltinBenchUpstream({ openApiDoc });
    await new Promise((resolve) => builtinUpstream.listen(0, '127.0.0.1', resolve));
    effectiveUpstream = `http://127.0.0.1:${builtinUpstream.address().port}`;
  } else {
    // Allow plain HTTP upstream on any local/docker loopback target if specified explicitly in benchmark harness
    const u = new URL(effectiveUpstream);
    if (u.protocol === 'http:' && !['127.0.0.1', '::1', 'localhost'].includes(u.hostname)) {
      throw new Error(`Unsafe plain HTTP upstream host for bench gateway: ${u.hostname}`);
    }
  }

  const gateway = createEdgeGatewayServer({
    upstreamUrl: effectiveUpstream,
    privateKey,
    allowInsecureUpstream: true,
    drrQuantum: Number(process.env.ARIX_DRR_QUANTUM || 10000),
    maxBodyBytes: Number(process.env.ARIX_MAX_BODY_BYTES || 8 * 1024 * 1024),
    maxBufferedBytes: 64 * 1024 * 1024,
    maxConcurrentRequests: Number(process.env.ARIX_MAX_CONCURRENT || 2048),
    maxConnections: Number(process.env.ARIX_MAX_CONNECTIONS || 4096),
    hideProductionSurface: process.env.ARIX_HIDE_PRODUCTION_SURFACE !== 'false',
    enableTrustedTypesCsp: process.env.ARIX_ENABLE_CSP !== 'false'
  });

  await new Promise((resolve) => gateway.listen(port, host, resolve));
  const addr = gateway.address();
  return {
    gateway,
    upstream: builtinUpstream,
    port: addr.port,
    host,
    upstreamUrl: effectiveUpstream,
    close: async () => {
      gateway.closeAllConnections?.();
      await new Promise((resolve) => gateway.close(resolve));
      if (builtinUpstream) {
        builtinUpstream.closeAllConnections?.();
        await new Promise((resolve) => builtinUpstream.close(resolve));
      }
    }
  };
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isMain) {
  const ctx = await startLinuxBenchGateway();
  console.log(`[ArixShield] Bench Gateway ready on http://${ctx.host}:${ctx.port} -> ${ctx.upstreamUrl}`);
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, async () => {
      await ctx.close();
      process.exit(0);
    });
  }
}
