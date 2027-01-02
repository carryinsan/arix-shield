import { createHash } from 'node:crypto';
import { isUntrustedInternalHeader, inspectRscFlightPayload, hasWebCacheDeceptionDelimiter, inspectRequest as inspectWafRequest } from '../api/_lib/waf-engine.js';
import { createDrrScheduler } from '../api/_lib/drr-scheduler.js';
import { createPolymorphicCanaryEngine, createShadowTwinRouter, createMarkovTarpit, generateDecoySurface } from '../api/_lib/perimeter-layers.js';
import { inspectLinuxHardeningStatus } from '../api/_lib/host-attestation.js';
import { createRuntimeGuard } from '../api/_lib/runtime-guard.js';
import { createWebSocketSseGuard, createGrpcGuard } from '../api/_lib/surface-guards.js';
import { checkEarlyDataReplay, enforceSecFetchSite } from '../api/_lib/http.js';
import { validateInboundContentEncoding } from '../api/_lib/runtime-membrane.js';
import { shouldHideProductionSurface, stripFingerprintHeaders, scrubErrorResponse, containsLeakSignature, createHttp2ResetGuard, createQpackFieldSectionGuard, scoreTlsUserAgentMismatch } from '../api/_lib/error-surface.js';
import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import tls from 'node:tls';
import { readFile } from 'node:fs/promises';
import { createPrivateKey, randomBytes } from 'node:crypto';
import net, { isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import { createOriginProof } from '../api/_lib/origin-lock.js';
import { cidrContains, parseCidr } from '../api/_lib/cidr.js';
import { verifyDeploymentHardening, parseRlsTableEnvironment } from '../api/_lib/deployment-attestation.js';

const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade'
]);
const SINGLETON_HEADERS = new Set([
  'host', 'content-length', 'transfer-encoding', 'authorization',
  'content-type', 'x-arix-origin-proof', 'x-arix-client-ip'
]);
const FORWARDED_HEADERS = new Set([
  'forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-port',
  'x-forwarded-proto', 'x-real-ip', 'x-client-ip'
]);

/**
 * Computes a local FoxIO JA4-format TLS fingerprint from socket/ClientHello
 * metadata (protocol, TLS version, SNI flag, cipher/extension counts, ALPN,
 * and truncated SHA-256 of sorted cipher/extension lists). Zero external calls.
 */
export function computeJa4FromTls({
  protocol = 't',
  tlsVersion = '',
  sni = '',
  ciphers = [],
  extensions = [],
  alpn = ''
} = {}) {
  const proto = protocol === 'q' ? 'q' : 't';
  const verMap = { 'TLSv1.3': '13', 'TLSv1.2': '12', 'TLSv1.1': '11', 'TLSv1': '10', 'TLSv1.0': '10' };
  const ver = verMap[String(tlsVersion || '')] || '00';
  const sniFlag = sni && !isIP(String(sni)) ? 'd' : 'i';
  const cipherList = (Array.isArray(ciphers) ? ciphers : []).map((c) => String(c).toLowerCase()).sort();
  const extList = (Array.isArray(extensions) ? extensions : []).map((e) => String(e).toLowerCase()).sort();
  const cCount = String(Math.min(99, cipherList.length)).padStart(2, '0');
  const eCount = String(Math.min(99, extList.length)).padStart(2, '0');
  const alpnStr = String(alpn || '');
  const alpnCode = alpnStr.length >= 2 ? `${alpnStr[0]}${alpnStr[alpnStr.length - 1]}` : '00';
  const cHash = cipherList.length ? createHash('sha256').update(cipherList.join(',')).digest('hex').slice(0, 12) : '000000000000';
  const eHash = extList.length ? createHash('sha256').update(extList.join(',')).digest('hex').slice(0, 12) : '000000000000';
  return `${proto}${ver}${sniFlag}${cCount}${eCount}${alpnCode}_${cHash}_${eHash}`;
}

/**
 * Computes a local FoxIO JA4H-format HTTP client fingerprint from method,
 * HTTP version, cookie/referer presence, ordered header names, and Accept-Language.
 */
export function computeJa4H(req) {
  const method = String(req?.method || 'GET').toLowerCase().slice(0, 2).padEnd(2, 'x');
  const version = String(req?.httpVersion || '1.1').replace('.', '').slice(0, 2).padEnd(2, '0');
  const headers = req?.headers || {};
  const hasCookie = headers.cookie ? 'c' : 'n';
  const hasReferer = headers.referer ? 'r' : 'n';
  const rawNames = Array.isArray(req?.rawHeaders)
    ? req.rawHeaders.filter((_, idx) => idx % 2 === 0).map((n) => String(n).toLowerCase())
    : Object.keys(headers).map((n) => n.toLowerCase());
  const filteredNames = rawNames.filter((n) => n !== 'cookie' && n !== 'referer');
  const hCount = String(Math.min(99, filteredNames.length)).padStart(2, '0');
  const langRaw = String(headers['accept-language'] || '').split(',')[0].replace(/[^a-z0-9]/gi, '').toLowerCase();
  const lang = (langRaw || '0000').slice(0, 4).padEnd(4, '0');
  const headerHash = filteredNames.length
    ? createHash('sha256').update(filteredNames.join(',')).digest('hex').slice(0, 12)
    : '000000000000';
  const cookieNames = String(headers.cookie || '').split(';').map((p) => p.split('=')[0].trim()).filter(Boolean).sort();
  const cookieHash = cookieNames.length
    ? createHash('sha256').update(cookieNames.join(',')).digest('hex').slice(0, 12)
    : '000000000000';
  return `${method}${version}${hasCookie}${hasReferer}${hCount}${lang}_${headerHash}_${cookieHash}`;
}


function json(res, status, value, extra = {}) {
  if (res.headersSent || res.destroyed || res.writableEnded) return;
  const body = Buffer.from(JSON.stringify(value));
  const isH2 = Boolean(res.stream && res.stream.session);
  const headers = {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(body.length),
    'cache-control': 'private, no-store',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'geolocation=(), microphone=(), camera=()',
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-embedder-policy': 'require-corp',
    'cross-origin-resource-policy': 'same-origin',
    ...(isH2 ? {} : { connection: 'close' }),
    ...extra
  };
  if (isH2) delete headers.connection;
  res.writeHead(status, headers);
  res.end(body);
}

function boundedInteger(value, fallback, min, max) {
  const number = Number(value ?? fallback);
  if (!Number.isSafeInteger(number) || number < min || number > max) throw new TypeError(`Invalid bounded integer setting (${min}..${max}).`);
  return number;
}

function singletonHeaderViolations(rawHeaders) {
  const seen = new Set();
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = String(rawHeaders[i]).toLowerCase();
    if (!SINGLETON_HEADERS.has(name)) continue;
    if (seen.has(name)) return name;
    seen.add(name);
  }
  return null;
}

function trustedClientIp(req, trustedProxyCidrs, clientIpHeader) {
  const peer = String(req.socket?.remoteAddress || '').replace(/^::ffff:/i, '');
  if (!isIP(peer)) return null;
  if (!trustedProxyCidrs.length || !trustedProxyCidrs.some((cidr) => cidrContains(cidr, peer))) return peer;
  const supplied = req.headers[String(clientIpHeader).toLowerCase()];
  if (typeof supplied !== 'string' || supplied.length > 64 || supplied.includes(',')) return null;
  const candidate = supplied.trim().replace(/^\[|\]$/g, '');
  return isIP(candidate) ? candidate : null;
}

function sanitizeHeaders(req, upstream, clientIp, proof, bodyLength, tlsRiskWeight = 0, ja4 = '', ja4h = '') {
  const connectionTokens = new Set(String(req.headers.connection || '').split(',').map((value) => value.trim().toLowerCase()).filter(Boolean));
  const headers = Object.create(null);
  for (const [rawName, rawValue] of Object.entries(req.headers)) {
    const name = rawName.toLowerCase();
    if (name.startsWith(':') || HOP_BY_HOP.has(name) || connectionTokens.has(name) || FORWARDED_HEADERS.has(name) || name.startsWith('x-forwarded-') || name.startsWith('x-vercel-') || name.startsWith('x-arix-') || isUntrustedInternalHeader(name)) continue;
    if (name === 'host' || name === 'content-length') continue;
    if (rawValue === undefined) continue;
    headers[name] = rawValue;
  }
  headers.host = upstream.host;
  headers['content-length'] = String(bodyLength);
  headers['x-arix-client-ip'] = clientIp;
  headers['x-arix-origin-proof'] = proof;
  if (tlsRiskWeight > 0) headers['x-arix-tls-risk'] = String(tlsRiskWeight);
  if (ja4) headers['x-arix-ja4'] = String(ja4).slice(0, 128);
  if (ja4h) headers['x-arix-ja4h'] = String(ja4h).slice(0, 128);
  headers['connection'] = 'close';
  return headers;
}

function readBoundedBody(req, state, maxBodyBytes, maxBufferedBytes, timeoutMs) {
  const declared = req.headers['content-length'];
  if (declared !== undefined) {
    if (typeof declared !== 'string' || !/^\d{1,12}$/.test(declared)) return Promise.reject(Object.assign(new Error('Invalid content length.'), { status: 400, closeRequest: true }));
    if (Number(declared) > maxBodyBytes) return Promise.reject(Object.assign(new Error('Request body too large.'), { status: 413, closeRequest: true }));
  }

  // Node's requestTimeout is not a reliable absolute deadline for a body that
  // continues to make tiny amounts of progress. This monotonic deadline covers
  // the entire body read, not just periods of inactivity.
  const deadline = performance.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let reserved = 0;
    let settled = false;
    let timer;

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('aborted', onAborted);
      req.off('error', onError);
    };
    const fail = (error) => {
      if (settled) return;
      settled = true;
      cleanup();
      req.pause();
      if (reserved) state.bufferedBytes = Math.max(0, state.bufferedBytes - reserved);
      reserved = 0;
      reject(error);
    };
    const onData = (chunkValue) => {
      if (performance.now() >= deadline) {
        fail(Object.assign(new Error('Request body deadline exceeded.'), { status: 408, closeRequest: true }));
        return;
      }
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      if (size + chunk.length > maxBodyBytes) {
        fail(Object.assign(new Error('Request body too large.'), { status: 413, closeRequest: true }));
        return;
      }
      if (state.bufferedBytes + chunk.length > maxBufferedBytes) {
        fail(Object.assign(new Error('Edge buffer capacity exceeded.'), { status: 503, closeRequest: true }));
        return;
      }
      size += chunk.length;
      state.bufferedBytes += chunk.length;
      reserved += chunk.length;
      chunks.push(chunk);
    };
    const onEnd = () => {
      if (performance.now() >= deadline) {
        fail(Object.assign(new Error('Request body deadline exceeded.'), { status: 408, closeRequest: true }));
        return;
      }
      if (settled) return;
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks, size));
    };
    const onAborted = () => fail(Object.assign(new Error('Request body was aborted.'), { status: 400, closeRequest: true }));
    const onError = () => fail(Object.assign(new Error('Request body could not be read.'), { status: 400, closeRequest: true }));

    req.on('data', onData);
    req.once('end', onEnd);
    req.once('aborted', onAborted);
    req.once('error', onError);
    timer = setTimeout(() => { try { req.socket?.destroy(); } catch {} fail(Object.assign(new Error('Request body deadline exceeded.'), { status: 408, closeRequest: true, destroySocket: true })); }, timeoutMs);
  });
}

function forwardRequest({ req, res, upstreamUrl, upstreamTls, body, clientIp, privateKey, timeoutMs, tlsRiskWeight = 0, ja4 = '', ja4h = '', scrubErrors = true, enableTrustedTypesCsp = false, useHttp2Upstream = false, abortSignal = null }) {
  return new Promise((resolve) => {
    const requestTarget = req.url;
    const timestamp = Date.now();
    const nonce = randomBytes(16).toString('base64url');
    const proof = createOriginProof({ privateKey, timestamp, nonce, method: req.method, url: requestTarget, clientIp, body });
    const headers = sanitizeHeaders(req, upstreamUrl, clientIp, proof, body.length, tlsRiskWeight, ja4, ja4h);
    if (useHttp2Upstream) {
      return new Promise((resolveH2) => {
        const h2Client = http2.connect(upstreamUrl.origin, {
          ca: upstreamTls.ca,
          cert: upstreamTls.cert,
          key: upstreamTls.key,
          rejectUnauthorized: true
        });
        let settledH2 = false;
        const finishH2 = () => {
          if (settledH2) return;
          settledH2 = true;
          try { h2Client.close(); } catch {}
          resolveH2();
        };
        const h2Headers = {
          ':method': req.method,
          ':path': requestTarget,
          ':authority': upstreamUrl.host,
          ':scheme': upstreamUrl.protocol.replace(':', '')
        };
        for (const [k, v] of Object.entries(headers)) {
          const lower = k.toLowerCase();
          if (lower === 'host' || lower === 'connection' || lower === 'keep-alive' || lower === 'transfer-encoding' || lower === 'upgrade') continue;
          h2Headers[lower] = v;
        }
        const h2Stream = h2Client.request(h2Headers);
        const onAbort = () => {
          try { h2Stream.close(http2.constants.NGHTTP2_CANCEL); } catch {}
          try { h2Client.destroy(); } catch {}
          finishH2();
        };
        if (abortSignal) {
          if (abortSignal.aborted) { onAbort(); return; }
          abortSignal.addEventListener('abort', onAbort, { once: true });
        }
        const h2Timer = setTimeout(onAbort, timeoutMs);
        h2Client.once('error', () => { clearTimeout(h2Timer); json(res, 502, { error: 'Upstream HTTP/2 unavailable.' }); finishH2(); });
        h2Stream.once('error', () => { clearTimeout(h2Timer); json(res, 502, { error: 'Upstream HTTP/2 stream failed.' }); finishH2(); });
        h2Stream.once('response', (respHeaders) => {
          const status = Number(respHeaders[':status']) || 502;
          const outHeaders = Object.create(null);
          for (const [k, v] of Object.entries(respHeaders)) {
            if (k.startsWith(':') || HOP_BY_HOP.has(k.toLowerCase())) continue;
            if (v !== undefined) outHeaders[k] = v;
          }
          stripFingerprintHeaders(outHeaders);
          const chunks = [];
          h2Stream.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
          h2Stream.once('end', () => {
            clearTimeout(h2Timer);
            const rawBuf = Buffer.concat(chunks);
            if (!res.headersSent && !res.destroyed) {
              if (scrubErrors !== false && status >= 400) {
                const scrubbed = scrubErrorResponse({ statusCode: status, bodyText: rawBuf.toString('utf8'), contentType: outHeaders['content-type'] || 'application/json' });
                const finalBuf = scrubbed.scrubbed ? Buffer.from(scrubbed.bodyText, 'utf8') : rawBuf;
                outHeaders['content-length'] = String(finalBuf.length);
                res.writeHead(status, outHeaders);
                res.end(finalBuf);
              } else {
                outHeaders['content-length'] = String(rawBuf.length);
                res.writeHead(status, outHeaders);
                res.end(rawBuf);
              }
            }
            finishH2();
          });
        });
        if (body.length) h2Stream.write(body);
        h2Stream.end();
      });
    }
    const transport = upstreamUrl.protocol === 'https:' ? https : http;
    const requestOptions = {
      protocol: upstreamUrl.protocol,
      hostname: upstreamUrl.hostname,
      port: upstreamUrl.port || (upstreamUrl.protocol === 'https:' ? 443 : 80),
      method: req.method,
      path: requestTarget,
      headers,
      agent: upstreamUrl.protocol === 'https:' ? upstreamTls.agent : undefined,
      rejectUnauthorized: true,
      servername: upstreamUrl.hostname,
      ca: upstreamTls.ca,
      cert: upstreamTls.cert,
      key: upstreamTls.key,
      minVersion: 'TLSv1.2'
    };
    let settled = false;
    let absoluteTimer;
    const finish = () => {
      if (settled) return;
      settled = true;
      if (absoluteTimer) clearTimeout(absoluteTimer);
      resolve();
    };
    const proxyReq = transport.request(requestOptions, (proxyRes) => {
      const responseHeaders = Object.create(null);
      const connectionTokens = new Set(String(proxyRes.headers.connection || '').split(',').map((value) => value.trim().toLowerCase()).filter(Boolean));
      for (const [name, value] of Object.entries(proxyRes.headers)) {
        const lower = name.toLowerCase();
        if (HOP_BY_HOP.has(lower) || connectionTokens.has(lower)) continue;
        if (value !== undefined) responseHeaders[name] = value;
      }
      stripFingerprintHeaders(responseHeaders);
      const hasRespHeader = (name) => Object.keys(responseHeaders).some((k) => k.toLowerCase() === name);
      if (!hasRespHeader('x-frame-options')) responseHeaders['x-frame-options'] = 'DENY';
      if (!hasRespHeader('x-content-type-options')) responseHeaders['x-content-type-options'] = 'nosniff';
      if (!hasRespHeader('referrer-policy')) responseHeaders['referrer-policy'] = 'strict-origin-when-cross-origin';
      if (!hasRespHeader('permissions-policy')) responseHeaders['permissions-policy'] = 'geolocation=(), microphone=(), camera=()';
      if (!hasRespHeader('cross-origin-opener-policy')) responseHeaders['cross-origin-opener-policy'] = 'same-origin';
      if (!hasRespHeader('cross-origin-embedder-policy')) responseHeaders['cross-origin-embedder-policy'] = 'require-corp';
      if (!hasRespHeader('cross-origin-resource-policy')) responseHeaders['cross-origin-resource-policy'] = 'same-origin';
      const isStaticAsset = /\.(?:css|js|png|jpg|jpeg|webp|woff2|svg|ico)$/i.test(String(requestTarget || '').split('?')[0]);
      if (!isStaticAsset && (process.env.ARIX_FORCE_NO_STORE === 'true' || (!responseHeaders['cache-control'] && !responseHeaders['Cache-Control']))) {
        responseHeaders['cache-control'] = 'no-store, private';
      }
      if (enableTrustedTypesCsp && String(responseHeaders['content-type'] || responseHeaders['Content-Type'] || '').toLowerCase().includes('text/html')) {
        const existingCsp = String(responseHeaders['content-security-policy'] || responseHeaders['Content-Security-Policy'] || '');
        if (!existingCsp.includes('require-trusted-types-for')) {
          responseHeaders['content-security-policy'] = existingCsp
            ? `${existingCsp}; require-trusted-types-for 'script'; trusted-types arix-default`
            : "default-src 'self'; require-trusted-types-for 'script'; trusted-types arix-default";
        }
      }
      const upstreamStatus = proxyRes.statusCode || 502;
      if (upstreamStatus >= 400 && upstreamStatus < 500 && !res.stream) responseHeaders.connection = 'close';
      if (scrubErrors !== false && upstreamStatus >= 400) {
        const MAX_INSPECT_BYTES = 65536;
        const errChunks = [];
        let errBytes = 0;
        let streamingPassthrough = false;
        let forcedScrubDone = false;

        const sendScrubbed = (sampleText) => {
          if (forcedScrubDone || res.headersSent || res.destroyed) return;
          forcedScrubDone = true;
          const scrubbed = scrubErrorResponse({
            statusCode: upstreamStatus,
            bodyText: sampleText,
            contentType: responseHeaders['content-type'] || 'application/json'
          });
          const outBuf = Buffer.from(scrubbed.bodyText, 'utf8');
          responseHeaders['content-length'] = String(outBuf.length);
          delete responseHeaders['transfer-encoding'];
          if (!String(responseHeaders['content-type'] || '').toLowerCase().includes('text/html')) {
            responseHeaders['content-type'] = 'application/json; charset=utf-8';
          }
          res.writeHead(upstreamStatus, responseHeaders);
          res.end(outBuf);
          proxyRes.resume();
          finish();
        };

        let streamTail = '';
        proxyRes.on('data', (chunk) => {
          if (forcedScrubDone) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          if (streamingPassthrough) {
            const chunkText = buf.toString('utf8');
            const scanWindow = streamTail + chunkText;
            if (containsLeakSignature(scanWindow)) {
              forcedScrubDone = true;
              try { proxyRes.destroy(); } catch {}
              try { res.destroy(); } catch {}
              finish();
              return;
            }
            streamTail = scanWindow.slice(-512);
            if (!res.destroyed && !res.writableEnded) res.write(buf);
            return;
          }
          if (upstreamStatus >= 500) {
            // All 5xx responses are scrubbed regardless of size; no need to buffer past cap.
            if (errBytes < MAX_INSPECT_BYTES) {
              errChunks.push(buf);
              errBytes += buf.length;
            }
            return;
          }
          errChunks.push(buf);
          errBytes += buf.length;
          if (errBytes > MAX_INSPECT_BYTES) {
            const prefixText = Buffer.concat(errChunks, errBytes).toString('utf8');
            if (containsLeakSignature(prefixText)) {
              sendScrubbed(prefixText);
              return;
            }
            // Legitimate large 4xx response with no leak signatures: stream through while scanning chunks.
            streamingPassthrough = true;
            streamTail = prefixText.slice(-512);
            if (!res.headersSent && !res.destroyed) {
              res.writeHead(upstreamStatus, responseHeaders);
              for (const c of errChunks) res.write(c);
            }
            errChunks.length = 0;
          }
        });
        proxyRes.once('end', () => {
          if (forcedScrubDone) return;
          if (streamingPassthrough) {
            if (!res.destroyed && !res.writableEnded) res.end();
            return finish();
          }
          if (res.headersSent || res.destroyed) return finish();
          const rawBuf = Buffer.concat(errChunks, errBytes);
          const rawText = rawBuf.toString('utf8');
          const scrubbed = scrubErrorResponse({
            statusCode: upstreamStatus,
            bodyText: rawText,
            contentType: responseHeaders['content-type'] || 'application/json'
          });
          const outBuf = scrubbed.scrubbed ? Buffer.from(scrubbed.bodyText, 'utf8') : rawBuf;
          responseHeaders['content-length'] = String(outBuf.length);
          delete responseHeaders['transfer-encoding'];
          if (scrubbed.scrubbed && !String(responseHeaders['content-type'] || '').toLowerCase().includes('text/html')) {
            responseHeaders['content-type'] = 'application/json; charset=utf-8';
          }
          res.writeHead(upstreamStatus, responseHeaders);
          res.end(outBuf);
          finish();
        });
      } else {
        res.writeHead(upstreamStatus, responseHeaders);
        proxyRes.pipe(res);
        proxyRes.once('end', finish);
      }
      proxyRes.once('aborted', () => { if (!res.destroyed) res.destroy(); finish(); });
      proxyRes.once('error', () => { if (!res.headersSent) json(res, 502, { error: 'Upstream response failed.' }); else res.destroy(); finish(); });
    });
    // setTimeout is an idle-socket timeout; this separate deadline also bounds a
    // slow-drip response that periodically sends bytes without ever completing.
    absoluteTimer = setTimeout(() => proxyReq.destroy(new Error('Upstream absolute deadline exceeded.')), timeoutMs);
    proxyReq.setTimeout(timeoutMs, () => proxyReq.destroy(new Error('Upstream idle timeout.')));
    proxyReq.once('error', () => { json(res, 502, { error: 'Upstream unavailable.' }); finish(); });
    const onAbortSignal = () => { if (!res.writableEnded) proxyReq.destroy(new Error('Request aborted via AbortSignal.')); };
    if (abortSignal) {
      if (abortSignal.aborted) onAbortSignal();
      else abortSignal.addEventListener('abort', onAbortSignal, { once: true });
    }
    res.once('close', () => { if (!res.writableEnded) proxyReq.destroy(new Error('Downstream client disconnected.')); });
    if (body.length) proxyReq.write(body);
    proxyReq.end();
  });
}

/**
 * Creates a bounded reverse proxy that signs every forwarded request for the
 * origin-lock middleware. The service intentionally does not claim upstream
 * DDoS scrubbing; deploy it behind a provider with volumetric protection.
 */
export function createEdgeGatewayServer({
  upstreamUrl,
  privateKey,
  trustedProxyCidrs = [],
  clientIpHeader = 'x-forwarded-for',
  maxBodyBytes = 1_048_576,
  maxConcurrentRequests = 256,
  maxConnections = 512,
  maxBufferedBytes = 32 * 1024 * 1024,
  requestTimeoutMs = 15_000,
  upstreamTimeoutMs = 15_000,
  allowInsecureUpstream = false,
  upstreamCa = null,
  upstreamCert = null,
  upstreamKey = null,
  listenerTls = null,
  allowedSniHosts = [],
  requireClientCertificate = false,
  listenerClientCa = null,
  shedThreshold = 0.8,
  shedHeadersTimeoutMs = 2000,
  shedKeepAliveTimeoutMs = 1000,
  normalHeadersTimeoutMs = 10_000,
  normalKeepAliveTimeoutMs = 5000,
  allowWebSockets = false,
  wsMaxConnectionsPerIp = 20,
  wsMaxMessagesPerMinute = 120,
  wsMaxMessageBytes = 65536,
  wsIdleTimeoutMs = 60_000,
  wsAllowedOrigins = null,
  hideProductionSurface = true,
  scrubErrors = true,
  http2MaxResets = 50,
  http2MaxServerResets = 25,
  http2MaxContinuationFrames = 16,
  http2MaxHeaderBytes = 16 * 1024,
  http2MaxConcurrentStreams = 100,
  http2ResetWindowMs = 10_000,
  maxConcurrentTarpits = 32,
  grpcMaxMessageBytes = 1024 * 1024,
  grpcMaxMetadataHeaders = 40,
  enableHttp2 = true,
  useHttp2Upstream = false,
  qpackMaxFieldSectionSize = 16 * 1024,
  enableTrustedTypesCsp = false,
  enableActiveDeception = false,
  drrQuantum = 10
} = {}) {
  const target = upstreamUrl instanceof URL ? upstreamUrl : new URL(String(upstreamUrl || ''));
  if (!['https:', 'http:'].includes(target.protocol) || target.username || target.password || target.hash || target.pathname !== '/' || target.search) throw new TypeError('EDGE_UPSTREAM_URL must be an HTTP(S) URL without credentials or a fragment.');
  if (target.protocol !== 'https:' && !(allowInsecureUpstream && ['127.0.0.1', '::1', 'localhost'].includes(target.hostname))) throw new TypeError('The origin upstream must use HTTPS. Plain HTTP is allowed only for loopback tests.');
  const signingKey = privateKey?.type === 'private' ? privateKey : createPrivateKey(privateKey);
  if (signingKey.asymmetricKeyType !== 'ed25519') throw new TypeError('The edge origin-signing key must be Ed25519.');
  const cidrs = trustedProxyCidrs.map((entry) => {
    const parsed = parseCidr(String(entry));
    if (!parsed) throw new TypeError(`Invalid trusted proxy CIDR: ${entry}`);
    return parsed;
  });
  if (!/^[a-z0-9-]{1,64}$/i.test(clientIpHeader)) throw new TypeError('Invalid client IP header name.');
  const limits = {
    maxBodyBytes: boundedInteger(maxBodyBytes, 1_048_576, 1024, 10 * 1024 * 1024),
    maxConcurrentRequests: boundedInteger(maxConcurrentRequests, 256, 1, 4096),
    maxConnections: boundedInteger(maxConnections, 512, 1, 8192),
    maxBufferedBytes: boundedInteger(maxBufferedBytes, 32 * 1024 * 1024, 1024 * 1024, 512 * 1024 * 1024),
    requestTimeoutMs: boundedInteger(requestTimeoutMs, 15_000, 1000, 120_000),
    upstreamTimeoutMs: boundedInteger(upstreamTimeoutMs, 15_000, 1000, 120_000)
  };
  const normalizedSniHosts = [...new Set((Array.isArray(allowedSniHosts) ? allowedSniHosts : String(allowedSniHosts || '').split(','))
    .map((value) => String(value).trim().toLowerCase().replace(/\.$/, ''))
    .filter(Boolean))];
  if (normalizedSniHosts.some((host) => host.length > 253 || !/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(host))) throw new TypeError('EDGE_ALLOWED_SNI_HOSTS contains an invalid hostname.');
  if (listenerTls && process.env.NODE_ENV === 'production' && normalizedSniHosts.length === 0) throw new TypeError('Production TLS listener requires explicit EDGE_ALLOWED_SNI_HOSTS.');
  if (requireClientCertificate && (!listenerTls || !listenerClientCa)) throw new TypeError('Client-certificate mTLS requires a TLS listener and trusted client CA.');
  const threshold = Number(shedThreshold);
  if (!Number.isFinite(threshold) || threshold < 0.5 || threshold > 0.95) throw new RangeError('shedThreshold must be between 0.5 and 0.95.');
  const timeoutLimits = {
    highHeaders: boundedInteger(shedHeadersTimeoutMs, 2000, 1000, 10_000),
    highKeepAlive: boundedInteger(shedKeepAliveTimeoutMs, 1000, 500, 5000),
    normalHeaders: boundedInteger(normalHeadersTimeoutMs, 10_000, 2000, 30_000),
    normalKeepAlive: boundedInteger(normalKeepAliveTimeoutMs, 5000, 1000, 30_000)
  };
  const state = { activeRequests: 0, activeConnections: 0, bufferedBytes: 0, shedding: false, activeTarpits: 0 };
  const grpcGuard = createGrpcGuard({ maxMessageBytes: grpcMaxMessageBytes, maxMetadataHeaders: grpcMaxMetadataHeaders });
  const drrScheduler = createDrrScheduler({ quantum: boundedInteger(drrQuantum, 100, 1, 10_000) });
  const canaryEngine = createPolymorphicCanaryEngine();
  const shadowTwin = createShadowTwinRouter();
  const markovTarpit = createMarkovTarpit({ delayMs: 0 });
  const runtimeGuard = createRuntimeGuard({ mode: 'enforce' });
  const hostHardening = inspectLinuxHardeningStatus();
  const qpackGuard = createQpackFieldSectionGuard({ maxFieldSectionSize: qpackMaxFieldSectionSize, maxHeaderCount: 100 });
  let server;
  const updateShedding = () => {
    if (!server) return;
    const pressure = Math.max(state.activeRequests, state.activeConnections);
    const enterAt = Math.max(1, Math.ceil(limits.maxConcurrentRequests * threshold));
    const exitAt = Math.max(0, Math.floor(limits.maxConcurrentRequests * Math.max(0.3, threshold - 0.15)));
    if (!state.shedding && pressure >= enterAt) state.shedding = true;
    else if (state.shedding && pressure <= exitAt) state.shedding = false;
    server.headersTimeout = state.shedding ? timeoutLimits.highHeaders : timeoutLimits.normalHeaders;
    server.keepAliveTimeout = state.shedding ? timeoutLimits.highKeepAlive : timeoutLimits.normalKeepAlive;
  };
  const upstreamTls = {
    ca: upstreamCa || undefined,
    cert: upstreamCert || undefined,
    key: upstreamKey || undefined,
    agent: target.protocol === 'https:' ? new https.Agent({ keepAlive: true, maxSockets: limits.maxConcurrentRequests, maxFreeSockets: 32, timeout: limits.upstreamTimeoutMs, rejectUnauthorized: true, minVersion: 'TLSv1.2', ca: upstreamCa || undefined }) : undefined
  };
  const serverOptions = { insecureHTTPParser: false, maxHeaderSize: 16 * 1024, requestTimeout: limits.requestTimeoutMs, headersTimeout: Math.min(limits.requestTimeoutMs, 10_000), keepAliveTimeout: 5_000, connectionsCheckingInterval: 3000 };
  const requestListener = async (req, res) => {
    if (req.method === 'GET' && req.url === '/_arix_edge_health') return json(res, 200, { ok: true, http2Enabled: Boolean(listenerTls && enableHttp2), hostHardening: { hardened: hostHardening.hardened, platform: hostHardening.platform } });
    if (state.activeRequests >= limits.maxConcurrentRequests) return json(res, 503, { error: 'Gateway capacity exceeded.' }, { 'retry-after': '1' });
    state.activeRequests++;
    updateShedding();
    let bodyBytes = 0;
    try {
      const allowedHttpMethods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
      const isAllowedHttpMethod = allowedHttpMethods.includes(req.method);
      if (singletonHeaderViolations(req.rawHeaders)) return json(res, 400, { error: 'Ambiguous duplicate request header.' });
      if (req.headers['transfer-encoding'] && req.headers['content-length']) return json(res, 400, { error: 'Ambiguous request framing.' });
      const qpackCheck = qpackGuard.inspectFieldSection({ headers: req.headers, trailers: req.trailers || {} });
      if (!qpackCheck.allowed) return json(res, 431, { error: 'Request header/trailer field section exceeds QPACK/H2 limits.' });
      if (req.headers.expect) return json(res, 417, { error: 'Expectation requests are not supported.' });
      const earlyDataCheck = checkEarlyDataReplay(req);
      if (!earlyDataCheck.allowed) {
        return json(res, 425, { error: earlyDataCheck.error, code: earlyDataCheck.code });
      }
      if (process.env.ARIX_ENFORCE_FETCH_METADATA !== 'false') {
        const secFetchCheck = enforceSecFetchSite(req);
        if (!secFetchCheck.allowed) {
          return json(res, 403, { error: 'Cross-site request rejected.', code: secFetchCheck.code });
        }
      }
      if (req.headers.upgrade) {
        const isWs = String(req.headers.upgrade).toLowerCase() === 'websocket';
        if (!isWs || process.env.ARIX_ALLOW_WEBSOCKETS !== 'true') {
          return json(res, 417, { error: 'Protocol upgrade requests require ARIX_ALLOW_WEBSOCKETS=true and WebSocket guard.' });
        }
      }
      if (typeof req.url !== 'string' || !req.url.startsWith('/') || req.url.startsWith('//') || req.url.length > 8192 || /[\r\n\u0000-\u001f\u007f#]/.test(req.url) || req.url.split('?')[0].includes('\\')) return json(res, 400, { error: 'Invalid request target.' });
      if (hideProductionSurface !== false && shouldHideProductionSurface(req.url)) return json(res, 404, { error: 'Not found.' });
      if (req.headers['content-encoding']) {
        const ceCheck = validateInboundContentEncoding(String(req.headers['content-encoding']));
        if (!ceCheck.allowed) return json(res, 415, { error: 'Unsupported inbound Content-Encoding.' });
      }
      const tlsScore = scoreTlsUserAgentMismatch({
        userAgent: req.headers['user-agent'] || '',
        ja4: req.headers['x-vercel-ja4-digest'] || req.headers['x-ja4'] || '',
        alpn: req.socket?.alpnProtocol || '',
        tlsVersion: typeof req.socket?.getProtocol === 'function' ? String(req.socket.getProtocol() || '') : ''
      });
      const resolved = new URL(req.url, target);
      if (resolved.origin !== target.origin || resolved.username || resolved.password) return json(res, 400, { error: 'Invalid request target.' });
      const clientIp = trustedClientIp(req, cidrs, clientIpHeader);
      if (!clientIp) return json(res, 400, { error: 'Trusted client address is unavailable.' });
      const body = await readBoundedBody(req, state, limits.maxBodyBytes, limits.maxBufferedBytes, limits.requestTimeoutMs);
      bodyBytes = body.length;
      if (String(req.headers['content-type'] || '').toLowerCase().startsWith('application/grpc')) {
        const grpcCheck = grpcGuard.inspectRequest({ headers: req.headers, frameBuffer: body.length ? body : null, sessionId: clientIp });
        if (!grpcCheck.allowed) return json(res, grpcCheck.status, { error: 'gRPC guard rejected request.', code: grpcCheck.code });
      }
      if (hasWebCacheDeceptionDelimiter(req.url)) return json(res, 403, { error: 'Web cache deception path delimiter rejected.', code: 'WEB_CACHE_DECEPTION_DELIMITER' });
      const rscResult = inspectRscFlightPayload({ headers: req.headers, rawBody: body, maxBytes: limits.maxBodyBytes });
      if (!rscResult.allowed) return json(res, 403, { error: 'Invalid or unsafe RSC Flight payload.' });
      if (process.env.ARIX_EDGE_WAF !== 'false') {
        const wafHeaders = Object.create(null);
        for (const [k, v] of Object.entries(req.headers || {})) {
          if (!k.startsWith(':')) wafHeaders[k] = v;
        }
        if (!wafHeaders.host && req.headers?.[':authority']) {
          wafHeaders.host = req.headers[':authority'];
        }
        let wafRawHeaders = null;
        if (Array.isArray(req.rawHeaders)) {
          wafRawHeaders = [];
          for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
            const name = String(req.rawHeaders[i] || '');
            if (!name.startsWith(':')) {
              wafRawHeaders.push(req.rawHeaders[i], req.rawHeaders[i + 1]);
            }
          }
        }
        const wafResult = inspectWafRequest({
          method: req.method,
          url: req.url,
          headers: wafHeaders,
          rawHeaders: wafRawHeaders,
          httpVersion: req.httpVersion || '1.1',
          rawBody: body.length ? body : null,
          body: body.length ? body.toString('utf8') : null,
          contentLength: body.length,
          maxBodyBytes: limits.maxBodyBytes,
          maxLeafBytes: Number(process.env.ARIX_MAX_LEAF_BYTES || 65536),
          allowSafeDottedKeys: process.env.ARIX_ALLOW_SAFE_DOTTED_KEYS !== 'false',
          allowBenignRepeatedQueryKeys: process.env.ARIX_ALLOW_BENIGN_REPEATED_QUERY_KEYS !== 'false',
          production: process.env.ARIX_PRODUCTION === 'true' || (process.env.NODE_ENV === 'production' && process.env.ARIX_PRODUCTION !== 'false')
        });
        if (!wafResult.allowed) {
          return json(res, 403, { error: 'Request blocked by ArixShield Edge WAF.', code: wafResult.findings[0]?.id || 'WAF_BLOCK' });
        }
        if (!isAllowedHttpMethod) {
          return json(res, 405, { error: 'Method not allowed.' }, { allow: 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS' });
        }
      } else if (!isAllowedHttpMethod) {
        return json(res, 405, { error: 'Method not allowed.' }, { allow: 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS' });
      }
      const canaryCheck = canaryEngine.inspectForCanaryReplay(req.url + '\n' + JSON.stringify(req.headers) + '\n' + body.subarray(0, 4096).toString('utf8'), { currentSessionId: clientIp });
      if (canaryCheck.hit) {
        shadowTwin.engageTrap(clientIp, 'canary_token_hit');
        if (state.activeTarpits >= maxConcurrentTarpits) {
          return json(res, 403, { error: 'Forbidden', code: 'TARPIT_CONCURRENCY_CAP_REACHED' });
        }
        state.activeTarpits += 1;
        try {
          const tarpit = markovTarpit.generateResponse({ sessionId: clientIp, path: req.url, format: 'json', canaryToken: canaryCheck.token });
          res.writeHead(tarpit.statusCode, {
            'content-type': tarpit.contentType,
            'cache-control': 'no-store, private',
            'x-accel-buffering': 'no',
            connection: 'close'
          });
          const buf = Buffer.from(tarpit.body, 'utf8');
          const half = Math.max(1, Math.floor(buf.length / 2));
          res.write(buf.subarray(0, half));
          res.end(buf.subarray(half));
        } finally {
          state.activeTarpits = Math.max(0, state.activeTarpits - 1);
        }
        return;
      }
      const localJa4 = req.headers['x-vercel-ja4-digest'] || req.headers['x-ja4'] || computeJa4FromTls({
        tlsVersion: typeof req.socket?.getProtocol === 'function' ? String(req.socket.getProtocol() || '') : '',
        sni: req.socket?.servername || '',
        ciphers: typeof req.socket?.getCipher === 'function' && req.socket.getCipher()?.name ? [req.socket.getCipher().name] : [],
        alpn: req.socket?.alpnProtocol || ''
      });
      const localJa4H = computeJa4H(req);
      const drrDecision = drrScheduler.schedule(clientIp, 1);
      if (!drrDecision.allowed) return json(res, 429, { error: 'Per-tenant DRR scheduler capacity exceeded.' });
      const reqAbort = new AbortController();
      const abortUpstream = () => { if (!reqAbort.signal.aborted) reqAbort.abort(); };
      req.once('aborted', abortUpstream);
      res.once('close', () => { if (!res.writableEnded) abortUpstream(); });
      if (req.stream && typeof req.stream.once === 'function') req.stream.once('aborted', abortUpstream);
      await forwardRequest({ req, res, upstreamUrl: target, upstreamTls, body, clientIp, privateKey: signingKey, timeoutMs: limits.upstreamTimeoutMs, tlsRiskWeight: tlsScore.riskWeight, ja4: localJa4, ja4h: localJa4H, scrubErrors, enableTrustedTypesCsp, useHttp2Upstream: Boolean(useHttp2Upstream || process.env.EDGE_UPSTREAM_HTTP2 === 'true'), abortSignal: reqAbort.signal });
    } catch (error) {
      if (error?.destroySocket) {
        try { if (!req.socket?.destroyed) req.socket?.destroy(); } catch {}
        return;
      }
      if (error?.closeRequest && !res.headersSent) {
        res.shouldKeepAlive = false;
        res.once('finish', () => {
          // Finish queues the complete error response before the graceful close.
          if (!req.socket.destroyed) req.socket.end();
        });
      }
      if (!res.headersSent) json(res, Number.isInteger(error?.status) ? error.status : 400, { error: error?.status === 408 ? 'Request body deadline exceeded.' : error?.status === 413 ? 'Request body too large.' : error?.status === 503 ? 'Gateway capacity exceeded.' : 'Request could not be processed.' });
      else res.destroy();
    } finally {
      state.bufferedBytes = Math.max(0, state.bufferedBytes - bodyBytes);
      state.activeRequests = Math.max(0, state.activeRequests - 1);
      updateShedding();
    }
  };
  const baseTlsOptions = listenerTls ? { ...listenerTls, minVersion: 'TLSv1.2' } : null;
  if (baseTlsOptions && requireClientCertificate) {
    baseTlsOptions.ca = listenerClientCa;
    baseTlsOptions.requestCert = true;
    baseTlsOptions.rejectUnauthorized = true;
  }
  if (baseTlsOptions && normalizedSniHosts.length) {
    const defaultContext = tls.createSecureContext(baseTlsOptions);
    baseTlsOptions.SNICallback = (servername, callback) => {
      const hostName = String(servername || '').toLowerCase().replace(/\.$/, '');
      if (!hostName || !normalizedSniHosts.includes(hostName)) {
        const error = new Error('TLS SNI hostname is not allowed.');
        if (typeof callback === 'function') callback(error);
        return;
      }
      if (typeof callback === 'function') callback(null, defaultContext);
    };
  }
  server = listenerTls
    ? (enableHttp2 !== false
      ? http2.createSecureServer({
          ...serverOptions,
          ...baseTlsOptions,
          allowHTTP1: true,
          maxSessionMemory: 16,
          settings: {
            maxConcurrentStreams: http2MaxConcurrentStreams,
            maxHeaderListSize: http2MaxHeaderBytes
          }
        }, requestListener)
      : https.createServer({ ...serverOptions, ...baseTlsOptions }, requestListener))
    : http.createServer(serverOptions, requestListener);
  server.maxHeadersCount = 100;
  server.maxRequestsPerSocket = 100;
  server.maxConnections = limits.maxConnections;
  server.on('connection', (socket) => {
    state.activeConnections++;
    updateShedding();
    socket.once('close', () => { state.activeConnections = Math.max(0, state.activeConnections - 1); updateShedding(); });
  });
  server.on('secureConnection', (socket) => {
    if (normalizedSniHosts.length && !normalizedSniHosts.includes(String(socket.servername || '').toLowerCase().replace(/\.$/, ''))) socket.destroy();
    if (requireClientCertificate && socket.authorized !== true) socket.destroy();
  });
  server.on('clientError', (_error, socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  });
  const activeWsSockets = new Set();
  const wsGuard = createWebSocketSseGuard({
    maxConnectionsPerActor: boundedInteger(wsMaxConnectionsPerIp, 20, 1, 500),
    maxFramesPerMinute: boundedInteger(wsMaxMessagesPerMinute, 120, 1, 10000),
    maxMessageBytes: boundedInteger(wsMaxMessageBytes, 65536, 1024, 4 * 1024 * 1024),
    idleTimeoutMs: boundedInteger(wsIdleTimeoutMs, 60_000, 1000, 600_000),
    allowedOrigins: Array.isArray(wsAllowedOrigins) ? wsAllowedOrigins : []
  });
  const rejectUpgrade = (socket, status, text) => {
    if (socket.writable) {
      socket.end(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    }
    socket.destroy();
  };
  server.on('upgrade', async (req, socket, head) => {
    const allowWs = allowWebSockets === true || process.env.ARIX_ALLOW_WEBSOCKETS === 'true';
    const isWs = String(req.headers?.upgrade || '').toLowerCase() === 'websocket';
    if (String(req.headers?.upgrade || '').toLowerCase() === 'h2c') return rejectUpgrade(socket, 400, 'Bad Request');
    if (!allowWs || !isWs) return rejectUpgrade(socket, 417, 'Expectation Failed');
    if (Number(req.headers?.['content-length'] || 0) > 0 || req.headers?.['transfer-encoding']) return rejectUpgrade(socket, 400, 'Bad Request');
    if (singletonHeaderViolations(req.rawHeaders || [])) return rejectUpgrade(socket, 400, 'Bad Request');
    if (typeof req.url !== 'string' || !req.url.startsWith('/') || req.url.startsWith('//') || req.url.length > 8192 || /[\r\n\u0000-\u001f\u007f#]/.test(req.url)) {
      return rejectUpgrade(socket, 400, 'Bad Request');
    }
    const clientIp = trustedClientIp(req, cidrs, clientIpHeader);
    if (!clientIp) return rejectUpgrade(socket, 400, 'Bad Request');
    const connId = randomBytes(12).toString('hex');
    const handshake = await wsGuard.authorizeHandshake({
      connectionId: connId,
      protocol: 'websocket',
      origin: String(req.headers?.origin || ''),
      actorId: clientIp,
      headers: req.headers || {}
    });
    if (!handshake.allowed) return rejectUpgrade(socket, handshake.status || 403, 'Forbidden');

    const upstreamPort = Number(target.port) || (target.protocol === 'https:' ? 443 : 80);
    const upstreamSocket = target.protocol === 'https:'
      ? tls.connect({
          host: target.hostname,
          port: upstreamPort,
          servername: target.hostname,
          rejectUnauthorized: true,
          minVersion: 'TLSv1.2',
          ...(upstreamCa ? { ca: upstreamCa } : {}),
          ...(upstreamCert && upstreamKey ? { cert: upstreamCert, key: upstreamKey } : {})
        })
      : net.connect({ host: target.hostname, port: upstreamPort });

    activeWsSockets.add(socket);
    activeWsSockets.add(upstreamSocket);
    let closed = false;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      activeWsSockets.delete(socket);
      activeWsSockets.delete(upstreamSocket);
      wsGuard.closeConnection(connId);
      if (!socket.destroyed) socket.destroy();
      if (!upstreamSocket.destroyed) upstreamSocket.destroy();
    };
    socket.setTimeout(boundedInteger(wsIdleTimeoutMs, 60_000, 1000, 600_000), cleanup);
    upstreamSocket.setTimeout(boundedInteger(wsIdleTimeoutMs, 60_000, 1000, 600_000), cleanup);
    socket.on('error', cleanup);
    socket.on('end', cleanup);
    socket.on('close', cleanup);
    upstreamSocket.on('error', cleanup);
    upstreamSocket.on('end', cleanup);
    upstreamSocket.on('close', cleanup);

    const proof = createOriginProof({ privateKey: signingKey, timestamp: Date.now(), nonce: randomBytes(16).toString('base64url'), method: 'GET', url: req.url, clientIp, body: Buffer.alloc(0) });
    const headerLines = [`GET ${req.url} HTTP/1.1`, `Host: ${target.host}`];
    for (const [k, v] of Object.entries(req.headers || {})) {
      const lower = k.toLowerCase();
      if (lower === 'host' || FORWARDED_HEADERS.has(lower) || lower === 'x-arix-origin-proof' || lower === 'x-arix-client-ip') continue;
      if (Array.isArray(v)) {
        for (const item of v) headerLines.push(`${k}: ${String(item).replace(/[\r\n]/g, '')}`);
      } else if (v !== undefined) {
        headerLines.push(`${k}: ${String(v).replace(/[\r\n]/g, '')}`);
      }
    }
    headerLines.push(`X-Arix-Origin-Proof: ${proof}`);
    headerLines.push(`X-Arix-Client-Ip: ${clientIp}`);
    headerLines.push(`X-Forwarded-For: ${clientIp}`);
    upstreamSocket.write(`${headerLines.join('\r\n')}\r\n\r\n`);
    if (head && head.length > 0) upstreamSocket.write(head);

    socket.on('data', (chunk) => {
      const check = wsGuard.inspectFrame({ connectionId: connId, byteLength: chunk.length });
      if (!check.allowed) return cleanup();
      if (upstreamSocket.writable) upstreamSocket.write(chunk);
    });
    upstreamSocket.on('data', (chunk) => {
      if (socket.writable) socket.write(chunk);
    });
  });

  const http2ResetGuard = createHttp2ResetGuard({
    maxResets: http2MaxResets,
    maxServerResets: http2MaxServerResets,
    maxContinuationFrames: http2MaxContinuationFrames,
    maxHeaderBytes: http2MaxHeaderBytes,
    maxConcurrentStreams: http2MaxConcurrentStreams,
    windowMs: http2ResetWindowMs
  });
  server.arixHttp2ResetGuard = http2ResetGuard;
  server.arixQpackGuard = qpackGuard;
  server.arixWiredEngines = Object.freeze({ drrScheduler, canaryEngine, shadowTwin, markovTarpit, runtimeGuard, hostHardening, qpackGuard, http2ResetGuard, grpcGuard, maxConcurrentTarpits, http2Enabled: Boolean(listenerTls && enableHttp2 !== false) });
  server.on('session', (session) => {
    const connId = session?.socket ? `${session.socket.remoteAddress || ''}:${session.socket.remotePort || ''}` : `h2:${randomBytes(6).toString('hex')}`;
    session.on('frameError', () => {
      const decision = http2ResetGuard.recordStreamReset(connId, Date.now(), { initiator: 'server' });
      if (decision.action === 'GOAWAY' && !session.destroyed) {
        try { session.goaway(8); } catch {}
      }
    });
    session.once('close', () => http2ResetGuard.release(connId));
  });
  server.on('stream', (stream, headers) => {
    const session = stream?.session;
    const connId = session?.socket ? `${session.socket.remoteAddress || ''}:${session.socket.remotePort || ''}` : 'h2';
    const headerCheck = qpackGuard.inspectFieldSection({ headers: headers || {} });
    if (!headerCheck.allowed) {
      const decision = http2ResetGuard.recordStreamReset(connId, Date.now(), { initiator: 'server' });
      try { stream.close(http2.constants.NGHTTP2_ENHANCE_YOUR_CALM); } catch {}
      if (decision.action === 'GOAWAY' && session && !session.destroyed) {
        try { session.goaway(8); } catch {}
      }
      return;
    }
    stream.once('close', () => {
      if (stream.rstCode && stream.rstCode !== 0) {
        const initiator = stream.aborted ? 'client' : 'server';
        const decision = http2ResetGuard.recordStreamReset(connId, Date.now(), { initiator });
        if (decision.action === 'GOAWAY' && session && !session.destroyed) {
          try { session.goaway(8); } catch {}
        }
      }
    });
  });
  server.on('dropRequest', (_req, socket) => { if (socket.writable) socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'); });
  server.on('close', () => { for (const ws of activeWsSockets) { try { ws.destroy(); } catch {} } activeWsSockets.clear(); upstreamTls.agent?.destroy(); });
  return server;
}

export async function startEdgeGateway(env = process.env) {
  if (env.ARIX_REQUIRE_HARDENED_RUNTIME === 'true') {
    await verifyDeploymentHardening({ tables: [], required: true });
  }
  const upstreamUrl = env.EDGE_UPSTREAM_URL;
  const keyFile = env.EDGE_ORIGIN_PRIVATE_KEY_FILE;
  if (!upstreamUrl || !keyFile) throw new Error('EDGE_UPSTREAM_URL and EDGE_ORIGIN_PRIVATE_KEY_FILE are required.');
  const [privateKeyPem, cert, key, ca] = await Promise.all([
    readFile(keyFile, 'utf8'),
    env.EDGE_UPSTREAM_MTLS_CERT_FILE ? readFile(env.EDGE_UPSTREAM_MTLS_CERT_FILE) : null,
    env.EDGE_UPSTREAM_MTLS_KEY_FILE ? readFile(env.EDGE_UPSTREAM_MTLS_KEY_FILE) : null,
    env.EDGE_UPSTREAM_CA_FILE ? readFile(env.EDGE_UPSTREAM_CA_FILE) : null
  ]);
  if (Boolean(cert) !== Boolean(key)) throw new Error('Both EDGE_UPSTREAM_MTLS_CERT_FILE and EDGE_UPSTREAM_MTLS_KEY_FILE must be supplied together.');
  const tlsCertFile = env.EDGE_TLS_CERT_FILE;
  const tlsKeyFile = env.EDGE_TLS_KEY_FILE;
  const listenerClientCaFile = env.EDGE_TLS_CLIENT_CA_FILE;
  const requireClientCertificate = env.EDGE_REQUIRE_CLIENT_CERT === 'true' || env.EDGE_REQUIRE_CLIENT_CERTIFICATE === 'true';
  if (Boolean(tlsCertFile) !== Boolean(tlsKeyFile)) throw new Error('Both EDGE_TLS_CERT_FILE and EDGE_TLS_KEY_FILE must be supplied together.');
  if (!tlsCertFile && env.NODE_ENV === 'production' && env.EDGE_TRUSTED_TLS_TERMINATOR !== 'true') throw new Error('Production edge gateway requires TLS files or a confirmed private TLS terminator (EDGE_TRUSTED_TLS_TERMINATOR=true).');
  if (requireClientCertificate && (!tlsCertFile || !listenerClientCaFile)) throw new Error('EDGE_REQUIRE_CLIENT_CERT=true requires EDGE_TLS_CERT_FILE, EDGE_TLS_KEY_FILE, and EDGE_TLS_CLIENT_CA_FILE.');
  if (listenerClientCaFile && !tlsCertFile) throw new Error('EDGE_TLS_CLIENT_CA_FILE requires an HTTPS listener certificate and key.');
  let listenerTls = null;
  if (tlsCertFile) {
    const [tlsCert, tlsKey] = await Promise.all([readFile(tlsCertFile), readFile(tlsKeyFile)]);
    listenerTls = { cert: tlsCert, key: tlsKey };
  }
  const listenerClientCa = listenerClientCaFile ? await readFile(listenerClientCaFile) : null;
  const allowedSniHosts = String(env.EDGE_ALLOWED_SNI_HOSTS || '').split(',').map((item) => item.trim()).filter(Boolean);
  const server = createEdgeGatewayServer({
    upstreamUrl,
    privateKey: privateKeyPem,
    trustedProxyCidrs: String(env.EDGE_TRUSTED_PROXY_CIDRS || '').split(',').map((item) => item.trim()).filter(Boolean),
    clientIpHeader: env.EDGE_CLIENT_IP_HEADER || 'x-forwarded-for',
    maxBodyBytes: boundedInteger(env.EDGE_MAX_BODY_BYTES, 1_048_576, 1024, 10 * 1024 * 1024),
    maxConcurrentRequests: boundedInteger(env.EDGE_MAX_CONCURRENT_REQUESTS, 256, 1, 4096),
    maxConnections: boundedInteger(env.EDGE_MAX_CONNECTIONS, 512, 1, 8192),
    maxBufferedBytes: boundedInteger(env.EDGE_MAX_BUFFERED_BYTES, 32 * 1024 * 1024, 1024 * 1024, 512 * 1024 * 1024),
    requestTimeoutMs: boundedInteger(env.EDGE_REQUEST_TIMEOUT_MS, 15_000, 1000, 120_000),
    upstreamTimeoutMs: boundedInteger(env.EDGE_UPSTREAM_TIMEOUT_MS, 15_000, 1000, 120_000),
    upstreamCa: ca,
    upstreamCert: cert,
    upstreamKey: key,
    listenerTls,
    allowedSniHosts,
    requireClientCertificate,
    listenerClientCa,
    shedThreshold: Number(env.EDGE_SHED_THRESHOLD || 0.8),
    shedHeadersTimeoutMs: boundedInteger(env.EDGE_SHED_HEADERS_TIMEOUT_MS, 2000, 1000, 10_000),
    shedKeepAliveTimeoutMs: boundedInteger(env.EDGE_SHED_KEEPALIVE_TIMEOUT_MS, 1000, 500, 5000)
  });
  const port = boundedInteger(env.PORT, 8080, 1, 65535);
  const host = env.EDGE_LISTEN_HOST || '0.0.0.0';
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, resolve); });
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  startEdgeGateway().then((server) => {
    const address = server.address();
    process.stdout.write(`[ArixShield edge] listening on ${typeof address === 'object' ? `${address.address}:${address.port}` : address}\n`);
    const shutdown = () => server.close(() => process.exit(0));
    process.once('SIGTERM', shutdown);
    process.once('SIGINT', shutdown);
  }).catch((error) => {
    process.stderr.write(`[ArixShield edge] startup failed: ${error.message}\n`);
    process.exitCode = 1;
  });
}
