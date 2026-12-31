import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { formatIpPrefix } from './cidr.js';

function safeEqualUtf8(a, b) {
  const left = Buffer.from(String(a || ''), 'utf8');
  const right = Buffer.from(String(b || ''), 'utf8');
  if (left.length === 0 || left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

// ---------------------------------------------------------------------------
// 1. WebSocket & AI Streaming (SSE) Guard
// ---------------------------------------------------------------------------

export function createWebSocketSseGuard({
  allowedOrigins = [],
  maxConnectionsPerActor = 20,
  maxTotalConnections = 2000,
  maxFramesPerMinute = 300,
  maxMessageBytes = 64 * 1024,
  idleTimeoutMs = 60_000,
  maxStreamDurationMs = 15 * 60_000,
  authenticateHandshake = null
} = {}) {
  const connections = new Map();
  const actorCounts = new Map();

  function originAllowed(origin) {
    if (!allowedOrigins.length) return true;
    if (!origin) return false;
    return allowedOrigins.includes(String(origin).trim());
  }

  return Object.freeze({
    async authorizeHandshake({
      connectionId,
      protocol = 'websocket',
      origin = '',
      actorId = 'anonymous',
      headers = {},
      now = Date.now()
    } = {}) {
      const id = String(connectionId || '').trim();
      if (!id) return Object.freeze({ allowed: false, status: 400, reason: 'CONNECTION_ID_REQUIRED' });
      if (!originAllowed(origin)) return Object.freeze({ allowed: false, status: 403, reason: 'ORIGIN_NOT_ALLOWED' });
      if (connections.size >= maxTotalConnections) {
        return Object.freeze({ allowed: false, status: 503, reason: 'MAX_TOTAL_CONNECTIONS' });
      }
      const actor = String(actorId || 'anonymous').slice(0, 128);
      const currentActorCount = actorCounts.get(actor) || 0;
      if (currentActorCount >= maxConnectionsPerActor) {
        return Object.freeze({ allowed: false, status: 429, reason: 'ACTOR_CONNECTION_LIMIT' });
      }
      if (typeof authenticateHandshake === 'function') {
        const authOk = await authenticateHandshake({ protocol, origin, actorId: actor, headers });
        if (!authOk) return Object.freeze({ allowed: false, status: 401, reason: 'HANDSHAKE_AUTH_FAILED' });
      }
      connections.set(id, {
        id,
        protocol: protocol === 'sse' ? 'sse' : 'websocket',
        actor,
        createdAt: now,
        lastActivityAt: now,
        windowStart: now,
        frameCount: 0
      });
      actorCounts.set(actor, currentActorCount + 1);
      return Object.freeze({ allowed: true, connectionId: id, protocol, maxMessageBytes, idleTimeoutMs });
    },

    inspectFrame({ connectionId, byteLength = 0, now = Date.now() } = {}) {
      const conn = connections.get(String(connectionId || ''));
      if (!conn) return Object.freeze({ allowed: false, closeCode: 1008, reason: 'UNKNOWN_CONNECTION' });
      if (now - conn.lastActivityAt > idleTimeoutMs) {
        return Object.freeze({ allowed: false, closeCode: 1001, reason: 'IDLE_SLOWLORIS_DISCONNECT' });
      }
      if (now - conn.createdAt > maxStreamDurationMs) {
        return Object.freeze({ allowed: false, closeCode: 1001, reason: 'MAX_STREAM_DURATION_EXCEEDED' });
      }
      if (Number(byteLength) > maxMessageBytes) {
        return Object.freeze({ allowed: false, closeCode: 1009, reason: 'MESSAGE_TOO_LARGE' });
      }
      if (now - conn.windowStart >= 60_000) {
        conn.windowStart = now;
        conn.frameCount = 0;
      }
      conn.frameCount += 1;
      conn.lastActivityAt = now;
      if (conn.frameCount > maxFramesPerMinute) {
        return Object.freeze({ allowed: false, closeCode: 1008, reason: 'FRAME_RATE_LIMIT_EXCEEDED' });
      }
      return Object.freeze({ allowed: true, remainingFrames: maxFramesPerMinute - conn.frameCount });
    },

    sweepIdle(now = Date.now()) {
      const disconnected = [];
      for (const [id, conn] of connections) {
        if (now - conn.lastActivityAt > idleTimeoutMs || now - conn.createdAt > maxStreamDurationMs) {
          connections.delete(id);
          const nextCount = Math.max(0, (actorCounts.get(conn.actor) || 1) - 1);
          if (nextCount === 0) actorCounts.delete(conn.actor);
          else actorCounts.set(conn.actor, nextCount);
          disconnected.push(id);
        }
      }
      return disconnected;
    },

    closeConnection(connectionId) {
      const conn = connections.get(String(connectionId || ''));
      if (!conn) return false;
      connections.delete(conn.id);
      const nextCount = Math.max(0, (actorCounts.get(conn.actor) || 1) - 1);
      if (nextCount === 0) actorCounts.delete(conn.actor);
      else actorCounts.set(conn.actor, nextCount);
      return true;
    },

    get activeConnections() { return connections.size; }
  });
}

// ---------------------------------------------------------------------------
// 2. Streaming Large File Upload Inspector (>256 KB without RAM buffering)
// ---------------------------------------------------------------------------

const MAGIC_SIGNATURES = Object.freeze({
  pdf: { mime: 'application/pdf', exts: ['.pdf'], match: (buf) => buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-' },
  png: { mime: 'image/png', exts: ['.png'], match: (buf) => buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 },
  jpeg: { mime: 'image/jpeg', exts: ['.jpg', '.jpeg'], match: (buf) => buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff },
  gif: { mime: 'image/gif', exts: ['.gif'], match: (buf) => buf.length >= 6 && /^GIF8[79]a/.test(buf.subarray(0, 6).toString('ascii')) },
  webp: { mime: 'image/webp', exts: ['.webp'], match: (buf) => buf.length >= 12 && buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP' },
  zip: { mime: 'application/zip', exts: ['.zip', '.docx', '.xlsx', '.pptx'], match: (buf) => buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05) },
  svg: { mime: 'image/svg+xml', exts: ['.svg'], match: (buf) => /^\s*(?:<\?xml[\s\S]{0,200}\?>\s*)?<svg[\s>]/i.test(buf.subarray(0, 512).toString('utf8')) }
});

export function sanitizeSvgText(svg) {
  return String(svg || '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<foreignObject\b[^>]*>[\s\S]*?<\/foreignObject>/gi, '')
    .replace(/\son[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/javascript\s*:/gi, 'blocked:');
}

export function createStreamingUploadInspector({
  filename = '',
  claimedMime = '',
  maxBytes = 10 * 1024 * 1024,
  maxZipExpansionRatio = 100
} = {}) {
  const lowerName = String(filename || '').trim().toLowerCase();
  const dotIdx = lowerName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? lowerName.slice(dotIdx) : '';
  const mime = String(claimedMime || '').split(';')[0].trim().toLowerCase();

  let totalBytes = 0;
  let headerSample = Buffer.alloc(0);
  let detectedType = null;
  let rejected = null;
  let sanitizedChunks = [];

  function detectFromHeader(buf) {
    for (const [kind, spec] of Object.entries(MAGIC_SIGNATURES)) {
      if (spec.match(buf)) return { kind, ...spec };
    }
    return null;
  }

  function inspectPolyglotOrZipBomb(buf, kind) {
    const ascii = buf.subarray(0, Math.min(buf.length, 4096)).toString('latin1');
    if (kind !== 'svg' && /<\?php|<script\b/i.test(ascii)) {
      return 'POLYGLOT_ACTIVE_CONTENT_DETECTED';
    }
    if (kind === 'zip' && buf.length >= 30 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
      const compressed = buf.readUInt32LE(18);
      const uncompressed = buf.readUInt32LE(22);
      if (compressed > 0 && uncompressed / compressed > maxZipExpansionRatio) {
        return 'ZIP_BOMB_EXPANSION_RATIO';
      }
      if (uncompressed > maxBytes * 5) {
        return 'ZIP_BOMB_UNCOMPRESSED_SIZE';
      }
    }
    return null;
  }

  return Object.freeze({
    pushChunk(chunk) {
      if (rejected) return rejected;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        rejected = Object.freeze({ allowed: false, reason: 'UPLOAD_MAX_BYTES_EXCEEDED', totalBytes });
        return rejected;
      }
      if (headerSample.length < 1024) {
        headerSample = Buffer.concat([headerSample, buf.subarray(0, 1024 - headerSample.length)]);
      }
      if (!detectedType && headerSample.length >= 12) {
        detectedType = detectFromHeader(headerSample);
        if (!detectedType) {
          rejected = Object.freeze({ allowed: false, reason: 'UNSUPPORTED_OR_UNKNOWN_MAGIC_BYTES' });
          return rejected;
        }
        if (ext && !detectedType.exts.includes(ext)) {
          rejected = Object.freeze({ allowed: false, reason: 'FILENAME_MAGIC_MISMATCH', detected: detectedType.kind, ext });
          return rejected;
        }
        if (mime && mime !== detectedType.mime && !(detectedType.kind === 'zip' && mime.includes('openxmlformats'))) {
          rejected = Object.freeze({ allowed: false, reason: 'MIME_MAGIC_MISMATCH', detected: detectedType.mime, claimed: mime });
          return rejected;
        }
        const threat = inspectPolyglotOrZipBomb(headerSample, detectedType.kind);
        if (threat) {
          rejected = Object.freeze({ allowed: false, reason: threat });
          return rejected;
        }
      }
      if (detectedType?.kind === 'svg') {
        sanitizedChunks.push(sanitizeSvgText(buf.toString('utf8')));
      }
      return Object.freeze({ allowed: true, totalBytes, detected: detectedType?.kind || null });
    },

    finalize() {
      if (rejected) return rejected;
      if (!detectedType && headerSample.length > 0) {
        detectedType = detectFromHeader(headerSample);
      }
      if (!detectedType) {
        return Object.freeze({ allowed: false, reason: 'EMPTY_OR_UNRECOGNIZED_UPLOAD' });
      }
      const threat = inspectPolyglotOrZipBomb(headerSample, detectedType.kind);
      if (threat) return Object.freeze({ allowed: false, reason: threat });
      return Object.freeze({
        allowed: true,
        totalBytes,
        detectedKind: detectedType.kind,
        detectedMime: detectedType.mime,
        ...(detectedType.kind === 'svg' ? { sanitizedSvg: sanitizedChunks.join('') } : {})
      });
    }
  });
}

// ---------------------------------------------------------------------------
// 3. Inbound Payment & SaaS Webhook Fortress
// ---------------------------------------------------------------------------

export function verifyInboundWebhook({
  provider,
  rawBody,
  headers = {},
  secret,
  url = '',
  toleranceSeconds = 300,
  nowSeconds = Math.floor(Date.now() / 1000),
  consumeReplay = null
} = {}) {
  const kind = String(provider || '').trim().toLowerCase();
  if (!secret || typeof secret !== 'string' || secret.length < 8) {
    return Object.freeze({ verified: false, bypassWafAndBotChecks: false, reason: 'WEBHOOK_SECRET_MISSING' });
  }
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody ?? ''), 'utf8');
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) h[k.toLowerCase()] = String(v ?? '');

  let sigValid = false;
  let replayId = '';

  if (kind === 'stripe') {
    const sigHeader = h['stripe-signature'] || '';
    const parts = Object.fromEntries(sigHeader.split(',').map((p) => p.split('=').map((s) => s.trim())));
    const ts = Number(parts.t);
    if (!Number.isFinite(ts) || Math.abs(nowSeconds - ts) > toleranceSeconds) {
      return Object.freeze({ verified: false, bypassWafAndBotChecks: false, reason: 'WEBHOOK_TIMESTAMP_OUT_OF_WINDOW' });
    }
    const expected = createHmac('sha256', secret).update(`${ts}.${bodyBuf.toString('utf8')}`).digest('hex');
    sigValid = safeEqualUtf8(parts.v1 || '', expected);
    replayId = `stripe:${ts}:${expected.slice(0, 24)}`;
  } else if (kind === 'razorpay') {
    const presented = h['x-razorpay-signature'] || '';
    const expected = createHmac('sha256', secret).update(bodyBuf).digest('hex');
    sigValid = safeEqualUtf8(presented, expected);
    replayId = `razorpay:${expected.slice(0, 24)}`;
  } else if (kind === 'shopify') {
    const presented = h['x-shopify-hmac-sha256'] || '';
    const expected = createHmac('sha256', secret).update(bodyBuf).digest('base64');
    sigValid = safeEqualUtf8(presented, expected);
    replayId = `shopify:${expected.slice(0, 24)}`;
  } else if (kind === 'github') {
    const presented = h['x-hub-signature-256'] || '';
    const expected = `sha256=${createHmac('sha256', secret).update(bodyBuf).digest('hex')}`;
    sigValid = safeEqualUtf8(presented, expected);
    replayId = `github:${h['x-github-delivery'] || expected.slice(7, 31)}`;
  } else if (kind === 'twilio' || kind === 'generic') {
    const tsRaw = h['x-webhook-timestamp'];
    if (tsRaw !== undefined) {
      const ts = Number(tsRaw);
      if (!Number.isFinite(ts) || Math.abs(nowSeconds - ts) > toleranceSeconds) {
        return Object.freeze({ verified: false, bypassWafAndBotChecks: false, reason: 'WEBHOOK_TIMESTAMP_OUT_OF_WINDOW' });
      }
    }
    const presented = h['x-twilio-signature'] || h['x-webhook-signature'] || '';
    const material = kind === 'twilio' && url ? `${url}${bodyBuf.toString('utf8')}` : bodyBuf;
    const expected = createHmac('sha256', secret).update(material).digest('base64');
    sigValid = safeEqualUtf8(presented, expected);
    replayId = `${kind}:${expected.slice(0, 24)}`;
  } else {
    return Object.freeze({ verified: false, bypassWafAndBotChecks: false, reason: 'UNSUPPORTED_WEBHOOK_PROVIDER' });
  }

  if (!sigValid) {
    return Object.freeze({ verified: false, bypassWafAndBotChecks: false, reason: 'INVALID_WEBHOOK_SIGNATURE' });
  }
  if (typeof consumeReplay === 'function' && consumeReplay(replayId) === false) {
    return Object.freeze({ verified: false, bypassWafAndBotChecks: false, reason: 'WEBHOOK_REPLAY_DETECTED' });
  }
  return Object.freeze({
    verified: true,
    bypassWafAndBotChecks: true,
    provider: kind,
    replayId
  });
}

// ---------------------------------------------------------------------------
// 4. Privacy-Preserving Distributed Password Spraying Detector
// ---------------------------------------------------------------------------

export function createPasswordSprayDetector({
  salt = 'arix-spray-salt-v1',
  windowMs = 15 * 60_000,
  accountThreshold = 10,
  subnetThreshold = 5,
  maxTrackedPrefixes = 5000
} = {}) {
  const buckets = new Map();

  function prune(now) {
    for (const [key, entry] of buckets) {
      if (now - entry.windowStart > windowMs) buckets.delete(key);
    }
  }

  function passwordPrefixHash(password) {
    // Privacy-preserving: hashes the password with a server salt and keeps only
    // a 12-hex-char bucket tag so plaintext passwords are never stored or reconstructible.
    return createHmac('sha256', String(salt)).update(String(password || '')).digest('hex').slice(0, 12);
  }

  return Object.freeze({
    recordFailedLogin({ password, accountId, ip, now = Date.now() } = {}) {
      prune(now);
      const prefix = passwordPrefixHash(password);
      const acctHash = createHash('sha256').update(String(accountId || '').toLowerCase()).digest('hex').slice(0, 16);
      const subnet = formatIpPrefix(String(ip || '0.0.0.0'), String(ip || '').includes(':') ? 64 : 24) || 'unknown';

      let entry = buckets.get(prefix);
      if (!entry || now - entry.windowStart > windowMs) {
        if (!entry && buckets.size >= maxTrackedPrefixes) {
          const oldest = buckets.keys().next().value;
          if (oldest) buckets.delete(oldest);
        }
        entry = { windowStart: now, accounts: new Set(), subnets: new Set() };
        buckets.set(prefix, entry);
      }
      entry.accounts.add(acctHash);
      entry.subnets.add(subnet);

      const sprayDetected = entry.accounts.size >= accountThreshold && entry.subnets.size >= subnetThreshold;
      return Object.freeze({
        sprayDetected,
        action: sprayDetected ? 'STEP_UP_OR_POW_CHALLENGE' : 'ALLOW',
        distinctAccounts: entry.accounts.size,
        distinctSubnets: entry.subnets.size,
        prefixTag: prefix
      });
    },
    get size() { return buckets.size; }
  });
}
