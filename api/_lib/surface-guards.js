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
  requireGraphQlConnectionInit = false,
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
      // Reject h2c upgrade smuggling and body-bearing WebSocket upgrades (CVE-2026-69243)
      const normHeaders = Object.fromEntries(Object.entries(headers || {}).map(([k, v]) => [String(k).toLowerCase(), String(v ?? '')]));
      if (String(normHeaders.upgrade || '').toLowerCase() === 'h2c') {
        return Object.freeze({ allowed: false, status: 400, reason: 'H2C_UPGRADE_SMUGGLING_BLOCKED' });
      }
      if (protocol === 'websocket') {
        const cl = Number(normHeaders['content-length'] || 0);
        if ((Number.isFinite(cl) && cl > 0) || Boolean(normHeaders['transfer-encoding'])) {
          return Object.freeze({ allowed: false, status: 400, reason: 'WEBSOCKET_UPGRADE_BODY_FORBIDDEN' });
        }
      }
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
        frameCount: 0,
        graphqlInitialized: !requireGraphQlConnectionInit
      });
      actorCounts.set(actor, currentActorCount + 1);
      return Object.freeze({ allowed: true, connectionId: id, protocol, maxMessageBytes, idleTimeoutMs });
    },

    inspectFrame({ connectionId, byteLength = 0, payload = null, now = Date.now() } = {}) {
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
      if (requireGraphQlConnectionInit && payload != null) {
        let msg = payload;
        if (typeof payload === 'string' || Buffer.isBuffer(payload)) {
          try { msg = JSON.parse(String(payload)); } catch { msg = null; }
        }
        const msgType = String(msg?.type || '').toLowerCase();
        if (msgType === 'connection_init') {
          conn.graphqlInitialized = true;
        } else if (!conn.graphqlInitialized && (msgType === 'subscribe' || msgType === 'start' || msgType === 'query' || msgType === 'mutation')) {
          return Object.freeze({ allowed: false, closeCode: 4401, reason: 'GRAPHQL_WS_PRE_INIT_AUTH_BYPASS' });
        }
      }
      return Object.freeze({ allowed: true, remainingFrames: maxFramesPerMinute - conn.frameCount, graphqlInitialized: conn.graphqlInitialized });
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


// ---------------------------------------------------------------------------
// 5. GraphQL Per-Resolver & Batch Operation Quota Guard
// ---------------------------------------------------------------------------

const FORBIDDEN_GRAPHQL_ALIASES = new Set(['__proto__', 'constructor', 'prototype']);

function countGraphQlOperationCost(queryText) {
  const text = String(queryText || '').slice(0, 200_000);
  let aliases = 0;
  let resolvers = 0;
  let depth = 0;
  let maxDepth = 0;
  let inString = false;
  let escaped = false;
  let inComment = false;
  let token = '';
  const aliasNames = [];
  let prototypeAlias = null;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inComment) { if (ch === '\n') inComment = false; continue; }
    if (inString) { if (escaped) escaped = false; else if (ch === '\\') escaped = true; else if (ch === '"') inString = false; continue; }
    if (ch === '#') { inComment = true; continue; }
    if (ch === '"') { inString = true; continue; }
    if (/[A-Za-z0-9_]/.test(ch)) { token += ch; continue; }
    if (ch === ':') {
      if (/^[_A-Za-z][_0-9A-Za-z]*$/.test(token) && depth >= 1) {
        aliases++;
        aliasNames.push(token);
        if (FORBIDDEN_GRAPHQL_ALIASES.has(token.toLowerCase())) prototypeAlias = token;
      }
      token = '';
      continue;
    }
    if (ch === '{') {
      if (token && !/^(?:query|mutation|subscription|fragment|on)$/i.test(token)) resolvers++;
      depth++;
      maxDepth = Math.max(maxDepth, depth);
      token = '';
      continue;
    }
    if (ch === '}') {
      if (token && depth >= 1 && !/^(?:true|false|null)$/i.test(token)) resolvers++;
      depth = Math.max(0, depth - 1);
      token = '';
      continue;
    }
    if ((ch === '\n' || ch === ' ' || ch === ',') && token && depth >= 1) {
      if (!/^(?:query|mutation|subscription|fragment|on|true|false|null)$/i.test(token)) resolvers++;
    }
    token = '';
  }

  // Visited-fragment cycle detection (A -> B -> A, CVE-2026-47706)
  const fragmentSpreads = new Map();
  const fragDefRe = /\bfragment\s+([_A-Za-z][_0-9A-Za-z]*)\s+on\s+[_A-Za-z][_0-9A-Za-z]*\s*\{/g;
  let m;
  while ((m = fragDefRe.exec(text)) !== null) {
    const fragName = m[1];
    let brace = 1;
    let pos = m.index + m[0].length;
    const bodyStart = pos;
    while (pos < text.length && brace > 0) {
      if (text[pos] === '{') brace++;
      else if (text[pos] === '}') brace--;
      pos++;
    }
    const body = text.slice(bodyStart, Math.max(bodyStart, pos - 1));
    const spreads = [];
    const spreadRe = /\.\.\.\s*([_A-Za-z][_0-9A-Za-z]*)/g;
    let sm;
    while ((sm = spreadRe.exec(body)) !== null) {
      if (sm[1] !== 'on') spreads.push(sm[1]);
    }
    fragmentSpreads.set(fragName, spreads);
  }
  let circularFragment = null;
  const visiting = new Set();
  const visited = new Set();
  const dfs = (name) => {
    if (visiting.has(name)) { circularFragment = name; return; }
    if (visited.has(name)) return;
    visiting.add(name);
    for (const next of (fragmentSpreads.get(name) || [])) {
      dfs(next);
      if (circularFragment) return;
    }
    visiting.delete(name);
    visited.add(name);
  };
  for (const name of fragmentSpreads.keys()) {
    dfs(name);
    if (circularFragment) break;
  }

  return { aliases, aliasNames, prototypeAlias, circularFragment, resolvers: Math.max(1, resolvers), maxDepth };
}
/**
 * Enforces per-resolver GraphQL operation quotas (counting aliases and batched
 * array operations individually rather than per HTTP request).
 */
export function createGraphQlOperationQuotaGuard({
  maxBatchSize = 5,
  maxAliasesPerOperation = 4,
  maxResolversPerRequest = 40,
  maxResolversPerWindow = 200,
  windowMs = 60_000,
  maxActors = 10_000,
  allowedAliases = null
} = {}) {
  const aliasAllowSet = Array.isArray(allowedAliases) ? new Set(allowedAliases.map(String)) : null;
  const actorBuckets = new Map();

  function evaluate(arg = {}) {
    const isDirect = Array.isArray(arg) || (arg && typeof arg === 'object' && typeof arg.query === 'string' && arg.payload === undefined);
    const actorId = isDirect ? 'anonymous' : (arg?.actorId ?? 'anonymous');
    const payload = isDirect ? arg : arg?.payload;
    const now = isDirect ? Date.now() : (arg?.now ?? Date.now());
    const ops = Array.isArray(payload) ? payload : (payload && typeof payload === 'object' ? [payload] : []);
    if (!ops.length) return Object.freeze({ allowed: true, operationCount: 0, totalResolvers: 0, totalAliases: 0 });
    if (ops.length > maxBatchSize) {
      return Object.freeze({ allowed: false, code: 'GRAPHQL_BATCH_LIMIT_EXCEEDED', operationCount: ops.length, maxBatchSize });
    }
    let totalResolvers = 0;
    let totalAliases = 0;
    for (const op of ops) {
      const q = typeof op === 'string' ? op : (typeof op?.query === 'string' ? op.query : '');
      if (!q) continue;
      const cost = countGraphQlOperationCost(q);
      if (cost.circularFragment) {
        return Object.freeze({ allowed: false, code: 'GRAPHQL_CIRCULAR_FRAGMENT', fragment: cost.circularFragment });
      }
      if (cost.prototypeAlias) {
        return Object.freeze({ allowed: false, code: 'GRAPHQL_PROTOTYPE_ALIAS', alias: cost.prototypeAlias });
      }
      if (aliasAllowSet && cost.aliasNames.some((a) => !aliasAllowSet.has(a))) {
        const disallowed = cost.aliasNames.find((a) => !aliasAllowSet.has(a));
        return Object.freeze({ allowed: false, code: 'GRAPHQL_ALIAS_NOT_ALLOWLISTED', alias: disallowed });
      }
      if (cost.aliases > maxAliasesPerOperation) {
        return Object.freeze({ allowed: false, code: 'GRAPHQL_ALIAS_LIMIT_EXCEEDED', aliases: cost.aliases, maxAliasesPerOperation });
      }
      totalAliases += cost.aliases;
      totalResolvers += cost.resolvers + cost.aliases;
    }
    if (totalResolvers > maxResolversPerRequest) {
      return Object.freeze({ allowed: false, code: 'GRAPHQL_RESOLVER_REQUEST_LIMIT_EXCEEDED', totalResolvers, maxResolversPerRequest });
    }
    const key = String(actorId || 'anonymous').slice(0, 180);
    let bucket = actorBuckets.get(key);
    if (!bucket || now - bucket.windowStart >= windowMs) {
      if (!bucket && actorBuckets.size >= maxActors) {
        const oldest = actorBuckets.keys().next().value;
        if (oldest !== undefined) actorBuckets.delete(oldest);
      }
      bucket = { windowStart: now, resolvers: 0 };
      actorBuckets.set(key, bucket);
    }
    if (bucket.resolvers + totalResolvers > maxResolversPerWindow) {
      return Object.freeze({
        allowed: false,
        code: 'GRAPHQL_RESOLVER_QUOTA_EXCEEDED',
        usedResolvers: bucket.resolvers,
        requestedResolvers: totalResolvers,
        maxResolversPerWindow
      });
    }
    bucket.resolvers += totalResolvers;
    return Object.freeze({
      allowed: true,
      operationCount: ops.length,
      totalResolvers,
      totalAliases,
      remainingResolvers: maxResolversPerWindow - bucket.resolvers
    });
  }

  return Object.freeze({ evaluate, clear: () => actorBuckets.clear() });
}


/**
 * gRPC Framing, Message-Size, Metadata & Continuous Per-Frame Session-Revocation Guard.
 */
export function createGrpcGuard({
  maxMessageBytes = 1024 * 1024,
  maxMetadataHeaders = 40,
  isSessionRevoked = null
} = {}) {
  return Object.freeze({
    inspectRequest({ headers = {}, frameBuffer = null, sessionId = null } = {}) {
      const normalized = {};
      let count = 0;
      for (const [k, v] of Object.entries(headers || {})) {
        count += 1;
        normalized[String(k).toLowerCase()] = String(v ?? '');
      }
      if (count > maxMetadataHeaders) {
        return Object.freeze({ allowed: false, status: 431, code: 'GRPC_METADATA_HEADER_LIMIT_EXCEEDED' });
      }
      const ct = normalized['content-type'] || '';
      if (!ct.toLowerCase().startsWith('application/grpc')) {
        return Object.freeze({ allowed: false, status: 415, code: 'GRPC_INVALID_CONTENT_TYPE' });
      }
      if (typeof isSessionRevoked === 'function' && sessionId && isSessionRevoked(sessionId)) {
        return Object.freeze({ allowed: false, status: 403, code: 'GRPC_SESSION_REVOKED_MID_STREAM' });
      }
      if (frameBuffer) {
        const buf = Buffer.isBuffer(frameBuffer) ? frameBuffer : Buffer.from(frameBuffer);
        if (buf.length < 5) {
          return Object.freeze({ allowed: false, status: 400, code: 'GRPC_TRUNCATED_FRAME_HEADER' });
        }
        const compressedFlag = buf[0];
        if (compressedFlag !== 0 && compressedFlag !== 1) {
          return Object.freeze({ allowed: false, status: 400, code: 'GRPC_INVALID_COMPRESSION_FLAG' });
        }
        const declaredLen = buf.readUInt32BE(1);
        if (declaredLen > maxMessageBytes) {
          return Object.freeze({ allowed: false, status: 413, code: 'GRPC_MESSAGE_SIZE_EXCEEDED', declaredLen, maxMessageBytes });
        }
      }
      return Object.freeze({ allowed: true, status: 200, code: 'OK' });
    }
  });
}
