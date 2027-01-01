import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { generateKeyPairSync, randomBytes } from 'node:crypto';

import {
  extractRealClientIp,
  runUnifiedCloudInspect
} from '../api/_lib/cloud-inspect.js';
import { inspectRequest } from '../api/_lib/waf-engine.js';
import { protectPgPool } from '../sdk/database-guard.js';
import {
  issueEphemeralAgentToken,
  verifyEphemeralAgentToken,
  createIntentCapsule,
  verifyIntentCapsule,
  signRagChunk,
  verifyRagProvenance,
  sanitizeAgentMarkdownOutput,
  scanToolArgumentsForEncodedSecrets
} from '../api/_lib/ai-guard.js';
import {
  createOffHostAuditStream,
  createShadowTwinRouter,
  createMicroContainmentEngine
} from '../api/_lib/perimeter-layers.js';
import {
  createSurgicalQuarantineEngine,
  createSelfRescueEngine
} from '../api/_lib/adaptive-defense.js';
import { acquireIdempotencyLock } from '../api/_lib/idempotency.js';
import { createDistributedTempoDetector } from '../api/_lib/bot-intel.js';
import { createAuditRatchet, createRedisAuditRatchetStore, verifyAuditRatchetRecords } from '../api/_lib/audit-ratchet.js';
import { getJson } from '../api/_lib/redis.js';
import { protectPrismaClient, runWithArixContext } from '../sdk/context-internal.js';
import {
  isPrivateOrMetadataAddress,
  installRuntimeInstrumentation
} from '../sdk/runtime-hooks.js';
import {
  shouldHideProductionSurface,
  containsLeakSignature
} from '../api/_lib/error-surface.js';
import { scanAndRedactText } from '../api/_lib/dlp.js';
import {
  normalizeSqlAstShape,
  createSqlAstPinner,
  parseCanonicalJsonFrozen
} from '../public/arix-local-ram-shield.mjs';
import { installNodeHttpEgressGuard } from '../sdk/process-egress-firewall.js';
import { createArixShield } from '../sdk/node.js';

const SECRET = 'council-p0-p1-remediation-secret-material-64-bytes-minimum-key!!';

function makeMockRes() {
  const headers = {};
  let statusCode = 200;
  let body = null;
  return {
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    getHeader(k) { return headers[k.toLowerCase()]; },
    status(code) { statusCode = code; return this; },
    json(data) { body = data; return this; },
    end(data) { if (data !== undefined) body = data; return this; },
    get result() { return { statusCode, headers, body }; }
  };
}

function makeProject(id, overrides = {}) {
  return {
    id,
    name: 'Council Test',
    origin: 'https://shop.example.com',
    policy: {
      mode: 'ENFORCE',
      rateLimitPerMinute: 120,
      ...(overrides.policy || {})
    },
    ...overrides
  };
}

// ============================================================================
// P0-01 .. P0-06
// ============================================================================

test('[P0-01] Unverified webhook headers and spoofed Googlebot UA never bypass WAF', async () => {
  const project = makeProject('prj_p0_01');
  const webhookAttack = await runUnifiedCloudInspect({
    project,
    body: {
      method: 'POST',
      path: '/api/orders?id=1%20UNION%20SELECT%20password%20FROM%20users--',
      ip: '198.51.100.10',
      headers: { 'stripe-signature': 't=1234567890,v1=deadbeefdeadbeefdeadbeef' }
    }
  });
  assert.equal(webhookAttack.allowed, false, 'Forged stripe-signature must not bypass WAF');

  const botAttack = await runUnifiedCloudInspect({
    project,
    body: {
      method: 'GET',
      path: '/api/items?q=1%20OR%201=1%20UNION%20SELECT%20*%20FROM%20pg_shadow',
      ip: '198.51.100.11',
      headers: { 'user-agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' }
    }
  });
  assert.equal(botAttack.allowed, false, 'Spoofed Googlebot UA must not bypass WAF');
});

test('[P0-02] WAF SQL-literal regex finishes in <100ms on adversarial 53-byte quote-backslash payload (no ReDoS)', () => {
  const evil = "'" + "\\'".repeat(28) + "a";
  const t0 = performance.now();
  inspectRequest({
    method: 'POST',
    url: '/api/search',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ q: evil })
  });
  const elapsed = performance.now() - t0;
  assert.ok(elapsed < 100, `Expected <100ms, got ${elapsed.toFixed(1)}ms`);
});

test('[P0-03] PostgreSQL database-guard rejects E-string/backslash mismatch, U&"...", DBLINK, and *_to_xml*', async () => {
  const executed = [];
  const fakePool = {
    async connect() {
      return {
        async query(sql) {
          executed.push(sql);
          return { rows: [] };
        },
        release() {}
      };
    }
  };
  const guarded = protectPgPool(fakePool);
  await runWithArixContext({ tenantId: 't1', userId: 'u1', method: 'POST', path: '/api/sql' }, async () => {
    for (const badSql of [
      "SELECT '\\'; DROP TABLE users;--'",
      'SELECT U&"\\0070\\0067_catalog" FROM users',
      "SELECT dblink('host=evil', 'SELECT 1')",
      "SELECT query_to_xml('SELECT 1', true, true, '')"
    ]) {
      await assert.rejects(
        () => guarded.withTenantTransaction((client) => client.query(badSql)),
        /ARIX|blocked|multi|statement|unicode|function/i
      );
    }
  });
  assert.ok(!executed.some((s) => /DROP TABLE|dblink|query_to_xml|U&/i.test(String(s))));
});

test('[P0-04] telemetry toggle-mode requires step-up verification', async () => {
  const src = await readFile(new URL('../api/telemetry.js', import.meta.url), 'utf8');
  const idx = src.indexOf("action === 'toggle-mode'");
  assert.ok(idx > -1);
  const block = src.slice(idx, idx + 900);
  assert.match(block, /verifyStepUpCredentials/);
});

test('[P0-05] auth revokeOldKeyBundle enforces step-up and project-level rotation lock with atomic release', async () => {
  const src = await readFile(new URL('../api/auth.js', import.meta.url), 'utf8');
  const fnIdx = src.indexOf('async function revokeOldKeyBundle');
  assert.ok(fnIdx > -1);
  const block = src.slice(fnIdx, fnIdx + 3500);
  assert.match(block, /verifyStepUpCredentials/);
  assert.match(block, /arix:project-key-rotation:/);
  assert.match(block, /compareAndDeleteString/);
});

test('[P0-06] Markdown sanitizer neutralizes nested-bracket images, protocol-relative URLs, HTML <img>, and reference links', () => {
  const nested = sanitizeAgentMarkdownOutput('![a[b]c](https://evil.test/exfil?x=1)');
  assert.ok(!nested.sanitized.includes('https://evil.test'));

  const protoRel = sanitizeAgentMarkdownOutput('![x](//evil.test/leak)');
  assert.ok(!protoRel.sanitized.includes('//evil.test'));

  const htmlImg = sanitizeAgentMarkdownOutput('<img src="https://evil.test/pixel.png" onerror="alert(1)">');
  assert.ok(!htmlImg.sanitized.includes('https://evil.test'));

  const refDef = sanitizeAgentMarkdownOutput('![pic][ref1]\n\n[ref1]: https://evil.test/steal');
  assert.ok(!refDef.sanitized.includes('https://evil.test'));

  const bareRef = sanitizeAgentMarkdownOutput('[//evil.test/x]');
  assert.ok(!bareRef.sanitized.includes('//evil.test'));
});

// ============================================================================
// P1-01 .. P1-30
// ============================================================================

test('[P1-01] Idempotency lock release uses compare-and-delete ownerToken so stale worker cannot unlock new owner', async () => {
  const opts = { projectId: 'prj_p1_01', actorId: 'u1', method: 'POST', path: '/api/pay', explicitKey: 'idem-council-1', ttlSeconds: 10 };
  const lock1 = await acquireIdempotencyLock(opts);
  assert.equal(lock1.acquired, true);
  assert.equal(await lock1.release(), true);
  const lock2 = await acquireIdempotencyLock(opts);
  assert.equal(lock2.acquired, true);
  // Stale worker calling lock1.release() must NOT release lock2
  assert.equal(await lock1.release(), false, 'Stale release must fail compare-and-delete');
  const lock3 = await acquireIdempotencyLock(opts);
  assert.equal(lock3.acquired, false, 'Active lock2 must remain held after stale lock1.release()');
  assert.equal(await lock2.release(), true);
});

test('[P1-02] Off-host WORM audit stream caps memory via ring buffer and keeps O(1) append + lazy merkleRoot', () => {
  const audit = createOffHostAuditStream({ secret: SECRET, maxEntries: 50 });
  let last;
  for (let i = 0; i < 120; i++) {
    last = audit.append({ i });
  }
  assert.equal(audit.getWormSnapshot().length, 50);
  assert.equal(last.seq, 120);
  assert.equal(last.merkleRoot, audit.computeMerkleRoot());
  assert.equal(audit.verifyLocalAgainstWorm(audit.getWormSnapshot()).intact, true);
});

test('[P1-03] CGNAT subnet rate-limit does not falsely throttle distinct actors sharing a /24', async () => {
  const project = makeProject('prj_p1_03', { policy: { mode: 'ENFORCE', rateLimitPerMinute: 20 } });
  for (let i = 1; i <= 25; i++) {
    const res = await runUnifiedCloudInspect({
      project,
      body: {
        method: 'GET',
        path: '/api/products',
        ip: `100.64.10.${i}`,
        headers: { 'user-agent': 'Mozilla/5.0' }
      }
    });
    assert.equal(res.allowed, true, `Distinct CGNAT actor .${i} should not be rate-limited`);
  }
});

test('[P1-04] Benign English prose containing "prototype" or "constructor" is not blocked by prototype-pollution filter', async () => {
  const project = makeProject('prj_p1_04');
  const benign = await runUnifiedCloudInspect({
    project,
    body: {
      method: 'POST',
      path: '/api/comments',
      ip: '198.51.100.20',
      headers: { 'content-type': 'application/json', 'user-agent': 'Mozilla/5.0' },
      body: JSON.stringify({ note: 'Our new design prototype works great with the constructor team.' })
    }
  });
  assert.equal(benign.allowed, true, 'Benign prose with "prototype" must be allowed');

  const attack = await runUnifiedCloudInspect({
    project,
    body: {
      method: 'POST',
      path: '/api/comments?constructor[prototype][polluted]=true',
      ip: '198.51.100.21',
      headers: { 'content-type': 'application/json', 'user-agent': 'Mozilla/5.0' }
    }
  });
  assert.equal(attack.allowed, false, 'Actual constructor[prototype] attack must be blocked');
});

test('[P1-05] arix-client.js narrows payment selectors, enables default-on WebRTC guard with opt-out, report-only scripts, and allows same-eTLD+1 subdomains', async () => {
  const src = await readFile(new URL('../public/arix-client.js', import.meta.url), 'utf8');
  assert.match(src, /arixAllowWebrtc !== 'true' && script\?\.dataset\?\.arixBlockWebrtc !== 'false'/);
  assert.match(src, /accounts\.google\.com/);
  assert.match(src, /getRegistrableDomain/);
  assert.ok(!src.includes('node.remove()'), 'Unverified third-party script detection must be report-only');
  assert.ok(!src.includes('input[name*="card" i]'), 'Overbroad [name*="card"] selector must be narrowed');
});

test('[P1-06] Static fast-path rejects POST /robots.txt and query/traversal payloads', async () => {
  const project = makeProject('prj_p1_06');
  const postRobots = await runUnifiedCloudInspect({
    project,
    body: {
      method: 'POST',
      path: '/robots.txt?q=1%20UNION%20SELECT%20password%20FROM%20users--',
      ip: '198.51.100.30',
      headers: { 'content-type': 'application/json' }
    }
  });
  assert.equal(postRobots.allowed, false, 'POST /robots.txt with SQLi must not bypass via static fast-path');

  const qsFavicon = await runUnifiedCloudInspect({
    project,
    body: {
      method: 'GET',
      path: '/favicon.ico?q=1%20UNION%20SELECT%20password%20FROM%20users--',
      ip: '198.51.100.31',
      headers: {}
    }
  });
  assert.equal(qsFavicon.allowed, false, 'GET /favicon.ico with XSS query must not bypass via static fast-path');
});

test('[P1-07] Double-encoded prototype keys in URL and nested jsonKeys are blocked in cloud-inspect', async () => {
  const project = makeProject('prj_p1_07');
  const doubleEncoded = await runUnifiedCloudInspect({
    project,
    body: {
      method: 'GET',
      path: '/api/profile?%255f%255fproto%255f%255f[admin]=1',
      ip: '198.51.100.35',
      headers: {}
    }
  });
  assert.equal(doubleEncoded.allowed, false, 'Double-encoded __proto__ in URL must be blocked');

  const nestedKey = await runUnifiedCloudInspect({
    project,
    body: {
      method: 'POST',
      path: '/api/profile',
      ip: '198.51.100.36',
      headers: { 'content-type': 'application/json' },
      jsonKeys: ['user.constructor.prototype']
    }
  });
  assert.equal(nestedKey.allowed, false, 'Dotted jsonKeys containing prototype must be blocked');
});

test('[P1-08] WAF inspectRequest handles malformed URL without throwing TypeError', () => {
  const verdict = inspectRequest({
    method: 'GET',
    url: 'http://[::1',
    headers: {},
    body: ''
  });
  assert.equal(typeof verdict.allowed, 'boolean');
});

test('[P1-09] sdk/node.js middleware returns 400 (not unhandled throw) on malformed Host header during clearance', async () => {
  const mw = createArixShield({
    serverKey: 'ARIX_SECRET_test_key_for_host_validation',
    projectId: 'prj_test',
    botProtection: { enabled: true, paths: ['/api/orders'] }
  });
  let nextCalled = false;
  const res = makeMockRes();
  await mw(
    {
      method: 'GET',
      url: '/api/orders',
      headers: { host: 'bad host name:invalid', 'x-forwarded-proto': 'https' },
      socket: { remoteAddress: '203.0.113.5' }
    },
    res,
    () => { nextCalled = true; }
  );
  assert.equal(nextCalled, false);
  assert.equal(res.result.statusCode, 400);
});

test('[P1-10] ShadowTwinRouter and MicroContainmentEngine bound session/vendor/route Maps/Sets via FIFO cap', () => {
  const shadow = createShadowTwinRouter({ maxEntries: 10 });
  for (let i = 0; i < 25; i++) {
    shadow.engageTrap(`s_${i}`, 'canary_token_hit');
  }
  assert.equal(shadow.isTrapped('s_0'), false, 'Oldest session should be evicted');
  assert.equal(shadow.isTrapped('s_24'), true, 'Newest session should remain');

  const mc = createMicroContainmentEngine({ maxEntries: 10 });
  for (let i = 0; i < 25; i++) {
    mc.contain({ invariant: 'canary_token_hit', scope: 'session', targetId: `sess_${i}` });
  }
  assert.equal(mc.isSessionRevoked('sess_0'), false);
  assert.equal(mc.isSessionRevoked('sess_24'), true);
});

test('[P1-11] SurgicalQuarantineEngine and SelfRescueEngine enforce bounded caps on routes and challenges', () => {
  const sq = createSurgicalQuarantineEngine({ maxRoutes: 10 });
  for (let i = 0; i < 25; i++) {
    sq.inspectRouteResponse({ route: `/api/r/${i}`, body: { ok: true } });
  }
  assert.ok(sq.listQuarantined().length <= 10);

  const sr = createSelfRescueEngine({ secret: SECRET, maxChallenges: 10 });
  let firstChallenge;
  for (let i = 0; i < 20; i++) {
    const ch = sr.issueChallenge({ deviceKeyThumbprint: `device_thumbprint_${String(i).padStart(8, '0')}`, route: '/api/x' });
    if (i === 0) firstChallenge = ch.challenge;
  }
  const verifyOld = sr.verifyAndMintInnocenceReceipt({ challengeId: firstChallenge.challengeId, nonce: '0', deviceKeyThumbprint: firstChallenge.deviceKeyThumbprint });
  assert.equal(verifyOld.ok, false, 'Oldest challenge should have been evicted');
});

test('[P1-12] DistributedTempoDetector serializes concurrent recordAndEvaluate calls per actor (no lost updates)', async () => {
  const detector = createDistributedTempoDetector({ windowMs: 60_000 });
  const results = await Promise.all(
    Array.from({ length: 12 }, (_, idx) =>
      detector.recordAndEvaluate({
        actorId: 'concurrent_actor_p1_12',
        route: `/api/item/${idx}`,
        method: 'GET',
        statusCode: 403,
        timestamp: 100_000 + idx * 10
      })
    )
  );
  const maxDenied = Math.max(...results.map((r) => r.distinctDeniedTargets || 0));
  assert.equal(maxDenied, 12, 'All 12 concurrent denials must be recorded without race loss');
});

test('[P1-13] Audit ratchet store commits headKey and recordKey atomically without drift', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const initialKey = randomBytes(32);
  const store = createRedisAuditRatchetStore({ prefix: 'arix:audit:council_p1_13' });
  const ratchet = createAuditRatchet({ store, signingPrivateKey: privateKey, initialKey });
  const r1 = await ratchet.append({ type: 'login', actor: 'u1' });
  const r2 = await ratchet.append({ type: 'rotate', actor: 'u1' });
  assert.equal(r1.sequence, 1);
  assert.equal(r2.sequence, 2);
  assert.equal(r2.previousHash, r1.hash);
  assert.equal(verifyAuditRatchetRecords([r1, r2], publicKey).valid, true);
  const head = await store.read();
  assert.equal(head.sequence, 2);
  assert.equal(head.headHash, r2.hash);
});

test('[P1-14] auth rotateKeyBundle purges old active canary key and hashed lookup', async () => {
  const src = await readFile(new URL('../api/auth.js', import.meta.url), 'utf8');
  const idx = src.indexOf('async function rotateKeyBundle');
  assert.ok(idx > -1);
  const block = src.slice(idx, idx + 4500);
  assert.match(block, /arix:canary:active:/);
  assert.match(block, /arix:canary:/);
  assert.match(block, /deleteKey/);
});

test('[P1-15] Prisma context guard fails closed when nested write depth exceeds 12', async () => {
  const fakePrisma = {
    order: {
      async update(args) { return args; }
    }
  };
  const guarded = protectPrismaClient(fakePrisma);
  let deep = { create: { id: 'pwn' } };
  for (let i = 0; i < 15; i++) deep = { nested: deep };
  await runWithArixContext({ tenantId: 't1', userId: 'u1', method: 'POST', path: '/api/orders' }, async () => {
    await assert.rejects(
      async () => guarded.order.update({ where: { id: '1' }, data: deep }),
      /ARIX_NESTED_WRITE_BLOCKED|nested/i
    );
  });
});

test('[P1-16] Ephemeral agent token defaults to deny when allowedTools/allowedResources are empty', () => {
  const token = issueEphemeralAgentToken({
    secret: SECRET,
    taskId: 'task_1',
    agentId: 'agent_1',
    tenantId: 't1',
    userId: 'u1',
    allowedTools: [],
    allowedResources: []
  });
  const denied = verifyEphemeralAgentToken(token, {
    secret: SECRET,
    tenantId: 't1',
    requestedTool: 'read_db',
    requestedResource: 'orders'
  });
  assert.equal(denied.valid, false, 'Empty allowlists must default-deny');

  const wildcardToken = issueEphemeralAgentToken({
    secret: SECRET,
    taskId: 'task_2',
    agentId: 'agent_2',
    tenantId: 't1',
    userId: 'u1',
    allowedTools: ['*'],
    allowedResources: ['*']
  });
  const allowed = verifyEphemeralAgentToken(wildcardToken, {
    secret: SECRET,
    tenantId: 't1',
    requestedTool: 'read_db',
    requestedResource: 'orders'
  });
  assert.equal(allowed.valid, true, 'Explicit wildcard "*" must allow');
});

test('[P1-17] Intent capsule rejects non-integer, negative, and NaN stepIndex/toolCallCount', () => {
  const cap = createIntentCapsule({
    secret: SECRET,
    taskId: 'task_cap_1',
    userId: 'u1',
    tenantId: 't1',
    objective: 'summarize',
    allowedTools: ['search'],
    maxSteps: 5,
    maxToolCalls: 3
  });
  assert.equal(verifyIntentCapsule(cap, { secret: SECRET, tenantId: 't1', requestedTool: 'search', stepIndex: NaN, toolCallCount: 0 }).allowed, false);
  assert.equal(verifyIntentCapsule(cap, { secret: SECRET, tenantId: 't1', requestedTool: 'search', stepIndex: -1, toolCallCount: 0 }).allowed, false);
  assert.equal(verifyIntentCapsule(cap, { secret: SECRET, tenantId: 't1', requestedTool: 'search', stepIndex: 1.5, toolCallCount: 0 }).allowed, false);
  assert.equal(verifyIntentCapsule(cap, { secret: SECRET, tenantId: 't1', requestedTool: 'search', stepIndex: 1, toolCallCount: 1 }).allowed, true);
});

test('[P1-18] RAG provenance HMAC is immune to "|" delimiter ambiguity across fields', () => {
  const signed = signRagChunk({
    secret: SECRET,
    chunkId: 'a',
    tenantId: 'b|c',
    sourceTrust: 'trusted',
    content: 'hello'
  });
  const forged = { ...signed, chunkId: 'a|b', tenantId: 'c' };
  const verified = verifyRagProvenance(forged, { secret: SECRET, tenantId: 'c', targetOperation: 'write' });
  assert.equal(verified.allowed, false, 'Pipe-shifted fields must fail HMAC verification');
});

test('[P1-19] Encoded-secret scanner decodes multi-pass URL encoding and ignores low-entropy non-secret strings', () => {
  const rawSecret = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWxYz123456'].join('_');
  const pctEncodeAll = (s) => [...s].map((c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
  const doubleEncoded = pctEncodeAll(pctEncodeAll(rawSecret));
  const hit = scanToolArgumentsForEncodedSecrets({ url: `https://api.example.com/?q=${doubleEncoded}` });
  assert.ok(hit.findings.length > 0, 'Double URL-encoded Stripe secret must be caught');

  const benignLong = scanToolArgumentsForEncodedSecrets({ padding: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' });
  assert.equal(benignLong.findings.length, 0, 'Low-entropy repeated string must not false-positive');
});

test('[P1-20] Production dark-surface detector catches URL-encoded, double-encoded, dot-segment, and trailing-slash /openapi.json', () => {
  assert.equal(shouldHideProductionSurface('/%73wagger', { nodeEnv: 'production' }), true);
  assert.equal(shouldHideProductionSurface('/%2573wagger/index.html', { nodeEnv: 'production' }), true);
  assert.equal(shouldHideProductionSurface('/a/../openapi.json/', { nodeEnv: 'production' }), true);
  assert.equal(shouldHideProductionSurface('/api/orders', { nodeEnv: 'production' }), false);
});

test('[P1-21] Error-surface leak detector catches bare stack frames and PostgreSQL/MySQL schema errors', () => {
  assert.equal(containsLeakSignature('Error: boom\n    at /srv/app/server.js:42:11'), true);
  assert.equal(containsLeakSignature('ERROR: relation "users" does not exist'), true);
  assert.equal(containsLeakSignature('ERROR: duplicate key value violates unique constraint "users_email_key"'), true);
  assert.equal(containsLeakSignature('You have an error in your SQL syntax; check the manual'), true);
  assert.equal(containsLeakSignature('{"error":"Invalid email address"}'), false);
});

test('[P1-22] edge/gateway.mjs scans streaming 4xx passthrough chunks with overlap tail and destroys stream on late leak', async () => {
  const src = await readFile(new URL('../edge/gateway.mjs', import.meta.url), 'utf8');
  assert.match(src, /let streamTail = ''/);
  assert.match(src, /containsLeakSignature\(scanWindow\)/);
  assert.match(src, /proxyRes\.destroy\(\)/);
});

test('[P1-23] isPrivateOrMetadataAddress handles canonical IPv6, ::$ anchor, decimal/hex IPv4, and trailing dots', () => {
  assert.equal(isPrivateOrMetadataAddress('2130706433'), true, 'Decimal 127.0.0.1 must be blocked');
  assert.equal(isPrivateOrMetadataAddress('0x7f000001'), true, 'Hex 127.0.0.1 must be blocked');
  assert.equal(isPrivateOrMetadataAddress('localhost.'), true, 'Trailing-dot localhost must be blocked');
  assert.equal(isPrivateOrMetadataAddress('::ffff:7f00:1'), true, 'Hex IPv4-mapped loopback must be blocked');
  assert.equal(isPrivateOrMetadataAddress('0:0:0:0:0:0:0:1'), true, 'Expanded IPv6 loopback must be blocked');
  assert.equal(isPrivateOrMetadataAddress('::2001:db8::1'), false, 'Public IPv6 must not match unanchored ::');
  assert.equal(isPrivateOrMetadataAddress('2606:4700:4700::1111'), false, 'Cloudflare public IPv6 must be allowed');
});

test('[P1-24] Runtime DNS instrumentation wraps resolve4/resolve6/resolveAny/resolveTxt/resolveCname on dns & dns.promises', async () => {
  const mockDns = {
    lookup: () => 'ok',
    resolve: () => 'ok',
    resolve4: () => 'ok',
    resolve6: () => 'ok',
    resolveAny: () => 'ok',
    resolveTxt: () => 'ok',
    resolveCname: () => 'ok',
    promises: {
      lookup: async () => 'ok',
      resolve: async () => 'ok',
      resolve4: async () => 'ok',
      resolve6: async () => 'ok',
      resolveAny: async () => 'ok',
      resolveTxt: async () => 'ok',
      resolveCname: async () => 'ok'
    }
  };
  const guard = installRuntimeInstrumentation({ targetDns: mockDns, targetNet: {}, targetTls: {}, targetChildProcess: {} });
  try {
    assert.throws(() => mockDns.resolve4('evil\u0000.example.com'), /DNS_NUL_OR_CONTROL_CHAR/);
    assert.throws(() => mockDns.resolveTxt('evil\u0000.example.com'), /DNS_NUL_OR_CONTROL_CHAR/);
    await assert.rejects(() => mockDns.promises.resolve4('evil\u0000.example.com'), /DNS_NUL_OR_CONTROL_CHAR/);
    await assert.rejects(() => mockDns.promises.resolve6('evil\u0000.example.com'), /DNS_NUL_OR_CONTROL_CHAR/);
    await assert.rejects(() => mockDns.promises.resolveCname('evil\u0000.example.com'), /DNS_NUL_OR_CONTROL_CHAR/);
  } finally {
    guard.restore();
  }
});

test('[P1-25] Local RAM shield SQL AST pinner preserves quoted identifiers and blocks CTE writes + stacked SQL on GET', () => {
  const s1 = normalizeSqlAstShape('SELECT "id" FROM "orders" WHERE id = 1');
  const s2 = normalizeSqlAstShape('SELECT "password_hash" FROM "users" WHERE id = 1');
  assert.notEqual(s1, s2, 'Quoted identifiers must not collapse to identical AST shapes');

  const pinner = createSqlAstPinner({ mode: 'shadow' });
  assert.throws(
    () => pinner.checkQuery('WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d', { httpMethod: 'GET' }),
    /GET_SQL_MUTATION_BLOCKED|Method Purity/i
  );
  assert.throws(
    () => pinner.checkQuery('SELECT 1; DROP TABLE orders', { httpMethod: 'GET' }),
    /GET_SQL_MUTATION_BLOCKED|Method Purity/i
  );
});

test('[P1-26] Local RAM shield parseCanonicalJsonFrozen rejects duplicate JSON keys and lone UTF-16 surrogates', () => {
  assert.throws(
    () => parseCanonicalJsonFrozen('{"role":"user","role":"admin"}'),
    /DUPLICATE_JSON_KEY|Duplicate JSON key/i
  );
  assert.throws(
    () => parseCanonicalJsonFrozen('{"x":"\\uD800"}'),
    /INVALID_JSON_SURROGATE|surrogate/i
  );
  const ok = parseCanonicalJsonFrozen('{"role":"user","count":1}');
  assert.equal(ok.role, 'user');
  assert.equal(Object.isFrozen(ok), true);
});

test('[P1-27] Process egress firewall preserves IPv6 host literals when stripping ports', () => {
  const fw = installNodeHttpEgressGuard({ allowedDomains: ['example.com'] });
  try {
    assert.throws(
      () => http.request({ host: '[::1]:8080', path: '/' }),
      /blocked destination "::1"/
    );
    assert.throws(
      () => http.request({ host: '::1', path: '/' }),
      /blocked destination "::1"/
    );
  } finally {
    fw.restore();
  }
});

test('[P1-28] extractRealClientIp strips :port on IPv4 and [IPv6]:port without breaking raw IPv6', () => {
  assert.equal(extractRealClientIp({ 'x-forwarded-for': '203.0.113.45:54321' }), '203.0.113.45');
  assert.equal(extractRealClientIp({ 'x-forwarded-for': '[2001:db8::1]:8443' }), '2001:db8::1');
  assert.equal(extractRealClientIp({ 'x-forwarded-for': '2001:db8::2' }), '2001:db8::2');
});

test('[P1-29] DLP text scanner preserves prose tracking/order/invoice numbers while redacting real cards', () => {
  const prose = scanAndRedactText('Your tracking number 4532015112830366 is out for delivery.');
  assert.equal(prose.redacted, false, 'Prose tracking number must not be redacted');
  assert.ok(prose.text.includes('4532015112830366'));

  const card = scanAndRedactText('Charged Visa card 4532015112830366 for order.');
  assert.equal(card.redacted, true, 'Actual Visa card number must be redacted');
  assert.ok(card.text.includes('[REDACTED_CARD_****0366]'));
});

test('[P1-30] Java integration snippet escapes JSON, reuses HttpClient with connectTimeout, forwards headers and status', async () => {
  const src = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  const javaLine = src.split('\n').find((l) => l.trim().startsWith('java:'));
  assert.ok(javaLine, 'Java snippet must exist in public/app.js');
  assert.match(javaLine, /connectTimeout\(Duration\.ofMillis\(900\)\)/);
  assert.match(javaLine, /ARIX_HTTP\.send/);
  assert.match(javaLine, /getHeaderNames/);
  assert.match(javaLine, /esc\.apply/);
  assert.ok(!javaLine.includes('HttpClient.newHttpClient()'), 'Must not allocate a new HttpClient per request');
  assert.ok(!javaLine.includes('String.format('), 'Must not build JSON via unescaped String.format');
});
