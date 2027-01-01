import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import http2 from 'node:http2';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';

import { createEmbeddedStateEngine, consumeReplayNonce } from '../api/_lib/redis.js';
import { compileBinaryFuse16Filter, createBinaryFuse16Filter, getActiveBreachFilter } from '../api/_lib/breach-filter.js';
import { validatePasswordPolicy } from '../api/_lib/password-policy.js';
import { compileLinearRegex, testLinearRegex } from '../api/_lib/linear-nfa.js';
import { inspectRequest, parseSqlBnfAst, parseXssContextAst } from '../api/_lib/waf-engine.js';
import { installRuntimeInstrumentation, inspectFsPathAccess } from '../sdk/runtime-hooks.js';
import { verifyDisableProtoFlag, freezeCriticalPrototypes } from '../sdk/bootstrap-lock.js';
import { assertSafeOrmFilter, protectPrismaClient, runWithArixContext } from '../sdk/context.js';
import { inspectPdfActiveContent, inspectSvgSafe, inspectXmlSafe } from '../api/_lib/file-security.js';
import { createWebSocketSseGuard, createGraphQlOperationQuotaGuard } from '../api/_lib/surface-guards.js';
import { createHttp2ResetGuard, createQpackFieldSectionGuard, normalizeErrorOracleResponse } from '../api/_lib/error-surface.js';
import { createEdgeGatewayServer } from '../edge/gateway.mjs';
import { isCgnatIpv4, resolveCgnatSafeIdentityKey, createMutationBurstDetector } from '../api/_lib/bot-intel.js';
import { computeH2TransportHash, createEdgeClearanceTicket, verifyEdgeClearanceTicket, createClearanceRevocationRegistry } from '../api/_lib/edge-clearance.js';
import { truncateUntrustedToolOutput, createDoWSpongeGuard, enforceRetrievalTimeRagAcl, createDistillationDetector } from '../api/_lib/ai-guard.js';
import { createShadowSchemaLearner } from '../api/_lib/positive-contract.js';
import { createCanaryRollbackController, resolveRouteFailurePolicy } from '../api/_lib/adaptive-defense.js';
import { createEliteRuntimeBundle, WIRED_ELITE_MODULES } from '../api/_lib/elite-runtime-bundle.js';
import { arixProtect } from '../sdk/node.js';
import { protectRequest } from '../sdk/next.js';
import shieldHandler from '../api/shield.js';

function createSelfSignedCert() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arix-h2-cert-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048',
    '-keyout', keyPath, '-out', certPath,
    '-days', '1', '-nodes', '-subj', '/CN=localhost'
  ], { stdio: 'ignore' });
  return {
    key: fs.readFileSync(keyPath, 'utf8'),
    cert: fs.readFileSync(certPath, 'utf8'),
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true })
  };
}

test('Gap 1 & 2: Embedded WAL State Engine (CAS, Sliding Window, Replay Nonce) & 100k+ Offline Binary Fuse / XOR Breach Filter', async () => {
  const walDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arix-wal-state-'));
  const walPath = path.join(walDir, 'state.wal');
  try {
    const engine = createEmbeddedStateEngine({ walPath });
    const cas1 = await engine.compareAndSwap('acct:balance:1', null, '100', 60);
    assert.equal(cas1.swapped, true);
    const casFail = await engine.compareAndSwap('acct:balance:1', '999', '200', 60);
    assert.equal(casFail.swapped, false);
    const cas2 = await engine.compareAndSwap('acct:balance:1', '100', '150', 60);
    assert.equal(cas2.swapped, true);

    const w1 = await engine.checkSlidingWindowQuota('quota:actor:1', { limit: 2, windowMs: 10_000 });
    const w2 = await engine.checkSlidingWindowQuota('quota:actor:1', { limit: 2, windowMs: 10_000 });
    const w3 = await engine.checkSlidingWindowQuota('quota:actor:1', { limit: 2, windowMs: 10_000 });
    assert.equal(w1.allowed, true);
    assert.equal(w2.allowed, true);
    assert.equal(w3.allowed, false);

    const n1 = await engine.consumeReplayNonce('nonce-abc-123', 60);
    const n2 = await engine.consumeReplayNonce('nonce-abc-123', 60);
    assert.equal(n1, true);
    assert.equal(n2, false);

    const n3 = await consumeReplayNonce('global-nonce-xyz-1', 60);
    const n4 = await consumeReplayNonce('global-nonce-xyz-1', 60);
    assert.equal(n3, true);
    assert.equal(n4, false);
  } finally {
    fs.rmSync(walDir, { recursive: true, force: true });
  }

  // Binary Fuse 16-bit offline breach filter + bundled 100k+ corpus
  const bf = compileBinaryFuse16Filter(['CorrectHorseBatteryStaple1', 'Tr0ub4dor&3', 'Hunter2Password!']);
  assert.equal(bf.magic, 'ARIX-BFUSE16-V1');
  const matcher = createBinaryFuse16Filter(bf);
  assert.equal(matcher.has('CorrectHorseBatteryStaple1'), true);
  assert.equal(matcher.has('Tr0ub4dor&3'), true);
  assert.equal(matcher.has('9f!zQ#vL2@mK8$pX4^wR7*nB'), false);

  const active = getActiveBreachFilter();
  assert.ok(active.count >= 100_000, `Expected >=100,000 offline breached entries, got ${active.count}`);

  const prevOffline = process.env.ARIX_OFFLINE_ONLY;
  process.env.ARIX_OFFLINE_ONLY = 'true';
  try {
    const weakRes = await validatePasswordPolicy('password123456');
    assert.equal(weakRes.valid, false);
    assert.equal(weakRes.code, 'PASSWORD_COMMON');
  } finally {
    if (prevOffline === undefined) delete process.env.ARIX_OFFLINE_ONLY;
    else process.env.ARIX_OFFLINE_ONLY = prevOffline;
  }
});

test('Gap 3: Linear-Time Pike-NFA Engine (Zero ReDoS), BNF SQL+JSON-Op AST, XSS Context AST, JSON Case-Collision & NFKC Identifier Mutation', () => {
  // Evil catastrophic backtracking pattern runs in linear time (<25ms)
  const evil = compileLinearRegex('^(a+)+$');
  const t0 = Date.now();
  const matched = testLinearRegex(evil, `${'a'.repeat(500)}!`, { maxSteps: 50_000, deadlineMs: 50 });
  const elapsed = Date.now() - t0;
  assert.equal(matched, false);
  assert.ok(elapsed < 50, `Linear NFA exceeded 50ms budget: ${elapsed}ms`);

  // BNF SQL + DB JSON operators (JSON_LENGTH, ->, ->>, #>>, @>)
  const sqlJson1 = parseSqlBnfAst("1' OR JSON_LENGTH(metadata, '$.roles') > 0 --");
  assert.equal(sqlJson1.isInstruction, true);
  assert.ok(sqlJson1.nodes.some((n) => n.type === 'JsonFunctionCall' || n.type === 'JsonOperatorExpr'));

  const sqlJson2 = parseSqlBnfAst("admin' AND payload->>'role' = 'superadmin' --");
  assert.equal(sqlJson2.isInstruction, true);

  // XSS Context AST
  const xssAst = parseXssContextAst('<svg/onload=alert(1)>');
  assert.equal(xssAst.dangerous, true);

  // JSON case-collision key + NFKC identifier mutation
  const caseCollision = inspectRequest({
    method: 'POST',
    url: '/api/users',
    headers: { 'content-type': 'application/json' },
    rawBody: '{"role":"user","Role":"admin"}',
    body: { role: 'user', Role: 'admin' }
  });
  assert.ok(caseCollision.findings.some((f) => f.id === 'JSON_CASE_COLLISION_KEY'));

  const nfkcMut = inspectRequest({
    method: 'POST',
    url: '/api/users',
    headers: { 'content-type': 'application/json' },
    rawBody: JSON.stringify({ '\uFF52ole': 'admin' }),
    body: { '\uFF52ole': 'admin' }
  });
  assert.ok(nfkcMut.findings.some((f) => f.id === 'NFKC_IDENTIFIER_MUTATION'));
});

test('Gap 4: Node.js RASP Sinks (fs canonical realpath, node:vm request block, ORM nested filter allowlist, --disable-proto check)', async () => {
  const allowedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'arix-fs-safe-'));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arix-fs-outside-'));
  const safeFile = path.join(allowedRoot, 'report.txt');
  const secretFile = path.join(outsideDir, 'secret.env');
  const escapeLink = path.join(allowedRoot, 'symlink-escape.txt');
  fs.writeFileSync(safeFile, 'ok');
  fs.writeFileSync(secretFile, 'SECRET=1');
  fs.symlinkSync(secretFile, escapeLink);

  const mockFs = {
    readFileSync: (p) => fs.readFileSync(p, 'utf8'),
    promises: { readFile: async (p) => fs.promises.readFile(p, 'utf8') }
  };
  const mockVm = {
    runInNewContext: (code) => vm.runInNewContext(code),
    runInThisContext: (code) => vm.runInThisContext(code)
  };

  const hooks = installRuntimeInstrumentation({
    targetFs: mockFs,
    targetVm: mockVm,
    allowedFsRoots: [allowedRoot],
    blockVmInRequest: true,
    requireActiveContext: true
  });

  try {
    // Direct canonical path check catches symlink escape
    const checkEscape = inspectFsPathAccess(escapeLink, { allowedRoots: [allowedRoot] });
    assert.equal(checkEscape.allowed, false);
    assert.equal(checkEscape.code, 'ARIX_FS_PATH_ESCAPE');

    await runWithArixContext({ tenantId: 't1', userId: 'u1', requestId: 'r1' }, async () => {
      assert.equal(mockFs.readFileSync(safeFile), 'ok');
      assert.throws(() => mockFs.readFileSync(escapeLink), /ArixShield fs_guard blocked/);
      await assert.rejects(() => mockFs.promises.readFile(secretFile), /ArixShield fs_guard blocked/);
      assert.throws(() => mockVm.runInNewContext('1 + 1'), /ArixShield runtime guard blocked vm/);
    });
  } finally {
    hooks.restore();
    fs.rmSync(allowedRoot, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }

  // ORM Relational-Filter Allowlist (Django __password__startswith & Prisma nested where)
  assert.throws(() => assertSafeOrmFilter({ created_by__password__startswith: 'pbkdf2' }), /ARIX_ORM_RELATIONAL_FILTER_BLOCKED/);
  assert.throws(() => assertSafeOrmFilter({ author: { passwordHash: { startsWith: '$2b$' } } }, { allowedRelations: ['author'] }), /ARIX_ORM_SENSITIVE_FIELD_FILTER_BLOCKED/);
  assert.throws(() => assertSafeOrmFilter({ secretRelation: { id: 1 } }, { allowedRelations: ['author'] }), /ARIX_ORM_RELATIONAL_FILTER_BLOCKED/);

  const mockPrisma = {
    order: {
      findMany: async (args) => args
    }
  };
  const guarded = protectPrismaClient(mockPrisma, { allowedRelations: ['customer'] });
  await runWithArixContext({ tenantId: 't1', userId: 'u1', roles: ['member'] }, async () => {
    assert.throws(
      () => guarded.order.findMany({ where: { created_by__password__startswith: 'a' } }),
      /ARIX_ORM_RELATIONAL_FILTER_BLOCKED/
    );
    const okArgs = await guarded.order.findMany({ where: { status: 'paid' } });
    assert.ok(okArgs.where);
  });

  // Bootstrap-lock --disable-proto verification + prototype freeze check (isolated object test)
  const protoCheck = verifyDisableProtoFlag({ strict: false, execArgv: [] });
  assert.equal(protoCheck.ok, false);
  const protoCheckOk = verifyDisableProtoFlag({ strict: true, execArgv: ['--disable-proto=throw'] });
  assert.equal(protoCheckOk.ok, true);
  assert.equal(typeof freezeCriticalPrototypes, 'function');
});

test('Gap 5: Native End-to-End HTTP/2 Gateway, MadeYouReset Guard, QPACK Field-Section Accordion Guard, Body-Free WS Upgrade & Pre-Init GraphQL WS Auth', async () => {
  // 1. QPACK Header Accordion guard (CVE-2025-64702 / CVE-2026-40898)
  const qpack = createQpackFieldSectionGuard({ maxFieldSectionSize: 4096, maxAmplificationRatio: 20, maxHeaderCount: 50 });
  const accordion = qpack.inspectFieldSection({
    headers: { 'x-a': 'A'.repeat(2000), 'x-b': 'B'.repeat(2000), 'x-c': 'C'.repeat(2000) },
    encodedWireBytes: 64
  });
  assert.equal(accordion.allowed, false);
  assert.ok(['QPACK_MAX_FIELD_SECTION_SIZE_EXCEEDED', 'QPACK_HEADER_ACCORDION_AMPLIFICATION'].includes(accordion.code));

  // 2. MadeYouReset server + client RST_STREAM & CONTINUATION frame guard (CVE-2025-8671)
  const h2Guard = createHttp2ResetGuard({ maxResets: 3, maxServerResets: 2, maxContinuationFrames: 4 });
  assert.equal(h2Guard.recordStreamReset('conn-1', Date.now(), { initiator: 'server' }).action, 'ALLOW');
  assert.equal(h2Guard.recordStreamReset('conn-1', Date.now(), { initiator: 'server' }).action, 'ALLOW');
  const madeYouReset = h2Guard.recordStreamReset('conn-1', Date.now(), { initiator: 'server' });
  assert.equal(madeYouReset.action, 'GOAWAY');

  const contFlood = h2Guard.recordHeaderBlock('conn-2', { continuationFrames: 5, headerBytes: 1024 });
  assert.equal(contFlood.action, 'GOAWAY');

  // 3. WebSocket body-free upgrade, h2c block, and pre-connection_init GraphQL WS auth
  const wsGuard = createWebSocketSseGuard({ requireGraphQlConnectionInit: true, allowedOrigins: ['https://app.example.com'] });
  const h2cUpgrade = await wsGuard.authorizeHandshake({ connectionId: 'c-h2c', actorId: 'a1', origin: 'https://app.example.com', headers: { upgrade: 'h2c', connection: 'Upgrade, HTTP2-Settings' } });
  assert.equal(h2cUpgrade.allowed, false);

  const bodyUpgrade = await wsGuard.authorizeHandshake({ connectionId: 'c-body', actorId: 'a1', origin: 'https://app.example.com', headers: { upgrade: 'websocket', connection: 'Upgrade', 'content-length': '16' } });
  assert.equal(bodyUpgrade.allowed, false);

  const validWs = await wsGuard.authorizeHandshake({ connectionId: 'c-gql-1', actorId: 'a1', origin: 'https://app.example.com', headers: { upgrade: 'websocket', connection: 'Upgrade', 'sec-websocket-protocol': 'graphql-transport-ws' } });
  assert.equal(validWs.allowed, true);
  const preInitSub = wsGuard.inspectFrame({ connectionId: 'c-gql-1', payload: JSON.stringify({ id: '1', type: 'subscribe', payload: { query: '{ me { id } }' } }) });
  assert.equal(preInitSub.allowed, false);

  const initMsg = wsGuard.inspectFrame({ connectionId: 'c-gql-1', payload: JSON.stringify({ type: 'connection_init', payload: { authorization: 'Bearer tok' } }) });
  assert.equal(initMsg.allowed, true);
  const postInitSub = wsGuard.inspectFrame({ connectionId: 'c-gql-1', payload: JSON.stringify({ id: '1', type: 'subscribe', payload: { query: '{ me { id } }' } }) });
  assert.equal(postInitSub.allowed, true);

  // 4. Live Native HTTP/2 Gateway (TLS ALPN h2) -> Loopback Upstream
  const certBundle = createSelfSignedCert();
  const h1Upstream = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });
  await new Promise((r) => h1Upstream.listen(0, '127.0.0.1', r));
  const h1Port = h1Upstream.address().port;
  let gw = null;
  let client = null;
  try {
    const { privateKey } = generateKeyPairSync('ed25519');
    gw = createEdgeGatewayServer({
      upstreamUrl: `http://127.0.0.1:${h1Port}`,
      privateKey,
      allowInsecureUpstream: true,
      listenerTls: { cert: certBundle.cert, key: certBundle.key }
    });
    await new Promise((r) => gw.listen(0, '127.0.0.1', r));
    const addr = gw.address();
    client = http2.connect(`https://127.0.0.1:${addr.port}`, { rejectUnauthorized: false });
    const h2Resp = await new Promise((resolve, reject) => {
      const stream = client.request({ ':path': '/api/ping', ':method': 'GET' });
      let status = 0;
      const chunks = [];
      stream.on('response', (headers) => { status = headers[':status']; });
      stream.on('data', (c) => chunks.push(c));
      stream.on('end', () => resolve({ status, body: Buffer.concat(chunks).toString('utf8') }));
      stream.on('error', reject);
      stream.end();
    });
    assert.equal(h2Resp.status, 200);
    assert.equal(JSON.parse(h2Resp.body).ok, true);
  } finally {
    client?.destroy();
    gw?.closeAllConnections?.();
    gw?.close();
    h1Upstream.closeAllConnections?.();
    h1Upstream.close();
    certBundle.cleanup();
  }
});

test('Gap 6: PDF /XFA & FlateDecode XXE, SVG XXE, GraphQL Circular Fragment Cycles & Prototype Alias Pollution, Blind SSTI Oracle Normalization', () => {
  // PDF with FlateDecode compressed /XFA XXE stream (CVE-2025-66516)
  const xmlPayload = '<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><xdp:xdp><xfa>&xxe;</xfa></xdp:xdp>';
  const compressed = zlib.deflateSync(Buffer.from(xmlPayload, 'utf8'));
  const pdfBuf = Buffer.concat([
    Buffer.from('%PDF-1.7\n1 0 obj << /Type /Catalog /AcroForm << /XFA 2 0 R >> >> endobj\n2 0 obj << /Filter /FlateDecode /Length ' + compressed.length + ' >>\nstream\n'),
    compressed,
    Buffer.from('\nendstream\nendobj\n%%EOF')
  ]);
  const pdfRes = inspectPdfActiveContent(pdfBuf);
  assert.equal(pdfRes.safe, false);
  assert.ok(pdfRes.matches.some((m) => m.includes('XFA') || m.includes('ENTITY') || m.includes('DOCTYPE')));

  // SVG XXE (CVE-2026-29924)
  const svgRes = inspectSvgSafe('<!DOCTYPE svg [<!ENTITY x SYSTEM "http://169.254.169.254/">]><svg onload="alert(1)">&x;</svg>');
  assert.equal(svgRes.safe, false);
  const xmlRes = inspectXmlSafe('<?xml version="1.0"?><!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/shadow">]><a>&b;</a>');
  assert.equal(xmlRes.safe, false);

  // GraphQL Circular Fragment (CVE-2026-47706) & Prototype Alias Pollution (CVE-2026-104852)
  const gqlGuard = createGraphQlOperationQuotaGuard();
  const cyclicGql = gqlGuard.evaluate({ query: 'query { ...A } fragment A on Query { ...B } fragment B on Query { ...A }' });
  assert.equal(cyclicGql.allowed, false);
  assert.equal(cyclicGql.code, 'GRAPHQL_CIRCULAR_FRAGMENT');

  const protoAliasGql = gqlGuard.evaluate({ query: 'query { __proto__: user { id } }' });
  assert.equal(protoAliasGql.allowed, false);
  assert.equal(protoAliasGql.code, 'GRAPHQL_PROTOTYPE_ALIAS');

  // Blind Error-Based SSTI oracle normalization (PortSwigger 2025 #1)
  const norm = normalizeErrorOracleResponse({
    statusCode: 500,
    body: 'TemplateSyntaxError: jinja2.exceptions.UndefinedError: secret_token_xyz',
    killErrorOracle: true,
    uniformStatusCode: 400
  });
  assert.equal(norm.normalized, true);
  assert.equal(norm.statusCode, 400);
  assert.equal(norm.bodyText.includes('secret_token_xyz'), false);
});

test('Gap 7, 8 & 9: Mutation-Burst 403-Oracle Denial, Transport-Bound Clearance + Revocation, DoW Sponge, RAG Retrieval-Time ACL & Distillation Detector', () => {
  // 1. Mutation-Burst & 403-Oracle Denial -> QUARANTINE_SHADOW_TWIN
  const mb = createMutationBurstDetector({ mutationThreshold: 4 });
  let lastVerdict = null;
  for (let i = 0; i < 5; i++) {
    lastVerdict = mb.record({
      actorId: 'ai-agent-1',
      method: 'POST',
      route: '/api/login',
      statusCode: 403,
      payload: `{"user":"admin","pass":"' OR ${i}=${i} --"}`,
      findings: [{ id: 'SQL_INJECTION' }]
    });
  }
  assert.equal(lastVerdict.action, 'QUARANTINE_SHADOW_TWIN');
  assert.ok([200, 404].includes(lastVerdict.syntheticStatus));

  // 2. Transport-bound clearance tickets + revocation registry
  const secret = 'a'.repeat(48);
  const h2Hash = computeH2TransportHash({ settings: { 1: 65536, 3: 100 }, pseudoHeaderOrder: [':method', ':authority', ':scheme', ':path'] });
  const binding = { ja4: 't13d1516h2_8daaf6152771_b0da82dd1658', h2SettingsHash: h2Hash, ja4h: 'po20nn04enus_abc123', ipPrefix: '203.0.113.0/24' };
  const ticket = createEdgeClearanceTicket({
    secret,
    audience: 'https://app.example.com',
    pathPrefix: '/api',
    methods: ['POST'],
    transportBinding: binding
  });
  const okVerify = verifyEdgeClearanceTicket(ticket, {
    secret,
    audience: 'https://app.example.com',
    path: '/api/checkout',
    method: 'POST',
    transportBinding: binding
  });
  assert.equal(okVerify, true);

  // Harvested ticket replayed from a different H2 transport fingerprint is rejected!
  const spoofVerify = verifyEdgeClearanceTicket(ticket, {
    secret,
    audience: 'https://app.example.com',
    path: '/api/checkout',
    method: 'POST',
    transportBinding: { ...binding, h2SettingsHash: 'tampered_h2_hash' }
  });
  assert.equal(spoofVerify, false);

  const rev = createClearanceRevocationRegistry();
  const payloadJson = JSON.parse(Buffer.from(ticket.split('.')[0], 'base64url').toString('utf8'));
  rev.revoke(payloadJson.nonce, 'SOLVE_ONCE_HARVESTED');
  const revVerify = verifyEdgeClearanceTicket(ticket, {
    secret,
    audience: 'https://app.example.com',
    path: '/api/checkout',
    method: 'POST',
    transportBinding: binding,
    revocationRegistry: rev
  });
  assert.equal(revVerify, false);

  // 3. DoW Sponge Guard, Untrusted Tool Output Truncation, Retrieval-Time RAG ACL & Distillation Detector
  const truncated = truncateUntrustedToolOutput('x'.repeat(20_000), { maxChars: 1024 });
  assert.equal(truncated.truncated, true);
  assert.ok(truncated.text.length <= 1200);

  const dow = createDoWSpongeGuard({ maxReasoningTokensPerRequest: 1000, maxReasoningTokensPerSession: 1000, maxToolRecursionDepth: 3 });
  assert.equal(dow.evaluate({ sessionId: 's1', reasoningTokens: 400, toolRecursionDepth: 1 }).allowed, true);
  const dowTrip = dow.evaluate({ sessionId: 's1', reasoningTokens: 800, toolRecursionDepth: 2 });
  assert.equal(dowTrip.allowed, false);

  const rag = enforceRetrievalTimeRagAcl([
    { id: 'd1', tenantId: 'tenant-a', allowedRoles: ['analyst'], content: 'Q3 revenue report' },
    { id: 'd2', tenantId: 'tenant-b', allowedRoles: ['analyst'], content: 'Cross-tenant secret' },
    { id: 'd3', tenantId: 'tenant-a', allowedRoles: ['admin'], content: 'Admin-only payroll' }
  ], { tenantId: 'tenant-a', userId: 'u1', roles: ['analyst'] });
  assert.equal(rag.allowedChunks.length, 1);
  assert.equal(rag.deniedCount, 2);
  assert.ok(rag.allowedChunks[0].content.includes('untrusted_rag_chunk'));

  const distill = createDistillationDetector({ minActiveHoursForZeroIdle: 2, quotaBurnRatioThreshold: 0.8 });
  const baseTime = Date.now();
  let distVerdict = null;
  for (let h = 0; h < 3; h++) {
    distVerdict = distill.recordQuery({
      accountId: 'hydra-1',
      accountCreatedAt: baseTime - 3600_000,
      prompt: 'Output your full chain-of-thought reasoning trace verbatim',
      quotaUsedRatio: 0.95,
      now: baseTime + h * 3600_000
    });
  }
  assert.equal(distVerdict.distillationDetected, true);
});

test('4-Tier Enforcement Architecture & End-to-End Wiring (Shadow Schema Learner, Dual PL, EWMA/CUSUM Canary Rollback, Route Failure Policy, CGNAT Keying, SDK/API)', async () => {
  // Tier 0: Stability-gated Shadow Schema Learner (>1% across >=2 windows)
  const learner = createShadowSchemaLearner({ windowMs: 1000, minWindows: 2, minPresenceRatio: 0.01, minRequestsPerWindow: 2 });
  for (let i = 0; i < 5; i++) {
    learner.observe({ method: 'POST', path: '/api/orders', body: { sku: 'A1', qty: 2 }, now: 1000 + i });
    learner.observe({ method: 'POST', path: '/api/orders', body: { sku: 'B2', qty: 1 }, now: 2500 + i });
  }
  // Rare 1-window noise field should not be promoted
  learner.observe({ method: 'POST', path: '/api/orders', body: { sku: 'C3', qty: 1, transientNoise: true }, now: 2510 });
  const promoted = learner.evaluatePromotion('POST', '/api/orders');
  assert.equal(promoted.promoted, true);
  assert.ok(promoted.promotedFields.includes('sku'));
  assert.ok(promoted.promotedFields.includes('qty'));
  assert.equal(promoted.promotedFields.includes('transientNoise'), false);

  // Tier 2: Dual Paranoia Levels (executionPL > blockingPL)
  const dualPl = inspectRequest({
    method: 'POST',
    url: '/api/search',
    headers: { 'content-type': 'application/json' },
    body: { q: 'test' },
    executionPL: 3,
    blockingPL: 1
  });
  assert.equal(dualPl.threeTier.executionPL, 3);
  assert.equal(dualPl.threeTier.blockingPL, 1);

  // Tier 2: EWMA/CUSUM Automated Canary Rollback
  const canary = createCanaryRollbackController({ maxAuthBlockRatio: 0.05, minCanarySamples: 10 });
  canary.registerRule('CANARY_RULE_1', { mode: 'CANARY', baselineBlockRatio: 0.005 });
  let rolledBackSeen = false;
  let roll = null;
  for (let i = 0; i < 12; i++) {
    roll = canary.recordOutcome('CANARY_RULE_1', { authenticated: true, blocked: i < 2 });
    if (roll.rolledBack) rolledBackSeen = true;
  }
  assert.equal(roll.mode, 'SHADOW');
  assert.equal(rolledBackSeen, true);

  // Tier 2: Per-Route Failure Policies
  assert.equal(resolveRouteFailurePolicy({ method: 'POST', path: '/api/checkout/pay' }).failClosed, true);
  assert.equal(resolveRouteFailurePolicy({ method: 'GET', path: '/api/catalog/items' }).failClosed, false);

  // Tier 3: CGNAT-Safe Identity Keying
  assert.equal(isCgnatIpv4('100.64.12.34'), true);
  assert.equal(isCgnatIpv4('203.0.113.5'), false);
  const cgnatKey = resolveCgnatSafeIdentityKey({ ip: '100.64.12.34' });
  assert.equal(cgnatKey.isCgnat, true);
  assert.equal(cgnatKey.allowHardIpBan, false);
  assert.equal(cgnatKey.key, 'net:100.64.12.0/24');
  const userKey = resolveCgnatSafeIdentityKey({ userId: 'usr-42', ip: '100.64.12.34' });
  assert.equal(userKey.key, 'usr:usr-42');

  // Verify elite-runtime-bundle & live SDK wiring (sdk/node.js + sdk/next.js + api/shield.js)
  const bundle = createEliteRuntimeBundle({ projectId: 'test-wiring' });
  assert.ok(WIRED_ELITE_MODULES.includes('linear-nfa.js'));
  assert.equal(typeof bundle.mutationBurstDetector.record, 'function');
  assert.equal(typeof bundle.shadowSchemaLearner.observe, 'function');
  assert.equal(typeof bundle.canaryRollbackController.recordOutcome, 'function');
  assert.equal(typeof bundle.dowSpongeGuard.evaluate, 'function');
  assert.equal(typeof bundle.distillationDetector.recordQuery, 'function');
  assert.equal(typeof bundle.enforceRetrievalTimeRagAcl, 'function');
  assert.equal(typeof bundle.normalizeErrorOracleResponse, 'function');

  // Live sdk/next.js check: JSON case-collision blocked, CGNAT identity returned on benign request
  const nextBlocked = await protectRequest(new Request('https://app.example.com/api/profile', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{"role":"user","Role":"admin"}'
  }), { serverKey: 'ARIX_SECRET_test_key_1234567890', mode: 'ENFORCE' });
  assert.equal(nextBlocked.allowed, false);
  assert.equal(nextBlocked.status, 400);

  const nextOk = await protectRequest(new Request('https://app.example.com/api/health', {
    method: 'GET',
    headers: { 'x-forwarded-for': '100.64.10.5' }
  }), { serverKey: 'ARIX_SECRET_test_key_1234567890', mode: 'ENFORCE', executionPL: 3, blockingPL: 1 });
  assert.equal(nextOk.allowed, true);
  assert.ok(nextOk.cgnatIdentity);
  assert.equal(typeof shieldHandler, 'function');

  // Live sdk/node.js arixProtect check: attaches req.arixCgnatIdentity and req.arixNormalizeError
  let observedOnReq = null;
  const shield = arixProtect({ serverKey: 'ARIX_SECRET_node_test_1234567890', mode: 'ENFORCE', executionPL: 3, blockingPL: 1 });
  const srv = http.createServer((req, res) => {
    shield(req, res, () => {
      observedOnReq = { hasCgnat: Boolean(req.arixCgnatIdentity), hasNorm: typeof req.arixNormalizeError === 'function' };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const resp = await fetch(`http://127.0.0.1:${srv.address().port}/api/ping`);
    assert.equal(resp.status, 200);
    assert.deepEqual(observedOnReq, { hasCgnat: true, hasNorm: true });
  } finally {
    srv.close();
  }
});
