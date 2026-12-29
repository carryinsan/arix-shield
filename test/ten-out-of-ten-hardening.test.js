import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

import {
  createCryptographicWitnessEngine,
  createSelfRescueEngine,
  solveSelfRescueChallenge,
  createAntibodyEngine,
  createSurgicalQuarantineEngine,
  createAdaptiveStateSync,
  createZeroRedisPreFilter,
  createBatchedTelemetryWriter
} from '../api/_lib/adaptive-defense.js';
import {
  createWebSocketSseGuard,
  createStreamingUploadInspector,
  verifyInboundWebhook,
  createPasswordSprayDetector
} from '../api/_lib/surface-guards.js';
import { LocalQuotaStore } from '../sdk/local-rate-limit.js';
import { inspectRequest } from '../api/_lib/waf-engine.js';
import { arixProtect } from '../sdk/node.js';

const TEST_SECRET = 'arix-10of10-test-master-secret-at-least-32-bytes!';

test('10/10 #1: adaptive-defense fails closed in production when no >=32-byte secret is configured', () => {
  assert.throws(
    () => createSelfRescueEngine({ env: { NODE_ENV: 'production' } }),
    /required in production/i
  );
  const okEngine = createSelfRescueEngine({ env: { NODE_ENV: 'production', ARIX_TOKEN_SIGNING_KEY: TEST_SECRET } });
  assert.ok(okEngine);
});

test('10/10 #2: Witness Self-Healing anti-poisoning blocks structural rules, fresh signups, and single-ASN collusion', () => {
  const engine = createCryptographicWitnessEngine({ minDistinctWitnesses: 2, minDistinctAsns: 2, minAccountAgeMs: 24 * 3600_000 });
  const agedA = { sessionVerified: true, userId: 'u1', deviceKeyThumbprint: 'dev_thumb_alpha_0001', cleanHistory: true, priorCleanRequests: 10, asn: 'AS55836', accountAgeMs: 48 * 3600_000 };
  const agedB = { sessionVerified: true, userId: 'u2', deviceKeyThumbprint: 'dev_thumb_bravo_0002', cleanHistory: true, priorCleanRequests: 12, asn: 'AS55836', accountAgeMs: 48 * 3600_000 };
  const freshSignup = { sessionVerified: true, userId: 'u3', deviceKeyThumbprint: 'dev_thumb_charlie_03', cleanHistory: true, priorCleanRequests: 1, asn: 'AS24560', accountAgeMs: 60_000 };

  // Critical structural rule (SQLi) can NEVER be softened, even by verified witnesses.
  const sqli = engine.recordRuleBlock({ ruleId: 'SQLI_UNION', route: '/checkout', witness: agedA });
  assert.equal(sqli.witnessAccepted, false);
  assert.equal(sqli.reason, 'CRITICAL_STRUCTURAL_RULE_CANNOT_BE_SOFTENED');

  // Fresh signup (<24h) is rejected as a witness.
  const fresh = engine.recordRuleBlock({ ruleId: 'VPN_RISK_SCORE', route: '/checkout', witness: freshSignup });
  assert.equal(fresh.witnessAccepted, false);

  // Two accounts on the SAME ASN cannot trigger self-healing.
  engine.recordRuleBlock({ ruleId: 'VPN_RISK_SCORE', route: '/checkout', witness: agedA });
  const sameAsn = engine.recordRuleBlock({ ruleId: 'VPN_RISK_SCORE', route: '/checkout', witness: agedB });
  assert.equal(sameAsn.action, 'HARD_BLOCK');

  // Second distinct ASN triggers safe step-up downgrade for verified witnesses only.
  const agedOtherAsn = { ...agedB, userId: 'u4', deviceKeyThumbprint: 'dev_thumb_delta_0004', asn: 'AS24560' };
  const healed = engine.recordRuleBlock({ ruleId: 'VPN_RISK_SCORE', route: '/checkout', witness: agedOtherAsn });
  assert.equal(healed.action, 'STEP_UP_WITH_STRUCTURAL_GUARD');
});

test('10/10 #3: Self-Rescue Receipt is single-use, 60s TTL, and bound to exact method + JSON key shape + device key', () => {
  const rescue = createSelfRescueEngine({ secret: TEST_SECRET, defaultDifficultyBits: 8 });
  const dev = 'webcrypto_device_thumbprint_strict_01';
  const issued = rescue.issueChallenge({
    confidence: 'MEDIUM',
    deviceKeyThumbprint: dev,
    route: '/checkout',
    method: 'POST',
    bodyKeys: ['amount', 'currency'],
    reason: 'HEURISTIC_VPN'
  });
  const solved = solveSelfRescueChallenge(issued.challenge);
  const minted = rescue.verifyAndMintInnocenceReceipt({ challengeId: issued.challenge.challengeId, nonce: solved.nonce, deviceKeyThumbprint: dev });
  assert.equal(minted.ok, true);

  // Wrong HTTP method fails.
  assert.equal(rescue.verifyInnocenceReceipt(minted.receipt, { deviceKeyThumbprint: dev, route: '/checkout', method: 'DELETE', bodyKeys: ['amount', 'currency'] }).reason, 'METHOD_MISMATCH');
  // Altered JSON key shape fails.
  assert.equal(rescue.verifyInnocenceReceipt(minted.receipt, { deviceKeyThumbprint: dev, route: '/checkout', method: 'POST', bodyKeys: ['amount', 'currency', 'isAdmin'] }).reason, 'KEY_SHAPE_MISMATCH');
  // Exact match passes once.
  assert.equal(rescue.verifyInnocenceReceipt(minted.receipt, { deviceKeyThumbprint: dev, route: '/checkout', method: 'POST', bodyKeys: ['currency', 'amount'] }).valid, true);
  // Single-use replay fails on second use!
  assert.equal(rescue.verifyInnocenceReceipt(minted.receipt, { deviceKeyThumbprint: dev, route: '/checkout', method: 'POST', bodyKeys: ['amount', 'currency'] }).reason, 'RECEIPT_REPLAY_DETECTED');
});

test('10/10 #4: Serverless Redis snapshot sync, Zero-Redis Pre-Filter, and 5s Batched Telemetry Writer', async () => {
  const fakeRedis = new Map();
  const ab = createAntibodyEngine();
  const sq = createSurgicalQuarantineEngine();
  ab.learnFromConfirmedAttack({
    confirmedSource: 'CONFIRMED_SQLI',
    request: { headers: { host: 'shop.test', 'user-agent': 'BadBot/1' }, query: { id: "' OR 1=1 --" } }
  });
  const sync = createAdaptiveStateSync({
    projectId: 'proj_sync',
    antibodyEngine: ab,
    quarantineEngine: sq,
    redisGet: async (k) => fakeRedis.get(k) || null,
    redisSet: async (k, v) => { fakeRedis.set(k, v); }
  });
  const pushed = await sync.pushSnapshot({ force: true });
  assert.equal(pushed.synced, true);
  assert.equal(pushed.antibodies, 1);
  const pulled = await sync.pullSnapshot();
  assert.equal(pulled.loaded, true);
  assert.equal(pulled.snapshot.antibodies.length, 1);

  const pre = createZeroRedisPreFilter({ antibodyEngine: ab, quarantineEngine: sq });
  pre.blockSubnet('198.51.100.0/24');
  assert.equal(pre.inspectBeforeRedis({ subnet: '198.51.100.0/24' }).dropBeforeRedis, true);
  assert.equal(pre.inspectBeforeRedis({ headers: { host: 'shop.test', 'user-agent': 'BadBot/1' }, query: { q: "' OR 1=1 --" } }).reason, 'ANTIBODY_DNA_DIVERT');

  const flushedBatches = [];
  const batcher = createBatchedTelemetryWriter({ flushFn: async (b) => flushedBatches.push(b), flushIntervalMs: 5000, maxBatchSize: 3 });
  await batcher.enqueue({ type: 'req' }, 1000);
  await batcher.enqueue({ type: 'req' }, 1100);
  assert.equal(flushedBatches.length, 0);
  await batcher.enqueue({ type: 'req' }, 1200);
  assert.equal(flushedBatches.length, 1);
  assert.equal(flushedBatches[0].length, 3);
});

test('10/10 #5: Two-Lane LocalQuotaStore keeps authenticated shoppers online even when bots fill anonymous lane 100%', () => {
  const store = new LocalQuotaStore({ maxBuckets: 3, priorityMaxBuckets: 10 });
  // Bots saturate the anonymous lane to 100% capacity.
  for (let i = 0; i < 3; i += 1) {
    assert.equal(store.consume([{ key: `anon:bot:${i}`, limit: 5 }], 60_000).allowed, true);
  }
  assert.equal(store.consume([{ key: 'anon:bot:overflow', limit: 5 }], 60_000).allowed, false);

  // Real logged-in shopper in the reserved priority lane checks out smoothly!
  const shopper = store.consume([{ key: 'auth:shopper:alice', limit: 60 }], 60_000, 1, Date.now(), { priority: true });
  assert.equal(shopper.allowed, true);
  assert.equal(store.priorityLaneSize, 1);
});

test('10/10 #6: WebSocket/SSE Guard, Streaming Upload Inspector, Webhook Fortress, and Password Spray Detector', async () => {
  // WebSocket/SSE Guard
  const wsGuard = createWebSocketSseGuard({ allowedOrigins: ['https://app.example.com'], maxFramesPerMinute: 2, maxMessageBytes: 1024, idleTimeoutMs: 5000 });
  assert.equal((await wsGuard.authorizeHandshake({ connectionId: 'c1', origin: 'https://evil.example', actorId: 'u1' })).allowed, false);
  assert.equal((await wsGuard.authorizeHandshake({ connectionId: 'c1', origin: 'https://app.example.com', actorId: 'u1', now: 1000 })).allowed, true);
  assert.equal(wsGuard.inspectFrame({ connectionId: 'c1', byteLength: 2048, now: 1100 }).reason, 'MESSAGE_TOO_LARGE');
  assert.equal(wsGuard.inspectFrame({ connectionId: 'c1', byteLength: 100, now: 1100 }).allowed, true);
  assert.equal(wsGuard.inspectFrame({ connectionId: 'c1', byteLength: 100, now: 1200 }).allowed, true);
  assert.equal(wsGuard.inspectFrame({ connectionId: 'c1', byteLength: 100, now: 1300 }).reason, 'FRAME_RATE_LIMIT_EXCEEDED');
  assert.deepEqual(wsGuard.sweepIdle(10_000), ['c1']);

  // Streaming Upload Inspector (>256 KB PDF, polyglot/mismatch rejection, SVG script stripping)
  const pdfInspector = createStreamingUploadInspector({ filename: 'invoice.pdf', claimedMime: 'application/pdf', maxBytes: 5 * 1024 * 1024 });
  assert.equal(pdfInspector.pushChunk(Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n')).allowed, true);
  assert.equal(pdfInspector.pushChunk(Buffer.alloc(300 * 1024, 0x20)).allowed, true);
  const pdfDone = pdfInspector.finalize();
  assert.equal(pdfDone.allowed, true);
  assert.equal(pdfDone.detectedKind, 'pdf');

  const fakeJpg = createStreamingUploadInspector({ filename: 'avatar.jpg', claimedMime: 'image/jpeg' });
  assert.equal(fakeJpg.pushChunk(Buffer.from('%PDF-1.7\nmalicious mismatch')).reason, 'FILENAME_MAGIC_MISMATCH');

  const svgInspector = createStreamingUploadInspector({ filename: 'icon.svg', claimedMime: 'image/svg+xml' });
  svgInspector.pushChunk(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>evil()</script><circle r="5"/></svg>'));
  const svgDone = svgInspector.finalize();
  assert.equal(svgDone.allowed, true);
  assert.ok(!svgDone.sanitizedSvg.includes('<script'));
  assert.ok(!svgDone.sanitizedSvg.includes('onload'));

  // Inbound Payment & SaaS Webhook Fortress (Stripe + Razorpay)
  const rawBody = JSON.stringify({ event: 'payment.captured', amount: 49900 });
  const rzpSecret = 'rzp_webhook_secret_12345';
  const rzpSig = createHmac('sha256', rzpSecret).update(rawBody).digest('hex');
  const rzpOk = verifyInboundWebhook({ provider: 'razorpay', rawBody, headers: { 'x-razorpay-signature': rzpSig }, secret: rzpSecret });
  assert.equal(rzpOk.verified, true);
  assert.equal(rzpOk.bypassWafAndBotChecks, true);
  assert.equal(verifyInboundWebhook({ provider: 'razorpay', rawBody, headers: { 'x-razorpay-signature': 'tampered' }, secret: rzpSecret }).verified, false);

  // Auto-wired inside arixProtect()
  let nextCalled = false;
  const mw = arixProtect({ serverKey: 'ARIX_SECRET_123456789012345678901234', webhooks: { '/webhooks/razorpay': { provider: 'razorpay', secret: rzpSecret } } });
  const req = { method: 'POST', url: '/webhooks/razorpay', headers: { 'x-razorpay-signature': rzpSig }, rawBody: Buffer.from(rawBody) };
  const res = { statusCode: 200, setHeader() {}, end() {} };
  await mw(req, res, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  assert.equal(req.arixWebhook.provider, 'razorpay');

  // Privacy-Preserving Distributed Password Spraying Detector
  const spray = createPasswordSprayDetector({ accountThreshold: 5, subnetThreshold: 3 });
  let lastSpray;
  for (let i = 0; i < 5; i += 1) {
    lastSpray = spray.recordFailedLogin({ password: 'Summer2026!', accountId: `user${i}@example.com`, ip: `203.0.${i + 1}.10` });
  }
  assert.equal(lastSpray.sprayDetected, true);
  assert.equal(lastSpray.action, 'STEP_UP_OR_POW_CHALLENGE');
});

test('10/10 #7: WAF zero-FP upgrades and browser client clock-skew / Luhn / PoP / SSO-host coverage', async () => {
  // Expanded rich-text fields allow normal English sentences
  const reviewOk = inspectRequest({
    method: 'POST',
    url: '/api/reviews',
    headers: { 'content-type': 'application/json' },
    body: { reviewText: 'Select the best union plan from the menu', support_note: "O'Reilly's order -- delivered" },
    production: true
  });
  assert.equal(reviewOk.allowed, true);

  // Safe dotted keys allowed when allowSafeDottedKeys: true, while dangerous dotted keys stay blocked
  const safeDotted = inspectRequest({
    method: 'POST',
    url: '/api/i18n',
    headers: { 'content-type': 'application/json' },
    body: { 'en.US': 'Hello', 'user.name': 'Aarav', 'address.zip': '384265' },
    allowSafeDottedKeys: true,
    production: true
  });
  assert.equal(safeDotted.allowed, true);

  const dangerousDotted = inspectRequest({
    method: 'POST',
    url: '/api/i18n',
    headers: { 'content-type': 'application/json' },
    body: { 'a.__proto__.isAdmin': true },
    allowSafeDottedKeys: true,
    production: true
  });
  assert.equal(dangerousDotted.allowed, false);

  // Browser client script includes X-Arix-Server-Time, Luhn check, _arix_pop, and SSO/Indian payment hosts
  const clientSrc = await readFile(join(process.cwd(), 'public/arix-client.js'), 'utf8');
  assert.ok(clientSrc.includes('x-arix-server-time'));
  assert.ok(clientSrc.includes('isLuhnValid'));
  assert.ok(clientSrc.includes('_arix_pop'));
  assert.ok(clientSrc.includes('payu.in'));
  assert.ok(clientSrc.includes('phonepe.com'));
  assert.ok(clientSrc.includes('cashfree.com'));
  assert.ok(clientSrc.includes('auth0.com'));
});
