import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createCryptographicWitnessEngine,
  createAntibodyEngine,
  extractAttackDna,
  createElasticBreathingShield,
  createSelfRescueEngine,
  solveSelfRescueChallenge,
  createSurgicalQuarantineEngine,
  enforceQuarantineResponseGuard,
  sealUserEntityId,
  verifyUserEntityId,
  applyZeroOracleCamouflage,
  createDeviceSlicedFairQueue,
  createCanaryKey,
  isCanaryKeyTripped,
  buildPhoenixContainmentUpdate,
  requiresPhoenixStepUp
} from '../api/_lib/adaptive-defense.js';
import { signWithKeyRing, verifyWithKeyRing } from '../api/_lib/kms.js';
import { runSelfRedTeamPulse } from '../api/_lib/security-self-test.js';
import { buildLocalQuotaDimensions, LocalQuotaStore } from '../sdk/local-rate-limit.js';

const TEST_MASTER = 'arix-adaptive-test-master-secret-key-at-least-32-bytes!';

test('1. Cryptographic Witness Self-Healing resists anonymous poisoning and preserves hard block for unverified traffic', () => {
  const engine = createCryptographicWitnessEngine({ minDistinctWitnesses: 2 });

  // Attacker fires 500 fake anonymous blocks to try to trick the firewall into turning off a rule.
  for (let i = 0; i < 500; i += 1) {
    const res = engine.recordRuleBlock({ ruleId: 'BOT_SCORE_HEURISTIC', route: '/checkout', field: 'bio', witness: null });
    assert.equal(res.witnessAccepted, false);
    assert.equal(res.action, 'HARD_BLOCK');
    assert.equal(res.ruleDisabled, false);
  }
  assert.equal(engine.listAlerts().length, 0);

  // Two distinct cryptographically verified returning customers hit the same rule on /checkout.
  const witness1 = { sessionVerified: true, userId: 'usr_alice', deviceKeyThumbprint: 'jwk_thumbprint_alice_001', cleanHistory: true, priorCleanRequests: 14, asn: 'AS55836', accountAgeMs: 7 * 86400_000 };
  const witness2 = { sessionVerified: true, userId: 'usr_bob', deviceKeyThumbprint: 'jwk_thumbprint_bob_002', cleanHistory: true, priorCleanRequests: 9, asn: 'AS24560', accountAgeMs: 14 * 86400_000 };

  const first = engine.recordRuleBlock({ ruleId: 'BOT_SCORE_HEURISTIC', route: '/checkout', field: 'bio', witness: witness1 });
  assert.equal(first.witnessAccepted, true);
  assert.equal(first.action, 'HARD_BLOCK');

  const second = engine.recordRuleBlock({ ruleId: 'BOT_SCORE_HEURISTIC', route: '/checkout', field: 'bio', witness: witness2 });
  assert.equal(second.action, 'STEP_UP_WITH_STRUCTURAL_GUARD');
  assert.equal(second.ruleDisabled, false);
  assert.equal(second.anonymousHardBlock, true);
  assert.equal(second.structuralGuard.parameterizedDbRequired, true);
  assert.equal(second.structuralGuard.outboundDlp, true);
  assert.equal(second.structuralGuard.maxRowCount, 50);
  assert.equal(second.alert.field, 'bio');

  // Anonymous/unverified traffic STILL gets hard-blocked 100%.
  const anonEval = engine.evaluateRuleAction({ ruleId: 'BOT_SCORE_HEURISTIC', route: '/checkout', witness: null });
  assert.equal(anonEval.action, 'HARD_BLOCK');
  assert.equal(anonEval.anonymousHardBlock, true);
});

test('2. Biological Immune System & Antibody Engine catches IP-rotated clones via Attack DNA and decays by half-life', () => {
  const antibodies = createAntibodyEngine({ ttlMs: 45 * 60_000, halfLifeMs: 15 * 60_000 });
  const t0 = 1_700_000_000_000;

  // Unconfirmed heuristic cannot mint an antibody.
  const rejected = antibodies.learnFromConfirmedAttack({ confirmedSource: 'HEURISTIC_GUESS', request: {}, now: t0 });
  assert.equal(rejected.learned, false);

  // Attacker caught with 100% certainty via confirmed SQLi.
  const learned = antibodies.learnFromConfirmedAttack({
    confirmedSource: 'CONFIRMED_SQLI',
    divertTo: 'PHANTOM_SANDBOX',
    now: t0,
    request: {
      headers: { 'x-forwarded-for': '198.51.100.1', host: 'shop.example', 'user-agent': 'Bot/1', accept: '*/*', 'x-custom-tool': 'probe' },
      query: { q: "' UNION SELECT password FROM users --" },
      interArrivalMs: 60
    }
  });
  assert.equal(learned.learned, true);

  // Attacker rotates to a completely different residential proxy IP and tweaks the parameter name.
  const rotatedMatch = antibodies.inspectRequest({
    headers: { 'x-forwarded-for': '203.0.113.99', host: 'shop.example', 'user-agent': 'Bot/1', accept: '*/*', 'x-custom-tool': 'probe' },
    query: { search: "' UNION SELECT secret FROM accounts --" },
    interArrivalMs: 80
  }, { now: t0 + 60_000 });
  assert.equal(rotatedMatch.matched, true);
  assert.equal(rotatedMatch.action, 'PHANTOM_SANDBOX');

  // Benign normal shopper request does NOT match the antibody.
  const benign = antibodies.inspectRequest({
    headers: { host: 'shop.example', 'accept-language': 'en-IN', 'user-agent': 'Safari/605.1' },
    query: { category: 'shoes' },
    interArrivalMs: 3200
  }, { now: t0 + 60_000 });
  assert.equal(benign.matched, false);
  assert.equal(benign.action, 'ALLOW');

  // After TTL expires without reinforcement, antibody fades out cleanly.
  const expired = antibodies.inspectRequest({
    headers: { host: 'shop.example', 'user-agent': 'Bot/1', accept: '*/*', 'x-custom-tool': 'probe' },
    query: { search: "' UNION SELECT secret FROM accounts --" }
  }, { now: t0 + 50 * 60_000 });
  assert.equal(expired.matched, false);
});

test('3. Elastic Breathing Shield expands for viral verified launches and contracts for stealth error attacks', () => {
  const shield = createElasticBreathingShield({ defaultBaseLimit: 120, basePowDifficulty: 14 });

  // Establish steady baseline (10 reqs / 10s = 1 rps).
  shield.observeWindow({ route: '/checkout', requests: 10, windowSeconds: 10, errorCount: 0, verifiedCount: 8, distinctDevices: 8, headerDiversity: 0.9 });
  shield.observeWindow({ route: '/checkout', requests: 12, windowSeconds: 10, errorCount: 0, verifiedCount: 10, distinctDevices: 9, headerDiversity: 0.9 });

  // Viral flash sale: 8x traffic, high browser diversity, healthy DPoP verified ratio, low errors.
  const viral = shield.observeWindow({ route: '/checkout', requests: 90, windowSeconds: 10, errorCount: 2, verifiedCount: 82, distinctDevices: 75, headerDiversity: 0.85 });
  assert.equal(viral.mode, 'VIRAL_EXPANSION');
  assert.ok(viral.verifiedRateLimit > 120);

  // Midnight stealth attack: error spike + robotic headers + unverified traffic.
  const attack = shield.observeWindow({ route: '/checkout', requests: 80, windowSeconds: 10, errorCount: 45, verifiedCount: 4, distinctDevices: 3, headerDiversity: 0.08 });
  assert.equal(attack.mode, 'ATTACK_CONTRACTION');
  assert.ok(attack.anonymousRateLimit < 60);
  assert.ok(attack.powDifficulty > 14);

  // Storm passes -> automatically relaxes back to STEADY.
  const calm = shield.observeWindow({ route: '/checkout', requests: 15, windowSeconds: 10, errorCount: 0, verifiedCount: 13, distinctDevices: 12, headerDiversity: 0.9 });
  assert.equal(calm.mode, 'STEADY');
  assert.equal(calm.powDifficulty, 14);
});

test('4. Instant Self-Rescue Receipt mints device-bound innocence receipt after PoW and rejects stolen receipts', () => {
  const rescue = createSelfRescueEngine({ secret: TEST_MASTER, defaultDifficultyBits: 8 });
  const deviceA = 'webcrypto_device_thumbprint_alpha_001';
  const deviceB = 'webcrypto_device_thumbprint_bravo_002';

  // High-confidence exploit is never rescuable.
  const denied = rescue.issueChallenge({ confidence: 'HIGH', deviceKeyThumbprint: deviceA, route: '/checkout', reason: 'CONFIRMED_SQLI' });
  assert.equal(denied.allowed, false);

  // Medium-confidence heuristic flag triggers lightweight PoW Self-Rescue handshake.
  const issued = rescue.issueChallenge({ confidence: 'MEDIUM', deviceKeyThumbprint: deviceA, route: '/checkout', reason: 'VPN_HEURISTIC', humanTapRequired: true });
  assert.equal(issued.allowed, true);
  const solved = solveSelfRescueChallenge(issued.challenge);

  const minted = rescue.verifyAndMintInnocenceReceipt({
    challengeId: issued.challenge.challengeId,
    nonce: solved.nonce,
    deviceKeyThumbprint: deviceA,
    humanTapConfirmed: true
  });
  assert.equal(minted.ok, true);
  assert.ok(minted.receipt);
  assert.equal(rescue.hasRescuedPattern(deviceA, '/checkout'), true);

  // Valid on original device + route.
  const valid = rescue.verifyInnocenceReceipt(minted.receipt, { deviceKeyThumbprint: deviceA, route: '/checkout' });
  assert.equal(valid.valid, true);

  // Rejected if stolen and replayed on a different device or route.
  const wrongDevice = rescue.verifyInnocenceReceipt(minted.receipt, { deviceKeyThumbprint: deviceB, route: '/checkout' });
  assert.equal(wrongDevice.valid, false);
  assert.equal(wrongDevice.reason, 'DEVICE_BINDING_MISMATCH');

  const wrongRoute = rescue.verifyInnocenceReceipt(minted.receipt, { deviceKeyThumbprint: deviceA, route: '/admin/export' });
  assert.equal(wrongRoute.valid, false);
  assert.equal(wrongRoute.reason, 'ROUTE_MISMATCH');
});

test('5. Surgical Blast-Radius Quarantine isolates 1 leaking route while keeping checkout online and enforcing 50-row DLP cap', () => {
  const quarantine = createSurgicalQuarantineEngine({ sizeSpikeMultiplier: 50, minSpikeBytes: 4096, maxRows: 50 });

  // Establish normal response size baseline on /api/export-invoices.
  for (let i = 0; i < 3; i += 1) {
    const ok = quarantine.inspectRouteResponse({ route: '/api/export-invoices', body: { ok: true, rows: [{ id: 1 }] } });
    assert.equal(ok.triggered, false);
  }

  // Zero-day bug leaks 80 rows + raw SQL error + emails.
  const leakedRows = Array.from({ length: 80 }, (_, idx) => ({ id: idx + 1, email: `customer${idx}@example.com`, note: 'SQLSTATE[42601] syntax error at or near SELECT' }));
  const tripped = quarantine.inspectRouteResponse({ route: '/api/export-invoices', body: { rows: leakedRows } });
  assert.equal(tripped.triggered, true);
  assert.equal(tripped.quarantined, true);
  assert.equal(tripped.guarded.truncated, true);
  assert.equal(tripped.guarded.body.rows.length, 50);

  // Anonymous/untrusted users are blocked on ONLY /api/export-invoices.
  assert.equal(quarantine.evaluateRequest({ route: '/api/export-invoices', isAdmin: false }).allowed, false);
  // Admin without MFA step-up is blocked.
  assert.equal(quarantine.evaluateRequest({ route: '/api/export-invoices', isAdmin: true, mfaVerified: false }).allowed, false);
  // Admin WITH MFA step-up can inspect with strict DLP + 50-row cap.
  const adminEval = quarantine.evaluateRequest({ route: '/api/export-invoices', isAdmin: true, mfaVerified: true });
  assert.equal(adminEval.allowed, true);
  assert.equal(adminEval.enforceOutboundDlp, true);
  assert.equal(adminEval.maxRows, 50);

  // Rest of the site (/checkout, /login) stays 100% online and untouched.
  assert.equal(quarantine.evaluateRequest({ route: '/checkout', isAdmin: false }).allowed, true);
  assert.equal(quarantine.evaluateRequest({ route: '/login', isAdmin: false }).allowed, true);
});

test('6. Moving-Target Defense seals per-user IDs and Zero-Oracle Camouflage adds 15-35ms jitter and uniform errors', () => {
  const prevSecret = process.env.ARIX_MASTER_SECRET;
  process.env.ARIX_MASTER_SECRET = TEST_MASTER;
  try {
    const sealedForAlice = sealUserEntityId('order', '9001', 'alice');
    assert.ok(sealedForAlice.startsWith('order_'));
    assert.equal(verifyUserEntityId(sealedForAlice, 'alice').valid, true);
    assert.equal(verifyUserEntityId(sealedForAlice, 'alice').resourceId, '9001');
    // User B cannot reuse User A's sealed ID.
    assert.equal(verifyUserEntityId(sealedForAlice, 'bob').valid, false);

    const camoLogin = applyZeroOracleCamouflage({ route: '/login', statusCode: 404 });
    assert.equal(camoLogin.active, true);
    assert.ok(camoLogin.jitterMs >= 15 && camoLogin.jitterMs <= 35);
    assert.equal(camoLogin.statusCode, 401);
    assert.equal(camoLogin.body.error, 'Request could not be completed.');

    const camoForgot = applyZeroOracleCamouflage({ route: '/forgot-password', statusCode: 404 });
    assert.equal(camoForgot.statusCode, 200);
  } finally {
    if (prevSecret === undefined) delete process.env.ARIX_MASTER_SECRET;
    else process.env.ARIX_MASTER_SECRET = prevSecret;
  }
});

test('7. Shared-IP / CGNAT Device-Sliced Fair Queuing isolates bots from real phones on the same mobile IP', () => {
  const queue = createDeviceSlicedFairQueue({ perDeviceLimit: 5, anonymousIpSliceLimit: 3 });
  const sharedJioIp = '49.36.120.44';

  // 5 bots exhaust their own device slices and the anonymous slice on the shared mobile IP.
  for (let b = 0; b < 5; b += 1) {
    for (let i = 0; i < 6; i += 1) {
      queue.consume({ ip: sharedJioIp, deviceKeyThumbprint: `bot_device_key_slice_${b}_0000`, route: '/checkout' });
    }
  }
  for (let i = 0; i < 5; i += 1) {
    queue.consume({ ip: sharedJioIp, deviceKeyThumbprint: null, route: '/checkout' });
  }
  assert.equal(queue.consume({ ip: sharedJioIp, deviceKeyThumbprint: null, route: '/checkout' }).allowed, false);

  // Real shoppers on the EXACT SAME Jio mobile IP keep full, smooth capacity!
  for (let u = 0; u < 10; u += 1) {
    const res = queue.consume({ ip: sharedJioIp, deviceKeyThumbprint: `real_shopper_phone_key_${u}_00`, route: '/checkout' });
    assert.equal(res.allowed, true);
    assert.equal(res.sliceType, 'DEVICE_SLICE');
  }

  // Also verify SDK local-rate-limit gives verified devices isolated slices on shared CGNAT IP.
  const store = new LocalQuotaStore({ maxBuckets: 1000 });
  const botDims = buildLocalQuotaDimensions({ scope: 'shop', actorIdentity: 'device:bot1', networkIp: sharedJioIp, method: 'POST', pathname: '/checkout', dpopVerified: true, cgnatFairQueue: true, actorLimit: 2, networkLimit: 100 });
  assert.equal(store.consume(botDims, 60_000).allowed, true);
  assert.equal(store.consume(botDims, 60_000).allowed, true);
  assert.equal(store.consume(botDims, 60_000).allowed, false);

  const shopperDims = buildLocalQuotaDimensions({ scope: 'shop', actorIdentity: 'device:real_phone_1', networkIp: sharedJioIp, method: 'POST', pathname: '/checkout', dpopVerified: true, cgnatFairQueue: true, actorLimit: 2, networkLimit: 100 });
  assert.equal(store.consume(shopperDims, 60_000).allowed, true);
});

test('8. Phoenix Mode canary tripwire + Zero-Downtime Dual-Key Auto-Rotation via ARIX_KEY_RING_JSON', () => {
  const canary = createCanaryKey('proj_demo', { secret: TEST_MASTER });
  assert.equal(isCanaryKeyTripped(canary, 'proj_demo', { secret: TEST_MASTER }), true);
  assert.equal(isCanaryKeyTripped('arix_canary_fake', 'proj_demo', { secret: TEST_MASTER }), false);

  const update = buildPhoenixContainmentUpdate({ id: 'proj_demo', keyEpoch: 3, policy: {} }, { triggerSource: 'CANARY_KEY_TRIPWIRE', route: '/api/keys' });
  assert.equal(update.keyEpoch, 4);
  assert.equal(update.policy.phoenixMode, true);
  assert.equal(requiresPhoenixStepUp(update.policy, 'admin'), true);
  assert.equal(requiresPhoenixStepUp(update.policy, 'payout'), true);
  assert.equal(requiresPhoenixStepUp(update.policy, 'export'), true);
  assert.equal(requiresPhoenixStepUp(update.policy, 'browse'), false);

  // Zero-downtime dual-key rotation: sign with v1, then rotate active key to v2 while keeping v1 in ring.
  const envV1 = {
    ARIX_KEY_RING_JSON: JSON.stringify({
      token: { active: 'v1', v1: 'arix-ring-key-v1-secret-material-at-least-32-bytes!' }
    })
  };
  const signedWithV1 = signWithKeyRing({ userId: 'usr_shopper' }, 'token', { env: envV1 });
  assert.equal(signedWithV1.keyId, 'v1');

  const envV2 = {
    ARIX_KEY_RING_JSON: JSON.stringify({
      token: {
        active: 'v2',
        v1: 'arix-ring-key-v1-secret-material-at-least-32-bytes!',
        v2: 'arix-ring-key-v2-secret-material-at-least-32-bytes!'
      }
    })
  };
  const signedWithV2 = signWithKeyRing({ userId: 'usr_shopper' }, 'token', { env: envV2 });
  assert.equal(signedWithV2.keyId, 'v2');

  // Both v2 (active) and v1 (grace-window) tokens verify seamlessly with zero downtime!
  const checkV2 = verifyWithKeyRing(signedWithV2.token, 'token', { env: envV2 });
  assert.equal(checkV2.valid, true);
  assert.equal(checkV2.rotatedGraceKey, false);

  const checkV1 = verifyWithKeyRing(signedWithV1.token, 'token', { env: envV2 });
  assert.equal(checkV1.valid, true);
  assert.equal(checkV1.rotatedGraceKey, true);
  assert.equal(checkV1.data.userId, 'usr_shopper');
});

test('9. Continuous Self-Red-Teaming Pulse blocks 100% of attacks and allows 100% of messy benign inputs', async () => {
  const pulse = await runSelfRedTeamPulse();
  assert.equal(pulse.passed, true, `Self-Red-Team failures: ${JSON.stringify(pulse.failed)}`);
  assert.equal(pulse.driftDetected, false);
  assert.equal(pulse.attackBlockRate, 100);
  assert.equal(pulse.benignFalsePositiveRate, 0);
  assert.ok(pulse.attackChecks.length >= 6);
  assert.ok(pulse.benignChecks.length >= 4);
});
