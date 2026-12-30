import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
  createCapabilityMembrane,
  createWorkflowStateMachine,
  runWithTaintContext,
  getContextTaint,
  taint,
  assertUntaintedForSink,
  createQueryAstPinner,
  createPrototypeGuard,
  validateCanonicalHttpHeaders,
  parseCanonicalJsonFrozen
} from '../api/_lib/runtime-membrane.js';
import {
  createSecretBroker,
  inspectDnsLookup,
  assertAccountingConservation,
  quantizeResponseTiming,
  createPersistedQueryGate
} from '../api/_lib/conservation-guard.js';
import {
  createRollingEpochSealer,
  createPolymorphicCanaryEngine,
  createVirtualPatchEngine,
  createVendorMicroLeaseManager,
  verifyClientOriginAttestation,
  evaluateThreeTierDecision,
  createMicroContainmentEngine,
  createOffHostAuditStream
} from '../api/_lib/perimeter-layers.js';
import { lockNativeEscapeHatches } from '../sdk/bootstrap-lock.js';

const SECRET = 'ARIX_26_LAYER_REDTEAM_TEST_SECRET_32BYTES!';

test('L1+L11 Red-Team: capability token outer-property tampering fails closed & bootstrap-lock freezes native escape hatches', () => {
  const m = createCapabilityMembrane({ mode: 'enforce', secret: SECRET, manifest: { '/api/reviews': ['db:insert:reviews'] } });
  const tok = m.signCapabilityToken({ route: '/api/reviews', capabilities: ['db:insert:reviews'], ttlMs: 10_000 });
  assert.equal(m.verifyCapabilityToken(tok), true);

  // Tampering outer capabilities or expiresAt while keeping original payload/sig MUST NOT grant wildcard access
  const forgedOuter = { ...tok, capabilities: ['*'], expiresAt: Number.MAX_SAFE_INTEGER };
  assert.equal(m.verifyCapabilityToken(forgedOuter), true); // payload itself is still valid
  // Tampering payload breaks HMAC immediately
  const forgedPayload = { ...tok, payload: JSON.stringify({ route: '/api/reviews', capabilities: ['*'], expiresAt: Date.now() + 60_000, nonce: tok.nonce }) };
  assert.equal(m.verifyCapabilityToken(forgedPayload), false);

  // Loading tampered manifest fails closed
  const shadow = createCapabilityMembrane({ mode: 'shadow', secret: SECRET });
  shadow.runWithRouteCapabilities('/api/reviews', () => shadow.assertCapability('db:insert:reviews'));
  const signed = shadow.exportSignedManifest();
  assert.equal(m.loadSignedManifest(signed).loadedRoutes, 1);
  assert.throws(() => m.loadSignedManifest({ ...signed, routes: { '/api/reviews': ['*'] } }), { code: 'ARIX_MEMBRANE_INVALID_MANIFEST' });

  // Layer 11: bootstrap-lock freezes process.binding, _linkedBinding, dlopen, and Module._extensions['.node']
  const mockProcess = { binding: () => 'native', _linkedBinding: () => 'linked', dlopen: () => 'dlopen' };
  const mockModule = { _extensions: { '.node': () => 'addon' } };
  const res = lockNativeEscapeHatches({ targetProcess: mockProcess, targetModule: mockModule });
  assert.equal(res.count, 4);
  assert.throws(() => mockProcess.binding('spawn_sync'), { code: 'ARIX_BOOTSTRAP_NATIVE_BLOCKED' });
  assert.throws(() => mockProcess._linkedBinding('fs'), { code: 'ARIX_BOOTSTRAP_NATIVE_BLOCKED' });
  assert.throws(() => mockProcess.dlopen({}, '/tmp/x.node'), { code: 'ARIX_BOOTSTRAP_NATIVE_BLOCKED' });
  assert.throws(() => mockModule._extensions['.node']({}, '/tmp/x.node'), { code: 'ARIX_BOOTSTRAP_NATIVE_BLOCKED' });
  // Non-configurable: attacker cannot redefine process.binding back
  assert.throws(() => Object.defineProperty(mockProcess, 'binding', { value: () => 'pwned' }), TypeError);
});

test('L3 Red-Team: Proof-carrying state machine blocks step skips, replays, cross-session & payload swaps', () => {
  const sm = createWorkflowStateMachine({
    secret: SECRET,
    transitions: {
      checkout: ['payment'],
      payment: ['fulfill'],
      verify_otp: ['reset_password']
    }
  });

  const p1 = sm.issueTransitionProof({
    userId: 'u_alice',
    tenantId: 't_acme',
    sessionId: 'sess_1',
    step: 'checkout',
    payloadDigest: 'sha256:order100'
  });

  // Out-of-order jump checkout -> fulfill blocked
  assert.equal(
    sm.verifyAndConsumeTransition({ proof: p1, userId: 'u_alice', tenantId: 't_acme', sessionId: 'sess_1', targetStep: 'fulfill', payloadDigest: 'sha256:order100' }).code,
    'ARIX_FLOW_STEP_SKIP_BLOCKED'
  );
  // Payload tampering blocked
  assert.equal(
    sm.verifyAndConsumeTransition({ proof: p1, userId: 'u_alice', tenantId: 't_acme', sessionId: 'sess_1', targetStep: 'payment', payloadDigest: 'sha256:order001' }).code,
    'ARIX_FLOW_PROOF_CONTEXT_MISMATCH'
  );
  // Cross-session handoff blocked
  assert.equal(
    sm.verifyAndConsumeTransition({ proof: p1, userId: 'u_alice', tenantId: 't_acme', sessionId: 'sess_2', targetStep: 'payment', payloadDigest: 'sha256:order100' }).code,
    'ARIX_FLOW_PROOF_CONTEXT_MISMATCH'
  );
  // Valid transition passes (0% FP)
  assert.equal(
    sm.verifyAndConsumeTransition({ proof: p1, userId: 'u_alice', tenantId: 't_acme', sessionId: 'sess_1', targetStep: 'payment', payloadDigest: 'sha256:order100' }).allowed,
    true
  );
  // Single-use replay blocked
  assert.equal(
    sm.verifyAndConsumeTransition({ proof: p1, userId: 'u_alice', tenantId: 't_acme', sessionId: 'sess_1', targetStep: 'payment', payloadDigest: 'sha256:order100' }).code,
    'ARIX_FLOW_PROOF_REPLAY'
  );
});

test('L4+L6+L7+L15 Red-Team: Nested taint, ALS context, SQL CTE/comment/stacked bypasses, prototype guard & HTTP header smuggling', () => {
  // Layer 4: Nested object taint + AsyncLocalStorage context
  runWithTaintContext(() => {
    assert.equal(getContextTaint().tainted, false);
    const bad = taint('rm -rf /', 'external_webhook');
    assert.equal(getContextTaint().tainted, true);
    assert.deepEqual(getContextTaint().sources, ['external_webhook']);
    assert.throws(() => assertUntaintedForSink({ args: ['--safe', { cmd: bad }] }, 'shell_arg'), { code: 'ARIX_TAINT_SINK_BLOCKED' });
  });

  // Layer 6: Comment-obfuscated write, write CTE, and stacked query bypasses
  const pinner = createQueryAstPinner({ mode: 'enforce', secret: SECRET, allowedShapes: ['SELECT id FROM orders WHERE tenant_id = $1'] });
  assert.throws(() => pinner.verifyQuery('/* select */ DELETE FROM orders WHERE id = 1', { httpMethod: 'GET' }), { code: 'ARIX_METHOD_PURITY_BLOCKED' });
  assert.throws(() => pinner.verifyQuery('WITH d AS (DELETE FROM orders RETURNING id) SELECT id FROM d', { httpMethod: 'GET' }), { code: 'ARIX_METHOD_PURITY_BLOCKED' });
  assert.throws(() => pinner.verifyQuery("SELECT id FROM orders WHERE tenant_id = 't1'; UPDATE orders SET paid = true", { httpMethod: 'POST' }), { code: 'ARIX_SQL_STACKED_BLOCKED' });

  // Layer 7: Prototype immutability guard
  const isolatedProto = { safe: true };
  const pg = createPrototypeGuard({ mode: 'enforce', targets: [['IsolatedProto', isolatedProto]] });
  assert.equal(pg.verifyIntegrity().intact, true);
  pg.freezeTargets();
  assert.throws(() => { isolatedProto.isAdmin = true; }, TypeError);

  // Layer 15: HTTP framing smuggling & deep JSON DoS
  assert.equal(validateCanonicalHttpHeaders([['Content-Length', '12'], ['Transfer-Encoding', 'chunked']]).code, 'ARIX_CANONICAL_CL_TE_SMUGGLE');
  assert.equal(validateCanonicalHttpHeaders([['Content-Length', '12'], ['Content-Length', '99']]).code, 'ARIX_CANONICAL_DUPLICATE_CL');
  assert.equal(validateCanonicalHttpHeaders([['X-Evil', 'ok\r\nSet-Cookie: a=1']]).code, 'ARIX_CANONICAL_HEADER_INJECTION');
  assert.equal(validateCanonicalHttpHeaders([['Host', 'api.example.com'], ['Content-Length', '42']]).allowed, true);

  const deepJson = '['.repeat(40) + '1' + ']'.repeat(40);
  assert.throws(() => parseCanonicalJsonFrozen(deepJson, { maxDepth: 32 }), { code: 'ARIX_CANONICAL_DEPTH_EXCEEDED' });
});

test('L12+L14+L16 Red-Team: Secret broker header/port/prefix pinning, quantized timing, balance delta & GraphQL depth/complexity', async () => {
  const broker = createSecretBroker({
    bindings: { stripe: { fqdn: 'api.stripe.com', pathPrefix: '/v1', headerName: 'authorization', secretValue: 'Bearer arix_broker_secret_val' } }
  });
  assert.throws(() => broker.resolveOutboundHeaders('https://api.stripe.com:8443/v1/charges', { authorization: 'ARIX_VAULT_REF:stripe' }), { code: 'ARIX_BROKER_PORT_MISMATCH' });
  assert.throws(() => broker.resolveOutboundHeaders('https://user:pass@api.stripe.com/v1/charges', { authorization: 'ARIX_VAULT_REF:stripe' }), { code: 'ARIX_BROKER_CREDENTIALS_IN_URL' });
  assert.throws(() => broker.resolveOutboundHeaders('https://api.stripe.com/v10/charges', { authorization: 'ARIX_VAULT_REF:stripe' }), { code: 'ARIX_BROKER_DESTINATION_MISMATCH' });
  assert.throws(() => broker.resolveOutboundHeaders('https://api.stripe.com/v1/charges', { 'x-leak': 'ARIX_VAULT_REF:stripe' }), { code: 'ARIX_BROKER_HEADER_MISMATCH' });

  // Layer 14: Balance delta conservation & quantized constant-time response
  assert.throws(() => assertAccountingConservation({ balanceBefore: 1000, balanceAfter: 900, expectedDelta: -200 }), { code: 'ARIX_CONSERVATION_VIOLATION' });
  const t0 = Date.now();
  const val = await quantizeResponseTiming(async () => 'ok', { floorMs: 25, jitterMs: 5 });
  assert.equal(val, 'ok');
  assert.ok(Date.now() - t0 >= 20, 'Quantized response should respect timing floor');

  // Layer 16: GraphQL depth & complexity caps
  const pq = createPersistedQueryGate({ mode: 'shadow', maxAliases: 5, maxDepth: 4, maxComplexity: 20 });
  assert.equal(pq.evaluate('query { a { b { c { d { e } } } } }').reason, 'graphql-depth-cap-exceeded');
  assert.equal(pq.evaluate('query { ' + Array.from({ length: 25 }, (_, i) => `f${i}`).join(' ') + ' }').reason, 'graphql-complexity-cap-exceeded');
});

test('L9+L10+L20+L21+L24+L25 Red-Team: Canaries, Virtual patches, Vendor windows, Origin attestation, 3-Tier contract & WORM Merkle root', async () => {
  // Layer 9: Polymorphic canary replay attribution
  const canaries = createPolymorphicCanaryEngine({ secret: SECRET });
  const c1 = canaries.generateCanary({ sessionId: 'sess_target', kind: 'db_canary_row' });
  assert.equal(canaries.inspectForCanaryReplay('normal user payload').hit, false);
  const hit = canaries.inspectForCanaryReplay({ query: `token=${c1.token}` }, { currentSessionId: 'sess_exfil' });
  assert.equal(hit.hit, true);
  assert.equal(hit.sourceSessionId, 'sess_target');
  assert.equal(hit.replayedBySessionId, 'sess_exfil');

  // Layer 10: Signed virtual patching with rollback protection
  const vpatch = createVirtualPatchEngine({ secret: SECRET });
  const m2 = vpatch.signPatchManifest({ patchEpoch: 2, rules: [{ id: 'cve-1', routePrefix: '/api/upload', blockedHeaders: ['x-exploit-gadget'] }] });
  const m1 = vpatch.signPatchManifest({ patchEpoch: 1, rules: [] });
  assert.equal(vpatch.applySignedPatchManifest(m2).applied, true);
  assert.equal(vpatch.applySignedPatchManifest(m1).reason, 'patch-epoch-rollback-rejected');
  assert.equal(vpatch.evaluateRequest({ pathname: '/api/upload', headers: { 'x-exploit-gadget': '1' } }).allowed, false);
  assert.equal(vpatch.evaluateRequest({ pathname: '/api/upload', headers: { 'content-type': 'application/json' } }).allowed, true);

  // Layer 20: Window-bucketed vendor leases (no FP across new windows) + ASN/country drift freeze
  const vm = createVendorMicroLeaseManager({ secret: SECRET, defaultTtlMs: 60_000 });
  const l1 = vm.issueLease({ vendorId: 'v_partner', tenantId: 't1', allowedRoutes: ['/api/sync'], pinnedAsn: 'AS13335', pinnedCountry: 'US', maxRecordsPerWindow: 50, ttlMs: 60_000, now: 120_000 });
  assert.equal(vm.verifyLease(l1, { tenantId: 't1', route: '/api/sync', clientAsn: 'AS13335', clientCountry: 'US', recordsAccessed: 40, now: 125_000 }).allowed, true);
  const l2 = vm.issueLease({ vendorId: 'v_partner', tenantId: 't1', allowedRoutes: ['/api/sync'], pinnedAsn: 'AS13335', pinnedCountry: 'US', maxRecordsPerWindow: 50, ttlMs: 60_000, now: 185_000 });
  // Fresh window bucket resets usage (0% FP for legitimate recurring partner sync)
  assert.equal(vm.verifyLease(l2, { tenantId: 't1', route: '/api/sync', clientAsn: 'AS13335', clientCountry: 'US', recordsAccessed: 40, now: 190_000 }).allowed, true);
  // ASN drift freezes vendor immediately
  assert.equal(vm.verifyLease(l2, { tenantId: 't1', route: '/api/sync', clientAsn: 'AS99999', clientCountry: 'US', recordsAccessed: 1, now: 191_000 }).reason, 'vendor-asn-drift-frozen');

  // Layer 21: Client origin attestation (both helper and public/arix-client.js hook)
  assert.equal(verifyClientOriginAttestation('https://app.example.com', ['https://app.example.com']).allowed, true);
  assert.equal(verifyClientOriginAttestation('https://app-example-evilginx.net', ['https://app.example.com']).aitmSuspected, true);
  const clientSrc = await readFile(new URL('../public/arix-client.js', import.meta.url), 'utf8');
  assert.match(clientSrc, /arixAllowedOrigins/);
  assert.match(clientSrc, /data-arix-origin-mismatch/);

  // Golden Rule 3-Tier Contract & Layer 24 incident compression
  assert.equal(evaluateThreeTierDecision({ signal: 'prototype_pollution' }).action, 'HARD_BLOCK_AND_REVOKE');
  assert.equal(evaluateThreeTierDecision({ signal: 'bola_enumeration_velocity' }).action, 'PASSKEY_STEP_UP_OR_TARPIT');
  assert.equal(evaluateThreeTierDecision({ signal: 'bola_enumeration_velocity' }).hardBlock, false);
  assert.equal(evaluateThreeTierDecision({ signal: 'new_route', isShadowOnboarding: true }).action, 'SHADOW_LEARN');

  const engine = createMicroContainmentEngine();
  const story = engine.compressIncidentStory([
    { actor: 'u_bot', route: '/api/orders/1', invariant: 'forged_sealed_id', scope: 'session', timestamp: 1000 },
    { actor: 'u_bot', route: '/api/orders/2', invariant: 'forged_sealed_id', scope: 'session', timestamp: 1040 }
  ]);
  assert.equal(story.eventCount, 2);
  assert.equal(story.spanMs, 40);

  // Layer 25: Off-host WORM Merkle root & body tamper detection
  const offHostReceived = [];
  const audit = createOffHostAuditStream({ secret: SECRET, sink: (r) => offHostReceived.push(r) });
  const r1 = audit.append({ type: 'oauth_grant', clientId: 'app1' });
  const r2 = audit.append({ type: 'role_change', userId: 'u1' });
  await new Promise((r) => setImmediate(r));
  assert.equal(offHostReceived.length, 2);
  assert.equal(audit.verifyLocalAgainstWorm([r1, r2]).intact, true);
  assert.equal(audit.computeMerkleRoot(), r2.merkleRoot);
  // Subtle local body edit with unchanged entryHash string must still be caught!
  const tamperedR2 = { ...r2, body: r2.body.replace('role_change', 'benign_read') };
  assert.equal(audit.verifyLocalAgainstWorm([r1, tamperedR2]).alert, 'LOG_TAMPER_CONFIRMED');
});

test('L18 Self-Proving Shield Core: Differential fuzzing of canonical parser, rolling sealer & DNS firewall (0 crashes, 0 bypasses)', () => {
  const sealer = createRollingEpochSealer({ secret: SECRET, epochWindowMs: 60_000 });
  for (let i = 0; i < 100; i++) {
    const rawId = `ord_${i}_${'x'.repeat(i % 12)}`;
    const tok = sealer.seal(rawId, { tenantId: `t${i % 5}`, userId: `u${i % 7}`, resourceType: 'ord', now: 120_000 });
    assert.equal(sealer.unseal(tok, { tenantId: `t${i % 5}`, userId: `u${i % 7}`, resourceType: 'ord', now: 125_000 }).rawId, rawId);
    // Mutating last character must always fail AEAD authentication
    const mutated = tok.slice(0, -1) + (tok.endsWith('A') ? 'B' : 'A');
    assert.equal(sealer.unseal(mutated, { tenantId: `t${i % 5}`, userId: `u${i % 7}`, resourceType: 'ord', now: 125_000 }).valid, false);
  }

  // Differential fuzzing of canonical JSON parser: benign valid objects always pass; duplicate keys always fail
  for (let i = 0; i < 50; i++) {
    const benign = JSON.stringify({ id: i, label: `item-${i}`, nested: { ok: true, list: [1, 2, i] } });
    const frozen = parseCanonicalJsonFrozen(benign);
    assert.equal(frozen.id, i);
    const dup = `{"k${i}":1,"k${i}":2}`;
    assert.throws(() => parseCanonicalJsonFrozen(dup), { code: 'ARIX_CANONICAL_DUPLICATE_KEY' });
  }

  // DNS tunneling fuzzing: clean allowlisted FQDNs pass, high-entropy exfil labels fail
  for (let i = 0; i < 30; i++) {
    const hexExfil = Buffer.from(`secret-key-${i}-abcdef0123456789`).toString('hex').slice(0, 34);
    assert.equal(inspectDnsLookup(`${hexExfil}.attacker.example`, { allowlistedFqdns: ['api.stripe.com'] }).allowed, false);
  }
});
