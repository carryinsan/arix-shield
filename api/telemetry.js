import { invalidateProjectCache } from './_lib/cloud-inspect.js';
import { getProjectLogSeq, getGlassBoxHonestySnapshot, invalidateGodSnapshot } from './_lib/edge-optimizer.js';
import { runSelfRedTeamPulse } from './_lib/security-self-test.js';
import { buildPhoenixContainmentUpdate, createCanaryKey } from './_lib/adaptive-defense.js';
import { createCompatibleHandler } from './_lib/vercel-handler.js';
import { sendJson, readJson, methodNotAllowed, sameOriginRequest, normalizeOrigin } from './_lib/http.js';
import { requireSession } from './_lib/session.js';
import { getJson, getString, setJson, getProjectDashboardSnapshot, recordAuditChainEvent } from './_lib/redis.js';
import { queryClickHouseSnapshot, queryTinybirdSnapshot } from './_lib/analytics.js';
import { getThreatFeedStatus } from './_lib/reputation.js';
import { createHmac, createHash } from 'node:crypto';
import { verifyStepUpCredentials } from './_lib/step-up.js';
import { getKeyIsolationPosture } from './_lib/kms.js';
import {
  SAFE_PRESETS,
  buildPanicModePolicy,
  narrateThreatEvent,
  calculateSecurityHealthScore,
  renderComplianceProofHtml,
  renderTrustBadgeSnippet
} from './_lib/storyteller.js';

function parseEvents(values) {
  return (values ?? []).flatMap((value) => {
    try {
      const row = JSON.parse(value);
      return row && typeof row === 'object' ? [row] : [];
    } catch {
      return [];
    }
  });
}

const AUDITED_POLICY_FIELDS = Object.freeze([
  'mode', 'rateLimitPerMinute', 'blockDatacenterAsn', 'canaryRowsEnabled',
  'deceptionEnabled', 'abuseProtectionEnabled', 'geoVelocityEnabled',
  'threatFeedEnabled', 'shadowApiCatalogEnabled', 'forensicReplayEnabled',
  'autoContainmentEnabled', 'alertWebhookUrl', 'panicMode', 'learningMode',
  'hiveImmunityEnabled', 'skimmerGuardEnabled', 'dlpEnabled',
  'idempotencyEnabled', 'aiGuardEnabled', 'routeExceptions', 'protectedPaths',
  'lockedShadowRoutes', 'learningLockedAt', 'phoenixMode', 'quarantinedRoutes', 'approvedWitnessExceptions'
]);

const BOOLEAN_POLICY_FLAGS = Object.freeze([
  'blockDatacenterAsn', 'canaryRowsEnabled', 'deceptionEnabled',
  'abuseProtectionEnabled', 'geoVelocityEnabled', 'threatFeedEnabled',
  'shadowApiCatalogEnabled', 'forensicReplayEnabled', 'autoContainmentEnabled',
  'panicMode', 'learningMode', 'hiveImmunityEnabled', 'skimmerGuardEnabled',
  'dlpEnabled', 'idempotencyEnabled', 'aiGuardEnabled'
]);

function changedPolicyFields(previous, next) {
  return AUDITED_POLICY_FIELDS.filter((key) => JSON.stringify(previous?.[key] ?? null) !== JSON.stringify(next?.[key] ?? null));
}

function policyAuditView(policy = {}) {
  const view = {};
  for (const key of AUDITED_POLICY_FIELDS) {
    if (key === 'alertWebhookUrl') continue;
    if (Object.hasOwn(policy, key)) view[key] = policy[key];
  }
  const webhook = typeof policy.alertWebhookUrl === 'string' ? policy.alertWebhookUrl : '';
  view.alertWebhookConfigured = Boolean(webhook);
  view.alertWebhookFingerprint = webhook ? createHash('sha256').update(webhook).digest('hex') : null;
  return view;
}

function buildAllowedOrigins(body) {
  const primary = normalizeOrigin(body.origin);
  if (!primary) {
    return { error: 'Primary app origin must be a valid HTTPS origin (localhost is allowed for development).' };
  }

  if (body.customOrigins !== undefined && typeof body.customOrigins !== 'string') {
    return { error: 'Additional origins must be a comma-separated string.' };
  }

  const rawOrigins = String(body.customOrigins ?? '')
    .split(/[\n,]+/)
    .map((value) => value.trim())
    .filter(Boolean);
  const custom = [];

  for (const rawOrigin of rawOrigins) {
    const normalized = normalizeOrigin(rawOrigin);
    if (!normalized) {
      return { error: `Invalid origin: ${rawOrigin.slice(0, 120)}. Use an exact HTTPS origin without a path, query, or fragment.` };
    }
    if (normalized !== primary && !custom.includes(normalized)) custom.push(normalized);
    if (custom.length > 10) {
      return { error: 'You can add a maximum of 10 additional origins.' };
    }
  }

  return { origin: primary, allowedOrigins: [primary, ...custom] };
}

async function persistAuditedPolicyChange({ project, auth, previousPolicy, nextPolicy, auditType = 'SECURITY_POLICY_CHANGED' }) {
  const changedFields = changedPolicyFields(previousPolicy, nextPolicy);
  project.policy = nextPolicy;
  project.updatedAt = new Date().toISOString();
  await setJson(`arix:project:${project.id}`, project);
  invalidateProjectCache(project.id);
  invalidateGodSnapshot(project.id);
  try {
    await recordAuditChainEvent(project.id, {
      type: auditType,
      actorId: String(auth.session?.ownerId || project.ownerId),
      changedFields,
      previousPolicy: policyAuditView(previousPolicy),
      updatedPolicy: policyAuditView(nextPolicy),
      changedAt: project.updatedAt
    });
    return { ok: true, auditRecorded: true };
  } catch (error) {
    console.error('[ArixShield] Security policy was saved but audit-chain confirmation failed:', String(error?.message || error).slice(0, 180));
    return { ok: false, auditRecorded: false };
  }
}

async function handler(req, res) {
  if (!['GET', 'POST'].includes(req.method)) return methodNotAllowed(res, ['GET', 'POST']);

  try {
    const auth = await requireSession(req, res);
    if (!auth) return sendJson(res, 401, { error: 'Sign in to view project telemetry.' });

    const { project, user } = auth;
    if (req.method === 'GET') {
      // Zero-Waste Live Dashboard Refresh: check 1 tiny integer (arix:log-seq:{projectId}).
      // If nothing changed, return 304 Not Modified (0 bytes, 0 extra reads).
      const currentSeq = await getProjectLogSeq(project.id);
      let requestedSeq = null;
      try {
        const parsedUrl = new URL(req.url || '/api/telemetry', 'https://arix-shield.vercel.app');
        const qSeq = parsedUrl.searchParams.get('seq');
        if (qSeq !== null && /^\d+$/.test(qSeq)) requestedSeq = Number(qSeq);
      } catch {}
      const ifNoneMatch = String(req.headers?.['if-none-match'] || '').replaceAll('"', '').trim();
      if (requestedSeq === null && /^\d+$/.test(ifNoneMatch)) requestedSeq = Number(ifNoneMatch);
      if (requestedSeq !== null && requestedSeq === currentSeq) {
        res.statusCode = 304;
        res.setHeader('ETag', '"' + currentSeq + '"');
        res.setHeader('X-Arix-Log-Seq', String(currentSeq));
        res.setHeader('Cache-Control', 'no-cache');
        return res.end();
      }
      const snapshot = await getProjectDashboardSnapshot(project.id);
      const visitors = parseEvents(snapshot.visitors);
      const threats = parseEvents(snapshot.threats);
      const metrics = snapshot.metrics;
      let analytics = null;
      let threatFeedStatus = null;
      try { threatFeedStatus = await getThreatFeedStatus(); } catch { threatFeedStatus = { loaded: false, warning: true, staleFeeds: ['status-unavailable'] }; }
      try { analytics = await queryClickHouseSnapshot(project.id) || await queryTinybirdSnapshot(project.id); } catch (error) { console.warn('[ArixShield] External analytics dashboard query unavailable:', error?.message || error); }
      const cutoff = Date.now() - 60_000;
      const active = new Map();

      for (const event of visitors) {
        if (Date.parse(event.timestamp) >= cutoff && event.visitorId) {
          const old = active.get(event.visitorId);
          if (!old || Date.parse(old.timestamp) < Date.parse(event.timestamp)) active.set(event.visitorId, event);
        }
      }

      const allowedOrigins = Array.isArray(project.allowedOrigins) && project.allowedOrigins.length
        ? project.allowedOrigins
        : [project.origin].filter(Boolean);

      const keyIsolation = getKeyIsolationPosture();
      const health = calculateSecurityHealthScore({
        project,
        policy: project.policy || {},
        user: user || {},
        auditChain: snapshot.auditChain || null,
        keyIsolation
      });
      const stories = threats.slice(0, 25).map((event) => ({
        timestamp: event.timestamp || null,
        path: event.path || '/',
        reason: event.reason || event.code || 'EVENT',
        story: narrateThreatEvent(event)
      })).filter((row) => row.story);

      return sendJson(res, 200, {
        ok: true,
        logSeq: currentSeq,
        glassBox: getGlassBoxHonestySnapshot(project.id),
        project: {
          id: project.id,
          name: project.name,
          origin: project.origin,
          allowedOrigins
        },
        policy: project.policy,
        metrics: { ...metrics, activeVisitors: active.size },
        visitors: [...active.values()]
          .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp))
          .slice(0, 100),
        threats: threats.slice(0, 100),
        stories,
        health,
        keyIsolation,
        presets: Object.values(SAFE_PRESETS).map(({ id, name, description }) => ({ id, name, description })),
        routeExceptions: Array.isArray(project.policy?.routeExceptions) ? project.policy.routeExceptions : [],
        lockedShadowRoutes: Array.isArray(project.policy?.lockedShadowRoutes) ? project.policy.lockedShadowRoutes : [],
        trustBadge: renderTrustBadgeSnippet({ projectId: project.id, origin: project.origin }),
        adaptiveDefense: {
          phoenixMode: Boolean(project.policy?.phoenixMode),
          phoenixTriggeredAt: project.policy?.phoenixTriggeredAt || null,
          keyEpoch: Number(project.keyEpoch || 1),
          canaryKey: createCanaryKey(project.id),
          quarantinedRoutes: Array.isArray(project.policy?.quarantinedRoutes) ? project.policy.quarantinedRoutes : [],
          approvedWitnessExceptions: Array.isArray(project.policy?.approvedWitnessExceptions) ? project.policy.approvedWitnessExceptions : [],
          selfRedTeamPulse: await getJson(`arix:redteam:latest:${project.id}`).catch(() => null)
        },
        forensicReplay: parseEvents(snapshot.forensicReplay).slice(0, 100),
        apiCatalog: Array.isArray(snapshot.apiCatalog) ? snapshot.apiCatalog : [],
        auditAnchor: snapshot.auditAnchor || null,
        auditChain: snapshot.auditChain || null,
        threatFeedStatus,
        analytics,
        keyBundle: await (async () => {
          const retiring = project.retiringBundle && Number(project.retiringBundle.graceExpiresAt || 0) > Date.now()
            ? project.retiringBundle
            : null;
          const [hitsRaw, lastRaw] = retiring
            ? await Promise.all([
                getString(`arix:old-bundle-hits:${project.id}`).catch(() => '0'),
                getString(`arix:old-bundle-last:${project.id}`).catch(() => null)
              ])
            : ['0', null];
          return {
            keyEpoch: Number(project.keyEpoch || 1),
            mode: (project.policy?.mode || 'ENFORCE') === 'DRY_RUN' ? 'OBSERVE' : 'ENFORCE',
            rotatedAt: project.bundleRotatedAt || project.serverKeyRotatedAt || null,
            graceActive: Boolean(retiring),
            graceExpiresAt: retiring ? retiring.graceExpiresAt : null,
            graceSeconds: retiring ? retiring.graceSeconds : 0,
            oldBundleHits: Number(hitsRaw || 0),
            oldBundleLastSeen: lastRaw ? Number(lastRaw) : null
          };
        })()
      }, { ETag: '"' + currentSeq + '"', 'X-Arix-Log-Seq': String(currentSeq) });
    }

    if (!sameOriginRequest(req)) return sendJson(res, 403, { error: 'Cross-origin request rejected.' });

    const body = await readJson(req, 12_000);

    if (body.action === 'toggle-mode') {
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });
      const requested = String(body.mode || '').toUpperCase();
      const targetMode = (requested === 'OBSERVE' || requested === 'DRY_RUN') ? 'DRY_RUN' : 'ENFORCE';
      const previousPolicy = { ...(project.policy || {}) };
      const nextPolicy = { ...previousPolicy, mode: targetMode };
      const saved = await persistAuditedPolicyChange({
        project,
        auth,
        previousPolicy,
        nextPolicy,
        auditType: targetMode === 'ENFORCE' ? 'POLICY_SWITCHED_TO_ENFORCE' : 'POLICY_SWITCHED_TO_OBSERVE'
      });
      if (!saved.ok) {
        return sendJson(res, 503, { error: 'Protection mode updated, but audit-chain confirmation failed.', saved: true, auditRecorded: false, policy: nextPolicy });
      }
      return sendJson(res, 200, {
        ok: true,
        mode: targetMode === 'DRY_RUN' ? 'OBSERVE' : 'ENFORCE',
        policy: nextPolicy,
        auditRecorded: true
      });
    }

    if (body.action === 'verify-setup') {
      const snapshot = await getProjectDashboardSnapshot(project.id);
      const keyIsolation = getKeyIsolationPosture();
      const health = calculateSecurityHealthScore({ project, policy: project.policy || {}, user: user || {}, auditChain: snapshot.auditChain || null, keyIsolation });
      return sendJson(res, 200, {
        ok: true,
        verifiedAt: new Date().toISOString(),
        checks: [
          { id: 'control-plane', label: 'Control plane & telemetry connected', passed: true },
          { id: 'origin', label: 'Primary HTTPS origin configured', passed: typeof project.origin === 'string' && project.origin.startsWith('https://') },
          { id: 'enforcement', label: 'Protection mode active', passed: (project.policy?.mode || 'ENFORCE') === 'ENFORCE' },
          { id: 'mfa', label: 'Admin MFA or Passkey enrolled', passed: Boolean(user?.totpEnabled === true || user?.totp?.enabled === true || (Array.isArray(user?.passkeys) && user.passkeys.length > 0)) },
          { id: 'audit', label: 'Tamper-evident audit chain healthy', passed: snapshot.auditChain?.verified === true },
          { id: 'key-isolation', label: 'Purpose-separated key posture', passed: keyIsolation.isolatedCount > 0, detail: `${keyIsolation.isolatedCount}/${keyIsolation.totalPurposes} dedicated purpose keys configured` }
        ],
        health
      });
    }

    if (body.action === 'compliance-report') {
      const snapshot = await getProjectDashboardSnapshot(project.id);
      const keyIsolation = getKeyIsolationPosture();
      const health = calculateSecurityHealthScore({ project, policy: project.policy || {}, user: user || {}, auditChain: snapshot.auditChain || null, keyIsolation });
      const html = renderComplianceProofHtml({
        project,
        policy: project.policy || {},
        metrics: snapshot.metrics || {},
        health,
        auditChain: snapshot.auditChain || null
      });
      return sendJson(res, 200, { ok: true, filename: `arixshield-security-report-${String(project.id).replace(/[^a-z0-9_-]/gi, '_')}.html`, html, health });
    }

    if (body.action === 'audit-bundle') {
      const chain = await getProjectDashboardSnapshot(project.id);
      if (!chain.auditChain?.verified) return sendJson(res, 409, { error: 'Audit chain did not verify; evidence export was refused.' });
      const secret = (typeof process.env.ARIX_AUDIT_KEY === 'string' && Buffer.byteLength(process.env.ARIX_AUDIT_KEY) >= 32)
        ? process.env.ARIX_AUDIT_KEY
        : process.env.ARIX_MASTER_SECRET;
      if (typeof secret !== 'string' || Buffer.byteLength(secret) < 32) return sendJson(res, 503, { error: 'ARIX_AUDIT_KEY or ARIX_MASTER_SECRET >= 32 bytes is required to sign evidence.' });
      const bundle = { schema: 'arixshield.audit-evidence.v1', projectId: String(project.id), createdAt: new Date().toISOString(), auditChain: chain.auditChain };
      const signature = createHmac('sha256', secret).update(JSON.stringify(bundle)).digest('hex');
      return sendJson(res, 200, { ok: true, bundle, signature: { algorithm: 'HMAC-SHA256', value: signature } });
    }

    if (body.action === 'panic-mode') {
      const enabled = body.enabled === true;
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });
      const previousPolicy = { ...(project.policy || {}) };
      const nextPolicy = buildPanicModePolicy(previousPolicy, enabled);
      const saved = await persistAuditedPolicyChange({ project, auth, previousPolicy, nextPolicy, auditType: enabled ? 'PANIC_MODE_ENABLED' : 'PANIC_MODE_DISABLED' });
      if (!saved.ok) return sendJson(res, 503, { error: 'Panic mode updated, but audit-chain confirmation failed.', saved: true, auditRecorded: false, policy: nextPolicy });
      return sendJson(res, 200, { ok: true, policy: nextPolicy, panicMode: enabled, auditRecorded: true });
    }

    if (body.action === 'apply-preset') {
      const preset = SAFE_PRESETS[String(body.presetId || '').toLowerCase()];
      if (!preset) return sendJson(res, 400, { error: 'Unknown preset. Choose ecommerce, saas, ai, or content.' });
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });
      const previousPolicy = { ...(project.policy || {}) };
      const nextPolicy = { ...previousPolicy, ...preset.policy, appliedPreset: preset.id };
      const saved = await persistAuditedPolicyChange({ project, auth, previousPolicy, nextPolicy, auditType: 'SECURITY_PRESET_APPLIED' });
      if (!saved.ok) return sendJson(res, 503, { error: 'Preset applied, but audit-chain confirmation failed.', saved: true, auditRecorded: false, policy: nextPolicy });
      return sendJson(res, 200, { ok: true, preset: preset.id, policy: nextPolicy, auditRecorded: true });
    }

    if (body.action === 'add-exception') {
      const path = String(body.path || '').trim();
      const method = String(body.method || 'POST').toUpperCase();
      if (!path.startsWith('/') || path.length > 200 || /[\r\n\u0000]/.test(path)) return sendJson(res, 400, { error: 'Exception path must be a valid route starting with /.' });
      if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) return sendJson(res, 400, { error: 'Invalid HTTP method for surgical exception.' });
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });
      const previousPolicy = { ...(project.policy || {}) };
      const existing = Array.isArray(previousPolicy.routeExceptions) ? [...previousPolicy.routeExceptions] : [];
      if (existing.length >= 50) return sendJson(res, 400, { error: 'Maximum of 50 surgical route exceptions reached.' });
      const exception = {
        id: `ex_${Date.now().toString(36)}`,
        method,
        path,
        allowDottedKeys: body.allowDottedKeys === true,
        allowedRichTextFields: Array.isArray(body.allowedRichTextFields) ? body.allowedRichTextFields.map((v) => String(v).slice(0, 64)).filter(Boolean).slice(0, 10) : [],
        allowedLongFields: Array.isArray(body.allowedLongFields) ? body.allowedLongFields.map((v) => String(v).slice(0, 64)).filter(Boolean).slice(0, 10) : [],
        createdAt: new Date().toISOString()
      };
      const nextPolicy = { ...previousPolicy, routeExceptions: [...existing, exception] };
      const saved = await persistAuditedPolicyChange({ project, auth, previousPolicy, nextPolicy, auditType: 'SURGICAL_EXCEPTION_ADDED' });
      if (!saved.ok) return sendJson(res, 503, { error: 'Exception saved, but audit-chain confirmation failed.', saved: true, auditRecorded: false, policy: nextPolicy });
      return sendJson(res, 200, { ok: true, exception, routeExceptions: nextPolicy.routeExceptions, auditRecorded: true });
    }

    if (body.action === 'lock-learning') {
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });
      const snapshot = await getProjectDashboardSnapshot(project.id);
      const observedRoutes = Array.isArray(snapshot.apiCatalog) ? snapshot.apiCatalog.slice(0, 500) : [];
      const previousPolicy = { ...(project.policy || {}) };
      const nextPolicy = {
        ...previousPolicy,
        learningMode: false,
        mode: 'ENFORCE',
        learningLockedAt: new Date().toISOString()
      };
      const saved = await persistAuditedPolicyChange({ project, auth, previousPolicy, nextPolicy, auditType: 'LEARNING_POLICY_LOCKED' });
      if (!saved.ok) return sendJson(res, 503, { error: 'Learning lock saved, but audit-chain confirmation failed.', saved: true, auditRecorded: false, policy: nextPolicy });
      return sendJson(res, 200, {
        ok: true,
        policy: nextPolicy,
        impactPreview: { observedRoutesCount: observedRoutes.length, recordedThreatEvents: parseEvents(snapshot.threats).length },
        auditRecorded: true
      });
    }

    if (body.action === 'lock-shadow-route') {
      const route = String(body.route || '').trim();
      if (!route || route.length > 200 || /[\r\n\u0000]/.test(route) || !/^(?:(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?\//.test(route)) {
        return sendJson(res, 400, { error: 'Provide a valid route path (for example /api/v1/old-debug or POST /api/test).' });
      }
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });
      const previousPolicy = { ...(project.policy || {}) };
      const existing = Array.isArray(previousPolicy.lockedShadowRoutes) ? [...previousPolicy.lockedShadowRoutes] : [];
      const unlock = body.unlock === true;
      const updated = unlock
        ? existing.filter((item) => item !== route)
        : (existing.includes(route) ? existing : [...existing, route].slice(0, 100));
      const nextPolicy = { ...previousPolicy, lockedShadowRoutes: updated };
      const saved = await persistAuditedPolicyChange({ project, auth, previousPolicy, nextPolicy, auditType: unlock ? 'SHADOW_ROUTE_UNLOCKED' : 'SHADOW_ROUTE_LOCKED' });
      if (!saved.ok) return sendJson(res, 503, { error: 'Shadow route update saved, but audit-chain confirmation failed.', saved: true, auditRecorded: false, policy: nextPolicy });
      return sendJson(res, 200, { ok: true, route, locked: !unlock, lockedShadowRoutes: updated, policy: nextPolicy, auditRecorded: true });
    }

    if (body.action === 'trust-badge') {
      return sendJson(res, 200, { ok: true, snippet: renderTrustBadgeSnippet({ projectId: project.id, origin: project.origin }) });
    }

    if (body.action === 'origins') {
      const nextOrigins = buildAllowedOrigins(body);
      if (nextOrigins.error) return sendJson(res, 400, { error: nextOrigins.error });
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error });

      project.origin = nextOrigins.origin;
      project.allowedOrigins = nextOrigins.allowedOrigins;
      project.updatedAt = new Date().toISOString();
      await setJson(`arix:project:${project.id}`, project);
  invalidateProjectCache(project.id);
  invalidateGodSnapshot(project.id);

      return sendJson(res, 200, {
        ok: true,
        project: {
          id: project.id,
          name: project.name,
          origin: project.origin,
          allowedOrigins: project.allowedOrigins
        },
        effective: 'The updated allowlist is used by the next browser telemetry request.'
      });
    }

    if (body.action === 'run-red-team-pulse') {
      const pulse = await runSelfRedTeamPulse();
      await setJson(`arix:redteam:latest:${project.id}`, pulse);
      return sendJson(res, 200, { ok: true, pulse });
    }

    if (body.action === 'trigger-phoenix' || body.action === 'clear-phoenix') {
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });
      const previousPolicy = { ...(project.policy || {}) };
      let nextPolicy;
      if (body.action === 'trigger-phoenix') {
        const containment = buildPhoenixContainmentUpdate(project, {
          triggerSource: String(body.triggerSource || 'MANUAL_DASHBOARD_TRIGGER').slice(0, 64),
          actorIp: String(req.headers?.['x-forwarded-for'] || 'dashboard').split(',')[0].trim(),
          route: '/dashboard'
        });
        project.keyEpoch = containment.keyEpoch;
        nextPolicy = containment.policy;
      } else {
        nextPolicy = { ...previousPolicy, phoenixMode: false, phoenixClearedAt: new Date().toISOString() };
      }
      const saved = await persistAuditedPolicyChange({
        project,
        auth,
        previousPolicy,
        nextPolicy,
        auditType: body.action === 'trigger-phoenix' ? 'PHOENIX_MODE_ACTIVATED' : 'PHOENIX_MODE_CLEARED'
      });
      if (!saved.ok) return sendJson(res, 503, { error: 'Phoenix mode updated, but audit confirmation failed.' });
      return sendJson(res, 200, { ok: true, phoenixMode: Boolean(nextPolicy.phoenixMode), keyEpoch: Number(project.keyEpoch || 1), policy: nextPolicy });
    }

    if (body.action === 'release-quarantine') {
      const route = String(body.route || '').trim().slice(0, 256);
      if (!route) return sendJson(res, 400, { error: 'Route is required.' });
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });
      const previousPolicy = { ...(project.policy || {}) };
      const existing = Array.isArray(previousPolicy.quarantinedRoutes) ? previousPolicy.quarantinedRoutes : [];
      const nextPolicy = { ...previousPolicy, quarantinedRoutes: existing.filter((r) => r !== route) };
      const saved = await persistAuditedPolicyChange({ project, auth, previousPolicy, nextPolicy, auditType: 'QUARANTINE_ROUTE_RELEASED' });
      if (!saved.ok) return sendJson(res, 503, { error: 'Quarantine release saved, but audit confirmation failed.' });
      return sendJson(res, 200, { ok: true, route, quarantinedRoutes: nextPolicy.quarantinedRoutes });
    }

    if (body.action === 'approve-witness-exception') {
      const ruleId = String(body.ruleId || '').trim().slice(0, 128);
      const route = String(body.route || '').trim().slice(0, 256);
      if (!ruleId || !route) return sendJson(res, 400, { error: 'ruleId and route are required.' });
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });
      const previousPolicy = { ...(project.policy || {}) };
      const existing = Array.isArray(previousPolicy.approvedWitnessExceptions) ? previousPolicy.approvedWitnessExceptions : [];
      const key = `${ruleId}::${route}`;
      const nextExceptions = [...new Set([...existing, key])].slice(0, 100);
      const nextPolicy = { ...previousPolicy, approvedWitnessExceptions: nextExceptions };
      const saved = await persistAuditedPolicyChange({ project, auth, previousPolicy, nextPolicy, auditType: 'WITNESS_SURGICAL_EXCEPTION_APPROVED' });
      if (!saved.ok) return sendJson(res, 503, { error: 'Witness exception saved, but audit confirmation failed.' });
      return sendJson(res, 200, { ok: true, approvedWitnessExceptions: nextExceptions, anonymousHardBlock: true });
    }

    if (body.action !== 'policy') return sendJson(res, 400, { error: 'Unknown telemetry action.' });

    const nextPolicy = { ...project.policy };
    if (body.mode !== undefined) {
      if (!['ENFORCE', 'DRY_RUN'].includes(body.mode)) {
        return sendJson(res, 400, { error: 'Invalid enforcement mode.' });
      }
      nextPolicy.mode = body.mode;
    }
    if (body.rateLimitPerMinute !== undefined) {
      const value = Number(body.rateLimitPerMinute);
      if (!Number.isInteger(value) || value < 10 || value > 10000) {
        return sendJson(res, 400, { error: 'Rate limit must be between 10 and 10,000 requests per minute.' });
      }
      nextPolicy.rateLimitPerMinute = value;
    }
    for (const flag of BOOLEAN_POLICY_FLAGS) {
      if (body[flag] !== undefined) {
        if (typeof body[flag] !== 'boolean') return sendJson(res, 400, { error: `${flag} must be boolean.` });
        nextPolicy[flag] = body[flag];
      }
    }
    if (body.alertWebhookUrl !== undefined) {
      const raw = String(body.alertWebhookUrl || '').trim();
      if (!raw) nextPolicy.alertWebhookUrl = null;
      else {
        if (raw.length > 2048) return sendJson(res, 400, { error: 'Alert webhook URL exceeds 2048 characters.' });
        let parsed;
        try { parsed = new URL(raw); } catch { return sendJson(res, 400, { error: 'Alert webhook URL is invalid.' }); }
        if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) return sendJson(res, 400, { error: 'Alert webhook must be an HTTPS URL without credentials or a fragment.' });
        nextPolicy.alertWebhookUrl = parsed.href;
      }
    }

    const previousPolicy = { ...(project.policy || {}) };
    const changedFields = changedPolicyFields(previousPolicy, nextPolicy);
    if (changedFields.length) {
      const stepUp = await verifyStepUpCredentials({ ownerId: auth.session?.ownerId || project.ownerId, projectId: project.id, password: body.password, totpCode: body.totpCode, passkeyChallenge: body.passkeyChallenge, passkeyCredential: body.passkeyCredential, req });
      if (!stepUp.ok) return sendJson(res, stepUp.status, { error: stepUp.error, stepUpRequired: stepUp.stepUpRequired === true, ...(stepUp.challengeType ? { challengeType: stepUp.challengeType } : {}) });

      const saved = await persistAuditedPolicyChange({ project, auth, previousPolicy, nextPolicy, auditType: 'SECURITY_POLICY_CHANGED' });
      if (!saved.ok) {
        return sendJson(res, 503, { error: 'Security policy was saved, but audit-chain confirmation failed. Verify the current policy before retrying.', saved: true, auditRecorded: false });
      }
      return sendJson(res, 200, { ok: true, policy: nextPolicy, auditRecorded: true });
    }
    return sendJson(res, 200, { ok: true, policy: nextPolicy, auditRecorded: true, unchanged: true });
  } catch (error) {
    console.error('[ArixShield] /api/telemetry request failed:', error?.stack || error);
    const status = Number(error.statusCode) || 503;
    const msg = String(error?.message || '');
    let code = status === 503 ? 'TELEMETRY_UNAVAILABLE' : 'TELEMETRY_ERROR';
    let safeMessage = status === 503
      ? 'Telemetry service unavailable. Verify Upstash REST URL/token and check /api/health.'
      : msg;
    if (status === 503) {
      if (/requires UPSTASH_REDIS/i.test(msg)) { code = 'REDIS_NOT_CONFIGURED'; safeMessage = 'Upstash Redis environment variables are not configured in production. Check /api/health.'; }
      else if (/Invalid Upstash Redis configuration/i.test(msg)) { code = 'REDIS_INVALID_CONFIG'; safeMessage = 'Upstash Redis REST URL or token format is invalid. Use an HTTPS root URL with no trailing path.'; }
      else if (/timeout|timed out|abort|circuit/i.test(msg)) { code = 'REDIS_TIMEOUT'; safeMessage = 'Upstash Redis timed out or the circuit breaker opened. Check Upstash latency and /api/health.'; }
      else if (/CUSTOMER_RECORD|Unsupported state|unable to authenticate data|KEK/i.test(msg)) { code = 'CUSTOMER_RECORD_DECRYPT_FAILED'; safeMessage = 'Encrypted account/project record could not be decrypted. Verify ARIX_MASTER_SECRET or ARIX_ENCRYPTION_KEY.'; }
      else if (/ARIX_MASTER_SECRET|ARIX_ENCRYPTION_KEY/i.test(msg)) { code = 'MISSING_SECRET'; safeMessage = 'Required >=32-byte encryption secret is missing in production. Check /api/health.'; }
    }
    return sendJson(res, status, { error: safeMessage, code });
  }
}

export default createCompatibleHandler(handler);

// Keep raw request bytes available for origin-proof verification in the shared adapter.
export const config = { api: { bodyParser: false } };
