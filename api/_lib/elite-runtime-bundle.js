import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { compilePositiveRouteContract, createShadowSchemaLearner } from './positive-contract.js';
import { compileSecurityConfig, verifyCompiledSecurityConfig } from './config-compiler.js';
import { withTenantTransaction, verifyDatabaseRlsActive } from './db-guard.js';
import { inspectImageHeader, inspectZipBuffer, inspectPdfActiveContent, inspectOfficeArchive, inspectXmlSafe, inspectSvgSafe } from './file-security.js';
import { inspectLinuxHardeningStatus } from './host-attestation.js';
import { createRuntimeGuard } from './runtime-guard.js';
import { createSocEngine } from './soc-engine.js';
import { computeAttackSimHash, clusterAttackCampaign } from './threat-intel.js';
import { createAuditRatchet, verifyAuditRatchetRecords } from './audit-ratchet.js';
import { createDisasterRecoveryBackup, restoreDisasterRecoveryBackup } from './dr-backup.js';
import { createDrrScheduler } from './drr-scheduler.js';
import { classifyEmailAddress } from './disposable-email.js';
import { acquireAtomicRaceLock } from './idempotency.js';
import {
  parseCanonicalJsonFrozen,
  parseCanonicalMultipartStrict,
  normalizeCanonicalUrl,
  assertNoSqlSafeQuery,
  safeObjectMerge,
  createDefaultSqlSinkGuard,
  enableHardenedPrototypeLockdown
} from './runtime-membrane.js';
import {
  createAiAgentTempoDetector,
  createMutationBurstDetector,
  evaluateStealthBrowserSignals,
  verifyRfc9421BotSignature,
  evaluateGraduatedFrictionLadder,
  isCgnatIpv4,
  resolveCgnatSafeIdentityKey
} from './bot-intel.js';
import { createCanaryRollbackController, resolveRouteFailurePolicy } from './adaptive-defense.js';
import { createQpackFieldSectionGuard, normalizeErrorOracleResponse } from './error-surface.js';
import { createClearanceRevocationRegistry, computeH2TransportHash } from './edge-clearance.js';
import { createEmbeddedStateEngine } from './redis.js';
import { compileLinearRegex } from './linear-nfa.js';
import { createMarkovTarpit, generateDecoySurface } from './perimeter-layers.js';
import { createGraphQlOperationQuotaGuard } from './surface-guards.js';
import { createMcpToolRegistry, createDoWSpongeGuard, truncateUntrustedToolOutput, enforceRetrievalTimeRagAcl, createDistillationDetector } from './ai-guard.js';
import {
  stripUntrustedInternalHeaders,
  isUntrustedInternalHeader,
  inspectRscFlightPayload,
  hasWebCacheDeceptionDelimiter,
  evaluateThreeTierDecision,
  parseSqlBnfAst,
  parseXssContextAst
} from './waf-engine.js';

export const WIRED_ELITE_MODULES = Object.freeze([
  'positive-contract.js',
  'config-compiler.js',
  'db-guard.js',
  'file-security.js',
  'host-attestation.js',
  'runtime-guard.js',
  'soc-engine.js',
  'threat-intel.js',
  'audit-ratchet.js',
  'dr-backup.js',
  'drr-scheduler.js',
  'disposable-email.js',
  'linear-nfa.js'
]);

function createLocalAuditRatchetStore() {
  let state = null;
  const records = [];
  return Object.freeze({
    async read() {
      return state ? { ...state } : null;
    },
    async commit(expectedVersion, nextState, record) {
      const currentVersion = state?.version ?? null;
      if (currentVersion !== expectedVersion) return false;
      state = { ...nextState };
      records.push(record);
      if (records.length > 10_000) records.shift();
      return true;
    },
    getRecords() {
      return records.slice();
    }
  });
}

/**
 * Inspect an uploaded binary buffer against ArixShield's file-security primitives
 * (images, ZIPs, Office archives, and active-content PDFs).
 */
export function inspectUploadedFile(buffer, { contentType = '', filename = '' } = {}) {
  const bytes = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer || '');
  const ct = String(contentType || '').toLowerCase();
  const name = String(filename || '').toLowerCase();

  if (ct.includes('pdf') || name.endsWith('.pdf') || bytes.subarray(0, 4).toString('latin1') === '%PDF') {
    const res = inspectPdfActiveContent(bytes);
    return { kind: 'pdf', allowed: res.safe !== false && res.valid !== false && !res.hasActiveContent, detail: res };
  }
  if (ct.includes('officedocument') || /\.(?:docx|xlsx|pptx)$/i.test(name)) {
    const res = inspectOfficeArchive(bytes);
    return { kind: 'office', allowed: res.safe !== false && res.valid !== false, detail: res };
  }
  if (ct.includes('zip') || name.endsWith('.zip') || (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04)) {
    const res = inspectZipBuffer(bytes);
    return { kind: 'zip', allowed: res.safe !== false && res.valid !== false, detail: res };
  }
  if (ct.includes('svg') || name.endsWith('.svg')) {
    const res = inspectSvgSafe(bytes);
    return { kind: 'svg', allowed: res.safe === true, detail: res };
  }
  if (ct.includes('xml') || name.endsWith('.xml')) {
    const res = inspectXmlSafe(bytes);
    return { kind: 'xml', allowed: res.safe === true, detail: res };
  }
  if (ct.startsWith('image/') || /\.(?:png|jpe?g|gif|webp)$/i.test(name)) {
    const res = inspectImageHeader(bytes);
    return { kind: 'image', allowed: res.valid === true, detail: res };
  }
  return { kind: 'unknown', allowed: true, detail: { inspected: false } };
}

/**
 * Parse-once canonical body extractor ensuring downstream handlers receive the
 * exact deeply-frozen object inspected by ArixShield (anti-WAFFLED).
 */
export function parseOnceCanonicalBody({ rawBody, body, contentType = '' } = {}) {
  const ct = String(contentType || '').toLowerCase();
  const rawText = Buffer.isBuffer(rawBody)
    ? rawBody.toString('utf8')
    : (rawBody instanceof Uint8Array
      ? Buffer.from(rawBody).toString('utf8')
      : (typeof rawBody === 'string' ? rawBody : (typeof body === 'string' ? body : '')));

  if (ct.includes('application/json') || ct.includes('+json')) {
    if (rawText) {
      const frozen = parseCanonicalJsonFrozen(rawText);
      return { ok: true, kind: 'json', value: frozen };
    }
    if (body && typeof body === 'object' && !Buffer.isBuffer(body)) {
      const frozen = parseCanonicalJsonFrozen(JSON.stringify(body));
      return { ok: true, kind: 'json', value: frozen };
    }
    return { ok: true, kind: 'json', value: null };
  }

  if (ct.includes('multipart/form-data')) {
    if (!rawText) return { ok: true, kind: 'multipart', value: Object.freeze({ parts: Object.freeze([]) }) };
    const parsed = parseCanonicalMultipartStrict(contentType, rawBody || rawText);
    return { ok: true, kind: 'multipart', value: parsed };
  }

  if (body && typeof body === 'object' && !Buffer.isBuffer(body)) {
    return { ok: true, kind: 'object', value: Object.freeze({ ...body }) };
  }
  return { ok: true, kind: 'raw', value: body ?? null };
}

/**
 * Instantiate the unified, 100% self-contained ArixShield Elite Runtime Bundle
 * wiring all 12 previously standalone modules plus all P0/P1/P2 defenses.
 */
export function createEliteRuntimeBundle(options = {}) {
  const projectId = String(options.projectId || 'default');
  const keyPair = (options.signingPrivateKey && options.signingPublicKey)
    ? { privateKey: options.signingPrivateKey, publicKey: options.signingPublicKey }
    : generateKeyPairSync('ed25519');
  const configSigningKey = (typeof options.configSigningKey === 'string' && Buffer.byteLength(options.configSigningKey) >= 32)
    ? options.configSigningKey
    : createHash('sha256').update(String(options.secret || options.serverKey || process.env.ARIX_MASTER_SECRET || 'arix-elite-config-signing-key')).digest('hex');
  const encryptionKey = Buffer.isBuffer(options.encryptionKey) && options.encryptionKey.length === 32
    ? options.encryptionKey
    : createHash('sha256').update(String(options.secret || options.serverKey || 'arix-elite-default-key')).digest();
  const initialRatchetKey = Buffer.isBuffer(options.initialRatchetKey) && options.initialRatchetKey.length === 32
    ? options.initialRatchetKey
    : randomBytes(32);

  if (options.hardenedPrototypeLockdown === true) {
    enableHardenedPrototypeLockdown();
  }

  // 1. Compiled signed security config (config-compiler.js)
  const rawConfig = options.securityConfig || {
    projectId,
    mode: options.mode || 'ENFORCE',
    paranoiaLevel: Number(options.paranoiaLevel) || 1,
    routes: Array.isArray(options.securityRoutes) ? options.securityRoutes : []
  };
  const compiledConfig = compileSecurityConfig(rawConfig, {
    signingKey: configSigningKey
  });

  // 2. Positive API route contracts (positive-contract.js)
  const compiledContracts = [];
  if (Array.isArray(options.positiveContracts)) {
    for (const contract of options.positiveContracts) {
      if (contract && typeof contract === 'object') {
        const methods = Array.isArray(contract.methods) && contract.methods.length
          ? contract.methods
          : [String(contract.method || 'POST').toUpperCase()];
        compiledContracts.push({
          path: String(contract.path || '/'),
          methods: new Set(methods.map((m) => String(m).toUpperCase())),
          raw: contract,
          compiled: compilePositiveRouteContract({ ...contract, methods })
        });
      }
    }
  }

  // 3. DB RASP + Tenant RLS Guard (db-guard.js + runtime-membrane.js)
  const sqlSinkGuard = createDefaultSqlSinkGuard({
    mode: options.sqlRaspMode === 'shadow' ? 'shadow' : 'enforce'
  });
  const db = Object.freeze({
    sqlSinkGuard,
    assertSqlSafe: (sql, params, opts) => sqlSinkGuard.guardQuery(sql, params, opts),
    assertNoSqlSafe: (query, opts) => assertNoSqlSafeQuery(query, opts),
    safeMerge: (target, source) => safeObjectMerge(target, source),
    withTenantTransaction,
    verifyDatabaseRlsActive
  });

  // 4. Host attestation + Runtime Guard (host-attestation.js + runtime-guard.js)
  const hostAttestation = inspectLinuxHardeningStatus();
  const runtimeGuard = createRuntimeGuard(options.runtimeGuardOptions || {});

  // 5. SOC Engine + Threat-Intel SimHash campaign clustering (soc-engine.js + threat-intel.js)
  const socEngine = createSocEngine(options.socOptions || {});
  const recentAttackFingerprints = [];

  // 6. Forward-evolving signed Audit Ratchet (audit-ratchet.js)
  const auditStore = options.auditRatchetStore || createLocalAuditRatchetStore();
  const auditRatchet = createAuditRatchet({
    store: auditStore,
    signingPrivateKey: keyPair.privateKey,
    initialKey: initialRatchetKey
  });

  // 7. Deficit Round-Robin fair tenant scheduler (drr-scheduler.js)
  const drrScheduler = createDrrScheduler({
    quantum: Number(options.drrQuantum) || 200,
    maxTenants: Number(options.drrMaxTenants) || 4096
  });

  // 8. AI Agent Tempo + Stealth Browser + RFC 9421 Bot Auth + Markov Tarpit + GraphQL Quotas + MCP Registry
  const aiTempoDetector = createAiAgentTempoDetector(options.aiTempoOptions || {});
  const markovTarpit = createMarkovTarpit(options.tarpitOptions || {});
  const graphqlQuotaGuard = createGraphQlOperationQuotaGuard(options.graphqlQuotaOptions || {});
  const mcpRegistry = createMcpToolRegistry(options.mcpOptions || {});
  const mutationBurstDetector = createMutationBurstDetector(options.mutationBurstOptions || {});
  const clearanceRevocationRegistry = createClearanceRevocationRegistry(options.clearanceRevocationOptions || {});
  const dowSpongeGuard = createDoWSpongeGuard(options.dowSpongeOptions || {});
  const distillationDetector = createDistillationDetector(options.distillationOptions || {});
  const shadowSchemaLearner = createShadowSchemaLearner(options.shadowSchemaOptions || {});
  const canaryRollbackController = createCanaryRollbackController(options.canaryRollbackOptions || {});
  const qpackGuard = createQpackFieldSectionGuard(options.qpackOptions || {});
  const embeddedState = createEmbeddedStateEngine(options.embeddedStateOptions || {});
  const trustedBotKeys = options.trustedBotKeys || {};

  function matchPositiveContract(method, pathname) {
    const upper = String(method || 'GET').toUpperCase();
    for (const item of compiledContracts) {
      if (item.path === pathname && item.methods.has(upper)) return item.compiled;
    }
    return null;
  }

  async function recordThreat({ actorId = 'anonymous', ip = '', path = '/', method = 'GET', findings = [], riskScore = 0, reason = 'BLOCKED' } = {}) {
    const event = {
      type: 'ELITE_THREAT_DETECTED',
      projectId,
      actorId: String(actorId).slice(0, 128),
      ip: String(ip).slice(0, 64),
      path: String(path).slice(0, 180),
      method: String(method).toUpperCase().slice(0, 12),
      riskScore: Number(riskScore) || 0,
      reason: String(reason).slice(0, 120),
      findings: Array.isArray(findings) ? findings.slice(0, 10) : []
    };
    const simHash = computeAttackSimHash({
      route: event.path,
      method: event.method,
      category: event.findings[0]?.category || event.reason,
      findings: event.findings.map((f) => f.id || f.category || '')
    });
    const cluster = clusterAttackCampaign(simHash, recentAttackFingerprints, { maxDistance: 8 });
    recentAttackFingerprints.push({ id: `${Date.now()}:${recentAttackFingerprints.length}`, hash: simHash, actorId: event.actorId, path: event.path });
    if (recentAttackFingerprints.length > 500) recentAttackFingerprints.shift();

    let incident = null;
    try {
      incident = socEngine.createOrUpdateIncident(projectId, {
        actorId: event.actorId,
        severity: event.riskScore >= 80 ? 'critical' : event.riskScore >= 50 ? 'high' : 'medium',
        category: event.findings[0]?.category || event.reason,
        route: event.path,
        simHash
      });
    } catch { /* non-fatal SOC telemetry */ }

    let auditRecord = null;
    try {
      auditRecord = await auditRatchet.append({
        ...event,
        simHash,
        clusterMatches: Array.isArray(cluster) ? cluster.length : (cluster?.matches?.length || 0)
      });
    } catch { /* non-fatal audit append */ }

    return { simHash, cluster, incident, auditRecord };
  }

  function verifyAuditChain() {
    if (typeof auditStore.getRecords !== 'function') {
      return { valid: true, count: 0, externalStore: true };
    }
    return verifyAuditRatchetRecords(auditStore.getRecords(), keyPair.publicKey);
  }

  function createSignedSnapshot(extraState = {}) {
    const state = {
      projectId,
      compiledConfigDigest: compiledConfig.digest || null,
      auditCount: typeof auditStore.getRecords === 'function' ? auditStore.getRecords().length : 0,
      hostHardeningScore: hostAttestation.score ?? null,
      recentCampaignCount: recentAttackFingerprints.length,
      ...extraState
    };
    return createDisasterRecoveryBackup(projectId, state, {
      encryptionKey,
      signingPrivateKey: keyPair.privateKey
    });
  }

  function restoreSignedSnapshot(bundle) {
    return restoreDisasterRecoveryBackup(bundle, {
      projectId,
      encryptionKey,
      signingPublicKey: keyPair.publicKey
    });
  }

  function verifyConfigIntegrity() {
    return verifyCompiledSecurityConfig(compiledConfig, configSigningKey);
  }

  return Object.freeze({
    projectId,
    wiredModules: WIRED_ELITE_MODULES,
    compiledConfig,
    verifyConfigIntegrity,
    compiledContracts,
    matchPositiveContract,
    db,
    inspectUploadedFile,
    classifyEmailAddress,
    hostAttestation,
    runtimeGuard,
    socEngine,
    auditRatchet,
    auditStore,
    verifyAuditChain,
    drrScheduler,
    aiTempoDetector,
    evaluateStealthBrowserSignals,
    verifyRfc9421BotSignature: (reqLike, opts = {}) => verifyRfc9421BotSignature(reqLike, { trustedKeys: trustedBotKeys, ...opts }),
    evaluateGraduatedFrictionLadder,
    markovTarpit,
    generateDecoySurface,
    graphqlQuotaGuard,
    mcpRegistry,
    mutationBurstDetector,
    clearanceRevocationRegistry,
    dowSpongeGuard,
    distillationDetector,
    shadowSchemaLearner,
    canaryRollbackController,
    qpackGuard,
    embeddedState,
    isCgnatIpv4,
    resolveCgnatSafeIdentityKey,
    resolveRouteFailurePolicy,
    truncateUntrustedToolOutput,
    enforceRetrievalTimeRagAcl,
    normalizeErrorOracleResponse,
    computeH2TransportHash,
    compileLinearRegex,
    parseSqlBnfAst,
    parseXssContextAst,
    inspectXmlSafe,
    inspectSvgSafe,
    acquireAtomicRaceLock,
    parseOnceCanonicalBody,
    normalizeCanonicalUrl,
    stripUntrustedInternalHeaders,
    isUntrustedInternalHeader,
    inspectRscFlightPayload,
    hasWebCacheDeceptionDelimiter,
    evaluateThreeTierDecision,
    recordThreat,
    createSignedSnapshot,
    restoreSignedSnapshot,
    publicKey: keyPair.publicKey
  });
}
