import { createHash, createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { resolvePurposeKey } from './kms.js';
import { sealResourceId, verifyResourceId } from './crypto-trap.js';
import { scanAndRedactPayload, scanAndRedactText } from './dlp.js';

const ZERO_ORACLE_DEFAULT_ROUTES = Object.freeze([
  '/login',
  '/api/login',
  '/forgot-password',
  '/api/forgot-password',
  '/api/auth',
  '/api/users/'
]);

const SQL_ERROR_PATTERNS = Object.freeze([
  /\bSQLSTATE\[[0-9A-Z]{5}\]/i,
  /\bPG::[A-Za-z]+Error\b/,
  /\bsyntax error at or near\b/i,
  /\bORA-\d{5}\b/,
  /\bMySQLSyntaxErrorException\b/i,
  /\bsqlite3\.OperationalError\b/i,
  /\bSequelizeDatabaseError\b/i,
  /\bPrismaClientKnownRequestError\b/i,
  /\bYou have an error in your SQL syntax\b/i
]);

const EPHEMERAL_HEADERS = new Set([
  'x-forwarded-for',
  'x-real-ip',
  'cf-connecting-ip',
  'true-client-ip',
  'x-vercel-forwarded-for',
  'x-request-id',
  'x-correlation-id',
  'traceparent',
  'tracestate',
  'date',
  'content-length',
  'cookie',
  'authorization'
]);

const CONFIRMED_ATTACK_SOURCES = new Set([
  'HONEYPOT',
  'CANARY_KEY',
  'CONFIRMED_SQLI',
  'CONFIRMED_SMUGGLING',
  'CONFIRMED_NOSQLI'
]);

function sha256Hex(value) {
  return createHash('sha256').update(String(value ?? '')).digest('hex');
}

function safeEqualHex(a, b) {
  const left = Buffer.from(String(a || ''), 'utf8');
  const right = Buffer.from(String(b || ''), 'utf8');
  if (left.length === 0 || left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

function normalizeRoute(route) {
  const raw = String(route || '/').split('?')[0].trim();
  if (!raw) return '/';
  return raw.startsWith('/') ? raw.slice(0, 256) : `/${raw.slice(0, 255)}`;
}

function resolveAdaptiveSecret(env = process.env, explicitSecret = null) {
  if (typeof explicitSecret === 'string' && Buffer.byteLength(explicitSecret, 'utf8') >= 32) {
    return Buffer.from(explicitSecret, 'utf8');
  }
  const isProd = env?.NODE_ENV === 'production';
  const hasSecret =
    (typeof env?.ARIX_TOKEN_SIGNING_KEY === 'string' && Buffer.byteLength(env.ARIX_TOKEN_SIGNING_KEY, 'utf8') >= 32) ||
    (typeof env?.ARIX_MASTER_SECRET === 'string' && Buffer.byteLength(env.ARIX_MASTER_SECRET, 'utf8') >= 32) ||
    (typeof env?.ARIX_KEY_RING_JSON === 'string' && env.ARIX_KEY_RING_JSON.trim().length > 2);
  if (isProd && !hasSecret) {
    throw new Error('ARIX_MASTER_SECRET or ARIX_TOKEN_SIGNING_KEY (>=32 bytes) is required in production.');
  }
  const resolved = resolvePurposeKey('token', {
    env,
    contextId: 'adaptive-defense-v1',
    fallbackMasterSecret: isProd ? null : (env?.ARIX_MASTER_SECRET || 'arix-adaptive-dev-fallback-key-32bytes!')
  });
  return resolved.key;
}

// ---------------------------------------------------------------------------
// 1. Cryptographic Witness Self-Healing
// ---------------------------------------------------------------------------

/**
 * Only cryptographically verified returning customers (valid login session +
 * established WebCrypto device key + clean past history) count as witnesses.
 * Anonymous traffic can never weaken or roll back a rule. When >= threshold
 * distinct verified witnesses are blocked on a route/rule, the hard block
 * remains 100% active for anonymous/unverified traffic while verified
 * witnesses receive Step-Up Verification + Structural Guard and the owner
 * receives a surgical approval alert.
 */
const CRITICAL_STRUCTURAL_RULE_RE = /(?:SQLI|RCE|PROTOTYPE_POLLUTION|SSRF|PATH_TRAVERSAL|CMD_INJECTION|COMMAND_INJECTION|SMUGGLING|NOSQL|XXE|XSS|LDAP|SSTI|DESERIALIZATION)/i;

export function createCryptographicWitnessEngine({
  minDistinctWitnesses = 2,
  minDistinctAsns = 2,
  minAccountAgeMs = 24 * 60 * 60_000,
  autoExpireMs = 30 * 60_000,
  windowMs = 15 * 60_000,
  maxTrackedRules = 1000
} = {}) {
  const ruleBuckets = new Map();
  const approvedExceptions = new Set();

  function pruneExpired(now) {
    for (const [key, bucket] of ruleBuckets) {
      for (const [witnessId, ts] of bucket.witnesses) {
        if (now - ts > windowMs) bucket.witnesses.delete(witnessId);
      }
      if (bucket.witnesses.size === 0 && !bucket.downgradedForWitnesses) {
        ruleBuckets.delete(key);
      }
    }
  }

  function isVerifiedWitness(witness) {
    if (!witness || typeof witness !== 'object') return false;
    const hasSession = witness.sessionVerified === true && typeof witness.userId === 'string' && witness.userId.trim().length > 0;
    const hasDeviceKey = typeof witness.deviceKeyThumbprint === 'string' && witness.deviceKeyThumbprint.trim().length >= 16;
    const hasCleanHistory = witness.cleanHistory === true && Number(witness.priorCleanRequests ?? 1) >= 1;
    const ageOk = witness.accountAgeMs === undefined || Number(witness.accountAgeMs) >= minAccountAgeMs;
    return hasSession && hasDeviceKey && hasCleanHistory && ageOk;
  }

  return Object.freeze({
    isVerifiedWitness,

    recordRuleBlock({ ruleId, route, field = null, witness = null, now = Date.now() } = {}) {
      pruneExpired(now);
      const normalizedRule = String(ruleId || 'UNKNOWN_RULE').slice(0, 128);
      const normalizedRoute = normalizeRoute(route);
      const key = `${normalizedRule}::${normalizedRoute}`;
      if (CRITICAL_STRUCTURAL_RULE_RE.test(normalizedRule)) {
        return Object.freeze({
          witnessAccepted: false,
          action: 'HARD_BLOCK',
          anonymousHardBlock: true,
          ruleDisabled: false,
          reason: 'CRITICAL_STRUCTURAL_RULE_CANNOT_BE_SOFTENED'
        });
      }

      if (!isVerifiedWitness(witness)) {
        return Object.freeze({
          witnessAccepted: false,
          action: 'HARD_BLOCK',
          anonymousHardBlock: true,
          ruleDisabled: false,
          reason: 'UNVERIFIED_TRAFFIC_CANNOT_HEAL'
        });
      }

      let bucket = ruleBuckets.get(key);
      if (!bucket) {
        if (ruleBuckets.size >= maxTrackedRules) {
          const oldestKey = ruleBuckets.keys().next().value;
          if (oldestKey) ruleBuckets.delete(oldestKey);
        }
        bucket = {
          ruleId: normalizedRule,
          route: normalizedRoute,
          field: field ? String(field).slice(0, 128) : null,
          witnesses: new Map(),
          asns: new Set(),
          downgradedForWitnesses: false,
          downgradeExpiresAt: 0,
          alert: null
        };
        ruleBuckets.set(key, bucket);
      }
      if (field && !bucket.field) bucket.field = String(field).slice(0, 128);
      const witnessKey = `${witness.userId.trim()}::${witness.deviceKeyThumbprint.trim()}`;
      bucket.witnesses.set(witnessKey, now);
      if (witness.asn) bucket.asns.add(String(witness.asn).trim().toUpperCase());

      const asnDiversityOk = bucket.asns.size === 0 || bucket.asns.size >= minDistinctAsns;
      if (bucket.witnesses.size >= minDistinctWitnesses && asnDiversityOk) {
        bucket.downgradedForWitnesses = true;
        bucket.downgradeExpiresAt = now + autoExpireMs;
        bucket.alert = Object.freeze({
          type: 'CRYPTOGRAPHIC_WITNESS_SELF_HEAL',
          ruleId: bucket.ruleId,
          route: bucket.route,
          field: bucket.field,
          distinctWitnessCount: bucket.witnesses.size,
          anonymousHardBlock: true,
          surgicalApprovalAction: 'approve-witness-exception',
          triggeredAt: new Date(now).toISOString()
        });
        return Object.freeze({
          witnessAccepted: true,
          action: 'STEP_UP_WITH_STRUCTURAL_GUARD',
          anonymousHardBlock: true,
          ruleDisabled: false,
          stepUpRequired: true,
          structuralGuard: Object.freeze({
            strictTypeAndSize: true,
            parameterizedDbRequired: true,
            outboundDlp: true,
            maxRowCount: 50
          }),
          alert: bucket.alert
        });
      }

      return Object.freeze({
        witnessAccepted: true,
        action: 'HARD_BLOCK',
        anonymousHardBlock: true,
        ruleDisabled: false,
        distinctWitnessCount: bucket.witnesses.size,
        threshold: minDistinctWitnesses
      });
    },

    evaluateRuleAction({ ruleId, route, witness = null } = {}) {
      const key = `${String(ruleId || 'UNKNOWN_RULE').slice(0, 128)}::${normalizeRoute(route)}`;
      const verified = isVerifiedWitness(witness);
      if (!verified) {
        return Object.freeze({ action: 'HARD_BLOCK', anonymousHardBlock: true, ruleDisabled: false });
      }
      if (approvedExceptions.has(key)) {
        return Object.freeze({
          action: 'APPROVED_STRUCTURAL_GUARD',
          anonymousHardBlock: true,
          ruleDisabled: false,
          structuralGuard: Object.freeze({
            strictTypeAndSize: true,
            parameterizedDbRequired: true,
            outboundDlp: true,
            maxRowCount: 50
          })
        });
      }
      const bucket = ruleBuckets.get(key);
      if (bucket?.downgradedForWitnesses && (!bucket.downgradeExpiresAt || Date.now() <= bucket.downgradeExpiresAt)) {
        return Object.freeze({
          action: 'STEP_UP_WITH_STRUCTURAL_GUARD',
          anonymousHardBlock: true,
          ruleDisabled: false,
          stepUpRequired: true,
          structuralGuard: Object.freeze({
            strictTypeAndSize: true,
            parameterizedDbRequired: true,
            outboundDlp: true,
            maxRowCount: 50
          })
        });
      }
      return Object.freeze({ action: 'HARD_BLOCK', anonymousHardBlock: true, ruleDisabled: false });
    },

    approveSurgicalException({ ruleId, route } = {}) {
      const key = `${String(ruleId || 'UNKNOWN_RULE').slice(0, 128)}::${normalizeRoute(route)}`;
      approvedExceptions.add(key);
      return Object.freeze({ ok: true, key, anonymousHardBlock: true });
    },

    listAlerts() {
      const alerts = [];
      for (const bucket of ruleBuckets.values()) {
        if (bucket.alert) alerts.push(bucket.alert);
      }
      return alerts;
    }
  });
}

// ---------------------------------------------------------------------------
// 2. Biological Immune System & Antibody Engine
// ---------------------------------------------------------------------------

function classifyValueShape(val) {
  if (val === null || val === undefined) return 'null';
  if (typeof val === 'number') return 'num';
  if (typeof val === 'boolean') return 'bool';
  if (Array.isArray(val)) return `arr:${Math.min(val.length, 5)}`;
  if (typeof val === 'object') return `obj:${Object.keys(val).length}`;
  const str = String(val);
  if (/union\s+select|or\s+1=1|--|\/\*/i.test(str)) return 'tok:sqli';
  if (/\$(ne|gt|lt|where|regex|expr)\b/i.test(str)) return 'tok:nosqli';
  if (/<script|javascript:|onerror\s*=/i.test(str)) return 'tok:xss';
  if (/__proto__|constructor\.prototype/i.test(str)) return 'tok:proto';
  if (/\.\.[/\\]/.test(str)) return 'tok:traversal';
  return str.length > 64 ? 'str:long' : 'str:short';
}

function extractPayloadTokenPattern(input) {
  const raw = typeof input === 'string' ? input : JSON.stringify(input ?? '');
  const tokens = [];
  if (/\bunion\b[\s\S]{0,24}\bselect\b/i.test(raw)) tokens.push('UNION_SELECT');
  if (/(?:'|")\s*or\s+['"]?\d+['"]?\s*=\s*['"]?\d+/i.test(raw)) tokens.push('TAUTOLOGY');
  if (/\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\b/i.test(raw)) tokens.push('TIME_DELAY');
  if (/\$(ne|gt|gte|lt|lte|where|regex|expr)\b/i.test(raw)) tokens.push('MONGO_OP');
  if (/__proto__|constructor\s*\[|prototype/i.test(raw)) tokens.push('PROTO_KEY');
  if (/<script|onerror\s*=|onload\s*=|javascript:/i.test(raw)) tokens.push('SCRIPT_TAG');
  if (/(\.\.[/\\]){2,}/.test(raw)) tokens.push('PATH_TRAVERSAL');
  if (/transfer-encoding\s*:\s*chunked/i.test(raw)) tokens.push('SMUGGLE_TE');
  return tokens.length ? tokens.sort().join('+') : 'NONE';
}

export function extractAttackDna({
  headers = {},
  query = {},
  body = null,
  interArrivalMs = null
} = {}) {
  const headerKeys = Object.keys(headers || {})
    .map((k) => k.toLowerCase())
    .filter((k) => !EPHEMERAL_HEADERS.has(k));
  const headerOrderHash = sha256Hex(headerKeys.join('|')).slice(0, 16);

  const paramShapes = [];
  if (query && typeof query === 'object') {
    for (const key of Object.keys(query).sort()) {
      paramShapes.push(`q:${classifyValueShape(query[key])}`);
    }
  }
  if (body && typeof body === 'object' && !Array.isArray(body)) {
    for (const key of Object.keys(body).sort()) {
      paramShapes.push(`b:${classifyValueShape(body[key])}`);
    }
  } else if (typeof body === 'string' && body.length) {
    paramShapes.push(`raw:${classifyValueShape(body)}`);
  }
  const paramSkeletonHash = sha256Hex(paramShapes.join('|')).slice(0, 16);

  const payloadTokenPattern = extractPayloadTokenPattern({ query, body });

  let timingBucket = 'unknown';
  if (typeof interArrivalMs === 'number' && Number.isFinite(interArrivalMs) && interArrivalMs >= 0) {
    if (interArrivalMs < 150) timingBucket = 'burst';
    else if (interArrivalMs < 1200) timingBucket = 'cadenced';
    else timingBucket = 'normal';
  }

  const dnaId = sha256Hex(`${headerOrderHash}:${paramSkeletonHash}:${payloadTokenPattern}`).slice(0, 24);
  return Object.freeze({
    dnaId,
    headerOrderHash,
    paramSkeletonHash,
    payloadTokenPattern,
    timingBucket
  });
}

export function createAntibodyEngine({
  ttlMs = 45 * 60_000,
  halfLifeMs = 20 * 60_000,
  maxAntibodies = 2000
} = {}) {
  const antibodies = new Map();

  function prune(now) {
    for (const [id, entry] of antibodies) {
      if (now >= entry.expiresAt) antibodies.delete(id);
    }
  }

  return Object.freeze({
    /**
     * Mint or reinforce a temporary local Antibody Rule ONLY from a
     * 100%-certainty confirmed attack (honeypot, canary key, confirmed SQLi/smuggling).
     */
    learnFromConfirmedAttack({
      confirmedSource,
      request = {},
      divertTo = 'POW_CHALLENGE',
      now = Date.now()
    } = {}) {
      prune(now);
      const source = String(confirmedSource || '').toUpperCase();
      if (!CONFIRMED_ATTACK_SOURCES.has(source)) {
        return Object.freeze({ learned: false, reason: 'REQUIRES_CERTAIN_ATTACK_SOURCE' });
      }
      const dna = extractAttackDna(request);
      const existing = antibodies.get(dna.dnaId);
      const reinforcements = (existing?.reinforcements || 0) + 1;
      const entry = {
        dna,
        confirmedSource: source,
        divertTo: divertTo === 'PHANTOM_SANDBOX' ? 'PHANTOM_SANDBOX' : 'POW_CHALLENGE',
        createdAt: existing?.createdAt || now,
        reinforcedAt: now,
        expiresAt: now + ttlMs,
        reinforcements
      };
      if (!existing && antibodies.size >= maxAntibodies) {
        const oldestKey = antibodies.keys().next().value;
        if (oldestKey) antibodies.delete(oldestKey);
      }
      antibodies.set(dna.dnaId, entry);
      return Object.freeze({ learned: true, dnaId: dna.dnaId, dna, expiresAt: entry.expiresAt, reinforcements });
    },

    inspectRequest(request = {}, { now = Date.now() } = {}) {
      prune(now);
      const dna = extractAttackDna(request);
      let bestMatch = null;
      let bestScore = 0;

      for (const entry of antibodies.values()) {
        const ageMs = Math.max(0, now - entry.reinforcedAt);
        const strength = Math.pow(0.5, ageMs / halfLifeMs);
        if (strength < 0.15) continue;

        let matchedSignals = 0;
        if (entry.dna.dnaId === dna.dnaId) matchedSignals = 3;
        else {
          if (entry.dna.headerOrderHash === dna.headerOrderHash) matchedSignals += 1;
          if (entry.dna.paramSkeletonHash === dna.paramSkeletonHash) matchedSignals += 1;
          if (entry.dna.payloadTokenPattern !== 'NONE' && entry.dna.payloadTokenPattern === dna.payloadTokenPattern) {
            matchedSignals += 2;
          }
        }
        const score = matchedSignals * strength;
        if (matchedSignals >= 2 && score > bestScore) {
          bestScore = score;
          bestMatch = { entry, matchedSignals, strength };
        }
      }

      if (!bestMatch) {
        return Object.freeze({ matched: false, action: 'ALLOW', dna });
      }
      return Object.freeze({
        matched: true,
        action: bestMatch.entry.divertTo,
        dnaId: bestMatch.entry.dna.dnaId,
        confirmedSource: bestMatch.entry.confirmedSource,
        matchedSignals: bestMatch.matchedSignals,
        strength: Number(bestMatch.strength.toFixed(3)),
        expiresAt: bestMatch.entry.expiresAt
      });
    },

    listActive(now = Date.now()) {
      prune(now);
      return [...antibodies.values()].map((entry) => ({
        dnaId: entry.dna.dnaId,
        confirmedSource: entry.confirmedSource,
        divertTo: entry.divertTo,
        reinforcements: entry.reinforcements,
        expiresAt: new Date(entry.expiresAt).toISOString()
      }));
    }
  });
}

// ---------------------------------------------------------------------------
// 3. Elastic Breathing Shield
// ---------------------------------------------------------------------------

export function createElasticBreathingShield({
  alpha = 0.2,
  defaultBaseLimit = 120,
  maxExpansionMultiplier = 6,
  minContractionMultiplier = 0.25,
  basePowDifficulty = 14,
  maxRoutes = 5000
} = {}) {
  const routes = new Map();

  function getOrInit(route) {
    const key = normalizeRoute(route);
    let state = routes.get(key);
    if (!state) {
      if (routes.size >= maxRoutes) {
        const oldest = routes.keys().next().value;
        if (oldest !== undefined) routes.delete(oldest);
      }
      state = {
        route: key,
        samples: 0,
        ewmaRps: 0,
        ewmaErrorRate: 0.02,
        ewmaVerifiedRatio: 0.7,
        mode: 'STEADY',
        verifiedRateLimit: defaultBaseLimit,
        anonymousRateLimit: Math.max(20, Math.floor(defaultBaseLimit * 0.5)),
        powDifficulty: basePowDifficulty,
        updatedAt: 0
      };
      routes.set(key, state);
    }
    return state;
  }

  return Object.freeze({
    observeWindow({
      route,
      requests = 0,
      windowSeconds = 10,
      errorCount = 0,
      verifiedCount = 0,
      distinctDevices = 0,
      headerDiversity = 1,
      baseLimit = defaultBaseLimit,
      now = Date.now()
    } = {}) {
      const state = getOrInit(route);
      const count = Math.max(0, Number(requests) || 0);
      const secs = Math.max(1, Number(windowSeconds) || 10);
      const rps = count / secs;
      const errorRate = count > 0 ? Math.min(1, Math.max(0, (Number(errorCount) || 0) / count)) : 0;
      const verifiedRatio = count > 0 ? Math.min(1, Math.max(0, (Number(verifiedCount) || 0) / count)) : state.ewmaVerifiedRatio;
      const deviceDiversity = count > 0 ? Math.min(1, Math.max(0, (Number(distinctDevices) || 0) / count)) : 1;

      const baselineRps = state.samples === 0 ? Math.max(1, rps) : Math.max(0.5, state.ewmaRps);
      const spikeFactor = rps / baselineRps;

      let mode = 'STEADY';
      let verifiedMultiplier = 1;
      let anonymousMultiplier = 1;
      let powDifficulty = basePowDifficulty;

      const isBadSpike =
        (errorRate >= 0.25 && count >= 10) ||
        (spikeFactor >= 2.0 && (verifiedRatio < 0.25 || Number(headerDiversity) < 0.2));

      const isGoodViralSpike =
        !isBadSpike &&
        state.samples >= 2 &&
        spikeFactor >= 2.5 &&
        verifiedRatio >= 0.5 &&
        deviceDiversity >= 0.35 &&
        errorRate <= 0.1;

      if (isBadSpike) {
        mode = 'ATTACK_CONTRACTION';
        verifiedMultiplier = 0.75;
        anonymousMultiplier = minContractionMultiplier;
        powDifficulty = Math.min(22, basePowDifficulty + (errorRate >= 0.5 ? 4 : 2));
      } else if (isGoodViralSpike) {
        mode = 'VIRAL_EXPANSION';
        verifiedMultiplier = Math.min(maxExpansionMultiplier, Math.max(2, Math.ceil(spikeFactor)));
        anonymousMultiplier = 1;
        powDifficulty = basePowDifficulty;
      }

      // Only update EWMA baseline during non-attack windows so attackers cannot poison the baseline.
      if (state.samples === 0) {
        state.ewmaRps = rps;
        state.ewmaErrorRate = errorRate;
        state.ewmaVerifiedRatio = verifiedRatio;
      } else if (!isBadSpike) {
        state.ewmaRps = alpha * rps + (1 - alpha) * state.ewmaRps;
        state.ewmaErrorRate = alpha * errorRate + (1 - alpha) * state.ewmaErrorRate;
        state.ewmaVerifiedRatio = alpha * verifiedRatio + (1 - alpha) * state.ewmaVerifiedRatio;
      }
      state.samples += 1;
      state.mode = mode;
      state.verifiedRateLimit = Math.max(10, Math.round(baseLimit * verifiedMultiplier));
      state.anonymousRateLimit = Math.max(5, Math.round(baseLimit * 0.5 * anonymousMultiplier));
      state.powDifficulty = powDifficulty;
      state.updatedAt = now;

      return Object.freeze({
        route: state.route,
        mode: state.mode,
        spikeFactor: Number(spikeFactor.toFixed(2)),
        verifiedRateLimit: state.verifiedRateLimit,
        anonymousRateLimit: state.anonymousRateLimit,
        powDifficulty: state.powDifficulty,
        baselineRps: Number(state.ewmaRps.toFixed(2))
      });
    },

    getRouteState(route) {
      return routes.get(normalizeRoute(route)) || null;
    }
  });
}

// ---------------------------------------------------------------------------
// 4. Instant Self-Rescue Receipt
// ---------------------------------------------------------------------------

function hasLeadingZeroBits(hexDigest, bits) {
  const fullHexChars = Math.floor(bits / 4);
  const remBits = bits % 4;
  for (let i = 0; i < fullHexChars; i += 1) {
    if (hexDigest[i] !== '0') return false;
  }
  if (remBits > 0) {
    const nibble = parseInt(hexDigest[fullHexChars], 16);
    if (nibble >= (1 << (4 - remBits))) return false;
  }
  return true;
}

export function solveSelfRescueChallenge(challenge, { maxIterations = 250_000 } = {}) {
  for (let nonce = 0; nonce < maxIterations; nonce += 1) {
    const candidate = `${challenge.challengeId}:${challenge.salt}:${nonce}`;
    const digest = sha256Hex(candidate);
    if (hasLeadingZeroBits(digest, challenge.difficultyBits)) {
      return { nonce: String(nonce), digest };
    }
  }
  throw new Error('SELF_RESCUE_POW_LIMIT_EXCEEDED');
}

function computeKeyShapeHash(bodyKeys) {
  if (!Array.isArray(bodyKeys) || !bodyKeys.length) return 'empty';
  return sha256Hex([...bodyKeys].map((k) => String(k)).sort().join('|')).slice(0, 16);
}

export function createSelfRescueEngine({
  env = process.env,
  secret = null,
  defaultDifficultyBits = 10,
  receiptTtlMs = 60_000,
  maxChallenges = 5000,
  maxRescuedPatterns = 5000
} = {}) {
  const signingKey = resolveAdaptiveSecret(env, secret);
  const challenges = new Map();
  const rescuedPatterns = new Map();
  const consumedReceiptJtis = new Map();
  const boundedSet = (map, k, v, cap) => {
    if (!map.has(k) && map.size >= cap) {
      const oldest = map.keys().next().value;
      if (oldest !== undefined) map.delete(oldest);
    }
    map.set(k, v);
  };

  function signReceiptPayload(payloadB64) {
    return createHmac('sha256', signingKey).update(`arix-innocence-v1:${payloadB64}`).digest('hex');
  }

  return Object.freeze({
    issueChallenge({
      confidence = 'MEDIUM',
      deviceKeyThumbprint,
      route,
      method = 'POST',
      bodyKeys = [],
      reason = 'HEURISTIC_FLAG',
      difficultyBits = defaultDifficultyBits,
      humanTapRequired = false,
      now = Date.now()
    } = {}) {
      const level = String(confidence || '').toUpperCase();
      if (level === 'HIGH' || level === 'CERTAIN' || CRITICAL_STRUCTURAL_RULE_RE.test(String(reason || ''))) {
        return Object.freeze({ allowed: false, reason: 'HIGH_CONFIDENCE_BLOCK_NOT_RESCUABLE' });
      }
      if (!deviceKeyThumbprint || String(deviceKeyThumbprint).trim().length < 16) {
        return Object.freeze({ allowed: false, reason: 'DEVICE_KEY_REQUIRED_FOR_SELF_RESCUE' });
      }
      const challengeId = randomBytes(12).toString('base64url');
      const salt = randomBytes(12).toString('base64url');
      const record = Object.freeze({
        challengeId,
        salt,
        deviceKeyThumbprint: String(deviceKeyThumbprint).trim(),
        route: normalizeRoute(route),
        method: String(method || 'POST').toUpperCase().slice(0, 12),
        keyShapeHash: computeKeyShapeHash(bodyKeys),
        reason: String(reason).slice(0, 128),
        difficultyBits: Math.max(4, Math.min(20, Number(difficultyBits) || defaultDifficultyBits)),
        humanTapRequired: Boolean(humanTapRequired),
        expiresAt: now + 60_000
      });
      for (const [cid, c] of challenges) { if (now > c.expiresAt) challenges.delete(cid); else break; }
      boundedSet(challenges, challengeId, record, maxChallenges);
      return Object.freeze({ allowed: true, challenge: record });
    },

    verifyAndMintInnocenceReceipt({
      challengeId,
      nonce,
      deviceKeyThumbprint,
      humanTapConfirmed = false,
      now = Date.now()
    } = {}) {
      const challenge = challenges.get(String(challengeId || ''));
      if (!challenge) return Object.freeze({ ok: false, reason: 'CHALLENGE_NOT_FOUND' });
      challenges.delete(challenge.challengeId);
      if (now > challenge.expiresAt) return Object.freeze({ ok: false, reason: 'CHALLENGE_EXPIRED' });
      if (challenge.deviceKeyThumbprint !== String(deviceKeyThumbprint || '').trim()) {
        return Object.freeze({ ok: false, reason: 'DEVICE_KEY_MISMATCH' });
      }
      if (challenge.humanTapRequired && humanTapConfirmed !== true) {
        return Object.freeze({ ok: false, reason: 'HUMAN_CONFIRMATION_REQUIRED' });
      }
      const digest = sha256Hex(`${challenge.challengeId}:${challenge.salt}:${String(nonce ?? '')}`);
      if (!hasLeadingZeroBits(digest, challenge.difficultyBits)) {
        return Object.freeze({ ok: false, reason: 'INVALID_POW_SOLUTION' });
      }

      const payload = {
        v: 2,
        jti: randomBytes(12).toString('base64url'),
        dk: challenge.deviceKeyThumbprint,
        rt: challenge.route,
        m: challenge.method,
        ks: challenge.keyShapeHash,
        rsn: challenge.reason,
        iat: now,
        exp: now + Math.min(60_000, Math.max(5_000, Number(receiptTtlMs) || 60_000))
      };
      const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
      const sig = signReceiptPayload(payloadB64);
      const receipt = `${payloadB64}.${sig}`;
      boundedSet(rescuedPatterns, `${challenge.deviceKeyThumbprint}::${challenge.route}`, {
        route: challenge.route,
        reason: challenge.reason,
        rescuedAt: now,
        expiresAt: payload.exp
      }, maxRescuedPatterns);
      return Object.freeze({ ok: true, receipt, expiresAt: payload.exp, route: challenge.route });
    },

    verifyInnocenceReceipt(receipt, { deviceKeyThumbprint, route, method = 'POST', bodyKeys = [], now = Date.now() } = {}) {
      for (const [jti, exp] of consumedReceiptJtis) {
        if (now > exp) consumedReceiptJtis.delete(jti);
      }
      if (typeof receipt !== 'string' || !receipt.includes('.')) {
        return Object.freeze({ valid: false, reason: 'MALFORMED_RECEIPT' });
      }
      const [payloadB64, sig] = receipt.split('.');
      const expected = signReceiptPayload(payloadB64);
      if (!safeEqualHex(sig, expected)) {
        return Object.freeze({ valid: false, reason: 'INVALID_SIGNATURE' });
      }
      let payload;
      try {
        payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
      } catch {
        return Object.freeze({ valid: false, reason: 'INVALID_PAYLOAD' });
      }
      if (now > Number(payload.exp || 0)) {
        return Object.freeze({ valid: false, reason: 'RECEIPT_EXPIRED' });
      }
      if (payload.dk !== String(deviceKeyThumbprint || '').trim()) {
        return Object.freeze({ valid: false, reason: 'DEVICE_BINDING_MISMATCH' });
      }
      if (payload.rt !== normalizeRoute(route)) {
        return Object.freeze({ valid: false, reason: 'ROUTE_MISMATCH' });
      }
      if (payload.m && payload.m !== String(method || 'POST').toUpperCase().slice(0, 12)) {
        return Object.freeze({ valid: false, reason: 'METHOD_MISMATCH' });
      }
      if (payload.ks && payload.ks !== computeKeyShapeHash(bodyKeys)) {
        return Object.freeze({ valid: false, reason: 'KEY_SHAPE_MISMATCH' });
      }
      if (payload.jti) {
        if (consumedReceiptJtis.has(payload.jti)) {
          return Object.freeze({ valid: false, reason: 'RECEIPT_REPLAY_DETECTED' });
        }
        consumedReceiptJtis.set(payload.jti, Number(payload.exp));
      }
      return Object.freeze({ valid: true, payload });
    },

    hasRescuedPattern(deviceKeyThumbprint, route, now = Date.now()) {
      const entry = rescuedPatterns.get(`${String(deviceKeyThumbprint || '').trim()}::${normalizeRoute(route)}`);
      return Boolean(entry && now <= entry.expiresAt);
    }
  });
}

// ---------------------------------------------------------------------------
// 5. Surgical Blast-Radius Quarantine
// ---------------------------------------------------------------------------

export function enforceQuarantineResponseGuard(payload, { maxRows = 50 } = {}) {
  const cap = Math.max(1, Math.min(50, Number(maxRows) || 50));
  let truncated = false;
  let bounded = payload;

  if (Array.isArray(payload)) {
    if (payload.length > cap) {
      bounded = payload.slice(0, cap);
      truncated = true;
    }
  } else if (payload && typeof payload === 'object') {
    bounded = { ...payload };
    for (const key of ['rows', 'items', 'records', 'data', 'results']) {
      if (Array.isArray(bounded[key]) && bounded[key].length > cap) {
        bounded[key] = bounded[key].slice(0, cap);
        truncated = true;
      }
    }
  }

  if (typeof bounded === 'string') {
    const dlp = scanAndRedactText(bounded, { redactPii: true });
    return Object.freeze({ body: dlp.text, redacted: dlp.redacted, truncated, dlpFindings: dlp.findings.length });
  }
  const dlp = scanAndRedactPayload(bounded, { redactPii: true });
  return Object.freeze({ body: dlp.value, redacted: dlp.redacted, truncated, dlpFindings: dlp.findings.length });
}

export function createSurgicalQuarantineEngine({
  sizeSpikeMultiplier = 50,
  minSpikeBytes = 4096,
  emailLeakThreshold = 5,
  maxRows = 50,
  maxRoutes = 5000
} = {}) {
  const baselines = new Map();
  const quarantined = new Map();
  const boundedPut = (map, k, v) => {
    if (!map.has(k) && map.size >= maxRoutes) {
      const oldest = map.keys().next().value;
      if (oldest !== undefined) map.delete(oldest);
    }
    map.set(k, v);
  };

  return Object.freeze({
    inspectRouteResponse({ route, body, now = Date.now() } = {}) {
      const key = normalizeRoute(route);
      const serialized = typeof body === 'string' ? body : JSON.stringify(body ?? '');
      const byteLength = Buffer.byteLength(serialized, 'utf8');

      const reasons = [];
      const baseline = baselines.get(key);
      if (baseline && baseline.samples >= 3 && byteLength >= minSpikeBytes && byteLength >= baseline.ewmaBytes * sizeSpikeMultiplier) {
        reasons.push(`RESPONSE_SIZE_SPIKE_${Math.round(byteLength / Math.max(1, baseline.ewmaBytes))}X`);
      }

      if (SQL_ERROR_PATTERNS.some((pattern) => pattern.test(serialized))) {
        reasons.push('RAW_SQL_ERROR_LEAK');
      }

      const emailMatches = new Set(
        (serialized.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi) || []).map((m) => m.toLowerCase())
      );
      if (emailMatches.size >= emailLeakThreshold) {
        reasons.push(`BULK_EMAIL_LEAK_${emailMatches.size}`);
      }

      if (reasons.length > 0) {
        const record = Object.freeze({
          route: key,
          reasons,
          quarantinedAt: new Date(now).toISOString(),
          maxRows,
          strictOutboundDlp: true,
          adminStepUpRequired: true
        });
        boundedPut(quarantined, key, record);
        return Object.freeze({
          triggered: true,
          quarantined: true,
          route: key,
          reasons,
          guarded: enforceQuarantineResponseGuard(body, { maxRows })
        });
      }

      if (!baseline) {
        boundedPut(baselines, key, { ewmaBytes: Math.max(64, byteLength), samples: 1 });
      } else {
        baseline.ewmaBytes = 0.2 * byteLength + 0.8 * baseline.ewmaBytes;
        baseline.samples += 1;
      }

      return Object.freeze({ triggered: false, quarantined: quarantined.has(key), route: key });
    },

    evaluateRequest({ route, isAdmin = false, mfaVerified = false } = {}) {
      const key = normalizeRoute(route);
      const record = quarantined.get(key);
      if (!record) {
        return Object.freeze({ quarantined: false, allowed: true, route: key });
      }
      if (isAdmin && mfaVerified === true) {
        return Object.freeze({
          quarantined: true,
          allowed: true,
          route: key,
          enforceOutboundDlp: true,
          maxRows: record.maxRows,
          reasons: record.reasons
        });
      }
      return Object.freeze({
        quarantined: true,
        allowed: false,
        status: 403,
        code: 'ROUTE_SURGICALLY_QUARANTINED',
        route: key,
        adminStepUpRequired: isAdmin && !mfaVerified
      });
    },

    releaseQuarantine(route) {
      const key = normalizeRoute(route);
      const existed = quarantined.delete(key);
      return Object.freeze({ ok: true, released: existed, route: key });
    },

    listQuarantined() {
      return [...quarantined.values()];
    }
  });
}

// ---------------------------------------------------------------------------
// 6. Moving-Target Defense & Zero-Oracle Camouflage
// ---------------------------------------------------------------------------

export function sealUserEntityId(prefix, rawId, userId, mode = 'read') {
  const cleanPrefix = String(prefix || 'id').replace(/[^a-z0-9_]/gi, '').slice(0, 24) || 'id';
  const sealed = sealResourceId(String(rawId), `user:${String(userId || '').trim()}`, mode);
  return `${cleanPrefix}_${sealed}`;
}

export function verifyUserEntityId(prefixedSealedId, userId, requiredMode = 'read') {
  if (typeof prefixedSealedId !== 'string' || !prefixedSealedId.includes('_')) {
    return Object.freeze({ valid: false, reason: 'MALFORMED_SEALED_ID' });
  }
  const idx = prefixedSealedId.indexOf('_');
  const prefix = prefixedSealedId.slice(0, idx);
  const sealed = prefixedSealedId.slice(idx + 1);
  const resourceId = verifyResourceId(sealed, `user:${String(userId || '').trim()}`, requiredMode);
  if (typeof resourceId !== 'string' || !resourceId) {
    return Object.freeze({ valid: false, reason: 'CROSS_USER_OR_INVALID_ID' });
  }
  return Object.freeze({ valid: true, prefix, resourceId, mode: requiredMode });
}

export function applyZeroOracleCamouflage({
  route,
  statusCode = 401,
  minJitterMs = 15,
  maxJitterMs = 35,
  protectedRoutes = ZERO_ORACLE_DEFAULT_ROUTES
} = {}) {
  const normalized = normalizeRoute(route);
  const active = protectedRoutes.some((prefix) => normalized === prefix || normalized.startsWith(prefix));
  if (!active) {
    return Object.freeze({ active: false, jitterMs: 0, statusCode, body: null });
  }
  const low = Math.max(0, Math.floor(minJitterMs));
  const high = Math.max(low + 1, Math.floor(maxJitterMs) + 1);
  const jitterMs = randomInt(low, high);
  const normalizedStatus = normalized.includes('forgot-password') ? 200 : (statusCode >= 400 ? 401 : statusCode);
  const body = normalized.includes('forgot-password')
    ? Object.freeze({ ok: true, message: 'If an account matches those details, further instructions have been sent.' })
    : Object.freeze({ ok: false, error: 'Request could not be completed.' });
  return Object.freeze({ active: true, route: normalized, jitterMs, statusCode: normalizedStatus, body });
}

export function waitZeroOracleJitter(jitterMs) {
  const ms = Math.max(0, Math.min(250, Number(jitterMs) || 0));
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ---------------------------------------------------------------------------
// 7. Shared-IP / Mobile-Network Fairness (CGNAT Device-Sliced Fair Queuing)
// ---------------------------------------------------------------------------

export function createDeviceSlicedFairQueue({
  perDeviceLimit = 60,
  anonymousIpSliceLimit = 20,
  windowMs = 60_000,
  maxSlices = 20_000
} = {}) {
  const slices = new Map();

  function prune(now) {
    for (const [key, bucket] of slices) {
      if (bucket.expiresAt <= now) slices.delete(key);
    }
  }

  return Object.freeze({
    consume({ ip, deviceKeyThumbprint = null, route = '/', weight = 1, now = Date.now() } = {}) {
      prune(now);
      const ipKey = sha256Hex(String(ip || 'unknown')).slice(0, 16);
      const routeKey = normalizeRoute(route);
      const hasDevice = typeof deviceKeyThumbprint === 'string' && deviceKeyThumbprint.trim().length >= 16;
      const sliceType = hasDevice ? 'DEVICE_SLICE' : 'ANON_IP_SLICE';
      const limit = hasDevice ? perDeviceLimit : anonymousIpSliceLimit;
      const sliceId = hasDevice
        ? `dev:${ipKey}:${sha256Hex(deviceKeyThumbprint.trim()).slice(0, 16)}:${routeKey}`
        : `anon:${ipKey}:${routeKey}`;

      let bucket = slices.get(sliceId);
      if (!bucket) {
        if (slices.size >= maxSlices) {
          return Object.freeze({ allowed: false, reason: 'FAIR_QUEUE_CAPACITY', sliceType });
        }
        bucket = { used: 0, expiresAt: now + windowMs };
        slices.set(sliceId, bucket);
      }

      const cost = Math.max(1, Number(weight) || 1);
      if (bucket.used + cost > limit) {
        return Object.freeze({
          allowed: false,
          reason: hasDevice ? 'DEVICE_SLICE_EXHAUSTED' : 'ANONYMOUS_IP_SLICE_EXHAUSTED',
          sliceType,
          remaining: Math.max(0, limit - bucket.used),
          limit
        });
      }
      bucket.used += cost;
      return Object.freeze({
        allowed: true,
        sliceType,
        remaining: Math.max(0, limit - bucket.used),
        limit
      });
    },
    get size() { return slices.size; }
  });
}

// ---------------------------------------------------------------------------
// 8. Phoenix Mode — Canary-Key Tripwire & Automatic Breach Containment
// ---------------------------------------------------------------------------

export function createCanaryKey(projectId, { env = process.env, secret = null } = {}) {
  const signingKey = resolveAdaptiveSecret(env, secret);
  const tag = createHmac('sha256', signingKey).update(`arix-canary-v1:${String(projectId)}`).digest('hex').slice(0, 24);
  return `arix_canary_${tag}`;
}

export function isCanaryKeyTripped(presentedKey, projectId, { env = process.env, secret = null } = {}) {
  if (typeof presentedKey !== 'string' || !presentedKey.startsWith('arix_canary_')) return false;
  const expected = createCanaryKey(projectId, { env, secret });
  return safeEqualHex(presentedKey, expected);
}

export function buildPhoenixContainmentUpdate(project, {
  triggerSource = 'CANARY_KEY_TRIPWIRE',
  actorIp = 'unknown',
  route = '/',
  now = Date.now()
} = {}) {
  const currentEpoch = Number(project?.keyEpoch || 1);
  const nextEpoch = currentEpoch + 1;
  const triggeredAt = new Date(now).toISOString();
  const nextPolicy = {
    ...(project?.policy || {}),
    phoenixMode: true,
    phoenixTriggeredAt: triggeredAt,
    phoenixTriggerSource: String(triggerSource).slice(0, 64),
    phoenixForcedStepUpActions: ['admin', 'payout', 'export']
  };
  const incident = Object.freeze({
    type: 'PHOENIX_BREACH_CONTAINMENT',
    severity: 'CRITICAL',
    projectId: project?.id || 'unknown',
    triggerSource: nextPolicy.phoenixTriggerSource,
    previousKeyEpoch: currentEpoch,
    newKeyEpoch: nextEpoch,
    forcedStepUpActions: nextPolicy.phoenixForcedStepUpActions,
    actorIp: String(actorIp || 'unknown').slice(0, 64),
    route: normalizeRoute(route),
    triggeredAt
  });
  return Object.freeze({
    keyEpoch: nextEpoch,
    policy: nextPolicy,
    incident
  });
}

export function requiresPhoenixStepUp(policy, actionType) {
  if (!policy?.phoenixMode) return false;
  const normalized = String(actionType || '').trim().toLowerCase();
  const guarded = Array.isArray(policy.phoenixForcedStepUpActions)
    ? policy.phoenixForcedStepUpActions
    : ['admin', 'payout', 'export'];
  return guarded.includes(normalized);
}

// ---------------------------------------------------------------------------
// 9. Serverless State Sync (Prevents Vercel Instance Amnesia)
// ---------------------------------------------------------------------------

/**
 * Keeps hot lookups in local RAM (0 ms, $0 Redis cost per request) while
 * asynchronously syncing compact snapshots of active Antibodies and Surgical
 * Quarantine routes to Upstash Redis across serverless instances.
 */
export function createAdaptiveStateSync({
  projectId = 'default',
  redisGet = null,
  redisSet = null,
  syncIntervalMs = 5000,
  antibodyEngine = null,
  quarantineEngine = null
} = {}) {
  const key = `arix:adaptive:snapshot:${String(projectId || 'default').slice(0, 64)}`;
  let lastSyncAt = 0;

  return Object.freeze({
    key,
    async pushSnapshot({ force = false, now = Date.now() } = {}) {
      if (typeof redisSet !== 'function') return Object.freeze({ synced: false, reason: 'NO_REDIS_SET' });
      if (!force && now - lastSyncAt < syncIntervalMs) return Object.freeze({ synced: false, reason: 'DEBOUNCED' });
      const snapshot = {
        v: 1,
        updatedAt: now,
        antibodies: antibodyEngine ? antibodyEngine.listActive(now).slice(0, 200) : [],
        quarantinedRoutes: quarantineEngine ? quarantineEngine.listQuarantined().slice(0, 100) : []
      };
      await redisSet(key, snapshot, 3600);
      lastSyncAt = now;
      return Object.freeze({ synced: true, antibodies: snapshot.antibodies.length, quarantinedRoutes: snapshot.quarantinedRoutes.length });
    },
    async pullSnapshot() {
      if (typeof redisGet !== 'function') return Object.freeze({ loaded: false, reason: 'NO_REDIS_GET' });
      const snapshot = await redisGet(key);
      if (!snapshot || typeof snapshot !== 'object') return Object.freeze({ loaded: false, reason: 'EMPTY_SNAPSHOT' });
      return Object.freeze({ loaded: true, snapshot });
    }
  });
}

// ---------------------------------------------------------------------------
// 10. Zero-Redis Pre-Filter & Batched Telemetry Writer (DDoS Quota-Bomb Shield)
// ---------------------------------------------------------------------------

export function createZeroRedisPreFilter({
  antibodyEngine = null,
  quarantineEngine = null,
  blockedSubnets = new Set()
} = {}) {
  return Object.freeze({
    blockSubnet(subnet) { blockedSubnets.add(String(subnet)); },
    unblockSubnet(subnet) { blockedSubnets.delete(String(subnet)); },
    inspectBeforeRedis({ headers = {}, route = '/', query = {}, body = null, subnet = '', requireEdgeClearance = false, isAdmin = false, mfaVerified = false } = {}) {
      // 1. Malformed header framing drops in RAM (0 Redis commands)
      if (headers['transfer-encoding'] && headers['content-length']) {
        return Object.freeze({ dropBeforeRedis: true, status: 400, reason: 'AMBIGUOUS_FRAMING' });
      }
      // 2. Quarantined subnet drops in RAM
      if (subnet && blockedSubnets.has(String(subnet))) {
        return Object.freeze({ dropBeforeRedis: true, status: 403, reason: 'SUBNET_PREFILTER_BLOCKED' });
      }
      // 3. Missing edge clearance when required drops in RAM
      if (requireEdgeClearance && !headers['x-arix-clearance'] && !headers['x-arix-edge-verified']) {
        return Object.freeze({ dropBeforeRedis: true, status: 403, reason: 'MISSING_EDGE_CLEARANCE' });
      }
      // 4. Surgically quarantined single route drops anonymous traffic in RAM
      if (quarantineEngine) {
        const q = quarantineEngine.evaluateRequest({ route, isAdmin, mfaVerified });
        if (!q.allowed) return Object.freeze({ dropBeforeRedis: true, status: 403, reason: q.code });
      }
      // 5. Known Attack DNA antibody diverts in RAM before touching Redis
      if (antibodyEngine) {
        const ab = antibodyEngine.inspectRequest({ headers, query, body });
        if (ab.matched) return Object.freeze({ dropBeforeRedis: true, status: 429, reason: 'ANTIBODY_DNA_DIVERT', divertTo: ab.action, dnaId: ab.dnaId });
      }
      return Object.freeze({ dropBeforeRedis: false });
    }
  });
}

export function createBatchedTelemetryWriter({
  flushFn,
  flushIntervalMs = 5000,
  maxBatchSize = 100
} = {}) {
  const queue = [];
  let lastFlushedAt = Date.now();

  return Object.freeze({
    enqueue(event, now = Date.now()) {
      queue.push({ ...event, queuedAt: now });
      if (queue.length >= maxBatchSize || now - lastFlushedAt >= flushIntervalMs) {
        return this.flush(now);
      }
      return Promise.resolve({ flushed: 0, queued: queue.length });
    },
    async flush(now = Date.now()) {
      if (!queue.length) return { flushed: 0, queued: 0 };
      const batch = queue.splice(0, queue.length);
      lastFlushedAt = now;
      if (typeof flushFn === 'function') await flushFn(batch);
      return { flushed: batch.length, queued: 0 };
    },
    get pending() { return queue.length; }
  });
}


/**
 * Tier 2 Per-Route Failure Policy Resolver:
 * Fail-closed on auth, payments, admin, billing, and mutating routes;
 * Fail-open with alert on public/static reads so a rule bug never causes
 * a site-wide outage.
 */
const FAIL_CLOSED_PATH_RE = /^\/(?:api\/)?(?:auth|login|logout|register|signup|session|oauth|token|webauthn|mfa|passkey|payment|payments|checkout|billing|transfer|wallet|payout|refund|admin|internal|settings|users|account|keys|webhooks)(?:\/|$)/i;

export function resolveRouteFailurePolicy({ method = 'GET', path = '/', explicitFailClosed } = {}) {
  if (explicitFailClosed === true) {
    return Object.freeze({ policy: 'FAIL_CLOSED', failClosed: true, alert: true, reason: 'explicit_fail_closed' });
  }
  if (explicitFailClosed === false) {
    return Object.freeze({ policy: 'FAIL_OPEN_WITH_ALERT', failClosed: false, alert: true, reason: 'explicit_fail_open' });
  }
  const m = String(method || 'GET').toUpperCase();
  const p = String(path || '/').split('?')[0];
  const isMutating = !['GET', 'HEAD', 'OPTIONS'].includes(m);
  const isSensitivePath = FAIL_CLOSED_PATH_RE.test(p);
  if (isMutating || isSensitivePath) {
    return Object.freeze({ policy: 'FAIL_CLOSED', failClosed: true, alert: true, reason: isSensitivePath ? 'sensitive_route' : 'mutating_method' });
  }
  return Object.freeze({ policy: 'FAIL_OPEN_WITH_ALERT', failClosed: false, alert: true, reason: 'public_read_route' });
}

/**
 * Tier 2 Automated EWMA/CUSUM Canary Rollback Controller:
 * Monitors authenticated traffic 4xx/block ratios for newly promoted canary rules.
 * If a canary rule causes the authenticated block ratio to breach the EWMA/CUSUM
 * ceiling, it is automatically demoted back to SHADOW mode immediately.
 */
export function createCanaryRollbackController({
  ewmaAlpha = 0.2,
  cusumSlack = 0.015,
  cusumThreshold = 0.08,
  maxAuthBlockRatio = 0.05,
  minCanarySamples = 10
} = {}) {
  const rules = new Map(); // ruleId -> { mode: 'SHADOW'|'CANARY'|'ENFORCE', baselineEwma, cusum, authTotal, authBlocked, rolledBackAt }

  function registerRule(ruleId, { mode = 'CANARY', baselineBlockRatio = 0.005 } = {}) {
    const id = String(ruleId || '');
    if (!id) throw new TypeError('ruleId is required');
    const state = {
      ruleId: id,
      mode: mode === 'ENFORCE' ? 'ENFORCE' : (mode === 'SHADOW' ? 'SHADOW' : 'CANARY'),
      baselineEwma: Math.max(0, Math.min(0.5, Number(baselineBlockRatio) || 0.005)),
      cusum: 0,
      authTotal: 0,
      authBlocked: 0,
      rolledBackAt: null,
      rollbackReason: null
    };
    rules.set(id, state);
    return Object.freeze({ ...state });
  }

  function recordOutcome(ruleId, { authenticated = true, blocked = false, statusCode = 200, now = Date.now() } = {}) {
    const id = String(ruleId || '');
    let state = rules.get(id);
    if (!state) {
      registerRule(id, { mode: 'CANARY' });
      state = rules.get(id);
    }
    if (!authenticated || state.mode === 'SHADOW') {
      return Object.freeze({ ruleId: id, mode: state.mode, rolledBack: false, cusum: state.cusum });
    }
    state.authTotal += 1;
    const isAuthBlock = Boolean(blocked) || statusCode === 403 || statusCode === 429;
    if (isAuthBlock) state.authBlocked += 1;
    const sample = isAuthBlock ? 1 : 0;
    const currentRatio = state.authBlocked / state.authTotal;
    // One-sided CUSUM detecting upward shift in authenticated block rate
    const deviation = sample - (state.baselineEwma + cusumSlack);
    state.cusum = Math.max(0, state.cusum + deviation * ewmaAlpha);
    // Update baseline EWMA only when non-blocked or below threshold
    if (!isAuthBlock) {
      state.baselineEwma = (1 - ewmaAlpha) * state.baselineEwma + ewmaAlpha * sample;
    }

    if (state.authTotal >= minCanarySamples && (currentRatio > maxAuthBlockRatio || state.cusum >= cusumThreshold)) {
      state.mode = 'SHADOW';
      state.rolledBackAt = now;
      state.rollbackReason = currentRatio > maxAuthBlockRatio ? 'AUTH_BLOCK_RATIO_EXCEEDED' : 'CUSUM_DRIFT_BREACH';
      return Object.freeze({
        ruleId: id,
        mode: 'SHADOW',
        rolledBack: true,
        reason: state.rollbackReason,
        authBlockRatio: Number(currentRatio.toFixed(4)),
        cusum: Number(state.cusum.toFixed(4))
      });
    }
    return Object.freeze({
      ruleId: id,
      mode: state.mode,
      rolledBack: false,
      authBlockRatio: Number(currentRatio.toFixed(4)),
      cusum: Number(state.cusum.toFixed(4))
    });
  }

  function getRuleState(ruleId) {
    const s = rules.get(String(ruleId || ''));
    return s ? Object.freeze({ ...s }) : null;
  }

  function getStatus() {
    return Object.freeze(Object.fromEntries([...rules.entries()].map(([k, v]) => [k, Object.freeze({ ...v })])));
  }
  return Object.freeze({ registerRule, recordOutcome, getRuleState, getStatus, clear: () => rules.clear() });
}
