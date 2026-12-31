import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const enc = (value) => Buffer.from(value).toString('base64url');
const dec = (value) => Buffer.from(String(value), 'base64url');

const PURPOSE_ENV_MAP = Object.freeze({
  encryption: 'ARIX_ENCRYPTION_KEY',
  'customer-record': 'ARIX_ENCRYPTION_KEY',
  'totp-secret': 'ARIX_ENCRYPTION_KEY',
  token: 'ARIX_TOKEN_SIGNING_KEY',
  capability: 'ARIX_CAPABILITY_KEY',
  audit: 'ARIX_AUDIT_KEY',
  webhook: 'ARIX_WEBHOOK_KEY',
  'edge-clearance': 'ARIX_EDGE_CLEARANCE_KEY',
  config: 'ARIX_CONFIG_SIGNING_KEY'
});

export function derivePurposeKey(masterKey, purpose, contextId = '') {
  const key = Buffer.isBuffer(masterKey) ? masterKey : Buffer.from(String(masterKey || ''), 'utf8');
  if (key.length < 32) throw new TypeError('KMS master key must contain at least 32 bytes');
  if (!/^[a-z0-9._:-]{1,96}$/i.test(String(purpose)) || String(contextId).length > 256) throw new TypeError('Invalid KMS purpose or context');
  return Buffer.from(hkdfSync('sha256', key, Buffer.from('arix-kms-v3'), Buffer.from(`arix-kms-v3:${purpose}:${contextId}`), 32));
}

function parseKeyRing(raw) {
  if (!raw || typeof raw !== 'string') return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/**
 * Resolve a purpose-isolated 32-byte key so compromising one layer does not
 * automatically compromise unrelated layers. Precedence:
 * 1. Explicit versioned key in ARIX_KEY_RING_JSON (by purpose + keyId)
 * 2. Dedicated purpose env var (e.g. ARIX_AUDIT_KEY, ARIX_WEBHOOK_KEY)
 * 3. HKDF-SHA256 purpose-derived key from ARIX_MASTER_SECRET (backward-compatible)
 */
export function resolvePurposeKey(purpose, {
  env = process.env,
  keyId = null,
  contextId = '',
  fallbackMasterSecret = null
} = {}) {
  const normalizedPurpose = String(purpose || '').trim().toLowerCase();
  if (!/^[a-z0-9._:-]{1,96}$/i.test(normalizedPurpose)) throw new TypeError('Invalid KMS key purpose.');

  const ring = parseKeyRing(env?.ARIX_KEY_RING_JSON);
  const ringBucket = ring[normalizedPurpose];
  if (ringBucket && typeof ringBucket === 'object') {
    const selectedId = keyId || ringBucket.active || Object.keys(ringBucket)[0];
    const material = selectedId ? ringBucket[selectedId] : null;
    if (typeof material === 'string' && Buffer.byteLength(material, 'utf8') >= 32) {
      return Object.freeze({
        key: derivePurposeKey(material, normalizedPurpose, `${selectedId}:${contextId}`),
        keyId: String(selectedId),
        source: 'keyring',
        isolated: true
      });
    }
  }

  const dedicatedEnvName = PURPOSE_ENV_MAP[normalizedPurpose];
  const dedicatedMaterial = dedicatedEnvName ? env?.[dedicatedEnvName] : null;
  if (typeof dedicatedMaterial === 'string' && Buffer.byteLength(dedicatedMaterial, 'utf8') >= 32) {
    return Object.freeze({
      key: derivePurposeKey(dedicatedMaterial, normalizedPurpose, contextId),
      keyId: keyId ? String(keyId) : `${normalizedPurpose}:dedicated-v1`,
      source: dedicatedEnvName,
      isolated: true
    });
  }

  const master = fallbackMasterSecret ?? env?.ARIX_MASTER_SECRET;
  if (typeof master === 'string' && Buffer.byteLength(master, 'utf8') >= 32) {
    return Object.freeze({
      key: derivePurposeKey(master, normalizedPurpose, contextId),
      keyId: keyId ? String(keyId) : `${normalizedPurpose}:hkdf-master-v1`,
      source: 'ARIX_MASTER_SECRET',
      isolated: false
    });
  }

  throw new Error(`Missing >=32-byte key material for purpose "${normalizedPurpose}". Configure ${dedicatedEnvName || 'ARIX_KEY_RING_JSON'} or ARIX_MASTER_SECRET.`);
}

export function getKeyIsolationPosture(env = process.env) {
  const purposes = ['encryption', 'token', 'capability', 'audit', 'webhook', 'edge-clearance'];
  const ring = parseKeyRing(env?.ARIX_KEY_RING_JSON);
  const report = {};
  let isolatedCount = 0;
  for (const purpose of purposes) {
    const envName = PURPOSE_ENV_MAP[purpose];
    const hasRing = Boolean(ring[purpose] && typeof ring[purpose] === 'object' && Object.keys(ring[purpose]).length > 0);
    const hasDedicated = Boolean(envName && typeof env?.[envName] === 'string' && Buffer.byteLength(env[envName], 'utf8') >= 32);
    const isolated = hasRing || hasDedicated;
    if (isolated) isolatedCount += 1;
    report[purpose] = { isolated, source: hasRing ? 'ARIX_KEY_RING_JSON' : hasDedicated ? envName : 'ARIX_MASTER_SECRET (HKDF-derived)' };
  }
  return Object.freeze({ purposes: report, isolatedCount, totalPurposes: purposes.length, fullyIsolated: isolatedCount === purposes.length });
}

export function createTenantDek() { return randomBytes(32); }

function encryptAesGcm(key, plaintext, aad) {
  const iv = randomBytes(12);
  const cipher = createCipheriv(ALGORITHM, key, iv);
  cipher.setAAD(Buffer.from(aad));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv: enc(iv), ciphertext: enc(ciphertext), tag: enc(cipher.getAuthTag()) };
}

function decryptAesGcm(key, envelope, aad) {
  const decipher = createDecipheriv(ALGORITHM, key, dec(envelope.iv));
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(dec(envelope.tag));
  return Buffer.concat([decipher.update(dec(envelope.ciphertext)), decipher.final()]);
}

function requireKek(keks, version) {
  const key = keks?.[version];
  const bytes = Buffer.isBuffer(key) ? key : Buffer.from(String(key || ''), 'base64');
  if (bytes.length !== 32) throw new TypeError(`KEK ${version} must be exactly 32 bytes`);
  return bytes;
}

export function wrapTenantDek(dek, { tenantId, kekVersion, keks } = {}) {
  if (!Buffer.isBuffer(dek) || dek.length !== 32 || !tenantId || !kekVersion) throw new TypeError('A 32-byte DEK, tenantId and kekVersion are required');
  const aad = `arix-tenant-dek:v1:${tenantId}:${kekVersion}`;
  return Object.freeze({ schema: 'arix.dek-envelope.v1', tenantId: String(tenantId), kekVersion: String(kekVersion), ...encryptAesGcm(requireKek(keks, kekVersion), dek, aad) });
}

export function unwrapTenantDek(envelope, { keks, tenantId } = {}) {
  if (!envelope || envelope.schema !== 'arix.dek-envelope.v1' || String(tenantId) !== envelope.tenantId) throw new Error('KMS_ENVELOPE_SCOPE_MISMATCH');
  return decryptAesGcm(requireKek(keks, envelope.kekVersion), envelope, `arix-tenant-dek:v1:${envelope.tenantId}:${envelope.kekVersion}`);
}

export function rewrapTenantDek(envelope, { keks, tenantId, newKekVersion } = {}) {
  const dek = unwrapTenantDek(envelope, { keks, tenantId });
  try { return wrapTenantDek(dek, { tenantId, kekVersion: newKekVersion, keks }); }
  finally { dek.fill(0); }
}

export function encryptTenantData(plaintext, { tenantId, dek, purpose = 'record' } = {}) {
  if (!tenantId || !Buffer.isBuffer(dek) || dek.length !== 32) throw new TypeError('tenantId and 32-byte DEK are required');
  const value = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext));
  const aad = `arix-tenant-data:v1:${tenantId}:${purpose}`;
  return Object.freeze({ schema: 'arix.tenant-data.v1', tenantId: String(tenantId), purpose: String(purpose), ...encryptAesGcm(dek, value, aad) });
}

export function decryptTenantData(envelope, { tenantId, dek, purpose = 'record' } = {}) {
  if (!envelope || envelope.schema !== 'arix.tenant-data.v1' || envelope.tenantId !== String(tenantId) || envelope.purpose !== String(purpose) || !Buffer.isBuffer(dek) || dek.length !== 32) throw new Error('KMS_DATA_SCOPE_MISMATCH');
  return decryptAesGcm(dek, envelope, `arix-tenant-data:v1:${tenantId}:${purpose}`);
}

/**
 * Zero-downtime dual-key signing using ARIX_KEY_RING_JSON.
 * Signs new payloads with the active keyId (e.g. v2) while embedding `kid`
 * so verifyWithKeyRing can seamlessly verify both active (v2) and previous
 * grace-window keys (v1) without logging out real users or breaking checkouts.
 */
export function signWithKeyRing(payload, purpose = 'token', {
  env = process.env,
  contextId = '',
  ttlMs = 3600_000,
  now = Date.now(),
  fallbackMasterSecret = null
} = {}) {
  const active = resolvePurposeKey(purpose, { env, contextId, fallbackMasterSecret });
  const envelope = {
    v: 2,
    kid: active.keyId,
    iat: now,
    exp: now + Math.max(1000, Number(ttlMs) || 3600_000),
    data: payload
  };
  const body = enc(JSON.stringify(envelope));
  const sig = createHmac('sha256', active.key).update(`arix-ring-v2:${purpose}:${body}`).digest('base64url');
  return Object.freeze({ token: `${body}.${sig}`, keyId: active.keyId, source: active.source, expiresAt: envelope.exp });
}

export function verifyWithKeyRing(token, purpose = 'token', {
  env = process.env,
  contextId = '',
  now = Date.now(),
  fallbackMasterSecret = null
} = {}) {
  if (typeof token !== 'string' || !token.includes('.')) {
    return Object.freeze({ valid: false, reason: 'MALFORMED_TOKEN' });
  }
  const [body, sig] = token.split('.');
  let envelope;
  try {
    envelope = JSON.parse(dec(body).toString('utf8'));
  } catch {
    return Object.freeze({ valid: false, reason: 'INVALID_ENVELOPE' });
  }
  if (!envelope || typeof envelope !== 'object' || now > Number(envelope.exp || 0)) {
    return Object.freeze({ valid: false, reason: 'TOKEN_EXPIRED' });
  }

  const normalizedPurpose = String(purpose || 'token').trim().toLowerCase();
  const ring = parseKeyRing(env?.ARIX_KEY_RING_JSON);
  const bucket = ring[normalizedPurpose];
  const candidateKeyIds = [];
  if (typeof envelope.kid === 'string' && envelope.kid) candidateKeyIds.push(envelope.kid);
  if (bucket && typeof bucket === 'object') {
    for (const k of Object.keys(bucket)) {
      if (k !== 'active' && !candidateKeyIds.includes(k)) candidateKeyIds.push(k);
    }
  }
  if (!candidateKeyIds.length) candidateKeyIds.push(null);

  const presented = Buffer.from(String(sig || ''), 'utf8');
  for (const candidateId of candidateKeyIds) {
    try {
      const resolved = resolvePurposeKey(normalizedPurpose, {
        env,
        keyId: candidateId,
        contextId,
        fallbackMasterSecret
      });
      const expected = Buffer.from(
        createHmac('sha256', resolved.key).update(`arix-ring-v2:${purpose}:${body}`).digest('base64url'),
        'utf8'
      );
      if (presented.length === expected.length && timingSafeEqual(presented, expected)) {
        const activeKeyId = bucket?.active || resolved.keyId;
        return Object.freeze({
          valid: true,
          keyId: resolved.keyId,
          rotatedGraceKey: resolved.keyId !== activeKeyId,
          data: envelope.data,
          expiresAt: envelope.exp
        });
      }
    } catch {
      // Try next key in ring during zero-downtime rotation.
    }
  }
  return Object.freeze({ valid: false, reason: 'INVALID_SIGNATURE' });
}
