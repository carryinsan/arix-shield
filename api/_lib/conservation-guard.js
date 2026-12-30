import { createHash, createHmac, randomInt, timingSafeEqual } from 'node:crypto';

function resolveSecret(secret) {
  const candidate = typeof secret === 'string' && secret.length >= 32
    ? secret
    : (process.env.ARIX_MASTER_SECRET && process.env.ARIX_MASTER_SECRET.length >= 32
      ? process.env.ARIX_MASTER_SECRET
      : null);
  if (!candidate) {
    if (process.env.NODE_ENV === 'production') {
      throw new Error('ArixShield conservation-guard requires a >=32-byte signing secret in production.');
    }
    return 'arix-dev-conservation-secret-not-prod-32bytes!';
  }
  return candidate;
}

function hmac384(secret, purpose, payload) {
  return createHmac('sha384', secret).update(`${purpose}:${payload}`).digest('hex');
}

function safeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function pathMatchesPrefixBoundary(pathname, prefix) {
  if (prefix === '/') return pathname.startsWith('/');
  if (prefix.endsWith('/')) return pathname.startsWith(prefix);
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

// ============================================================================
// Layer 12: Proxy-Brokered Secret Vault & DNS-Tunneling Firewall
// ============================================================================

export function createSecretBroker({ bindings = {} } = {}) {
  // bindings: { stripe_live: { fqdn: 'api.stripe.com', pathPrefix: '/v1/', headerName: 'authorization', secretValue: 'Bearer ...' } }
  const vault = new Map();
  for (const [refName, cfg] of Object.entries(bindings)) {
    if (!cfg?.fqdn || !cfg?.secretValue) continue;
    vault.set(`ARIX_VAULT_REF:${refName}`, {
      fqdn: String(cfg.fqdn).toLowerCase(),
      pathPrefix: String(cfg.pathPrefix || '/'),
      headerName: String(cfg.headerName || 'authorization').toLowerCase(),
      secretValue: String(cfg.secretValue)
    });
  }

  function resolveOutboundHeaders(targetUrl, incomingHeaders = {}) {
    const parsed = new URL(String(targetUrl));
    if (parsed.protocol !== 'https:') {
      const err = new Error('Secret broker refuses non-HTTPS outbound destinations.');
      err.code = 'ARIX_BROKER_TLS_REQUIRED';
      throw err;
    }
    if (parsed.username || parsed.password) {
      const err = new Error('Secret broker refuses outbound URLs containing embedded credentials.');
      err.code = 'ARIX_BROKER_CREDENTIALS_IN_URL';
      throw err;
    }
    if (parsed.port !== '' && parsed.port !== '443') {
      const err = new Error(`Secret broker refuses non-standard TLS port '${parsed.port}'.`);
      err.code = 'ARIX_BROKER_PORT_MISMATCH';
      throw err;
    }
    const out = {};
    for (const [k, v] of Object.entries(incomingHeaders || {})) {
      const lower = k.toLowerCase();
      const strVal = String(v);
      const match = strVal.match(/ARIX_VAULT_REF:[A-Za-z0-9._-]+/);
      if (!match) {
        out[lower] = strVal;
        continue;
      }
      const ref = match[0];
      const entry = vault.get(ref);
      if (!entry) {
        const err = new Error(`Unknown secret vault reference '${ref}'.`);
        err.code = 'ARIX_BROKER_UNKNOWN_REF';
        throw err;
      }
      if (lower !== entry.headerName) {
        const err = new Error(`Secret broker blocked injecting '${ref}' into unpinned header '${lower}' (expected '${entry.headerName}').`);
        err.code = 'ARIX_BROKER_HEADER_MISMATCH';
        throw err;
      }
      if (parsed.hostname.toLowerCase() !== entry.fqdn || !pathMatchesPrefixBoundary(parsed.pathname, entry.pathPrefix)) {
        const err = new Error(`Secret broker blocked credential injection for '${ref}' to unapproved destination '${parsed.hostname}${parsed.pathname}'.`);
        err.code = 'ARIX_BROKER_DESTINATION_MISMATCH';
        throw err;
      }
      out[entry.headerName] = strVal.replace(ref, entry.secretValue);
    }
    return out;
  }

  return { resolveOutboundHeaders };
}

function shannonEntropy(label) {
  if (!label) return 0;
  const counts = new Map();
  for (const ch of label) counts.set(ch, (counts.get(ch) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / label.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function inspectDnsLookup(hostname, { allowlistedFqdns = [], maxLabelLength = 32, maxLabelEntropy = 3.8 } = {}) {
  const host = String(hostname || '').trim().toLowerCase().replace(/\.$/, '');
  if (!host) return { allowed: false, reason: 'empty-hostname' };
  const allowSet = new Set(allowlistedFqdns.map((h) => String(h).trim().toLowerCase().replace(/\.$/, '')));
  if (allowSet.size > 0 && allowSet.has(host)) {
    return { allowed: true, reason: 'exact-fqdn-allowlist' };
  }
  const labels = host.split('.');
  for (const label of labels.slice(0, -2)) {
    if (label.length >= maxLabelLength) {
      return { allowed: false, reason: 'dns-tunnel-oversized-label', label };
    }
    if (label.length >= 16 && shannonEntropy(label) >= maxLabelEntropy) {
      return { allowed: false, reason: 'dns-tunnel-high-entropy-label', label };
    }
  }
  if (allowSet.size > 0) {
    return { allowed: false, reason: 'fqdn-not-allowlisted' };
  }
  return { allowed: true, reason: 'entropy-clean' };
}

// ============================================================================
// Layer 13: Blast-Radius Physics & Payload-Bound Hardware Action Challenge
// ============================================================================

export function createBlastRadiusCeiling({
  windowMs = 3_600_000,
  limits = { rowsExported: 5000, minorUnitsTransferred: 1_000_000, recordsDeleted: 200, apiKeysCreated: 5 }
} = {}) {
  const buckets = new Map();

  function consume(actorKey, metric, amount = 1, now = Date.now()) {
    const cap = limits[metric];
    if (cap === undefined) return { allowed: true, remaining: Infinity };
    if (!Number.isSafeInteger(amount) || amount < 0) {
      return { allowed: false, reason: 'invalid-metric-amount', requiresPasskeyStepUp: false };
    }
    const key = `${actorKey}:${metric}`;
    let entry = buckets.get(key);
    if (!entry || now - entry.windowStart >= windowMs) {
      entry = { windowStart: now, total: 0 };
      buckets.set(key, entry);
    }
    if (entry.total + amount > cap) {
      return {
        allowed: false,
        reason: 'blast-radius-ceiling-exceeded',
        requiresPasskeyStepUp: true,
        metric,
        currentTotal: entry.total,
        attemptedTotal: entry.total + amount,
        cap
      };
    }
    entry.total += amount;
    return { allowed: true, metric, currentTotal: entry.total, remaining: cap - entry.total };
  }

  return { consume };
}

export function computeActionPayloadChallenge({ action, target, amountMinorUnits = 0, currency = 'USD', nonce }) {
  if (!action || !target || !nonce) {
    throw new Error('computeActionPayloadChallenge requires action, target, and nonce.');
  }
  const canonical = JSON.stringify({
    action: String(action),
    target: String(target),
    amountMinorUnits: Number(amountMinorUnits),
    currency: String(currency).toUpperCase(),
    nonce: String(nonce)
  });
  return createHash('sha256').update(`arix-hw-tx-v1:${canonical}`).digest('base64url');
}

// ============================================================================
// Layer 14: Single-Packet Sync Mutex Barrier + Double-Entry Conservation Guard
//           + Quantized Constant-Time Auth Responses
// ============================================================================

export function createSyncMutexBarrier() {
  const active = new Set();

  function acquire(lockKey) {
    const key = String(lockKey || '');
    if (!key) throw new Error('Sync mutex requires a non-empty lockKey.');
    if (active.has(key)) {
      return { acquired: false, reason: 'concurrent-single-packet-race' };
    }
    active.add(key);
    let released = false;
    return {
      acquired: true,
      release() {
        if (!released) {
          released = true;
          active.delete(key);
        }
      }
    };
  }

  return { acquire, size: () => active.size };
}

export function assertAccountingConservation({
  debits = [],
  credits = [],
  balanceBefore = null,
  balanceAfter = null,
  expectedDelta = null,
  lineItems = null,
  discount = 0,
  orderTotal = null
} = {}) {
  const errors = [];
  const checkSafeNonNeg = (val, label) => {
    if (!Number.isSafeInteger(val) || val < 0) {
      errors.push(`${label} must be a non-negative safe integer`);
      return false;
    }
    return true;
  };

  if (debits.length || credits.length) {
    let debitSum = 0;
    let creditSum = 0;
    for (let i = 0; i < debits.length; i++) {
      if (checkSafeNonNeg(debits[i], `debits[${i}]`)) debitSum += debits[i];
    }
    for (let i = 0; i < credits.length; i++) {
      if (checkSafeNonNeg(credits[i], `credits[${i}]`)) creditSum += credits[i];
    }
    if (!Number.isSafeInteger(debitSum) || !Number.isSafeInteger(creditSum)) {
      errors.push('ledger sum overflowed MAX_SAFE_INTEGER');
    } else if (debitSum !== creditSum) {
      errors.push(`double-entry imbalance: debits(${debitSum}) !== credits(${creditSum})`);
    }
  }

  const okBefore = balanceBefore === null ? false : checkSafeNonNeg(balanceBefore, 'balanceBefore');
  const okAfter = balanceAfter === null ? false : checkSafeNonNeg(balanceAfter, 'balanceAfter');
  if (expectedDelta !== null && okBefore && okAfter) {
    if (!Number.isSafeInteger(expectedDelta)) {
      errors.push('expectedDelta must be a safe integer');
    } else if (balanceBefore + expectedDelta !== balanceAfter) {
      errors.push(`balance conservation failed: ${balanceBefore} + (${expectedDelta}) !== ${balanceAfter}`);
    }
  }

  if (Array.isArray(lineItems)) {
    let subtotal = 0;
    for (let i = 0; i < lineItems.length; i++) {
      const item = lineItems[i] || {};
      const okPrice = checkSafeNonNeg(item.unitPrice, `lineItems[${i}].unitPrice`);
      const okQty = Number.isSafeInteger(item.qty) && item.qty > 0;
      if (!okQty) errors.push(`lineItems[${i}].qty must be a positive safe integer`);
      if (okPrice && okQty) {
        const lineTotal = item.unitPrice * item.qty;
        if (!Number.isSafeInteger(lineTotal) || !Number.isSafeInteger(subtotal + lineTotal)) {
          errors.push(`lineItems[${i}] overflowed safe integer bounds`);
        } else {
          subtotal += lineTotal;
        }
      }
    }
    if (checkSafeNonNeg(discount, 'discount') && discount > subtotal) {
      errors.push(`discount(${discount}) exceeds subtotal(${subtotal})`);
    }
    if (orderTotal !== null && checkSafeNonNeg(orderTotal, 'orderTotal')) {
      const expected = subtotal - discount;
      if (orderTotal !== expected) {
        errors.push(`orderTotal(${orderTotal}) !== subtotal(${subtotal}) - discount(${discount})`);
      }
    }
  }

  if (errors.length) {
    const err = new Error(`Accounting conservation violated: ${errors.join('; ')}`);
    err.code = 'ARIX_CONSERVATION_VIOLATION';
    err.violations = errors;
    throw err;
  }
  return { valid: true };
}

export async function quantizeResponseTiming(fn, { floorMs = 50, jitterMs = 15 } = {}) {
  const start = Date.now();
  const safeFloor = Math.max(0, Number(floorMs) || 0);
  const safeJitter = Math.max(0, Math.floor(Number(jitterMs) || 0));
  const targetMs = safeFloor + (safeJitter > 0 ? randomInt(0, safeJitter + 1) : 0);
  let result;
  let caught = null;
  try {
    result = await fn();
  } catch (err) {
    caught = err;
  }
  const elapsed = Date.now() - start;
  const remaining = targetMs - elapsed;
  if (remaining > 0) {
    await new Promise((resolve) => setTimeout(resolve, remaining));
  }
  if (caught) throw caught;
  return result;
}

// ============================================================================
// Layer 16: Authenticated Cache/Queue Envelopes + GraphQL Persisted-Query Gate
// ============================================================================

export function sealEastWestEnvelope(payload, { key, tenantId, jobType = 'cache', schemaVersion = 1, ttlMs = 300_000, secret = null } = {}) {
  const signingSecret = resolveSecret(secret);
  const expiresAt = Date.now() + Math.max(1000, Number(ttlMs) || 300_000);
  const envelopeBody = JSON.stringify({
    alg: 'HMAC-SHA-384',
    pqReadyVersion: 'arix-ew-v2',
    key: String(key || ''),
    tenantId: String(tenantId || ''),
    jobType: String(jobType || 'cache'),
    schemaVersion: Number(schemaVersion || 1),
    expiresAt,
    payload
  });
  return {
    envelope: envelopeBody,
    sig: hmac384(signingSecret, 'arix-ew-v2', envelopeBody)
  };
}

export function openEastWestEnvelope(wrapped, { key, tenantId, jobType = 'cache', schemaVersion = 1, secret = null } = {}) {
  const signingSecret = resolveSecret(secret);
  if (!wrapped || typeof wrapped.envelope !== 'string' || typeof wrapped.sig !== 'string') {
    const err = new Error('Malformed East-West envelope.');
    err.code = 'ARIX_EW_MALFORMED';
    throw err;
  }
  const expected = hmac384(signingSecret, 'arix-ew-v2', wrapped.envelope);
  if (!safeHexEqual(expected, wrapped.sig)) {
    const err = new Error('Tampered East-West cache/queue envelope rejected.');
    err.code = 'ARIX_EW_INVALID_SIGNATURE';
    throw err;
  }
  const parsed = JSON.parse(wrapped.envelope);
  if (Date.now() > parsed.expiresAt) {
    const err = new Error('Expired East-West envelope rejected.');
    err.code = 'ARIX_EW_EXPIRED';
    throw err;
  }
  if (parsed.key !== String(key || '') || parsed.tenantId !== String(tenantId || '') || parsed.jobType !== String(jobType || 'cache') || parsed.schemaVersion !== Number(schemaVersion || 1)) {
    const err = new Error('East-West envelope context mismatch (key/tenant/jobType/schemaVersion).');
    err.code = 'ARIX_EW_CONTEXT_MISMATCH';
    throw err;
  }
  return parsed.payload;
}

function measureGraphqlDepthAndComplexity(query) {
  let depth = 0;
  let maxDepth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < query.length; i++) {
    const ch = query[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') { inString = true; continue; }
    if (ch === '{') {
      depth++;
      if (depth > maxDepth) maxDepth = depth;
    } else if (ch === '}') {
      depth = Math.max(0, depth - 1);
    }
  }
  const fieldSelections = (query.replace(/"(?:\\.|[^"])*"/g, '').match(/\b[A-Za-z_][A-Za-z0-9_]*\b/g) || []).length;
  return { depth: maxDepth, complexity: fieldSelections };
}

export function createPersistedQueryGate({
  mode = 'shadow',
  allowedHashes = [],
  maxAliases = 10,
  maxDepth = 10,
  maxComplexity = 100
} = {}) {
  const currentMode = mode === 'enforce' ? 'enforce' : 'shadow';
  const allowSet = new Set(allowedHashes.map(String));
  const learned = new Set();

  function evaluate(queryString) {
    const query = String(queryString || '');
    const aliasCount = (query.match(/\b[A-Za-z_][A-Za-z0-9_]*\s*:\s*[A-Za-z_][A-Za-z0-9_]*\s*(?:\(|\{)/g) || []).length;
    if (aliasCount > maxAliases) {
      return { allowed: false, reason: 'graphql-alias-cap-exceeded', aliasCount, maxAliases };
    }
    const { depth, complexity } = measureGraphqlDepthAndComplexity(query);
    if (depth > maxDepth) {
      return { allowed: false, reason: 'graphql-depth-cap-exceeded', depth, maxDepth };
    }
    if (complexity > maxComplexity) {
      return { allowed: false, reason: 'graphql-complexity-cap-exceeded', complexity, maxComplexity };
    }
    const hash = createHash('sha256').update(query.replace(/\s+/g, ' ').trim()).digest('hex');
    if (currentMode === 'shadow') {
      learned.add(hash);
      return { allowed: true, hash, aliasCount, depth, complexity, shadowRecorded: true };
    }
    if (!allowSet.has(hash)) {
      return { allowed: false, reason: 'graphql-unpinned-query', hash, aliasCount, depth, complexity };
    }
    return { allowed: true, hash, aliasCount, depth, complexity };
  }

  return { evaluate, getLearnedHashes: () => [...learned].sort() };
}
