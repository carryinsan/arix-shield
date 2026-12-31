/**
 * Outbound Response Data-Leak Prevention (DLP) and Control-Plane Secret Scrubber.
 * Runs 100% locally with zero external API keys. Uses Luhn verification for
 * payment cards to prevent false positives on order IDs and tracking numbers.
 */

export function isValidLuhn(digits) {
  const clean = String(digits || '').replace(/\D/g, '');
  if (clean.length < 13 || clean.length > 19) return false;
  if (/^(\d)\1+$/.test(clean)) return false;
  let sum = 0;
  let alternate = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let n = clean.charCodeAt(i) - 48;
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

const SECRET_PATTERNS = Object.freeze([
  { id: 'PEM_PRIVATE_KEY', severity: 'critical', regex: /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{16,8192}?-----END (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g, replacement: '[REDACTED_PRIVATE_KEY]' },
  { id: 'DB_CONNECTION_STRING', severity: 'critical', regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^\s"'`<>@]+:[^\s"'`<>@]+@[^\s"'`<>]+/gi, replacement: '[REDACTED_DB_URL]' },
  { id: 'AWS_ACCESS_KEY', severity: 'high', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' },
  { id: 'STRIPE_SECRET_KEY', severity: 'critical', regex: /\bsk_(?:live|test)_[0-9A-Za-z]{16,96}\b/g, replacement: '[REDACTED_STRIPE_KEY]' },
  { id: 'GITHUB_TOKEN', severity: 'critical', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b/g, replacement: '[REDACTED_GITHUB_TOKEN]' },
  { id: 'RESEND_API_KEY', severity: 'critical', regex: /\bre_[A-Za-z0-9_]{16,120}\b/g, replacement: '[REDACTED_RESEND_KEY]' },
  { id: 'ARIX_SERVER_KEY', severity: 'critical', regex: /\bARIX_SECRET_[A-Za-z0-9_-]{16,120}\b/g, replacement: '[REDACTED_ARIX_SECRET]' },
  { id: 'JWT_TOKEN', severity: 'medium', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}\b/g, replacement: '[REDACTED_JWT]' },
  { id: 'SQL_ERROR_LEAK', severity: 'medium', regex: /\b(?:PG::|SQLSTATE\[[0-9A-Z]{5}\]|You have an error in your SQL syntax|ORA-\d{5}|sqlite3\.OperationalError)[^\n]{0,240}/gi, replacement: '[REDACTED_DB_ERROR]' },
  { id: 'STACK_TRACE_LEAK', severity: 'low', regex: /\n\s+at\s+(?:[A-Za-z0-9_.$<>]+\s+)?\((?:\/|[A-Za-z]:\\)[^\n]{4,240}:\d+:\d+\)/g, replacement: '\n    [REDACTED_STACK_FRAME]' }
]);

const CARD_CANDIDATE_REGEX = /\b(?:\d[ -]*?){13,19}\b/g;

const NON_PAYMENT_IDENTIFIER_KEYS = new Set([
  'trackingid', 'trackingnumber', 'trackingno', 'trackingcode',
  'orderid', 'ordernumber', 'orderno', 'orderref',
  'shipmentid', 'shipmentnumber', 'shipmentno', 'shippingid',
  'invoiceid', 'invoicenumber', 'invoiceno',
  'awb', 'awbnumber', 'awbno', 'waybill', 'waybillnumber',
  'parcelid', 'packageid', 'consignmentid', 'consignmentnumber',
  'referenceid', 'referencenumber', 'receiptid', 'receiptnumber',
  'transactionid', 'txid', 'externalid', 'correlationid', 'requestid', 'traceid',
  'barcode', 'ean', 'upc', 'isbn', 'sku', 'serialnumber', 'lotnumber', 'batchid',
  'ticketid', 'caseid', 'documentid', 'customerid', 'userid', 'memberid', 'accountid'
]);

const PAYMENT_KEY_GUARD = /(?:card|pan|ccnum|credit|debit|cvv|cvc|iban)/i;
const NON_PAYMENT_IDENTIFIER_PATTERN = /(?:tracking|order|shipment|shipping|invoice|parcel|package|barcode|waybill|awb|reference|receipt|ticket|serial|lot|batch|consignment|delivery|dispatch|manifest|voucher|booking|reservation|account|customer|member|user)(?:id|no|num|number|ref|code|key|hash)?$/i;

export function isNonPaymentIdentifierKey(key) {
  const norm = String(key || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  if (!norm || PAYMENT_KEY_GUARD.test(norm)) return false;
  return NON_PAYMENT_IDENTIFIER_KEYS.has(norm) || NON_PAYMENT_IDENTIFIER_PATTERN.test(norm);
}

export function scanAndRedactText(input, {
  redactCreditCards = true,
  redactSecrets = true,
  redactErrors = true,
  extraLiteralSecrets = []
} = {}) {
  let text = String(input ?? '');
  const findings = [];
  if (!text) return { text, redacted: false, findings };

  for (const literal of extraLiteralSecrets) {
    if (typeof literal === 'string' && literal.length >= 16 && text.includes(literal)) {
      text = text.split(literal).join('[REDACTED_RUNTIME_SECRET]');
      findings.push({ id: 'RUNTIME_SECRET_EXPOSURE', severity: 'critical' });
    }
  }

  if (redactSecrets || redactErrors) {
    for (const rule of SECRET_PATTERNS) {
      if (!redactErrors && (rule.id === 'SQL_ERROR_LEAK' || rule.id === 'STACK_TRACE_LEAK')) continue;
      if (!redactSecrets && rule.id !== 'SQL_ERROR_LEAK' && rule.id !== 'STACK_TRACE_LEAK') continue;
      rule.regex.lastIndex = 0;
      if (rule.regex.test(text)) {
        rule.regex.lastIndex = 0;
        text = text.replace(rule.regex, rule.replacement);
        findings.push({ id: rule.id, severity: rule.severity });
      }
    }
  }

  if (redactCreditCards) {
    let cardFound = false;
    text = text.replace(CARD_CANDIDATE_REGEX, (match, offset, fullStr) => {
      const digits = match.replace(/\D/g, '');
      // Require realistic IIN prefix (Visa 4, MC 51-55/22-27, Amex 34/37, Discover 6011/65, RuPay 60/65/81/82)
      if (!/^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|2(?:2[2-9]|[3-6]\d|7[01])\d{12}|3[47]\d{13}|6(?:011|5\d{2})\d{12}|(?:60|65|81|82)\d{14})$/.test(digits)) {
        return match;
      }
      if (!isValidLuhn(digits)) return match;
      // Field-aware check for serialized JSON, key=value, or natural-language prose identifiers
      const prefixWindow = fullStr.slice(Math.max(0, offset - 48), offset);
      const keyMatch = /["']?([A-Za-z0-9_-]{2,32})["']?\s*[:=]\s*["']?$/.exec(prefixWindow);
      if (keyMatch && isNonPaymentIdentifierKey(keyMatch[1])) {
        return match;
      }
      if (/(?:tracking|order|shipment|invoice|awb|waybill|parcel|reference)(?:\s+(?:number|no\.?|num|id|code))?\s*#?\s*$/i.test(prefixWindow) &&
          !/\b(?:card|visa|mastercard|amex|cvv|pan|credit|debit)\b/i.test(prefixWindow)) {
        return match;
      }
      cardFound = true;
      return `[REDACTED_CARD_****${digits.slice(-4)}]`;
    });
    if (cardFound) findings.push({ id: 'PAYMENT_CARD_LEAK', severity: 'critical' });
  }

  return { text, redacted: findings.length > 0, findings };
}

export function scanAndRedactPayload(payload, options = {}, depth = 0) {
  if (depth > 16 || payload == null) return { value: payload, redacted: false, findings: [] };
  if (typeof payload === 'string') {
    const result = scanAndRedactText(payload, options);
    return { value: result.text, redacted: result.redacted, findings: result.findings };
  }
  if (Array.isArray(payload)) {
    let redacted = false;
    const findings = [];
    const value = payload.map((item) => {
      const next = scanAndRedactPayload(item, options, depth + 1);
      if (next.redacted) redacted = true;
      findings.push(...next.findings);
      return next.value;
    });
    return { value, redacted, findings };
  }
  if (typeof payload === 'object') {
    let redacted = false;
    const findings = [];
    const value = {};
    for (const [k, v] of Object.entries(payload)) {
      if (options.skipKeys && options.skipKeys.has(k)) {
        value[k] = v;
        continue;
      }
      const childOptions = isNonPaymentIdentifierKey(k) ? { ...options, redactCreditCards: false } : options;
      const next = scanAndRedactPayload(v, childOptions, depth + 1);
      if (next.redacted) redacted = true;
      findings.push(...next.findings);
      value[k] = next.value;
    }
    return { value, redacted, findings };
  }
  return { value: payload, redacted: false, findings: [] };
}

export function runtimeSecretLiterals(env = process.env) {
  return [
    env?.ARIX_MASTER_SECRET,
    env?.UPSTASH_REDIS_REST_TOKEN,
    env?.UPSTASH_REDIS_SECONDARY_REST_TOKEN,
    env?.ARIX_RESEND_API_KEY,
    env?.ARIX_ENCRYPTION_KEY,
    env?.ARIX_AUDIT_KEY,
    env?.ARIX_WEBHOOK_KEY,
    env?.ARIX_TOKEN_SIGNING_KEY,
    env?.ARIX_EDGE_CLEARANCE_KEY,
    env?.CRON_SECRET
  ].filter((value) => typeof value === 'string' && value.length >= 16);
}
