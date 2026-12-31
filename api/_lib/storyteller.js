/**
 * Plain-English Attack Storyteller, Dynamic Security Health Score (0-100),
 * 1-Click Safe Presets, and Brandable Compliance / Security Proof Report.
 * Zero dummy data: every output is computed strictly from live project state.
 */

export const SAFE_PRESETS = Object.freeze({
  ecommerce: Object.freeze({
    id: 'ecommerce',
    name: 'E-Commerce & Checkout Shield',
    description: 'Protects checkout, payment forms, coupons, and inventory from skimmers, carding, and scalper bots.',
    policy: Object.freeze({
      mode: 'ENFORCE',
      rateLimitPerMinute: 120,
      blockDatacenterAsn: false,
      canaryRowsEnabled: true,
      deceptionEnabled: true,
      abuseProtectionEnabled: true,
      geoVelocityEnabled: true,
      threatFeedEnabled: true,
      shadowApiCatalogEnabled: true,
      forensicReplayEnabled: true,
      autoContainmentEnabled: false,
      hiveImmunityEnabled: true,
      skimmerGuardEnabled: true,
      dlpEnabled: true,
      idempotencyEnabled: true,
      learningMode: false,
      panicMode: false
    })
  }),
  saas: Object.freeze({
    id: 'saas',
    name: 'SaaS & API Shield',
    description: 'Protects multi-tenant APIs, user accounts, exports, and admin panels from BOLA/IDOR, scraping, and credential stuffing.',
    policy: Object.freeze({
      mode: 'ENFORCE',
      rateLimitPerMinute: 240,
      blockDatacenterAsn: false,
      canaryRowsEnabled: true,
      deceptionEnabled: true,
      abuseProtectionEnabled: true,
      geoVelocityEnabled: true,
      threatFeedEnabled: true,
      shadowApiCatalogEnabled: true,
      forensicReplayEnabled: true,
      autoContainmentEnabled: true,
      hiveImmunityEnabled: true,
      skimmerGuardEnabled: true,
      dlpEnabled: true,
      idempotencyEnabled: true,
      learningMode: false,
      panicMode: false
    })
  }),
  ai: Object.freeze({
    id: 'ai',
    name: 'AI & Chatbot Shield',
    description: 'Protects LLM endpoints from prompt injection, system-prompt leaks, PII leakage, and token wallet-drain attacks.',
    policy: Object.freeze({
      mode: 'ENFORCE',
      rateLimitPerMinute: 60,
      blockDatacenterAsn: true,
      canaryRowsEnabled: true,
      deceptionEnabled: true,
      abuseProtectionEnabled: true,
      geoVelocityEnabled: false,
      threatFeedEnabled: true,
      shadowApiCatalogEnabled: true,
      forensicReplayEnabled: true,
      autoContainmentEnabled: true,
      hiveImmunityEnabled: true,
      skimmerGuardEnabled: true,
      dlpEnabled: true,
      idempotencyEnabled: true,
      aiGuardEnabled: true,
      learningMode: false,
      panicMode: false
    })
  }),
  content: Object.freeze({
    id: 'content',
    name: 'Content & Media Shield',
    description: 'Protects blogs, media, and public catalogs from aggressive scrapers while keeping SEO crawlers and readers fast.',
    policy: Object.freeze({
      mode: 'ENFORCE',
      rateLimitPerMinute: 300,
      blockDatacenterAsn: false,
      canaryRowsEnabled: false,
      deceptionEnabled: true,
      abuseProtectionEnabled: true,
      geoVelocityEnabled: false,
      threatFeedEnabled: true,
      shadowApiCatalogEnabled: true,
      forensicReplayEnabled: true,
      autoContainmentEnabled: false,
      hiveImmunityEnabled: true,
      skimmerGuardEnabled: true,
      dlpEnabled: false,
      idempotencyEnabled: false,
      learningMode: false,
      panicMode: false
    })
  })
});

export function buildPanicModePolicy(currentPolicy = {}, enabled = true) {
  if (!enabled) {
    return {
      ...currentPolicy,
      panicMode: false,
      rateLimitPerMinute: Number(currentPolicy.prePanicRateLimit || currentPolicy.rateLimitPerMinute || 120),
      blockDatacenterAsn: Boolean(currentPolicy.prePanicBlockDatacenterAsn ?? false)
    };
  }
  return {
    ...currentPolicy,
    prePanicRateLimit: Number(currentPolicy.rateLimitPerMinute || 120),
    prePanicBlockDatacenterAsn: Boolean(currentPolicy.blockDatacenterAsn),
    panicMode: true,
    mode: 'ENFORCE',
    rateLimitPerMinute: Math.min(40, Number(currentPolicy.rateLimitPerMinute || 120)),
    blockDatacenterAsn: true,
    abuseProtectionEnabled: true,
    threatFeedEnabled: true,
    deceptionEnabled: true,
    hiveImmunityEnabled: true
  };
}

export function narrateThreatEvent(event) {
  if (!event || typeof event !== 'object') return null;
  const reason = String(event.reason || event.code || event.type || 'SECURITY_EVENT').toUpperCase();
  const path = String(event.path || '/');
  const country = event.country && event.country !== 'unknown' ? event.country : 'an unknown region';
  const ip = event.ipHint || event.ip || 'hidden network';
  const time = event.timestamp ? new Date(event.timestamp).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }) : 'recently';

  if (/SQLI|SQL_INJECTION/.test(reason)) {
    return `At ${time}, ArixShield stopped a database injection attempt targeting ${path} from ${country} (${ip}). The request was blocked before reaching your database.`;
  }
  if (/NOSQL|PROTOTYPE/.test(reason)) {
    return `At ${time}, an object-tampering / NoSQL injection payload targeting ${path} from ${country} (${ip}) was neutralized before handler execution.`;
  }
  if (/CREDENTIAL|BRUTE|ABUSE|LOGIN/.test(reason)) {
    return `At ${time}, repeated failed login attempts on ${path} from ${country} (${ip}) triggered automatic backoff protection. No accounts were exposed.`;
  }
  if (/HONEYPOT|CANARY|TRAP|PHANTOM/.test(reason)) {
    return `At ${time}, an attacker tripped a trap on ${path} from ${country} (${ip}). ArixShield silently routed them into the Phantom Sandbox with synthetic decoy data.`;
  }
  if (/DPOP|CLEARANCE|BOT|POW/.test(reason)) {
    return `At ${time}, an unverified automated client tried to access ${path} from ${country} (${ip}) without a valid device proof and was challenged.`;
  }
  if (/SKIMMER|MAGECART|CSP/.test(reason)) {
    return `At ${time}, the Browser Shield blocked a suspicious client-side script attempt on ${path} from ${country}.`;
  }
  if (/PROMPT|AI_|JAILBREAK/.test(reason)) {
    return `At ${time}, ArixShield blocked a prompt-injection or AI policy-bypass attempt on ${path} from ${country} (${ip}).`;
  }
  if (/RATE|QUOTA|LIMIT/.test(reason)) {
    return `At ${time}, excessive traffic on ${path} from ${country} (${ip}) hit your rate limit and was safely throttled.`;
  }
  return `At ${time}, ArixShield flagged and handled ${reason.replaceAll('_', ' ').toLowerCase()} on ${path} from ${country} (${ip}).`;
}

export function calculateSecurityHealthScore({ project = {}, policy = {}, user = {}, auditChain = null, keyIsolation = null } = {}) {
  const checks = [
    { id: 'enforce-mode', label: 'Active enforcement mode (ENFORCE)', points: 15, passed: policy.mode === 'ENFORCE', fix: 'Switch Enforcement Mode from DRY_RUN to ENFORCE once learning is complete.' },
    { id: 'https-origin', label: 'HTTPS primary origin configured', points: 10, passed: typeof project.origin === 'string' && project.origin.startsWith('https://'), fix: 'Configure your production HTTPS origin in Application Origins.' },
    { id: 'admin-mfa', label: 'Admin MFA or Passkey enabled', points: 15, passed: Boolean(user.totpEnabled === true || user.totp?.enabled === true || (Array.isArray(user.passkeys) && user.passkeys.length > 0)), fix: 'Enable Authenticator MFA or add a hardware Passkey under Account Security.' },
    { id: 'abuse-protection', label: 'Credential abuse protection active', points: 10, passed: policy.abuseProtectionEnabled !== false, fix: 'Enable Credential Abuse Protection in Security Policy.' },
    { id: 'threat-feeds', label: 'Threat intelligence feeds active', points: 10, passed: policy.threatFeedEnabled !== false, fix: 'Enable Threat Feed Checks in Security Policy.' },
    { id: 'deception', label: 'Deception & Phantom Sandbox active', points: 10, passed: policy.deceptionEnabled !== false, fix: 'Enable Deception Responses in Security Policy.' },
    { id: 'forensic-replay', label: 'Shadow API catalog & forensic replay active', points: 10, passed: policy.shadowApiCatalogEnabled !== false && policy.forensicReplayEnabled !== false, fix: 'Enable Shadow API Catalog and Forensic Request Replay.' },
    { id: 'audit-chain', label: 'Tamper-evident audit chain verified', points: 10, passed: auditChain?.verified === true, fix: 'Ensure ARIX_MASTER_SECRET or ARIX_AUDIT_KEY is configured cleanly.' },
    { id: 'alert-webhook', label: 'Incident alert webhook configured', points: 5, passed: Boolean(policy.alertWebhookUrl), fix: 'Add an HTTPS Slack/Discord/Teams/custom alert webhook URL.' },
    { id: 'key-isolation', label: 'Purpose-separated cryptographic keys', points: 5, passed: Boolean(keyIsolation?.isolatedCount > 0), fix: 'Configure dedicated purpose keys (ARIX_AUDIT_KEY, ARIX_ENCRYPTION_KEY, ARIX_WEBHOOK_KEY) for maximum blast-radius isolation.' }
  ];

  const score = checks.reduce((sum, item) => sum + (item.passed ? item.points : 0), 0);
  const grade = score >= 90 ? 'A+' : score >= 80 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : 'D';
  const missing = checks.filter((item) => !item.passed);
  return Object.freeze({ score, maxScore: 100, grade, checks, missing });
}

export function renderComplianceProofHtml({ project = {}, policy = {}, metrics = {}, health = null, auditChain = null, generatedAt = new Date().toISOString() } = {}) {
  const esc = (v) => String(v ?? '').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');
  const rows = (health?.checks || []).map((c) => `<tr><td>${esc(c.label)}</td><td>${c.passed ? 'ACTIVE' : 'ACTION NEEDED'}</td><td>${c.passed ? c.points : 0} / ${c.points}</td></tr>`).join('');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ArixShield Security Posture Report — ${esc(project.name || 'Project')}</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;max-width:860px;margin:32px auto;padding:0 20px;color:#0f172a;line-height:1.5}
h1,h2{margin:0 0 8px} .meta{color:#475569;font-size:14px;margin-bottom:24px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}
.card{border:1px solid #cbd5e1;border-radius:10px;padding:14px;background:#f8fafc}
.card strong{display:block;font-size:24px;margin-top:4px}
table{width:100%;border-collapse:collapse;margin-top:14px}
th,td{border:1px solid #cbd5e1;padding:10px;text-align:left;font-size:14px}
th{background:#f1f5f9}
.foot{margin-top:28px;font-size:12px;color:#64748b;border-top:1px solid #e2e8f0;padding-top:12px}
</style>
</head>
<body>
<h1>ArixShield Security Posture &amp; Evidence Report</h1>
<div class="meta">Project: <strong>${esc(project.name || project.id)}</strong> · Primary Origin: ${esc(project.origin || 'unconfigured')} · Generated: ${esc(generatedAt)}</div>
<div class="grid">
  <div class="card"><span>Health Score</span><strong>${esc(health?.score ?? 0)} / 100 (${esc(health?.grade || '—')})</strong></div>
  <div class="card"><span>Observed Requests</span><strong>${Number(metrics.totalRequests || 0).toLocaleString()}</strong></div>
  <div class="card"><span>Blocked Attacks</span><strong>${Number(metrics.blockedAttacks || 0).toLocaleString()}</strong></div>
  <div class="card"><span>Audit Chain</span><strong>${auditChain?.verified ? `VERIFIED (#${Number(auditChain.sequence || 0)})` : 'UNVERIFIED'}</strong></div>
</div>
<h2>Active Control Verification</h2>
<table>
  <thead><tr><th>Security Control</th><th>Status</th><th>Score</th></tr></thead>
  <tbody>${rows}</tbody>
</table>
<h2>Policy Summary</h2>
<p>Enforcement Mode: <strong>${esc(policy.mode || 'ENFORCE')}</strong> · Panic Mode: <strong>${policy.panicMode ? 'ENABLED' : 'OFF'}</strong> · Rate Limit: <strong>${Number(policy.rateLimitPerMinute || 120)} req/min</strong> · Learning Mode: <strong>${policy.learningMode ? 'ACTIVE' : 'OFF'}</strong></p>
<div class="foot">This report reflects live runtime telemetry and tamper-evident audit state recorded by ArixShield. It is an operational security posture report, not an independent third-party compliance certification.</div>
</body>
</html>`;
}

export function renderTrustBadgeSnippet({ projectId = '', origin = '' } = {}) {
  const safeOrigin = String(origin || '').replace(/[^a-z0-9.:/_-]/gi, '').slice(0, 120);
  const safeId = String(projectId || '').replace(/[^a-z0-9_-]/gi, '').slice(0, 64);
  return `<a class="arix-trust-badge" href="${safeOrigin || 'https://arixshield.dev'}" rel="noopener noreferrer" data-arix-project="${safeId}">Protected by ArixShield</a>`;
}
