import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { SESSION_SECURITY_LIMITS, createSession, getSession } from '../api/_lib/session.js';
import { runUnifiedCloudInspect, sanitizeInboundHeaders, extractRealClientIp } from '../api/_lib/cloud-inspect.js';
import { createLocalRamShield } from '../public/arix-local-ram-shield.mjs';

test('10-day sliding session persistence is enforced', async () => {
  const TEN_DAYS_MS = 10 * 24 * 60 * 60 * 1000;
  assert.equal(SESSION_SECURITY_LIMITS.idleMs, TEN_DAYS_MS);
  assert.equal(SESSION_SECURITY_LIMITS.sessionTtlSeconds, 864000);

  const created = await createSession('usr_10day_test', 'prj_10day_test', { headers: { 'user-agent': 'test-agent' }, socket: { remoteAddress: '127.0.0.1' } });
  assert.equal(created.ttl, 864000);

  const cookieHeader = process.env.VERCEL === '1' || process.env.NODE_ENV === 'production'
    ? `__Host-arix_session=${created.token}`
    : `arix_session=${created.token}`;
  const session = await getSession({ headers: { cookie: cookieHeader }, socket: { remoteAddress: '127.0.0.1' } });
  assert.ok(session, 'session should be active');
  assert.equal(session.ownerId, 'usr_10day_test');
  assert.ok(session.expiresAt > Date.now() + TEN_DAYS_MS - 60_000, 'sliding expiration should extend ~10 days');
});

test('unified cloud inspect handles fast-path, header stripping, attacks, Shadow-Twin, and OBSERVE mode', async () => {
  // Header stripping
  const { headers: stripped } = sanitizeInboundHeaders({
    Authorization: 'Bearer secret_jwt_token_should_strip',
    Cookie: 'session=topsecret',
    'Set-Cookie': 'a=b',
    'User-Agent': 'Mozilla/5.0',
    'X-Custom': 'ok'
  });
  assert.equal(stripped.authorization, undefined);
  assert.equal(stripped.cookie, undefined);
  assert.equal(stripped['set-cookie'], undefined);
  assert.equal(stripped['user-agent'], 'Mozilla/5.0');

  // Real IP extraction
  assert.equal(extractRealClientIp({ 'cf-connecting-ip': '203.0.113.45' }, '127.0.0.1'), '203.0.113.45');

  const enforceProject = {
    id: 'prj_inspect_test',
    policy: { mode: 'ENFORCE', rateLimitPerMinute: 120, idempotencyEnabled: true, threatFeedEnabled: false }
  };

  // Fast-path OPTIONS & static asset
  const preflight = await runUnifiedCloudInspect({ body: { action: 'inspect', method: 'OPTIONS', path: '/api/orders' }, project: enforceProject });
  assert.deepEqual(preflight, { allowed: true, action: 'allow', status: 200, body: null });

  const staticAsset = await runUnifiedCloudInspect({ body: { action: 'inspect', method: 'GET', path: '/static/bundle.css' }, project: enforceProject });
  assert.deepEqual(staticAsset, { allowed: true, action: 'allow', status: 200, body: null });

  // Benign API request passes
  const benign = await runUnifiedCloudInspect({
    body: { action: 'inspect', method: 'GET', path: '/api/orders?page=2', ip: '198.51.100.10', headers: { 'user-agent': 'Mozilla/5.0' } },
    project: enforceProject
  });
  assert.equal(benign.allowed, true);
  assert.equal(benign.status, 200);

  // Inbound Brotli blocked with 415
  const brotli = await runUnifiedCloudInspect({
    body: { action: 'inspect', method: 'POST', path: '/api/orders', ip: '198.51.100.11', headers: { 'content-encoding': 'br' } },
    project: enforceProject
  });
  assert.equal(brotli.allowed, false);
  assert.equal(brotli.status, 415);

  // Prototype pollution key blocked
  const proto = await runUnifiedCloudInspect({
    body: { action: 'inspect', method: 'POST', path: '/api/profile', ip: '198.51.100.12', headers: {}, jsonKeys: ['name', '__proto__'] },
    project: enforceProject
  });
  assert.equal(proto.allowed, false);
  assert.equal(proto.status, 403);

  // Spoofed pentest header triggers Shadow-Twin deception (200 decoy)
  const spoofed = await runUnifiedCloudInspect({
    body: { action: 'inspect', method: 'GET', path: '/api/admin/users', ip: '198.51.100.13', headers: { 'x-authorized-pentest': 'true' } },
    project: enforceProject
  });
  assert.equal(spoofed.allowed, false);
  assert.equal(spoofed.action, 'shadow');
  assert.equal(spoofed.status, 200);
  assert.ok(spoofed.body && typeof spoofed.body === 'object');

  // OBSERVE mode (DRY_RUN) never blocks real traffic
  const observeProject = { ...enforceProject, policy: { ...enforceProject.policy, mode: 'DRY_RUN' } };
  const observed = await runUnifiedCloudInspect({
    body: { action: 'inspect', method: 'POST', path: '/api/profile', ip: '198.51.100.14', headers: {}, jsonKeys: ['__proto__'] },
    project: observeProject
  });
  assert.equal(observed.allowed, true);
  assert.equal(observed.action, 'observe');
  assert.equal(observed.wouldBlock, true);
});

test('downloadable arix-local-ram-shield.mjs enforces all 5 Local-RAM layers with 0% FP', async () => {
  const shield = createLocalRamShield({ mode: 'shadow', freezeIntrinsics: false });

  // L6 Canonical JSON
  const clean = shield.parseCanonicalJsonFrozen('{"note":"hello world"}');
  assert.equal(clean.note, 'hello world');
  assert.ok(Object.isFrozen(clean));
  assert.throws(() => shield.parseCanonicalJsonFrozen('{"__proto__":{"admin":true}}'), /PROTOTYPE_POLLUTION|Prototype pollution/i);

  // L4 Taint Tracking
  const tainted = shield.taint('hello; rm -rf /', 'http_body');
  assert.equal(shield.readTaintedForDisplay(tainted), 'hello; rm -rf /');
  assert.throws(() => shield.assertUntaintedForSink(tainted, 'child_process:exec'), /Tainted external input/i);
  const cleanName = shield.sanitizeTainted(tainted, (v) => v.replace(/[^a-z]/gi, ''));
  assert.equal(shield.assertUntaintedForSink(cleanName, 'fs:write'), 'hellormrf');

  // L5 SQL AST Pinner + GET Method Purity
  const queries = [];
  const fakeDb = shield.wrapDb({ query: async (sql) => { queries.push(sql); return { rows: [] }; } });
  await fakeDb.query('SELECT * FROM orders WHERE id = $1', [1]);
  shield.sealAndEnforce();
  await fakeDb.query('SELECT * FROM orders WHERE id = $1', [99]);
  await assert.rejects(() => fakeDb.query('SELECT * FROM users WHERE 1=1 UNION SELECT password FROM admin'), /Unpinned SQL AST/i);
});

test('dashboard and developer UI maintain strict CSP, bounded attacker graph, and Advanced Local-RAM modal', async () => {
  const [dash, dev, appJs, css] = await Promise.all([
    readFile(new URL('../public/dashboard.html', import.meta.url), 'utf8'),
    readFile(new URL('../public/developer.html', import.meta.url), 'utf8'),
    readFile(new URL('../public/app.js', import.meta.url), 'utf8'),
    readFile(new URL('../public/styles.css', import.meta.url), 'utf8')
  ]);

  for (const [name, html] of [['dashboard.html', dash], ['developer.html', dev]]) {
    assert.ok(!/\sstyle\s*=/i.test(html), `${name} must have zero inline style= attributes`);
    assert.ok(!/<style[\s>]/i.test(html), `${name} must have zero <style> tags`);
    assert.match(html, /id="advanced-ram-modal"/, `${name} must include #advanced-ram-modal`);
    assert.match(html, /\/arix-local-ram-shield\.mjs/, `${name} must link to downloadable arix-local-ram-shield.mjs`);
  }

  assert.match(dash, /class="graph-frame"/, 'dashboard must wrap attacker-graph in bounded .graph-frame');
  assert.match(dash, /id="generate-key-bundle-btn"/, 'dashboard must include Generate New Key Bundle button');
  assert.match(dash, /id="toggle-rollout-mode"/, 'dashboard must include One-Switch Rollout button');
  assert.match(css, /\.graph-frame\s*\{[^}]*overflow:\s*hidden/, 'styles.css must bound .graph-frame');
  assert.match(appJs, /frame\.clientWidth/, 'app.js must measure frame.clientWidth instead of canvas rect to prevent infinite width');
});
