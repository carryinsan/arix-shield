(() => {
  'use strict';
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const jsonFetch = async (url, options = {}) => {
    const response = await fetch(url, { credentials: 'same-origin', ...options, headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) } });
    let data; try { data = await response.json(); } catch { data = {}; }
    if (!response.ok) { const error = new Error(data.error || `Request failed (${response.status}).`); error.status = response.status; error.data = data; throw error; } return data;
  };
  const showNotice = (node, message, type = 'success') => { if (!node) return; node.textContent = message; node.className = `notice show ${type}`; };
  const hideNotice = (node) => { if (node) node.className = 'notice'; };
  const requestStepUp = ({ title = 'Confirm your identity', description = 'Re-enter your credentials to continue.', requirePassword = true, requireTotp = false } = {}) => new Promise((resolve) => {
    const dialog = $('#step-up-modal'); const form = $('#step-up-form'); const passwordField = $('#step-up-password-field'); const totpField = $('#step-up-totp-field');
    const password = $('#step-up-password'); const totp = $('#step-up-totp');
    if (!dialog || typeof dialog.showModal !== 'function' || !form || dialog.open) { resolve(null); return; }
    $('#step-up-title').textContent = title; $('#step-up-description').textContent = description;
    passwordField.classList.toggle('hidden', !requirePassword); totpField.classList.toggle('hidden', !requireTotp);
    password.required = requirePassword; totp.required = requireTotp; password.value = ''; totp.value = '';
    let settled = false;
    const finish = (value) => { if (settled) return; settled = true; form.removeEventListener('submit', submit); $('#step-up-cancel').removeEventListener('click', cancel); dialog.removeEventListener('cancel', onCancel); if (dialog.open) dialog.close(); password.value = ''; totp.value = ''; resolve(value); };
    const cancel = () => finish(null);
    const onCancel = (event) => { event.preventDefault(); finish(null); };
    const submit = (event) => {
      event.preventDefault();
      const passwordValue = password.value;
      const totpValue = totp.value.trim();
      if (requirePassword && !passwordValue) { password.focus(); return; }
      if (requireTotp && !/^\d{6}$/.test(totpValue)) { totp.setCustomValidity('Enter the six-digit authenticator code.'); totp.reportValidity(); totp.setCustomValidity(''); totp.focus(); return; }
      finish({ password: passwordValue, totpCode: totpValue });
    };
    form.addEventListener('submit', submit); $('#step-up-cancel').addEventListener('click', cancel); dialog.addEventListener('cancel', onCancel);
    try { dialog.showModal(); (requirePassword ? password : totp).focus(); } catch { finish(null); }
  });
  const copyText = async (value) => { if (navigator.clipboard?.writeText) return navigator.clipboard.writeText(value); const input = document.createElement('textarea'); input.value = value; input.setAttribute('readonly', ''); input.className = 'clipboard-helper'; document.body.append(input); input.select(); const copied = document.execCommand('copy'); input.remove(); if (!copied) throw new Error('Clipboard access was denied.'); };
  const solveLoginPow = async (challenge, onProgress = () => {}) => {
    if (!challenge?.nonce || !challenge?.token || !Number.isInteger(challenge.difficulty) || challenge.difficulty < 12 || challenge.difficulty > 20) throw new Error('The sign-in proof-of-work challenge is invalid.');
    const encoder = new TextEncoder(); const prefix = encoder.encode(`${challenge.nonce}:`); const difficulty = challenge.difficulty; const digestInput = new Uint8Array(prefix.length + 16); digestInput.set(prefix);
    for (let solution = 0; solution < 5000000; solution++) {
      const suffix = encoder.encode(String(solution)); digestInput.set(suffix, prefix.length);
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', digestInput.subarray(0, prefix.length + suffix.length)));
      let remaining = difficulty; let valid = true;
      for (const byte of digest) { const bits = Math.min(8, remaining); if (bits > 0 && (byte >>> (8 - bits)) !== 0) { valid = false; break; } remaining -= bits; if (remaining <= 0) break; }
      if (valid) return String(solution);
      if ((solution & 511) === 511) { onProgress(solution); await new Promise((resolve) => setTimeout(resolve, 0)); }
    }
    throw new Error('Could not complete the sign-in proof-of-work challenge within the work budget.');
  };

  const b64urlToBytes = (value) => Uint8Array.from(atob(String(value).replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - String(value).length % 4) % 4)), (character) => character.charCodeAt(0));
  const bytesToB64url = (value) => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  function serializeWebAuthnCredential(credential) {
    if (!credential || credential.type !== 'public-key') throw new Error('The authenticator did not return a public-key credential.');
    const response = credential.response;
    const result = { id: credential.id, rawId: bytesToB64url(credential.rawId), type: credential.type, response: { clientDataJSON: bytesToB64url(response.clientDataJSON) } };
    if (response.attestationObject) result.response.attestationObject = bytesToB64url(response.attestationObject);
    if (response.authenticatorData) result.response.authenticatorData = bytesToB64url(response.authenticatorData);
    if (response.signature) result.response.signature = bytesToB64url(response.signature);
    if (response.userHandle) result.response.userHandle = bytesToB64url(response.userHandle);
    if (typeof response.getTransports === 'function') result.response.transports = response.getTransports().slice(0, 8);
    return result;
  }

  async function collectPasskeyStepUp() {
    if (!window.isSecureContext || !navigator.credentials?.get) throw new Error('Passkey verification requires a supported browser on HTTPS or localhost.');
    const options = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'passkey-step-up-options' }) });
    const publicKey = { ...options.publicKey, challenge: b64urlToBytes(options.publicKey.challenge), allowCredentials: (options.publicKey.allowCredentials || []).map((item) => ({ ...item, id: b64urlToBytes(item.id) })) };
    const credential = await navigator.credentials.get({ publicKey });
    if (!credential) throw new Error('Passkey verification was cancelled.');
    return { passkeyChallenge: options.challenge, passkeyCredential: serializeWebAuthnCredential(credential) };
  }

  async function collectAccountStepUp(security, title, description) {
    const proof = await requestStepUp({ title, description, requirePassword: true, requireTotp: security?.totpEnabled === true });
    if (!proof) return null;
    const passkeys = Array.isArray(security?.passkeys) ? security.passkeys : [];
    if (security?.totpEnabled !== true && passkeys.length > 0) return { ...proof, ...await collectPasskeyStepUp() };
    return proof;
  }

  async function initDeveloper() {
    const form = $('#auth-form'); if (!form) return;
    const tabs = $$('[data-auth-mode]'); const nameField = $('#full-name'); const projectField = $('#project-name'); const originField = $('#origin'); const passField = $('#password'); const submit = $('#auth-submit'); const notice = $('#auth-notice'); const keysPanel = $('#keys-panel'); const passkeyLogin = $('#passkey-login');
    let authMode = 'signup'; let activeKeys = { liveKey: '', serverKey: '', canaryKey: '' };
    const updateSnippet = () => {
      const target = $('#snippet-code'); const frontTarget = $('#frontend-snippet-code');
      const type = $('#snippet-type')?.value || 'node';
      const base = location.origin || 'https://arix-shield.vercel.app';
      const live = activeKeys.liveKey || 'ARIX_LIVE_YOUR_KEY';
      const secret = activeKeys.serverKey || 'ARIX_SECRET_YOUR_KEY';
      const frontendTag = `<script src="${base}/arix-client.js" data-arix-key="${live}" defer><\/script>`;
      if (frontTarget) frontTarget.textContent = frontendTag;
      const snippets = {
        node: `try {\n  const a = await fetch('${base}/api/shield', { method: 'POST', signal: AbortSignal.timeout(900), headers: { 'Content-Type': 'application/json', 'X-Arix-Server-Key': process.env.ARIX_SECRET_KEY },\n    body: JSON.stringify({ action: 'inspect', method: req.method, path: req.url, ip: req.socket?.remoteAddress, headers: req.headers }) }).then(r => r.json());\n  if (a && a.allowed === false) return res.status(a.status || 403).json(a.body || { error: 'Blocked' });\n} catch {}`,
        python: `import urllib.request, json, os\ntry:\n    _r = urllib.request.urlopen(urllib.request.Request("${base}/api/shield", data=json.dumps({"action":"inspect","method":method,"path":path,"ip":ip,"headers":dict(headers)}).encode(), headers={"Content-Type":"application/json","X-Arix-Server-Key":os.environ["ARIX_SECRET_KEY"]}), timeout=0.9)\n    _a = json.loads(_r.read())\n    if _a.get("allowed") is False: return _a.get("body", {"error":"Blocked"}), _a.get("status", 403)\nexcept Exception: pass`,
        php: `$r = @file_get_contents("${base}/api/shield", false, stream_context_create(["http"=>["method"=>"POST","timeout"=>0.9,"ignore_errors"=>true,"header"=>"Content-Type: application/json\\r\\nX-Arix-Server-Key: ".getenv("ARIX_SECRET_KEY")."\\r\\n","content"=>json_encode(["action"=>"inspect","method"=>$_SERVER["REQUEST_METHOD"],"path"=>$_SERVER["REQUEST_URI"],"ip"=>$_SERVER["REMOTE_ADDR"],"headers"=>function_exists("getallheaders")?getallheaders():[]])]]));\nif ($r && ($a = json_decode($r, true)) && ($a["allowed"] ?? true) === false) { http_response_code($a["status"] ?? 403); header("Content-Type: application/json"); exit(json_encode($a["body"] ?? ["error"=>"Blocked"])); }`,
        go: `ctx, cancel := context.WithTimeout(r.Context(), 900*time.Millisecond); defer cancel()\npayload, _ := json.Marshal(map[string]any{"action": "inspect", "method": r.Method, "path": r.URL.RequestURI(), "ip": r.RemoteAddr, "headers": r.Header})\nreq, _ := http.NewRequestWithContext(ctx, "POST", "${base}/api/shield", bytes.NewReader(payload))\nreq.Header.Set("Content-Type", "application/json"); req.Header.Set("X-Arix-Server-Key", os.Getenv("ARIX_SECRET_KEY"))\nif resp, err := http.DefaultClient.Do(req); err == nil { defer resp.Body.Close(); var a struct{ Allowed *bool; Status int; Body any }; if json.NewDecoder(resp.Body).Decode(&a) == nil && a.Allowed != nil && !*a.Allowed { w.WriteHeader(a.Status); json.NewEncoder(w).Encode(a.Body); return } }`,
        java: `// Reuse a single static HttpClient across requests:\n// static final HttpClient ARIX_HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofMillis(900)).build();\ntry {\n  java.util.function.Function<String, String> esc = s -> s == null ? "" : s.replace("\\\\", "\\\\\\\\").replace("\\"", "\\\\\"").replace("\\r", "\\\\r").replace("\\n", "\\\\n");\n  var hdrs = new StringBuilder("{"); boolean first = true;\n  for (var e = request.getHeaderNames(); e != null && e.hasMoreElements(); ) { String k = e.nextElement(); if (!first) hdrs.append(","); first = false; hdrs.append("\\"").append(esc.apply(k)).append("\\":\\"").append(esc.apply(request.getHeader(k))).append("\\""); }\n  hdrs.append("}");\n  var body = "{\\"action\\":\\"inspect\\",\\"method\\":\\"" + esc.apply(method) + "\\",\\"path\\":\\"" + esc.apply(path) + "\\",\\"ip\\":\\"" + esc.apply(ip) + "\\",\\"headers\\":" + hdrs + "}";\n  var req = HttpRequest.newBuilder(URI.create("${base}/api/shield")).timeout(Duration.ofMillis(900)).header("Content-Type","application/json").header("X-Arix-Server-Key", System.getenv("ARIX_SECRET_KEY")).POST(HttpRequest.BodyPublishers.ofString(body)).build();\n  var res = ARIX_HTTP.send(req, HttpResponse.BodyHandlers.ofString());\n  if (res.body().contains("\\"allowed\\":false")) { var m = java.util.regex.Pattern.compile("\\"status\\"\\s*:\\s*(\\d+)").matcher(res.body()); response.setStatus(m.find() ? Integer.parseInt(m.group(1)) : 403); response.setContentType("application/json"); response.getWriter().write(res.body()); return; }\n} catch (Exception ignored) {}`,
        curl: `curl -X POST '${base}/api/shield' \\\n  -H 'Content-Type: application/json' \\\n  -H 'X-Arix-Server-Key: ${secret}' \\\n  -d '{"action":"inspect","method":"GET","path":"/api/orders","ip":"203.0.113.10","headers":{"user-agent":"Mozilla/5.0"}}'`,
        html: frontendTag
      };
      if (target) target.textContent = snippets[type] || snippets.node;
    };
    const changeMode = (mode) => {
      authMode = mode; tabs.forEach((tab) => tab.classList.toggle('active', tab.dataset.authMode === mode)); $$('.signup-field').forEach((element) => element.classList.toggle('hidden', mode !== 'signup')); $$('.login-field').forEach((element) => element.classList.toggle('hidden', mode !== 'login'));
      if (passField) passField.autocomplete = mode === 'signup' ? 'new-password' : 'current-password'; submit.textContent = mode === 'signup' ? 'Create account & project' : 'Sign in'; hideNotice(notice);
    };
    tabs.forEach((tab) => tab.addEventListener('click', () => changeMode(tab.dataset.authMode)));
    try { const session = await jsonFetch('/api/auth'); if (session.authenticated) { location.replace('/dashboard'); return; } } catch { /* Keep the form available; submit shows the service error. */ }
    passkeyLogin?.addEventListener('click', async () => {
      passkeyLogin.disabled = true; hideNotice(notice);
      try {
        if (!window.isSecureContext || !navigator.credentials?.get) throw new Error('Passkey sign-in requires a supported browser on HTTPS or localhost.');
        const options = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'passkey-login-options' }) });
        const publicKey = { ...options.publicKey, challenge: b64urlToBytes(options.publicKey.challenge) };
        const credential = await navigator.credentials.get({ publicKey });
        if (!credential) throw new Error('Passkey sign-in was cancelled.');
        const result = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'passkey-login', challenge: options.challenge, credential: serializeWebAuthnCredential(credential) }) });
        showNotice(notice, `Welcome back, ${result.user.name}. Opening your dashboard…`, 'success'); location.href = '/dashboard';
      } catch (error) { showNotice(notice, error.message, 'error'); }
      finally { passkeyLogin.disabled = false; }
    });
    form.addEventListener('submit', async (event) => {
      event.preventDefault(); hideNotice(notice); submit.disabled = true; submit.textContent = authMode === 'signup' ? 'Creating secure project…' : 'Signing in…'; const data = Object.fromEntries(new FormData(form).entries()); data.action = authMode;
      try {
        let result;
        try { result = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify(data) }); }
        catch (error) {
          const challenge = error.status === 428 ? error.data?.challenge : null;
          if (authMode !== 'login' || !challenge) throw error;
          showNotice(notice, 'Additional sign-in protection is active. Verifying this browser…', 'info');
          data.powToken = challenge.token;
          data.powSolution = await solveLoginPow(challenge, (attempt) => { if (attempt % 8192 === 0) showNotice(notice, `Verifying this browser… ${Math.round(attempt / 65536)}%`, 'info'); });
          result = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify(data) });
        }
        if (authMode === 'login') { showNotice(notice, `Welcome back, ${result.user.name}. Opening your dashboard…`, 'success'); location.href = '/dashboard'; return; }
        activeKeys = result.keys; $('#live-key').textContent = result.keys.liveKey; $('#server-key').textContent = result.keys.serverKey; $('#canary-key').textContent = result.keys.canaryKey; keysPanel.classList.add('show'); changeMode('login'); form.classList.add('hidden'); updateSnippet(); showNotice(notice, 'Account and project created successfully.', 'success');
      } catch (error) { showNotice(notice, error.message, 'error'); }
      finally { submit.disabled = false; submit.textContent = authMode === 'login' ? 'Sign in' : 'Create account & project'; }
    });
    $('#snippet-type')?.addEventListener('change', updateSnippet);
    $('#copy-frontend-snippet')?.addEventListener('click', async () => { try { await copyText($('#frontend-snippet-code')?.textContent || ''); $('#copy-frontend-snippet').textContent = 'Copied'; setTimeout(() => { $('#copy-frontend-snippet').textContent = 'Copy <script>'; }, 1500); } catch {} });
    $('#copy-snippet')?.addEventListener('click', async () => { try { await copyText($('#snippet-code').textContent); showNotice(notice, 'Snippet copied.', 'success'); } catch (error) { showNotice(notice, error.message, 'error'); } });
    $$('[data-copy-target]').forEach((button) => button.addEventListener('click', async () => { try { await copyText($(`#${button.dataset.copyTarget}`).textContent); button.textContent = 'Copied'; } catch (error) { showNotice(notice, error.message, 'error'); } }));
    updateSnippet();
  }

  async function initDashboard() {
    if (!$('#visitor-table')) return;
    const status = $('#connection-status'); const primaryOriginInput = $('#primary-origin'); const customOriginsInput = $('#custom-origins'); const originsForm = $('#origins-form'); const originsNotice = $('#origins-notice');
    // Bind dashboard-only elements explicitly; relying on implicit window globals for HTML IDs
    // breaks in strict mode and differs across browsers.
    const feedWarning = $('#threat-feed-warning'); const witnessStatus = $('#audit-witness-status'); const auditDownload = $('#download-audit-bundle');
    let originsDirty = false; let dashboardTotpEnabled = false; let dashboardPasskeyRequired = false; let currentPolicyMode = 'ENFORCE'; let currentPolicy = {};
    const promptStepUp = async (purpose) => {
      const proof = await requestStepUp({ title: 'Confirm sensitive change', description: `Confirm your identity to ${purpose}.`, requirePassword: true, requireTotp: dashboardTotpEnabled });
      if (!proof) return null;
      if (dashboardPasskeyRequired && !dashboardTotpEnabled) return { ...proof, ...await collectPasskeyStepUp() };
      return proof;
    };
    const showDashError = (message) => { status.textContent = 'DISCONNECTED'; status.classList.add('is-danger'); status.classList.remove('is-good'); $('#project-origin').textContent = message; };
    const updateOriginCount = () => { if (!primaryOriginInput || !customOriginsInput) return; const primary = primaryOriginInput.value.trim().replace(/\/$/, ''); const extras = [...new Set(customOriginsInput.value.split(/[\n,]+/).map((value) => value.trim().replace(/\/$/, '')).filter((value) => value && value !== primary))]; $('#origin-count').textContent = `${1 + extras.length} / 11 origins configured`; };
    const syncOrigins = (project) => { if (!primaryOriginInput || !customOriginsInput) return; const primary = project.origin || ''; const allowed = Array.isArray(project.allowedOrigins) && project.allowedOrigins.length ? project.allowedOrigins : [primary].filter(Boolean); primaryOriginInput.value = primary; customOriginsInput.value = allowed.filter((origin) => origin && origin !== primary).join(', '); originsDirty = false; updateOriginCount(); };
    primaryOriginInput?.addEventListener('input', () => { originsDirty = true; updateOriginCount(); hideNotice(originsNotice); });
    customOriginsInput?.addEventListener('input', () => { originsDirty = true; updateOriginCount(); hideNotice(originsNotice); });
    originsForm?.addEventListener('submit', async (event) => {
      event.preventDefault(); const saveButton = $('#save-origins'); saveButton.disabled = true; saveButton.textContent = 'Saving origins…'; hideNotice(originsNotice);
      try { const stepUp = await promptStepUp('change application origins'); if (!stepUp) { showNotice(originsNotice, 'Origin change canceled.', 'info'); return; } const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action: 'origins', origin: primaryOriginInput.value.trim(), customOrigins: customOriginsInput.value, ...stepUp }) }); syncOrigins(result.project); showNotice(originsNotice, 'Origin allowlist saved. It is active for the next browser telemetry request; no redeployment is required.', 'success'); }
      catch (error) { showNotice(originsNotice, error.message, 'error'); }
      finally { saveButton.disabled = false; saveButton.textContent = 'Save origins'; }
    });
    try {
      const account = await jsonFetch('/api/auth'); if (!account.authenticated) { location.href = '/developer'; return; } $('#dash-user').textContent = account.user.email; dashboardTotpEnabled = account.security?.totpEnabled === true; dashboardPasskeyRequired = !dashboardTotpEnabled && Array.isArray(account.security?.passkeys) && account.security.passkeys.length > 0;
      initializeAccountSecurity(account.security || {});
      let lastLogSeq = null;
      const renderGlassBox = (gb) => {
        if (!gb || typeof gb !== 'object') return;
        const ramEl = $('#honesty-ram-fast'); if (ramEl) ramEl.textContent = Number(gb.ramFastPathProtected || 0).toLocaleString();
        const redisEl = $('#honesty-redis-strict'); if (redisEl) redisEl.textContent = Number(gb.redisStrictPathVerified || 0).toLocaleString();
        const failEl = $('#honesty-fail-open'); if (failEl) failEl.textContent = Number(gb.failOpenDegraded || 0).toLocaleString();
        const failDetail = $('#honesty-fail-open-detail'); if (failDetail) failDetail.textContent = `${Number(gb.failOpenDegraded || 0)} fail-opens · ${Number(gb.truncatedBodies || 0)} bodies truncated at 32 KB`;
        const retroEl = $('#honesty-retro-count'); if (retroEl) retroEl.textContent = Number(gb.retrospectiveCatches || 0).toLocaleString();
        const dropEl = $('#honesty-dropped-count'); if (dropEl) dropEl.textContent = Number(gb.droppedTelemetryEvents || 0).toLocaleString();
        const integrityEl = $('#honesty-audit-integrity'); if (integrityEl) integrityEl.textContent = `Audit Integrity: ${gb.auditIntegrityLabel || '100% (0 dropped, 0 fail-opens)'}`;
        const latPill = $('#honesty-latency-pill'); if (latPill && gb.liveLatencyMs) latPill.textContent = `p50: ${gb.liveLatencyMs.p50} ms · p95: ${gb.liveLatencyMs.p95} ms`;
        const svg = $('#honesty-latency-sparkline');
        if (svg && Array.isArray(gb.latencySparkline) && gb.latencySparkline.length > 0) {
          const vals = gb.latencySparkline.map((p) => Number(p.p50 || 0));
          const maxV = Math.max(10, ...vals);
          const pts = vals.map((v, i) => {
            const x = vals.length === 1 ? 120 : Math.round((i / (vals.length - 1)) * 236) + 2;
            const y = Math.round(36 - (v / maxV) * 32);
            return `${x},${y}`;
          }).join(' ');
          const line = document.createElementNS('http://www.w3.org/2000/svg', 'polyline');
          line.setAttribute('fill', 'none');
          line.setAttribute('stroke', '#10b981');
          line.setAttribute('stroke-width', '2');
          line.setAttribute('points', pts);
          svg.replaceChildren(line);
        }
        const badgesEl = $('#honesty-badges');
        if (badgesEl) {
          badgesEl.textContent = Array.isArray(gb.badges) && gb.badges.length
            ? gb.badges.map((b) => `[${b.timestamp}] ${b.message}`).join('\n')
            : 'No fail-open or body-truncation events recorded.';
        }
        const retroAlertsEl = $('#honesty-retro-alerts');
        if (retroAlertsEl) {
          retroAlertsEl.textContent = Array.isArray(gb.retrospectiveAlerts) && gb.retrospectiveAlerts.length
            ? gb.retrospectiveAlerts.map((a) => `[${a.timestamp}] ${a.message} (${a.method} ${a.path})`).join('\n')
            : 'No retrospective catch alerts in the active window.';
        }
      };
      const poll = async () => {
        const pollUrl = lastLogSeq !== null ? `/api/telemetry?seq=${encodeURIComponent(String(lastLogSeq))}` : '/api/telemetry';
        const pollHeaders = lastLogSeq !== null ? { 'If-None-Match': `"${lastLogSeq}"` } : {};
        const resp = await fetch(pollUrl, { credentials: 'same-origin', cache: 'no-store', headers: pollHeaders });
        if (resp.status === 304) {
          status.textContent = 'LIVE · 304 ZERO-WASTE'; status.classList.add('is-good'); status.classList.remove('is-danger');
          return;
        }
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(data.error || `Request failed (${resp.status}).`);
        if (Number.isFinite(Number(data.logSeq))) lastLogSeq = Number(data.logSeq);
        $('#project-title').textContent = data.project.name; $('#project-origin').textContent = `${data.project.origin} · ${data.project.id}`; if (!originsDirty) syncOrigins(data.project);
        status.textContent = 'LIVE · 5S POLL'; status.classList.add('is-good'); status.classList.remove('is-danger');
        renderGlassBox(data.glassBox || null);
        $('#metric-requests').textContent = Number(data.metrics.totalRequests || 0).toLocaleString(); $('#metric-blocked').textContent = Number(data.metrics.blockedAttacks || 0).toLocaleString(); $('#metric-trapped').textContent = Number(data.metrics.trappedHackers || 0).toLocaleString(); $('#metric-visitors').textContent = Number(data.metrics.activeVisitors || 0).toLocaleString(); $('#visitor-count').textContent = `${data.metrics.activeVisitors || 0} active`;
        const badgeInput = $('#trust-badge-snippet'); if (badgeInput && typeof data.trustBadge === 'string') badgeInput.value = data.trustBadge;
        if (data.keyBundle) {
          const kb = data.keyBundle;
          const epochPill = $('#bundle-epoch-pill');
          const modePill = $('#bundle-mode-pill');
          const toggleBtn = $('#toggle-rollout-mode');
          const graceBanner = $('#bundle-grace-banner');
          const graceText = $('#bundle-grace-text');
          if (epochPill) epochPill.textContent = `Key Epoch ${kb.keyEpoch || 1}`;
          const isObserve = kb.mode === 'OBSERVE' || kb.mode === 'DRY_RUN';
          if (modePill) {
            modePill.textContent = isObserve ? 'OBSERVE' : 'ENFORCE';
            modePill.classList.toggle('observe', isObserve);
          }
          if (toggleBtn) {
            toggleBtn.textContent = isObserve ? 'Switch to ENFORCE' : 'Switch to OBSERVE';
            toggleBtn.dataset.nextMode = isObserve ? 'ENFORCE' : 'OBSERVE';
          }
          if (graceBanner && graceText) {
            if (kb.graceActive) {
              graceBanner.classList.remove('hidden');
              const minsLeft = Math.max(1, Math.ceil((Number(kb.graceExpiresAt || 0) - Date.now()) / 60000));
              const hits = Number(kb.oldBundleHits || 0);
              graceText.textContent = hits > 0
                ? `Warning: Old key bundle is still receiving traffic (${hits} hits · ${minsLeft}m left in grace window).`
                : `Old key bundle grace window active (${minsLeft}m left · 0 hits recorded — safe to finish rotation).`;
            } else {
              graceBanner.classList.add('hidden');
            }
          }
        }
        renderVisitors(data.visitors || []); renderThreats(data.threats || []); renderStories(data.stories || []); renderHealth(data.health || null); renderAttackerGraph(data.threats || []); renderAnalytics(data.analytics, data.auditAnchor); renderCatalog(data.apiCatalog || []); renderReplay(data.forensicReplay || []); syncPolicy(data.policy || {}); renderThreatFeedStatus(data.threatFeedStatus); await updateAuditWitness(data.project.id, data.auditChain);
      };
      await poll(); window.setInterval(() => poll().catch((error) => showDashError(error.message)), 5000);
    } catch (error) { showDashError(error.message); if (/sign in/i.test(error.message)) location.href = '/developer'; }

    function openWitnessDb() {
      return new Promise((resolve, reject) => {
        if (!window.indexedDB) { reject(new Error('IndexedDB is unavailable in this browser.')); return; }
        const request = indexedDB.open('arixshield-audit-witness-v1', 1);
        request.onupgradeneeded = () => { const db = request.result; if (!db.objectStoreNames.contains('roots')) db.createObjectStore('roots', { keyPath: 'projectId' }); };
        request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error || new Error('Could not open local audit witness storage.'));
      });
    }
    async function witnessGet(projectId) {
      const db = await openWitnessDb();
      try { return await new Promise((resolve, reject) => { const request = db.transaction('roots', 'readonly').objectStore('roots').get(projectId); request.onsuccess = () => resolve(request.result || null); request.onerror = () => reject(request.error); }); }
      finally { db.close(); }
    }
    async function witnessPut(value) {
      const db = await openWitnessDb();
      try { await new Promise((resolve, reject) => { const transaction = db.transaction('roots', 'readwrite'); transaction.objectStore('roots').put(value); transaction.oncomplete = resolve; transaction.onerror = () => reject(transaction.error); transaction.onabort = () => reject(transaction.error || new Error('Audit witness transaction aborted.')); }); }
      finally { db.close(); }
    }
    async function updateAuditWitness(projectId, chain) {
      if (!witnessStatus) return;
      if (!chain || chain.verified !== true || !Number.isSafeInteger(Number(chain.sequence)) || !/^[a-f0-9]{64}$/.test(String(chain.head || ''))) {
        witnessStatus.textContent = 'Server audit chain failed verification; local witness not advanced.'; witnessStatus.dataset.state = 'error'; if (auditDownload) auditDownload.disabled = true; return;
      }
      if (auditDownload) auditDownload.disabled = false;
      try {
        const saved = await witnessGet(projectId);
        const sequence = Number(chain.sequence); const head = String(chain.head);
        if (!saved) {
          await witnessPut({ projectId, sequence, head, pinnedAt: new Date().toISOString(), trustOnFirstUse: true });
          witnessStatus.textContent = `First local pin saved at sequence ${sequence}. This device cannot detect tampering that predates this first visit.`; witnessStatus.dataset.state = 'first-pin'; return;
        }
        if (sequence < Number(saved.sequence) || (sequence === Number(saved.sequence) && head !== saved.head)) {
          witnessStatus.textContent = `ALERT: audit rollback or fork detected (local ${saved.sequence}, server ${sequence}).`; witnessStatus.dataset.state = 'error'; if (auditDownload) auditDownload.disabled = true; return;
        }
        if (sequence === Number(saved.sequence)) {
          witnessStatus.textContent = `Local witness matches server head at sequence ${sequence}.`; witnessStatus.dataset.state = 'ok'; return;
        }
        const rows = Array.isArray(chain.rows) ? [...chain.rows].sort((a, b) => Number(a.seq) - Number(b.seq)) : [];
        const extension = rows.filter((row) => Number(row.seq) > Number(saved.sequence));
        if (!extension.length || Number(extension[0].seq) !== Number(saved.sequence) + 1 || extension[0].prevChainMac !== saved.head || Number(extension.at(-1).seq) !== sequence || extension.at(-1).chainMac !== head) {
          witnessStatus.textContent = 'Audit history gap: the server window cannot prove a continuous extension from this device’s last pin. Local pin preserved.'; witnessStatus.dataset.state = 'warning'; return;
        }
        let priorSeq = Number(saved.sequence); let priorMac = saved.head; let continuous = true;
        for (const row of extension) { if (Number(row.seq) !== priorSeq + 1 || row.prevChainMac !== priorMac) { continuous = false; break; } priorSeq = Number(row.seq); priorMac = row.chainMac; }
        if (!continuous) { witnessStatus.textContent = 'ALERT: audit chain extension is discontinuous. Local pin preserved.'; witnessStatus.dataset.state = 'error'; if (auditDownload) auditDownload.disabled = true; return; }
        await witnessPut({ projectId, sequence, head, pinnedAt: saved.pinnedAt, lastExtendedAt: new Date().toISOString(), trustOnFirstUse: true });
        witnessStatus.textContent = `Audit chain continuously extended to sequence ${sequence}; local witness updated.`; witnessStatus.dataset.state = 'ok';
      } catch (error) { witnessStatus.textContent = `Local audit witness unavailable: ${error.message}`; witnessStatus.dataset.state = 'warning'; }
    }
    function renderThreatFeedStatus(status) {
      if (!feedWarning) return;
      const stale = Array.isArray(status?.staleFeeds) ? status.staleFeeds : [];
      feedWarning.textContent = status?.warning ? `THREAT_FEED_STALE: reduced confidence for feeds older than 24 hours or missing (${stale.join(', ')}).` : status?.loaded ? 'Threat feeds loaded and within the freshness window.' : 'Threat feed status unavailable; no feed-based hard block is inferred.';
      feedWarning.classList.toggle('hidden', !status?.warning);
      feedWarning.classList.toggle('threat-warning', Boolean(status?.warning));
    }
    auditDownload?.addEventListener('click', async () => {
      auditDownload.disabled = true;
      try {
        const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action: 'audit-bundle' }) });
        const lines = [JSON.stringify({ type: 'ARIX_AUDIT_BUNDLE', bundle: result.bundle }), JSON.stringify({ type: 'HMAC_SIGNATURE', algorithm: result.signature.algorithm, signature: result.signature.value })];
        const blob = new Blob([`${lines.join('\n')}\n`], { type: 'application/x-ndjson' }); const url = URL.createObjectURL(blob);
        const link = document.createElement('a'); link.href = url; link.download = `arixshield-audit-${String(result.bundle.projectId).replace(/[^a-z0-9_-]/gi, '_')}-${Date.now()}.jsonl`; document.body.append(link); link.click(); link.remove(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch (error) { if (witnessStatus) witnessStatus.textContent = `Evidence export failed: ${error.message}`; }
      finally { if (auditDownload) auditDownload.disabled = false; }
    });

    function initializeAccountSecurity(security) {
      const notice = $('#security-notice');
      const enrollment = $('#totp-enrollment'); const disablePanel = $('#totp-disable-panel');
      dashboardTotpEnabled = security?.totpEnabled === true;
      dashboardPasskeyRequired = !dashboardTotpEnabled && Array.isArray(security?.passkeys) && security.passkeys.length > 0;
      $('#password-change-form')?.addEventListener('submit', async (event) => {
        event.preventDefault();
        const changeButton = $('#change-password'); const passwordNotice = $('#password-change-notice');
        const currentPassword = $('#password-current').value; const newPassword = $('#password-new').value; const confirmPassword = $('#password-confirm').value;
        if (newPassword !== confirmPassword) { showNotice(passwordNotice, 'New password and confirmation do not match.', 'error'); return; }
        let proof = { totpCode: '' };
        if (dashboardTotpEnabled) { proof = await requestStepUp({ title: 'Confirm password change', description: 'Enter your current authenticator code.', requirePassword: false, requireTotp: true }); if (!proof) return; }
        else if (dashboardPasskeyRequired) { try { proof = { ...proof, ...await collectPasskeyStepUp() }; } catch (error) { showNotice(passwordNotice, error.message, 'error'); return; } }
        const totpCode = proof.totpCode;
        changeButton.disabled = true;
        try { await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'change-password', currentPassword, newPassword, confirmPassword, totpCode: String(totpCode || '').trim(), ...(proof.passkeyChallenge ? { passkeyChallenge: proof.passkeyChallenge, passkeyCredential: proof.passkeyCredential } : {}) }) }); $('#password-current').value = ''; $('#password-new').value = ''; $('#password-confirm').value = ''; showNotice(passwordNotice, 'Password changed. Other sessions were revoked; this browser remains signed in.', 'success'); }
        catch (error) { showNotice(passwordNotice, error.message, 'error'); }
        finally { changeButton.disabled = false; }
      });
      const totpStart = $('#totp-start'); const passkeyStatus = $('#passkey-status'); const passkeyList = $('#passkey-list');
      let securityState = security || {};
      const render = () => {
        const enabled = securityState.totpEnabled === true;
        $('#totp-status').textContent = enabled ? 'Enabled · authenticator code required at sign-in' : 'Not enabled';
        if (totpStart) { totpStart.disabled = enabled; totpStart.textContent = enabled ? 'MFA enabled' : 'Set up TOTP'; }
        if (disablePanel) disablePanel.classList.toggle('hidden', !enabled);
        const keys = Array.isArray(securityState.passkeys) ? securityState.passkeys : [];
        if (passkeyStatus) passkeyStatus.textContent = `${keys.length} registered · maximum 10`;
        if (passkeyList) {
          passkeyList.replaceChildren();
          if (!keys.length) passkeyList.textContent = 'No passkeys registered.';
          keys.forEach((item, index) => {
            const row = document.createElement('div'); row.className = 'inline-form';
            const label = document.createElement('span'); label.textContent = `Passkey ${index + 1} · last used ${item.lastUsedAt ? new Date(item.lastUsedAt).toLocaleString() : 'not yet used'}`;
            const remove = document.createElement('button'); remove.type = 'button'; remove.className = 'btn btn-secondary'; remove.textContent = 'Remove'; remove.addEventListener('click', async () => {
              let proof; try { proof = await collectAccountStepUp(securityState, 'Remove passkey', 'Re-authenticate before removing this passkey.'); } catch (error) { showNotice(notice, error.message, 'error'); return; } if (!proof) return;
              try { await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'passkey-remove', credentialId: item.credentialId, password: proof.password, totpCode: proof.totpCode, ...(proof.passkeyChallenge ? { passkeyChallenge: proof.passkeyChallenge, passkeyCredential: proof.passkeyCredential } : {}) }) }); showNotice(notice, 'Passkey removed.', 'success'); await refreshSecurity(); }
              catch (error) { showNotice(notice, error.message, 'error'); }
            }); row.append(label, remove); passkeyList.append(row);
          });
        }
      };
      const refreshSecurity = async () => { const current = await jsonFetch('/api/auth'); securityState = current.security || {}; dashboardTotpEnabled = securityState.totpEnabled === true; dashboardPasskeyRequired = !dashboardTotpEnabled && Array.isArray(securityState.passkeys) && securityState.passkeys.length > 0; render(); };
      render();

      $('#totp-start')?.addEventListener('click', async () => {
        totpStart.disabled = true;
        try {
          const proof = await collectAccountStepUp(securityState, 'Set up authenticator MFA', 'Verify your current account credentials before starting a new authenticator enrollment.');
          if (!proof) return;
          const result = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'totp-enroll', password: proof.password, stepUpTotpCode: proof.totpCode, ...(proof.passkeyChallenge ? { passkeyChallenge: proof.passkeyChallenge, passkeyCredential: proof.passkeyCredential } : {}) }) });
          $('#totp-secret').textContent = result.secret; $('#totp-uri').value = result.otpauthUri; enrollment.classList.remove('hidden'); showNotice(notice, 'Add this secret to your authenticator app, then verify your identity again and enter its current code to confirm. The enrollment expires in 10 minutes.', 'info');
        } catch (error) { showNotice(notice, error.message, 'error'); }
        finally { totpStart.disabled = false; }
      });
      $('#totp-confirm')?.addEventListener('click', async () => {
        const totpCode = $('#totp-confirm-code').value.trim();
        try {
          const proof = await collectAccountStepUp(securityState, 'Confirm authenticator MFA', 'Verify your current account credentials before enabling this authenticator.');
          if (!proof) return;
          await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'totp-confirm', totpCode, password: proof.password, stepUpTotpCode: proof.totpCode, ...(proof.passkeyChallenge ? { passkeyChallenge: proof.passkeyChallenge, passkeyCredential: proof.passkeyCredential } : {}) }) });
          enrollment.classList.add('hidden'); $('#totp-confirm-code').value = ''; showNotice(notice, 'Authenticator MFA enabled. Other sessions were revoked; this browser has been issued a fresh session.', 'success'); await refreshSecurity();
        } catch (error) { showNotice(notice, error.message, 'error'); }
      });
      $('#totp-disable')?.addEventListener('click', async () => {
        try { await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'totp-disable', password: $('#totp-disable-password').value, totpCode: $('#totp-disable-code').value.trim() }) }); $('#totp-disable-password').value = ''; $('#totp-disable-code').value = ''; showNotice(notice, 'Authenticator MFA disabled. Other sessions were revoked; this browser has a fresh session.', 'success'); await refreshSecurity(); }
        catch (error) { showNotice(notice, error.message, 'error'); }
      });
      $('#passkey-add')?.addEventListener('click', async () => {
        const button = $('#passkey-add'); button.disabled = true;
        try {
          if (!window.isSecureContext || !navigator.credentials?.create) throw new Error('Passkey enrollment requires a supported browser on HTTPS or localhost.');
          const proof = await collectAccountStepUp(securityState, 'Add a passkey', 'Verify your current account credentials before adding a persistent sign-in method.');
          if (!proof) return;
          const options = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'passkey-register-options' }) });
          const publicKey = { ...options.publicKey, challenge: b64urlToBytes(options.publicKey.challenge), user: { ...options.publicKey.user, id: b64urlToBytes(options.publicKey.user.id) }, excludeCredentials: (options.publicKey.excludeCredentials || []).map((item) => ({ ...item, id: b64urlToBytes(item.id) })) };
          const credential = await navigator.credentials.create({ publicKey });
          if (!credential) throw new Error('Passkey enrollment was cancelled.');
          await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'passkey-register', challenge: options.challenge, credential: serializeWebAuthnCredential(credential), password: proof.password, totpCode: proof.totpCode, ...(proof.passkeyChallenge ? { passkeyChallenge: proof.passkeyChallenge, passkeyCredential: proof.passkeyCredential } : {}) }) });
          showNotice(notice, 'Passkey registered. Store a recovery method before removing other credentials.', 'success'); await refreshSecurity();
        } catch (error) { showNotice(notice, error.message, 'error'); }
        finally { button.disabled = false; }
      });
      const refreshSessions = async () => {
        const root = $('#session-list'); if (!root) return;
        try {
          const result = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'list-sessions' }) }); root.replaceChildren();
          if (!result.sessions?.length) { root.textContent = 'No active sessions.'; return; }
          result.sessions.forEach((session, index) => {
            const row = document.createElement('div'); row.className = 'inline-form';
            const label = document.createElement('span'); label.textContent = `Device ${index + 1} · last active ${new Date(session.lastActiveAt).toLocaleString()} · ${session.ipHint || 'IP unavailable'} · ${(session.uaHint || '').slice(0, 80)}`;
            const revoke = document.createElement('button'); revoke.type = 'button'; revoke.className = 'btn btn-secondary'; revoke.textContent = 'Revoke'; revoke.addEventListener('click', async () => {
              try { await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'revoke-session', tokenHash: session.tokenHash }) }); showNotice(notice, 'Session revoked.', 'success'); await refreshSessions(); }
              catch (error) { showNotice(notice, error.message, 'error'); }
            }); row.append(label, revoke); root.append(row);
          });
        } catch (error) { root.textContent = error.message; }
      };
      $('#refresh-sessions')?.addEventListener('click', () => refreshSessions());
      $('#rotate-key')?.addEventListener('click', async () => {
        const button = $('#rotate-key'); button.disabled = true; const graceSeconds = Number($('#rotate-grace').value);
        try {
          if (!Number.isInteger(graceSeconds) || graceSeconds < 0 || graceSeconds > 86400) throw new Error('Grace period must be an integer from 0 to 86400 seconds.');
          let passkeyProof = {};
          if (dashboardPasskeyRequired && !dashboardTotpEnabled) passkeyProof = await collectPasskeyStepUp();
          const result = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'rotate-server-key', password: $('#rotate-password').value, totpCode: $('#rotate-totp').value.trim(), graceSeconds, ...passkeyProof }) });
          $('#rotated-server-key').textContent = result.serverKey; $('#rotated-key-panel').classList.remove('hidden');
          showNotice(notice, `Server key rotated. Update your server environment now. Previous key grace: ${result.oldKeyGraceSeconds} seconds${result.cleanupWarning ? ' · post-rotation cleanup needs operator review' : ''}.`, result.cleanupWarning ? 'error' : 'success');
          $('#rotate-password').value = ''; $('#rotate-totp').value = ''; await refreshSessions();
        } catch (error) { showNotice(notice, error.message, 'error'); }
        finally { button.disabled = false; }
      });
      refreshSessions();
    }

    function renderAttackerGraph(events) {
      const canvas = document.getElementById('attacker-graph');
      const note = document.getElementById('attacker-graph-note');
      if (!canvas) return;
      const frame = canvas.parentElement;
      const ratio = Math.min(2, window.devicePixelRatio || 1);
      const rawWidth = frame ? frame.clientWidth : 560;
      const width = Math.max(280, Math.min(960, Math.floor(rawWidth || 560)));
      const height = 280;
      const targetPixelWidth = Math.floor(width * ratio);
      const targetPixelHeight = Math.floor(height * ratio);
      if (canvas.width !== targetPixelWidth) canvas.width = targetPixelWidth;
      if (canvas.height !== targetPixelHeight) canvas.height = targetPixelHeight;
      const ctx = canvas.getContext('2d');
      if (!ctx) { if (note) note.textContent = 'Canvas is unavailable in this browser.'; return; }
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      ctx.clearRect(0, 0, width, height);
      const actors = new Map();
      const indicators = new Map();
      const links = [];
      (events || []).filter((event) => event.blocked !== false).slice(0, 40).forEach((event, index) => {
        const actorId = String(event.actorHash || event.ip || `${event.type || 'event'}-${index}`).slice(0, 96);
        const actor = actors.get(actorId) || { id: `actor:${actorId}`, label: event.ip ? `${String(event.ip).replace(/(\d+\.\d+)\.\d+\.\d+/, '$1.*.*')}` : `event ${index + 1}`, type: 'actor' };
        actors.set(actorId, actor);
        for (const [kind, raw] of [['ASN', event.asn], ['JA4', event.ja4]]) {
          if (!raw || raw === '—') continue;
          const value = String(raw).slice(0, 64);
          const key = `${kind}:${value}`;
          const indicator = indicators.get(key) || { id: key, label: `${kind} ${value}`, type: 'indicator' };
          indicators.set(key, indicator);
          links.push([actor.id, indicator.id]);
        }
      });
      const nodes = [...actors.values(), ...indicators.values()];
      if (!nodes.length) {
        ctx.fillStyle = '#94a3b8';
        ctx.font = '13px system-ui, -apple-system, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText('No blocked-event indicators available yet', width / 2, height / 2);
        if (note) note.textContent = 'Add network and inspect telemetry to populate correlation edges.';
        return;
      }
      const positions = new Map();
      nodes.forEach((node, index) => {
        const count = nodes.length;
        const angle = (Math.PI * 2 * index / count) - Math.PI / 2;
        const radius = node.type === 'actor' ? Math.min(width * 0.32, height * 0.36) : Math.min(width * 0.41, height * 0.44);
        positions.set(node.id, { x: width / 2 + Math.cos(angle) * radius, y: height / 2 + Math.sin(angle) * radius });
      });
      ctx.lineWidth = 1.25;
      ctx.strokeStyle = 'rgba(148, 163, 184, 0.38)';
      links.forEach(([a, b]) => {
        const p1 = positions.get(a); const p2 = positions.get(b);
        if (!p1 || !p2) return;
        ctx.beginPath(); ctx.moveTo(p1.x, p1.y); ctx.lineTo(p2.x, p2.y); ctx.stroke();
      });
      nodes.forEach((node) => {
        const pos = positions.get(node.id);
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, node.type === 'actor' ? 6 : 5, 0, Math.PI * 2);
        ctx.fillStyle = node.type === 'actor' ? '#3b82f6' : '#f59e0b';
        ctx.fill();
        ctx.fillStyle = '#e2e8f0';
        ctx.font = '10.5px system-ui, -apple-system, sans-serif';
        ctx.textAlign = 'center';
        const text = node.label.length > 22 ? `${node.label.slice(0, 20)}…` : node.label;
        ctx.fillText(text, pos.x, Math.min(height - 8, pos.y + 17));
      });
      if (note) note.textContent = `${actors.size} actor indicators · ${indicators.size} shared network/fingerprint indicators · ${links.length} observed relationships`;
    }
    function renderAnalytics(data, anchor) {
      const fields = [['analytics-requests', data?.requests], ['analytics-blocked', data?.blocked], ['analytics-p50', data?.p50], ['analytics-p95', data?.p95], ['analytics-p99', data?.p99]];
      for (const [id, value] of fields) { const node = document.getElementById(id); if (node) node.textContent = value === undefined || value === null ? (data ? '—' : 'Not configured') : Number(value).toLocaleString(); }
      const errors = document.getElementById('analytics-errors'); if (errors) errors.textContent = data ? `${Number(data.errors_4xx || 0).toLocaleString()} / ${Number(data.errors_5xx || 0).toLocaleString()}` : '—';
      const root = document.getElementById('audit-root'); if (root) root.textContent = anchor?.root ? `Last Merkle root: ${anchor.root}${anchor.anchor?.anchored ? ` · GitHub commit ${anchor.anchor.commit || 'created'}` : ' · not externally anchored'}` : 'Audit root: no externally anchored batch yet. Configure GitHub audit anchoring.';
    }
    function renderCatalog(rows) { const node = document.getElementById('api-catalog'); if (!node) return; node.textContent = rows.length ? rows.slice(0, 100).join('\n') : 'No observed routes yet. Enable Shadow API catalog and install an SDK wrapper.'; }
    function renderReplay(rows) { const node = document.getElementById('forensic-replay'); if (!node) return; if (!rows.length) { node.textContent = 'No sanitized forensic events yet.'; return; } node.textContent = rows.slice(0, 40).map((row) => { const time = row.timestamp ? new Date(row.timestamp).toLocaleString() : 'unknown time'; return `[${time}] ${row.method || '—'} ${row.route || '/'} → ${row.status ?? '—'} · ${row.country || '—'} · AS${row.asn || '—'}`; }).join('\n'); }
    function renderVisitors(rows) {
      const body = $('#visitor-table'); body.replaceChildren();
      if (!rows.length) { const tr = document.createElement('tr'); const td = document.createElement('td'); td.colSpan = 4; td.className = 'empty'; td.textContent = 'No visitor events yet. Add the browser script to your configured site origin.'; tr.append(td); body.append(tr); return; }
      rows.forEach((row) => { const tr = document.createElement('tr'); const values = [`${row.visitorId || '—'} · ${row.ip || 'unavailable'}`, `${row.country || '—'} · AS${row.asn || '—'}`, row.path || '/', row.dpopVerified ? 'Verified' : '—']; values.forEach((value, index) => { const td = document.createElement('td'); td.textContent = value; if (index === 3 && row.dpopVerified) { const tag = document.createElement('span'); tag.className = 'status-tag'; tag.textContent = 'DPoP'; td.replaceChildren(tag); } tr.append(td); }); body.append(tr); });
    }
    function renderThreats(rows) {
      const terminal = $('#threat-terminal'); terminal.replaceChildren(); if (!rows.length) { terminal.textContent = 'No threats recorded for this project.'; return; }
      rows.slice(0, 18).forEach((row) => { const line = document.createElement('div'); const time = row.timestamp ? new Date(row.timestamp).toLocaleTimeString() : '--:--:--'; const label = row.type || 'SECURITY_EVENT'; const detail = row.reason || (Array.isArray(row.findings) ? row.findings.map((item) => item.category).join(', ') : row.path || 'Event recorded'); line.textContent = `[${time}] ${label} :: ${detail}`; terminal.append(line); if (row.mirage) { const payload = document.createElement('div'); payload.textContent = ` !³ synthetic response ${JSON.stringify(row.mirage).slice(0, 360)}`; terminal.append(payload); } });
    }
    function syncPolicy(policy = {}) {
      currentPolicy = {
        mode: policy.mode === 'DRY_RUN' ? 'DRY_RUN' : 'ENFORCE',
        rateLimitPerMinute: Number(policy.rateLimitPerMinute) || 120,
        blockDatacenterAsn: Boolean(policy.blockDatacenterAsn),
        deceptionEnabled: policy.deceptionEnabled !== false,
        abuseProtectionEnabled: policy.abuseProtectionEnabled === true,
        threatFeedEnabled: policy.threatFeedEnabled !== false,
        geoVelocityEnabled: policy.geoVelocityEnabled === true,
        shadowApiCatalogEnabled: policy.shadowApiCatalogEnabled === true,
        forensicReplayEnabled: policy.forensicReplayEnabled === true,
        alertWebhookUrl: policy.alertWebhookUrl || '',
        autoContainmentEnabled: policy.autoContainmentEnabled === true
      };
      currentPolicyMode = currentPolicy.mode; $('#policy-mode').value = currentPolicy.mode; $('#policy-dc').checked = currentPolicy.blockDatacenterAsn; $('#policy-deception').checked = currentPolicy.deceptionEnabled; $('#policy-abuse').checked = currentPolicy.abuseProtectionEnabled; $('#policy-feeds').checked = currentPolicy.threatFeedEnabled; $('#policy-geo').checked = currentPolicy.geoVelocityEnabled; $('#policy-shadow').checked = currentPolicy.shadowApiCatalogEnabled; $('#policy-forensic').checked = currentPolicy.forensicReplayEnabled; $('#policy-limit').value = currentPolicy.rateLimitPerMinute; $('#policy-alert-webhook').value = currentPolicy.alertWebhookUrl; $('#policy-auto-containment').checked = currentPolicy.autoContainmentEnabled;
      if ($('#policy-learning')) $('#policy-learning').checked = policy.learningMode === true;
      if ($('#policy-hive')) $('#policy-hive').checked = policy.hiveImmunityEnabled !== false;
      if ($('#policy-skimmer')) $('#policy-skimmer').checked = policy.skimmerGuardEnabled !== false;
      if ($('#policy-dlp')) $('#policy-dlp').checked = policy.dlpEnabled !== false;
      if ($('#policy-idempotency')) $('#policy-idempotency').checked = policy.idempotencyEnabled !== false;
      const panicActive = policy.panicMode === true;
      const panicBadge = $('#panic-status'); const panicBtn = $('#panic-mode-btn');
      if (panicBadge) { panicBadge.textContent = panicActive ? 'PANIC ACTIVE' : 'NORMAL'; panicBadge.classList.toggle('blocked', panicActive); }
      if (panicBtn) panicBtn.textContent = panicActive ? 'Disable Panic Mode' : 'Activate Panic Mode';
    }
    $('#save-policy')?.addEventListener('click', async () => {
      const notice = $('#policy-notice'); const payload = { action: 'policy', mode: $('#policy-mode').value, blockDatacenterAsn: $('#policy-dc').checked, deceptionEnabled: $('#policy-deception').checked, abuseProtectionEnabled: $('#policy-abuse').checked, threatFeedEnabled: $('#policy-feeds').checked, geoVelocityEnabled: $('#policy-geo').checked, shadowApiCatalogEnabled: $('#policy-shadow').checked, forensicReplayEnabled: $('#policy-forensic').checked, rateLimitPerMinute: Number($('#policy-limit').value), alertWebhookUrl: $('#policy-alert-webhook').value.trim(), autoContainmentEnabled: $('#policy-auto-containment').checked, learningMode: Boolean($('#policy-learning')?.checked), hiveImmunityEnabled: Boolean($('#policy-hive')?.checked), skimmerGuardEnabled: Boolean($('#policy-skimmer')?.checked), dlpEnabled: Boolean($('#policy-dlp')?.checked), idempotencyEnabled: Boolean($('#policy-idempotency')?.checked) };
      try {
        const changedFields = ['mode', 'rateLimitPerMinute', 'blockDatacenterAsn', 'deceptionEnabled', 'abuseProtectionEnabled', 'threatFeedEnabled', 'geoVelocityEnabled', 'shadowApiCatalogEnabled', 'forensicReplayEnabled', 'alertWebhookUrl', 'autoContainmentEnabled', 'learningMode', 'hiveImmunityEnabled', 'skimmerGuardEnabled', 'dlpEnabled', 'idempotencyEnabled'];
        const changed = changedFields.some((key) => String(currentPolicy[key] ?? '') !== String(payload[key] ?? ''));
        if (changed) {
          const stepUp = await promptStepUp('change security policy');
          if (!stepUp) { showNotice(notice, 'Policy change canceled.', 'info'); return; }
          Object.assign(payload, stepUp);
        }
        const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify(payload) });
        syncPolicy(result.policy); showNotice(notice, result.auditRecorded === false ? 'Policy saved, but audit confirmation needs attention.' : 'Security policy saved and audited.', result.auditRecorded === false ? 'error' : 'success');
      } catch (error) { showNotice(notice, error.message, 'error'); }
    });
    $('#decode-leak')?.addEventListener('click', async () => {
      const notice = $('#decode-notice'); const resultNode = $('#decode-result'); resultNode.classList.add('hidden');
      try {
        const result = await jsonFetch('/api/decode-leak', { method: 'POST', body: JSON.stringify({ text: $('#leak-input').value }) });
        if (!result.found) { showNotice(notice, `No valid watermark found (${result.reason || 'unknown'}).`, 'error'); return; }
        showNotice(notice, result.attributed ? 'Signed watermark verified and attribution resolved.' : 'Marker is valid, but its attribution record is no longer available.', result.attributed ? 'success' : 'error'); resultNode.replaceChildren();
        const fields = [['Attribution ID', result.attributionId], ['Session ID', result.sessionId], ['User ID', result.userId], ['IP hint', result.ip], ['Timestamp', result.timestamp], ['Country / ASN', `${result.country || 'not recorded'} / ${result.asn || 'not recorded'}`]];
        fields.forEach(([key, value]) => { const line = document.createElement('div'); const label = document.createElement('label'); label.textContent = key; const valueNode = document.createElement('div'); valueNode.textContent = value || '—'; valueNode.className = 'key-value'; line.append(label, valueNode); resultNode.append(line); }); resultNode.classList.remove('hidden');
      } catch (error) { showNotice(notice, error.message, 'error'); }
    });
    function renderHealth(health) {
      const scoreEl = $('#health-score'); const gradeEl = $('#health-grade'); const fixesEl = $('#health-fixes');
      if (!scoreEl || !health) return;
      scoreEl.textContent = `${Number(health.score || 0)} / ${Number(health.maxScore || 100)}`;
      if (gradeEl) gradeEl.textContent = `Grade ${health.grade || '—'}`;
      if (fixesEl) {
        const missing = Array.isArray(health.missing) ? health.missing : [];
        fixesEl.textContent = missing.length ? missing.map((item) => `• ${item.label}: ${item.fix}`).join('\n') : 'All core security posture checks are active.';
      }
    }
    function renderStories(stories) {
      const list = $('#attack-stories'); const count = $('#story-count');
      if (!list) return;
      const items = Array.isArray(stories) ? stories : [];
      if (count) count.textContent = `${items.length} ${items.length === 1 ? 'story' : 'stories'}`;
      list.textContent = items.length ? items.map((item) => `• ${item.story}`).join('\n') : 'No recent attacks to narrate.';
    }
    $('#panic-mode-btn')?.addEventListener('click', async () => {
      const notice = $('#panic-notice'); const enabling = $('#panic-status')?.textContent !== 'PANIC ACTIVE';
      try {
        const stepUp = await promptStepUp(enabling ? 'activate emergency Panic Mode' : 'disable Panic Mode');
        if (!stepUp) { showNotice(notice, 'Panic mode change canceled.', 'info'); return; }
        const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action: 'panic-mode', enabled: enabling, ...stepUp }) });
        syncPolicy(result.policy || {});
        showNotice(notice, enabling ? 'Panic Mode activated and audited.' : 'Panic Mode disabled and restored.', 'success');
      } catch (error) { showNotice(notice, error.message, 'error'); }
    });
    document.querySelectorAll('.preset-btn').forEach((btn) => btn.addEventListener('click', async () => {
      const presetId = btn.dataset.preset; const notice = $('#panic-notice');
      try {
        const stepUp = await promptStepUp(`apply the ${presetId} security preset`);
        if (!stepUp) { showNotice(notice, 'Preset canceled.', 'info'); return; }
        const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action: 'apply-preset', presetId, ...stepUp }) });
        syncPolicy(result.policy || {});
        showNotice(notice, `Applied ${presetId} preset and recorded audit entry.`, 'success');
      } catch (error) { showNotice(notice, error.message, 'error'); }
    }));
    $('#verify-setup-btn')?.addEventListener('click', async () => {
      const notice = $('#setup-verify-notice');
      try {
        const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action: 'verify-setup' }) });
        const summary = (result.checks || []).map((c) => `${c.passed ? 'OK' : 'ACTION'}: ${c.label}`).join(' · ');
        showNotice(notice, summary || 'Setup verification complete.', 'success');
        if (result.health) renderHealth(result.health);
      } catch (error) { showNotice(notice, error.message, 'error'); }
    });
    const lockLearningBtn = $('#lock-learning-btn');
      lockLearningBtn?.addEventListener('click', async () => {
        const notice = $('#setup-verify-notice');
        const stepUp = await promptStepUp('lock learned security policy into ENFORCE mode');
        if (!stepUp) return;
        lockLearningBtn.disabled = true;
        try {
          const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action: 'lock-learning', ...stepUp }) });
          syncPolicy(result.policy || {});
          const preview = result.impactPreview || {};
          showNotice(notice, `Learned policy locked in ENFORCE mode (${preview.observedRoutesCount ?? 0} observed routes, ${preview.recordedThreatEvents ?? 0} recorded threat events).`, 'success');
        } catch (error) { showNotice(notice, error.message, 'error'); }
        finally { lockLearningBtn.disabled = false; }
      });

      const lockShadowBtn = $('#lock-shadow-route-btn');
      lockShadowBtn?.addEventListener('click', async () => {
        const input = $('#shadow-route-input');
        const notice = $('#shadow-route-notice');
        const route = String(input?.value || '').trim();
        if (!route) { showNotice(notice, 'Enter a route path to lock (for example POST /api/v1/old-debug).', 'error'); return; }
        const stepUp = await promptStepUp(`lock shadow route ${route}`);
        if (!stepUp) return;
        lockShadowBtn.disabled = true;
        try {
          const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action: 'lock-shadow-route', route, ...stepUp }) });
          if (input) input.value = '';
          showNotice(notice, `Locked ${result.route} (${(result.lockedShadowRoutes || []).length} locked routes active).`, 'success');
        } catch (error) { showNotice(notice, error.message, 'error'); }
        finally { lockShadowBtn.disabled = false; }
      });

    $('#download-compliance-report')?.addEventListener('click', async () => {
      const notice = $('#setup-verify-notice');
      try {
        const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action: 'compliance-report' }) });
        const blob = new Blob([result.html || ''], { type: 'text/html;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a'); link.href = url; link.download = result.filename || 'arixshield-security-report.html';
        document.body.append(link); link.click(); link.remove(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
        showNotice(notice, 'Security posture report downloaded.', 'success');
      } catch (error) { showNotice(notice, error.message, 'error'); }
    });
    $('#run-red-team-btn')?.addEventListener('click', async () => {
      const btn = $('#run-red-team-btn'); const notice = $('#red-team-notice');
      if (btn) btn.disabled = true;
      try {
        const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action: 'run-red-team-pulse' }) });
        const p = result.pulse || {};
        if ($('#red-team-status')) $('#red-team-status').textContent = p.passed ? 'VERIFIED' : 'DRIFT ALERT';
        if ($('#red-team-summary')) $('#red-team-summary').textContent = `${p.passed ? 'PASS' : 'DRIFT'} · Attacks blocked: ${p.attackBlockRate ?? 100}% · Benign false positives: ${p.benignFalsePositiveRate ?? 0}% · Checked: ${p.checkedAt || ''}`;
        showNotice(notice, p.passed ? 'Self-red-team pulse passed (100% attacks blocked, 0% benign false positives).' : 'Drift detected! Inspect failed checks immediately.', p.passed ? 'success' : 'error');
      } catch (error) { showNotice(notice, error.message, 'error'); }
      finally { if (btn) btn.disabled = false; }
    });
    $('#phoenix-toggle-btn')?.addEventListener('click', async () => {
      const btn = $('#phoenix-toggle-btn'); const notice = $('#phoenix-notice');
      const currentlyActive = btn?.dataset.active === '1';
      const action = currentlyActive ? 'clear-phoenix' : 'trigger-phoenix';
      const stepUp = await promptStepUp(currentlyActive ? 'clear Phoenix Mode' : 'trigger Phoenix Mode and rotate Key Epoch');
      if (!stepUp) return;
      if (btn) btn.disabled = true;
      try {
        const result = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action, ...stepUp }) });
        if ($('#phoenix-epoch')) $('#phoenix-epoch').textContent = `Key Epoch: ${result.keyEpoch || 1}`;
        if ($('#phoenix-status')) $('#phoenix-status').textContent = result.phoenixMode ? 'PHOENIX ACTIVE' : 'STANDBY';
        if (btn) { btn.textContent = result.phoenixMode ? 'Clear Phoenix Mode' : 'Trigger Phoenix Mode'; btn.dataset.active = result.phoenixMode ? '1' : '0'; }
        showNotice(notice, result.phoenixMode ? `Phoenix Mode active (Key Epoch ${result.keyEpoch}). Forced step-up enforced on admin/payout/export.` : 'Phoenix Mode cleared and recorded in audit chain.', 'success');
      } catch (error) { showNotice(notice, error.message, 'error'); }
      finally { if (btn) btn.disabled = false; }
    });
    $('#toggle-rollout-mode')?.addEventListener('click', async () => {
      const btn = $('#toggle-rollout-mode'); const notice = $('#bundle-notice');
      const nextMode = btn?.dataset.nextMode || 'ENFORCE';
      if (btn) btn.disabled = true;
      try {
        const res = await jsonFetch('/api/telemetry', { method: 'POST', body: JSON.stringify({ action: 'toggle-mode', mode: nextMode }) });
        syncPolicy(res.policy || {});
        const isObs = res.mode === 'OBSERVE';
        if ($('#bundle-mode-pill')) { $('#bundle-mode-pill').textContent = isObs ? 'OBSERVE' : 'ENFORCE'; $('#bundle-mode-pill').classList.toggle('observe', isObs); }
        if (btn) { btn.textContent = isObs ? 'Switch to ENFORCE' : 'Switch to OBSERVE'; btn.dataset.nextMode = isObs ? 'ENFORCE' : 'OBSERVE'; }
        showNotice(notice, `Switched project to ${res.mode} mode.`, 'success');
      } catch (error) { showNotice(notice, error.message, 'error'); }
      finally { if (btn) btn.disabled = false; }
    });
    $('#generate-key-bundle-btn')?.addEventListener('click', async () => {
      const btn = $('#generate-key-bundle-btn'); const notice = $('#bundle-notice');
      const emergencyRevoke = Boolean($('#bundle-emergency-revoke')?.checked);
      const graceSeconds = emergencyRevoke ? 0 : Number($('#bundle-grace-select')?.value || 86400);
      const stepUp = await promptStepUp(emergencyRevoke ? 'generate a new key bundle and immediately revoke the old bundle' : 'generate a new 2-key bundle with zero-downtime grace window');
      if (!stepUp) return;
      if (btn) btn.disabled = true;
      try {
        const res = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'rotate-key-bundle', graceSeconds, emergencyRevoke, ...stepUp }) });
        if ($('#bundle-new-live')) $('#bundle-new-live').textContent = res.liveKey || '—';
        if ($('#bundle-new-secret')) $('#bundle-new-secret').textContent = res.serverKey || '—';
        if ($('#bundle-new-canary')) $('#bundle-new-canary').textContent = res.canaryKey || '—';
        $('#new-bundle-reveal')?.classList.add('show');
        if ($('#bundle-epoch-pill')) $('#bundle-epoch-pill').textContent = `Key Epoch ${res.keyEpoch || 1}`;
        showNotice(notice, res.message || 'New key bundle generated.', 'success');
      } catch (error) { showNotice(notice, error.message, 'error'); }
      finally { if (btn) btn.disabled = false; }
    });
    $('#revoke-old-bundle-btn')?.addEventListener('click', async () => {
      const btn = $('#revoke-old-bundle-btn'); const notice = $('#bundle-notice');
      if (btn) btn.disabled = true;
      try {
        const res = await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'revoke-old-bundle' }) });
        $('#bundle-grace-banner')?.classList.add('hidden');
        if ($('#bundle-epoch-pill')) $('#bundle-epoch-pill').textContent = `Key Epoch ${res.keyEpoch || 1}`;
        showNotice(notice, res.message || 'Old key bundle revoked.', 'success');
      } catch (error) { showNotice(notice, error.message, 'error'); }
      finally { if (btn) btn.disabled = false; }
    });
    $$('[data-copy-target]').forEach((button) => button.addEventListener('click', async () => {
      try {
        await copyText($(`#${button.dataset.copyTarget}`)?.textContent || '');
        const orig = button.textContent; button.textContent = 'Copied';
        setTimeout(() => { button.textContent = orig; }, 1400);
      } catch {}
    }));
    $('#logout')?.addEventListener('click', async () => { try { await jsonFetch('/api/auth', { method: 'POST', body: JSON.stringify({ action: 'logout' }) }); } finally { location.href = '/'; } });
  }
  function initAdvancedRamModal() {
    const modal = $('#advanced-ram-modal');
    if (!modal) return;
    const open = () => { if (typeof modal.showModal === 'function') modal.showModal(); else modal.setAttribute('open', ''); };
    const close = () => { if (typeof modal.close === 'function') modal.close(); else modal.removeAttribute('open'); };
    ['#open-advanced-ram-btn', '#open-advanced-ram-intro', '#open-advanced-ram-card'].forEach((sel) => $(sel)?.addEventListener('click', open));
    ['#close-advanced-ram-top', '#close-advanced-ram-bottom'].forEach((sel) => $(sel)?.addEventListener('click', close));
    modal.addEventListener('click', (e) => { if (e.target === modal) close(); });
  }
    function initSelectedPlanBanner() {
    const banner = $('#selected-plan-banner');
    if (!banner) return;
    const params = new URLSearchParams(location.search);
    const plan = (params.get('plan') || '').toLowerCase();
    const billing = (params.get('billing') || 'annual').toLowerCase();
    const currency = (params.get('currency') || 'INR').toUpperCase();
    const rail = params.get('rail') || '';
    const labels = { free: 'Free', starter: 'Starter', pro: 'Pro (Most Popular)', business: 'Business' };
    if (!labels[plan]) return;
    const railLabel = rail === 'upi-intent' ? ' · UPI Intent selected' : rail === 'wallet' ? ' · Express Wallet selected' : '';
    banner.textContent = `Selected plan: ${labels[plan]} (${billing === 'monthly' ? 'Monthly' : 'Annual · 2 months free'} · ${currency}${railLabel}) — create your account to activate your 2-Key Bundle.`;
    banner.classList.remove('hidden');
  }
  function initPlans() {
    const CATALOG = {
      free: {
        name: 'Free',
        desc: '1 site · 25,000 req/mo · Core WAF + AI Observe Mode · 7-day logs',
        INR: { monthly: '₹0', annualPerMonth: '₹0', annualTotal: '₹0' },
        USD: { monthly: '$0', annualPerMonth: '$0', annualTotal: '$0' }
      },
      starter: {
        name: 'Starter',
        desc: '3 sites · 250,000 req/mo · CGNAT Rate Limits + Auto-Ban Honeypots · 30-day logs',
        INR: { monthly: '₹799', annualPerMonth: '₹666', annualTotal: '₹7,990' },
        USD: { monthly: '$9', annualPerMonth: '$7.50', annualTotal: '$90' }
      },
      pro: {
        name: 'Pro',
        desc: '10 sites · 1.5M req/mo · Active AI & DLP Shield + PDF Reports · 90-day logs',
        INR: { monthly: '₹2,499', annualPerMonth: '₹2,083', annualTotal: '₹24,990' },
        USD: { monthly: '$29', annualPerMonth: '$24.17', annualTotal: '$290' }
      },
      business: {
        name: 'Business',
        desc: 'Unlimited sites · 5M req/mo · Team RBAC + Custom Rules + Slack/Webhooks · 1-year logs',
        INR: { monthly: '₹6,499', annualPerMonth: '₹5,416', annualTotal: '₹64,990' },
        USD: { monthly: '$79', annualPerMonth: '$65.83', annualTotal: '$790' }
      }
    };
    let billing = 'annual';
    let currency = 'INR';
    let activePlan = 'pro';

    function renderPrices() {
      const hint = $('#billing-hint');
      if (hint) {
        hint.textContent = billing === 'annual'
          ? 'Billed annually · 16.7% off (2 months free) · explicit upfront total shown below'
          : 'Billed monthly · switch to Annual anytime for 2 months free';
      }
      Object.keys(CATALOG).forEach((key) => {
        const tier = CATALOG[key][currency];
        const priceEl = $(`[data-price="${key}"]`);
        const strikeEl = $(`[data-strike="${key}"]`);
        const subEl = $(`[data-sub="${key}"]`);
        const freeCta = $(`[data-plan-cta="${key}"]`);
        if (key === 'free') {
          if (priceEl) priceEl.textContent = tier.monthly;
          if (subEl) subEl.textContent = 'Free forever · No credit card required';
          if (freeCta) freeCta.setAttribute('href', `/developer?plan=free&billing=${billing}&currency=${currency}`);
          return;
        }
        if (billing === 'annual') {
          if (strikeEl) { strikeEl.textContent = `${tier.monthly}/mo`; strikeEl.classList.remove('hidden'); }
          if (priceEl) priceEl.textContent = tier.annualPerMonth;
          if (subEl) subEl.textContent = `Billed ${tier.annualTotal} / year (2 months free)`;
        } else {
          if (strikeEl) strikeEl.classList.add('hidden');
          if (priceEl) priceEl.textContent = tier.monthly;
          if (subEl) subEl.textContent = `Or ${tier.annualTotal}/yr billed annually (2 mos free)`;
        }
      });
    }

    function openCheckoutModal(planKey) {
      const modal = $('#plan-checkout-modal');
      if (!modal || !CATALOG[planKey]) return;
      activePlan = planKey;
      const item = CATALOG[planKey];
      const tier = item[currency];
      const isAnnual = billing === 'annual';
      if ($('#checkout-modal-title')) $('#checkout-modal-title').textContent = `Activate ${item.name} Shield`;
      if ($('#checkout-plan-label')) $('#checkout-plan-label').textContent = `${item.name} — ${isAnnual ? 'Annual (2 months free)' : 'Monthly'}`;
      if ($('#checkout-plan-desc')) $('#checkout-plan-desc').textContent = item.desc;
      if ($('#checkout-total')) $('#checkout-total').textContent = isAnnual ? tier.annualTotal : tier.monthly;
      if ($('#checkout-breakdown')) {
        $('#checkout-breakdown').textContent = isAnnual
          ? `Equivalent to ${tier.annualPerMonth}/mo · 0 hidden fees`
          : `Billed monthly · Save 2 months on annual`;
      }
      if ($('#checkout-renewal')) {
        $('#checkout-renewal').textContent = isAnnual
          ? 'Renews annually · Cancel in 1 click anytime'
          : 'Renews monthly · Cancel in 1 click anytime';
      }
      const baseHref = `/developer?plan=${encodeURIComponent(planKey)}&billing=${encodeURIComponent(billing)}&currency=${encodeURIComponent(currency)}`;
      if ($('#checkout-continue-link')) $('#checkout-continue-link').setAttribute('href', baseHref);
      if (typeof modal.showModal === 'function') modal.showModal();
      else modal.setAttribute('open', '');
    }

    $$('[data-billing]').forEach((btn) => btn.addEventListener('click', () => {
      billing = btn.dataset.billing === 'monthly' ? 'monthly' : 'annual';
      $$('[data-billing]').forEach((b) => {
        const active = b.dataset.billing === billing;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      renderPrices();
    }));

    $$('[data-currency]').forEach((btn) => btn.addEventListener('click', () => {
      currency = btn.dataset.currency === 'USD' ? 'USD' : 'INR';
      $$('[data-currency]').forEach((b) => {
        const active = b.dataset.currency === currency;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      renderPrices();
    }));

    $$('[data-compare-filter]').forEach((btn) => btn.addEventListener('click', () => {
      const mode = btn.dataset.compareFilter === 'highlights' ? 'highlights' : 'all';
      $$('[data-compare-filter]').forEach((b) => {
        const active = b.dataset.compareFilter === mode;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      $$('[data-row-highlight]').forEach((row) => {
        const isHi = row.dataset.rowHighlight === 'true';
        row.classList.toggle('hidden', mode === 'highlights' && !isHi);
      });
    }));

    $$('[data-open-checkout]').forEach((btn) => btn.addEventListener('click', () => {
      openCheckoutModal(btn.dataset.openCheckout);
    }));

    $$('[data-express-rail]').forEach((btn) => btn.addEventListener('click', () => {
      const rail = btn.dataset.expressRail || '';
      location.href = `/developer?plan=${encodeURIComponent(activePlan)}&billing=${encodeURIComponent(billing)}&currency=${encodeURIComponent(currency)}&rail=${encodeURIComponent(rail)}`;
    }));

    const modal = $('#plan-checkout-modal');
    $('#close-checkout-modal')?.addEventListener('click', () => {
      if (modal && typeof modal.close === 'function') modal.close();
      else modal?.removeAttribute('open');
    });
    modal?.addEventListener('click', (e) => {
      if (e.target === modal) {
        if (typeof modal.close === 'function') modal.close();
        else modal.removeAttribute('open');
      }
    });

    renderPrices();
  }
  document.addEventListener('DOMContentLoaded', () => { initAdvancedRamModal(); const page = document.body.dataset.page; if (page === 'plans') initPlans(); if (page === 'developer') { initSelectedPlanBanner(); initDeveloper(); } if (page === 'dashboard') initDashboard(); });
})();
