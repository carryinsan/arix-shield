(() => {
  'use strict';
  const script = document.currentScript;
  const key = script?.dataset?.arixKey;
  if (!key || !key.startsWith('ARIX_LIVE_') || !crypto?.subtle) return;
  // Layer 21: Client-side origin attestation against AiTM reverse-proxy relays (Evilginx)
  const allowedOrigins = String(script?.dataset?.arixAllowedOrigins || '').split(',').map((o) => o.trim().toLowerCase()).filter(Boolean);
  if (allowedOrigins.length && !allowedOrigins.includes(String(window.location.origin || '').toLowerCase())) {
    try { document.documentElement.setAttribute('data-arix-origin-mismatch', 'true'); } catch {}
    return;
  }
  const endpoint = new URL('/api/shield', script.src).href;
  const encoder = new TextEncoder(); const decoder = new TextDecoder();
  let clearance = null; let clearanceTicket = null; let clearanceExpiresAt = 0; let flowTicket = null; let fetchWrapped = false; let xhrWrapped = false; let formWrapped = false; let skimmerGuardInstalled = false; let memoryKeyPair = null; let clockOffsetMs = 0; let syncedProtectedPaths = []; let skimmerGuardEnabled = true; let skimmerBlockForms = script?.dataset?.arixBlockForms === 'true'; let allowedSkimmerDomains = []; let clientPacingUntil = 0; let nextPacedReadAt = 0; let eventStats = { count: 0, first: 0, last: 0, minInterval: Infinity, points: [], keyDownAt: new Map(), keyboardDwells: [], keyboardSamples: 0, focusTransitions: 0 }; let timer = null;
  const b64 = (value) => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  const unb64 = (value) => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4)), (character) => character.charCodeAt(0));
  const uid = () => b64(crypto.getRandomValues(new Uint8Array(18)));
  function openDb() { return new Promise((resolve, reject) => { const request = indexedDB.open('arixshield-pop', 1); request.onupgradeneeded = () => request.result.createObjectStore('keys'); request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error); }); }
  async function storeKeyPair(pair) { const db = await openDb(); await new Promise((resolve, reject) => { const tx = db.transaction('keys', 'readwrite'); tx.objectStore('keys').put(pair, key); tx.oncomplete = resolve; tx.onerror = () => reject(tx.error); }); db.close(); }
  async function loadKeyPair() { const db = await openDb(); const value = await new Promise((resolve, reject) => { const request = db.transaction('keys').objectStore('keys').get(key); request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error); }); db.close(); return value || null; }
  async function getKeyPair() {
    if (memoryKeyPair) return memoryKeyPair;
    let pair = null;
    if ('indexedDB' in window) { try { pair = await loadKeyPair(); } catch { pair = null; } }
    if (!pair) {
      pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
      if ('indexedDB' in window) { try { await storeKeyPair(pair); } catch { /* Private browsing fallback: keep non-exportable key in memory. */ } }
    }
    memoryKeyPair = pair;
    return pair;
  }
  function syncedEpochSeconds() { return Math.floor((Date.now() + clockOffsetMs) / 1000); }
  function updateClockOffset(response) {
    try {
      const serverMs = Number(response?.headers?.get?.('x-arix-server-time'));
      if (Number.isFinite(serverMs) && serverMs > 1_600_000_000_000) {
        clockOffsetMs = serverMs - Date.now();
        return;
      }
      const serverDate = response?.headers?.get?.('date');
      if (serverDate) {
        const parsed = Date.parse(serverDate);
        if (Number.isFinite(parsed)) clockOffsetMs = parsed - Date.now();
      }
    } catch {}
  }
  async function proof(pair) { const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey); const header = b64(encoder.encode(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk }))); const payload = b64(encoder.encode(JSON.stringify({ htm: 'POST', htu: endpoint, iat: syncedEpochSeconds(), jti: uid() }))); const input = `${header}.${payload}`; const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, encoder.encode(input)); return `${input}.${b64(signature)}`; }
  async function requestProof(pair, url, method, bodyBytes, nonce) { const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey); const header = b64(encoder.encode(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk }))); const digest = await crypto.subtle.digest('SHA-256', bodyBytes); const payload = b64(encoder.encode(JSON.stringify({ htm: method.toUpperCase(), htu: new URL(url, location.href).href, iat: syncedEpochSeconds(), jti: uid(), ath: b64(digest), nonce }))); const input = `${header}.${payload}`; const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, encoder.encode(input)); return `${input}.${b64(signature)}`; }
  function ticketClaims(token) { try { return JSON.parse(decoder.decode(unb64(token.split('.')[0]))); } catch { return null; } }
  function protectedPath(pathname) {
    if (/\/(?:login|signup|checkout|otp|ai)(?:\/|$)/i.test(pathname)) return true;
    const configured = [...new Set([...String(script.dataset.arixProtect || '').split(',').map((value) => value.trim()).filter(Boolean), ...syncedProtectedPaths])];
    return configured.some((pattern) => {
      if (pattern.length > 180 || !pattern.startsWith('/')) return false;
      if (pattern.endsWith('/**')) return pathname.startsWith(pattern.slice(0, -2));
      if (pattern.endsWith('/*')) return pathname.startsWith(pattern.slice(0, -1));
      return pathname === pattern || pathname.startsWith(`${pattern}/`);
    });
  }
  async function installFetchGuard(pair) {
    if (fetchWrapped || typeof window.fetch !== 'function') return;
    const originalFetch = window.fetch.bind(window);
    window.fetch = async function arixSecurityFetch(input, init) {
      let request;
      try { request = input instanceof Request ? new Request(input, init) : new Request(input, init); }
      catch { return originalFetch(input, init); }
      const target = new URL(request.url);
      const isApiLike = target.pathname.startsWith('/api/') || target.pathname.startsWith('/v1/') || target.pathname.startsWith('/graphql') || target.pathname.startsWith('/auth/') || protectedPath(target.pathname);
      if (target.origin !== location.origin || target.pathname === new URL(endpoint).pathname || !isApiLike) return originalFetch(request);
      const headers = new Headers(request.headers);
      let attached = false;
      if (flowTicket) { headers.set('X-Arix-Flow', flowTicket); attached = true; }
      // Mirror the SDK's botProtection.paths in data-arix-protect for custom routes.
      // Only protected routes need request cloning and body hashing.
      if (protectedPath(target.pathname) && clearanceTicket && Date.now() < clearanceExpiresAt) {
        const claims = ticketClaims(clearanceTicket);
        if (claims?.singleUseNonce) {
          const bodyBytes = new Uint8Array(await request.clone().arrayBuffer());
          headers.set('X-Arix-Clearance', clearanceTicket);
          headers.set('X-Arix-PoP', await requestProof(pair, target.href, request.method, bodyBytes, claims.singleUseNonce));
          attached = true;
        }
      }
      // Smooth only safe reads after the server reports a nearly-empty bucket.
      // Writes are never delayed/replayed here: callers retain normal fetch semantics
      // and idempotency remains the application's responsibility.
      if (request.method === 'GET' || request.method === 'HEAD') {
        const now = performance.now();
        if (clientPacingUntil > now) {
          const scheduled = Math.max(now, nextPacedReadAt);
          const waitMs = Math.min(300, Math.max(0, scheduled - now));
          nextPacedReadAt = scheduled + 50;
          if (waitMs > 0) await new Promise((resolve) => setTimeout(resolve, waitMs));
        }
      }
      const response = await originalFetch(attached ? new Request(request, { headers }) : request);
      const nextFlow = response.headers.get('X-Arix-Flow');
      if (nextFlow !== null) flowTicket = nextFlow || null;
      if (request.method === 'GET' || request.method === 'HEAD') {
        const remaining = Number(response.headers.get('X-RateLimit-Remaining'));
        const limit = Number(response.headers.get('X-RateLimit-Limit'));
        const nearLimit = Number.isFinite(remaining) && Number.isFinite(limit) && limit > 0 && remaining <= Math.min(5, Math.max(1, Math.ceil(limit * 0.02)));
        if (nearLimit) { clientPacingUntil = Math.max(clientPacingUntil, performance.now() + 250); nextPacedReadAt = Math.max(nextPacedReadAt, performance.now()); }
      }
      return response;
    };
    fetchWrapped = true;
    installXhrAndFormGuards();
    installSkimmerAndTamperGuards();
  }
  const TRUSTED_PAYMENT_HOSTS = new Set([
    'js.stripe.com', 'api.stripe.com', 'checkout.stripe.com',
    'www.paypal.com', 'api.paypal.com',
    'checkout.razorpay.com', 'api.razorpay.com',
    'js.braintreegateway.com', 'web.squarecdn.com', 'checkoutshopper-live.adyen.com',
    'checkout.shopify.com', 'payu.in', 'secure.payu.in', 'phonepe.com', 'mercury.phonepe.com',
    'cashfree.com', 'api.cashfree.com',
    'auth0.com', 'clerk.com', 'clerk.accounts.dev', 'okta.com', 'amazoncognito.com', 'supabase.co',
    'accounts.google.com', 'appleid.apple.com', 'login.microsoftonline.com', 'paddle.com', 'checkout.paddle.com', 'buy.paddle.com', 'accept.authorize.net', 'secure.authorize.net', 'www.google.com', 'challenges.cloudflare.com'
  ]);
  function isLuhnValid(digits) {
    let sum = 0; let alt = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let n = Number(digits[i]);
      if (alt) { n *= 2; if (n > 9) n -= 9; }
      sum += n; alt = !alt;
    }
    return sum % 10 === 0;
  }
  function bodyExfiltratesLiveSensitiveValue(bodyStr) {
    if (typeof bodyStr !== 'string' || !bodyStr) return false;
    const cardRe = /\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\b/g;
    let m;
    while ((m = cardRe.exec(bodyStr)) !== null) {
      if (!isLuhnValid(m[0])) continue;
      const prefix = bodyStr.slice(Math.max(0, m.index - 40), m.index);
      if (/(?:tracking|order|shipment|invoice|barcode|sku|awb|parcel|reference)[A-Za-z0-9_-]*["']?\s*[:=]\s*["']?$/i.test(prefix)) continue;
      return true;
    }
    const inputs = document.querySelectorAll('input[type="password"], input[autocomplete="cc-number"], input[autocomplete="cc-csc"]');
    for (const el of inputs) {
      const val = String(el.value || '').trim();
      if (val.length >= 6 && bodyStr.includes(val)) return true;
    }
    return false;
  }
  let preMintedPop = null;
  async function preMintFormAndXhrPop(targetUrl, method = 'POST') {
    try {
      if (!memoryKeyPair || !clearanceTicket || Date.now() >= clearanceExpiresAt) return;
      const claims = ticketClaims(clearanceTicket);
      if (!claims?.singleUseNonce) return;
      preMintedPop = {
        token: await requestProof(memoryKeyPair, targetUrl, method, new Uint8Array(0), claims.singleUseNonce),
        expiresAt: Date.now() + 25_000
      };
    } catch {}
  }
  function getRegistrableDomain(hostname) {
    const parts = String(hostname || '').toLowerCase().split('.').filter(Boolean);
    if (parts.length <= 2) return parts.join('.');
    const multiPartTlds = new Set(['co.uk', 'org.uk', 'ac.uk', 'com.au', 'net.au', 'co.in', 'org.in', 'com.br', 'co.jp', 'co.nz', 'co.za', 'com.sg', 'com.mx']);
    const tail2 = parts.slice(-2).join('.');
    return multiPartTlds.has(tail2) && parts.length >= 3 ? parts.slice(-3).join('.') : tail2;
  }
  function isApprovedExfilDomain(urlString) {
    try {
      const parsed = new URL(urlString, location.href);
      if (parsed.origin === location.origin || parsed.href === endpoint) return true;
      const host = parsed.hostname.toLowerCase();
      const pageHost = String(location.hostname || '').toLowerCase();
      if (pageHost && getRegistrableDomain(host) === getRegistrableDomain(pageHost)) return true;
      if (TRUSTED_PAYMENT_HOSTS.has(host) || [...TRUSTED_PAYMENT_HOSTS].some((h) => host.endsWith(`.${h}`))) return true;
      return allowedSkimmerDomains.some((d) => host === d || (d.startsWith('*.') && host.endsWith(d.slice(1))));
    } catch { return false; }
  }
  function pageHasSensitiveInputs() {
    return Boolean(document.querySelector('input[type="password"], input[autocomplete="cc-number"], input[autocomplete="cc-csc"], input[name*="cardnumber" i], input[name*="card_number" i], input[name*="ccnum" i], input[name*="cvv" i], input[name*="cvc" i]'));
  }
  function installXhrAndFormGuards() {
    if (!xhrWrapped && typeof XMLHttpRequest === 'function') {
      const origOpen = XMLHttpRequest.prototype.open;
      const origSend = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.open = function arixXhrOpen(method, url, ...rest) {
        this.__arixMethod = String(method || 'GET').toUpperCase();
        this.__arixUrl = String(url || '');
        return origOpen.call(this, method, url, ...rest);
      };
      XMLHttpRequest.prototype.send = function arixXhrSend(body) {
        try {
          const target = new URL(this.__arixUrl, location.href);
          if (skimmerGuardEnabled && pageHasSensitiveInputs() && !isApprovedExfilDomain(target.href) && bodyExfiltratesLiveSensitiveValue(body)) {
            throw new Error('ArixShield Skimmer Guard blocked unauthorized sensitive field exfiltration.');
          }
          if (target.origin === location.origin && target.pathname !== new URL(endpoint).pathname) {
            if (flowTicket) this.setRequestHeader('X-Arix-Flow', flowTicket);
            if (protectedPath(target.pathname) && clearanceTicket && Date.now() < clearanceExpiresAt) {
              this.setRequestHeader('X-Arix-Clearance', clearanceTicket);
              if (preMintedPop && Date.now() < preMintedPop.expiresAt) {
                this.setRequestHeader('X-Arix-PoP', preMintedPop.token);
                preMintedPop = null;
              }
            }
          }
        } catch (err) {
          if (String(err?.message || '').includes('Skimmer Guard')) throw err;
        }
        return origSend.call(this, body);
      };
      xhrWrapped = true;
    }
    if (!formWrapped) {
      document.addEventListener('submit', (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement)) return;
        try {
          const actionUrl = new URL(form.getAttribute('action') || location.href, location.href);
          if (skimmerGuardEnabled && form.querySelector('input[type="password"], input[autocomplete="cc-number"], input[autocomplete="cc-csc"]') && !isApprovedExfilDomain(actionUrl.href)) {
            if (skimmerBlockForms) {
              event.preventDefault();
              return;
            }
            try { console.warn('[ArixShield] Observed cross-origin sensitive form submission to', actionUrl.host); } catch {}
          }
          if (actionUrl.origin === location.origin && clearanceTicket && Date.now() < clearanceExpiresAt) {
            let input = form.querySelector('input[name="_arix_clearance"]');
            if (!input) { input = document.createElement('input'); input.type = 'hidden'; input.name = '_arix_clearance'; form.appendChild(input); }
            input.value = clearanceTicket;
            if (preMintedPop && Date.now() < preMintedPop.expiresAt) {
              let popInput = form.querySelector('input[name="_arix_pop"]');
              if (!popInput) { popInput = document.createElement('input'); popInput.type = 'hidden'; popInput.name = '_arix_pop'; form.appendChild(popInput); }
              popInput.value = preMintedPop.token;
              preMintedPop = null;
            }
          }
        } catch {}
      }, true);
      formWrapped = true;
    }
  }
  let rawSendBeacon = typeof navigator.sendBeacon === 'function' ? navigator.sendBeacon.bind(navigator) : null;
  function reportClientTamper(directive, detail) {
    try {
      const reportUrl = new URL('/api/csp-report', script.src).href;
      const payload = JSON.stringify({
        'csp-report': {
          'document-uri': String(location.href || '').slice(0, 512),
          'violated-directive': String(directive || 'arix-client-guard').slice(0, 128),
          'blocked-uri': String(detail || 'inline').slice(0, 512)
        }
      });
      if (rawSendBeacon) {
        rawSendBeacon(reportUrl, new Blob([payload], { type: 'application/json' }));
      } else if (typeof window.fetch === 'function') {
        window.fetch(reportUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: payload, mode: 'cors', credentials: 'omit', keepalive: true }).catch(() => {});
      }
    } catch {}
  }
  function isSensitiveGuardPage() {
    if (script?.dataset?.arixGuardForms === 'true') return true;
    if (/\/(?:login|signin|signup|checkout|billing|payment|card)(?:\/|$)/i.test(String(location.pathname || ''))) return true;
    return pageHasSensitiveInputs();
  }
  function installWebRtcAndDomTamperGuards() {
    if (!skimmerGuardEnabled || !isSensitiveGuardPage()) return;
    // 1. WebRTC Exfiltration Defense (DEFAULT-ON on sensitive payment/auth pages; opt-out via data-arix-allow-webrtc="true" or data-arix-block-webrtc="false")
    if (script?.dataset?.arixAllowWebrtc !== 'true' && script?.dataset?.arixBlockWebrtc !== 'false') {
      const wrapRtc = (ctorName) => {
        const OrigRtc = window[ctorName];
        if (typeof OrigRtc !== 'function' || OrigRtc.__arixGuarded) return;
        const GuardedRtc = function ArixGuardedRTCPeerConnection() {
          reportClientTamper('arix-webrtc-blocked', ctorName);
          throw new Error('ArixShield blocked WebRTC on a sensitive page.');
        };
        GuardedRtc.__arixGuarded = true;
        try { window[ctorName] = GuardedRtc; } catch {}
      };
      wrapRtc('RTCPeerConnection');
      wrapRtc('webkitRTCPeerConnection');
    }
    // 2. Lightweight DOM Tamper MutationObserver (report-only for unverified third-party scripts; ignores password manager autofill attributes)
    if (typeof MutationObserver === 'function') {
      const INLINE_EVENT_ATTRS = new Set(['onload', 'onerror', 'onsubmit']);
      const isPasswordManagerAttr = (attrName) => /^(?:data-(?:lastpass|1p|bitwarden|dashlane|lp|com\.bitwarden)|autocomplete|aria-|style$)/i.test(String(attrName || ''));
      const inspectScriptNode = (node) => {
        if (!node || node.nodeType !== 1 || String(node.tagName || '').toUpperCase() !== 'SCRIPT') return;
        const hasNonce = Boolean(node.nonce || node.getAttribute?.('nonce'));
        const hasIntegrity = Boolean(node.integrity || node.getAttribute?.('integrity'));
        const src = String(node.getAttribute?.('src') || '');
        if (!hasNonce && !hasIntegrity) {
          if (src && !isApprovedExfilDomain(src)) {
            reportClientTamper('arix-unverified-script-injection', src);
          } else if (!src && /\b(?:fetch|XMLHttpRequest|sendBeacon|RTCPeerConnection|eval|Function)\b/.test(String(node.textContent || ''))) {
            reportClientTamper('arix-inline-skimmer-script', 'inline-script');
          }
        }
      };
      const observer = new MutationObserver((mutations) => {
        for (const m of mutations) {
          if (m.type === 'childList') {
            for (const added of m.addedNodes || []) inspectScriptNode(added);
          } else if (m.type === 'attributes') {
            const attr = String(m.attributeName || '').toLowerCase();
            if (isPasswordManagerAttr(attr)) continue;
            if (INLINE_EVENT_ATTRS.has(attr)) {
              reportClientTamper('arix-inline-handler-tamper', `${m.target?.tagName || 'EL'}.${attr}`);
            }
          }
        }
      });
      try {
        if (document.head) observer.observe(document.head, { childList: true, subtree: false });
        for (const form of document.querySelectorAll('form')) {
          observer.observe(form, { childList: true, subtree: true, attributes: true, attributeFilter: ['onload', 'onerror', 'onsubmit', 'action'] });
        }
      } catch {}
    }
  }
  function installSkimmerAndTamperGuards() {
    if (skimmerGuardInstalled) return;
    skimmerGuardInstalled = true;
    if (typeof navigator.sendBeacon === 'function') {
      const origBeacon = navigator.sendBeacon.bind(navigator);
      rawSendBeacon = origBeacon;
      navigator.sendBeacon = function arixGuardedBeacon(url, data) {
        if (skimmerGuardEnabled && pageHasSensitiveInputs() && !isApprovedExfilDomain(String(url))) return false;
        return origBeacon(url, data);
      };
    }
    try {
      if (window.top !== window.self && script.dataset.arixAllowFrame !== 'true') {
        document.documentElement.setAttribute('data-arix-framed', 'true');
      }
    } catch {}
    installWebRtcAndDomTamperGuards();
    // 3. W3C Trusted Types Default Policy (arix-default)
    try {
      if (window.trustedTypes && typeof window.trustedTypes.createPolicy === 'function' && !window.__arixTrustedTypesInstalled) {
        window.__arixTrustedTypesInstalled = true;
        window.trustedTypes.createPolicy('arix-default', {
          createHTML: (s) => String(s).replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ''),
          createScript: (s) => { reportClientTamper('arix-trusted-types-script-blocked', String(s).slice(0, 120)); throw new TypeError('ArixShield Trusted Types blocked dynamic script execution.'); },
          createScriptURL: (u) => {
            if (!isApprovedExfilDomain(String(u))) { reportClientTamper('arix-trusted-types-url-blocked', String(u)); throw new TypeError('ArixShield Trusted Types blocked untrusted script URL.'); }
            return String(u);
          }
        });
      }
    } catch {}
    // 4. Service Worker Registration Lockdown (defends against persistent in-browser MITM SWs)
    try {
      if (navigator.serviceWorker && typeof navigator.serviceWorker.register === 'function' && !navigator.serviceWorker.register.__arixGuarded) {
        const origSwRegister = navigator.serviceWorker.register.bind(navigator.serviceWorker);
        const allowedSwPaths = String(script?.dataset?.arixAllowedSw || '').split(',').map((p) => p.trim()).filter(Boolean);
        const guardedRegister = function arixGuardedSwRegister(scriptURL, options) {
          try {
            const parsed = new URL(String(scriptURL), location.href);
            const allowed = parsed.origin === location.origin && (allowedSwPaths.length === 0 ? false : allowedSwPaths.includes(parsed.pathname));
            if (!allowed) {
              reportClientTamper('arix-unauthorized-service-worker', parsed.href);
              return Promise.reject(new Error('ArixShield blocked unauthorized Service Worker registration.'));
            }
          } catch {
            reportClientTamper('arix-unauthorized-service-worker', String(scriptURL));
            return Promise.reject(new Error('ArixShield blocked invalid Service Worker registration.'));
          }
          return origSwRegister(scriptURL, options);
        };
        guardedRegister.__arixGuarded = true;
        navigator.serviceWorker.register = guardedRegister;
      }
    } catch {}
    // 5. First-Party CDN Script SRI & Long Cache-Control Audit
    try {
      for (const sc of document.querySelectorAll('script[src]')) {
        const src = String(sc.getAttribute('src') || '');
        const hasIntegrity = Boolean(sc.getAttribute('integrity'));
        const hasHashInUrl = /[.-][a-f0-9]{8,}\.(?:m?js)$/i.test(src.split('?')[0]);
        if (src && !hasIntegrity && !hasHashInUrl && isApprovedExfilDomain(src)) {
          reportClientTamper('arix-unhashed-firstparty-script', src);
        }
      }
    } catch {}

  }
  let cachedPassport = '';
  let cachedPrivacyPass = '';
  function detectRuntimeEnableTrap() {
    let trapped = false;
    try {
      const err = new Error();
      Object.defineProperty(err, 'stack', { get() { trapped = true; return ''; } });
      // Only headless CDP Runtime.enable serialization triggers the getter on console/inspector evaluation
      if (window.__cdp_inspect_probe) console.debug(err);
    } catch {}
    return trapped;
  }
  function computeBiomechanicalReversals(points) {
    if (!Array.isArray(points) || points.length < 4) return { neutral: true, reversalsPer100: 0, startsAtOrigin: false };
    let reversals = 0; let prevDx = 0; let prevDy = 0;
    for (let i = 1; i < points.length; i++) {
      const dx = points[i].x - points[i - 1].x; const dy = points[i].y - points[i - 1].y;
      if (i > 1 && ((prevDx > 0 && dx < 0) || (prevDx < 0 && dx > 0) || (prevDy > 0 && dy < 0) || (prevDy < 0 && dy > 0))) reversals += 1;
      if (dx !== 0) prevDx = dx;
      if (dy !== 0) prevDy = dy;
    }
    return {
      neutral: false,
      reversalsPer100: Math.round((reversals / points.length) * 10000) / 100,
      startsAtOrigin: points[0].x === 0 && points[0].y === 0
    };
  }
  async function verifyScriptHashManifest() {
    try {
      const manifestAttr = script?.dataset?.arixScriptManifest;
      if (!manifestAttr) return;
      const manifest = JSON.parse(manifestAttr);
      const reportUrl = script?.dataset?.arixReportTo || '/api/csp-report';
      for (const sc of document.querySelectorAll('script[src]')) {
        const src = String(sc.getAttribute('src') || '');
        const expectedIntegrity = manifest[src];
        if (expectedIntegrity && sc.getAttribute('integrity') !== expectedIntegrity) {
          fetch(reportUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ type: 'arix-script-manifest-mismatch', src, expectedIntegrity, observedIntegrity: sc.getAttribute('integrity') || '' }), keepalive: true }).catch(() => {});
        }
      }
    } catch {}
  }
  async function send(pair, body) {
    const hdrs = { 'Content-Type': 'application/json', 'X-Arix-Key': key, 'X-Arix-PoP': await proof(pair) };
    if (cachedPassport) hdrs['X-Arix-Passport'] = cachedPassport;
    if (cachedPrivacyPass) hdrs['Authorization'] = cachedPrivacyPass;
    const res = await fetch(endpoint, { method: 'POST', headers: hdrs, body: JSON.stringify(body), mode: 'cors', credentials: 'omit', cache: 'no-store' });
    updateClockOffset(res);
    const nextPassport = res.headers?.get?.('x-arix-passport');
    if (nextPassport) cachedPassport = nextPassport;
    return res;
  }
  async function syncClientConfig(pair) { try { const res = await fetch(`${endpoint}?action=client-config`, { method: 'GET', headers: { 'X-Arix-Key': key }, mode: 'cors', credentials: 'omit', cache: 'no-store' }); updateClockOffset(res); if (!res.ok) return; const cfg = await res.json(); if (Array.isArray(cfg?.policy?.protectedPaths)) syncedProtectedPaths = cfg.policy.protectedPaths; if (typeof cfg?.policy?.skimmerGuardEnabled === 'boolean') skimmerGuardEnabled = cfg.policy.skimmerGuardEnabled; if (Array.isArray(cfg?.policy?.allowedSkimmerDomains)) allowedSkimmerDomains = cfg.policy.allowedSkimmerDomains; } catch { try { const res = await send(pair, { action: 'client-config' }); if (!res.ok) return; const cfg = await res.json(); if (Array.isArray(cfg?.policy?.protectedPaths)) syncedProtectedPaths = cfg.policy.protectedPaths; } catch {} } }
  async function loadClearanceKey(pair) { const response = await send(pair, { action: 'clearance-key' }); if (!response.ok) throw new Error(`Clearance key unavailable (${response.status})`); const result = await response.json(); if (result.publicJwk?.alg !== 'RSA-OAEP-256' || !result.publicJwk.kid) throw new Error('Invalid clearance public key.'); return { publicJwk: result.publicJwk, projectId: result.projectId, renderSeed: String(result.renderSeed || '') }; }
  async function encryptJwe(jwk, payload) { const protectedHeader = b64(encoder.encode(JSON.stringify({ alg: 'RSA-OAEP-256', enc: 'A256GCM', kid: jwk.kid, typ: 'JOSE' }))); const rsaKey = await crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']); const cekBytes = crypto.getRandomValues(new Uint8Array(32)); const cekKey = await crypto.subtle.importKey('raw', cekBytes, { name: 'AES-GCM' }, false, ['encrypt']); const iv = crypto.getRandomValues(new Uint8Array(12)); const ciphertextAndTag = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(protectedHeader), tagLength: 128 }, cekKey, encoder.encode(JSON.stringify(payload)))); const encryptedKey = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, rsaKey, cekBytes); const ciphertext = ciphertextAndTag.slice(0, -16); const tag = ciphertextAndTag.slice(-16); cekBytes.fill(0); return `${protectedHeader}.${b64(encryptedKey)}.${b64(iv)}.${b64(ciphertext)}.${b64(tag)}`; }
  function recordInteraction(event) { const now = performance.now(); if (!eventStats.first) eventStats.first = now; if (eventStats.last) eventStats.minInterval = Math.min(eventStats.minInterval, now - eventStats.last); eventStats.last = now; eventStats.count = Math.min(500, eventStats.count + 1); if (event?.type === 'keydown') { eventStats.keyboardSamples = Math.min(1000, eventStats.keyboardSamples + 1); if (event.code) eventStats.keyDownAt.set(event.code, now); } if (event?.type === 'keyup' && event.code && eventStats.keyDownAt.has(event.code)) { const dwell = now - eventStats.keyDownAt.get(event.code); eventStats.keyDownAt.delete(event.code); if (dwell >= 0 && dwell <= 2000) { eventStats.keyboardDwells.push(dwell); if (eventStats.keyboardDwells.length > 40) eventStats.keyboardDwells.shift(); } } const point = event?.touches?.[0] || event?.changedTouches?.[0] || event; if (Number.isFinite(point?.clientX) && Number.isFinite(point?.clientY)) { eventStats.points.push({ x: point.clientX, y: point.clientY, t: now }); if (eventStats.points.length > 15) eventStats.points.shift(); } }
  for (const eventName of ['pointerdown', 'pointermove', 'keydown', 'keyup', 'touchstart', 'touchmove', 'wheel']) window.addEventListener(eventName, recordInteraction, { passive: true, capture: true });
  window.addEventListener('focusin', (e) => { eventStats.focusTransitions = Math.min(1000, eventStats.focusTransitions + 1); const form = e?.target?.closest?.('form'); if (form) { const action = new URL(form.getAttribute('action') || location.href, location.href).href; preMintFormAndXhrPop(action, (form.getAttribute('method') || 'POST').toUpperCase()); } }, true);
  async function collectSignals(renderSeed) {
    const screenWidth = Number(screen.width) || 0; const screenHeight = Number(screen.height) || 0;
    const seedBytes = encoder.encode(String(renderSeed || 'arix-default-seed')); let seed = 2166136261; for (const byte of seedBytes) seed = Math.imul(seed ^ byte, 16777619) >>> 0;
    const canvas = document.createElement('canvas'); canvas.width = 64; canvas.height = 64; const context = canvas.getContext('2d', { willReadFrequently: true });
    if (context) { const hue = seed % 360; context.fillStyle = `hsl(${hue} 57% 43%)`; context.fillRect(0, 0, 64, 64); for (let i = 0; i < 12; i++) { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; context.fillStyle = `rgba(${seed & 255},${(seed >>> 8) & 255},${(seed >>> 16) & 255},0.73)`; context.fillRect((seed >>> 3) % 64, (seed >>> 11) % 64, 5 + (seed % 17), 5 + ((seed >>> 5) % 17)); } context.fillStyle = '#fff'; context.font = '12px sans-serif'; context.fillText('Arix', seed % 28, 32 + (seed % 20)); }
    let canvasPixels = new Uint8Array(0); try { canvasPixels = context ? context.getImageData(0, 0, 64, 64).data : new Uint8Array(0); } catch { /* Canvas may be restricted by privacy settings. */ }
    const renderer = document.createElement('canvas'); renderer.width = 64; renderer.height = 64; const gl = renderer.getContext('webgl', { antialias: false, preserveDrawingBuffer: true }) || renderer.getContext('experimental-webgl'); let webglPixels = new Uint8Array(0); let webglRenderer = '';
    if (gl) { try { const extension = gl.getExtension('WEBGL_debug_renderer_info'); webglRenderer = extension ? String(gl.getParameter(extension.UNMASKED_RENDERER_WEBGL) || '').slice(0, 160) : ''; gl.clearColor((seed & 255) / 255, ((seed >>> 8) & 255) / 255, ((seed >>> 16) & 255) / 255, 1); gl.clear(gl.COLOR_BUFFER_BIT); webglPixels = new Uint8Array(64 * 64 * 4); gl.readPixels(0, 0, 64, 64, gl.RGBA, gl.UNSIGNED_BYTE, webglPixels); } catch { /* Driver/extension failures are recorded as unavailable. */ } }
    const combined = new Uint8Array(canvasPixels.length + webglPixels.length); combined.set(canvasPixels, 0); combined.set(webglPixels, canvasPixels.length); const canvasPixelHash = combined.length ? [...new Uint8Array(await crypto.subtle.digest('SHA-256', combined))].map((value) => value.toString(16).padStart(2, '0')).join('') : '';
    const dwellMean = eventStats.keyboardDwells.length ? eventStats.keyboardDwells.reduce((sum, value) => sum + value, 0) / eventStats.keyboardDwells.length : 0; const keyboardDwellVariance = eventStats.keyboardDwells.length > 1 ? eventStats.keyboardDwells.reduce((sum, value) => sum + (value - dwellMean) ** 2, 0) / eventStats.keyboardDwells.length : 0;
    let prototypeTampered = false; try { const descriptor = Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver'); prototypeTampered = Boolean(descriptor?.get && !Function.prototype.toString.call(descriptor.get).includes('[native code]')); } catch { prototypeTampered = true; }
    const points = eventStats.points; let pathLength = 0; const speeds = []; for (let i = 1; i < points.length; i++) { const dx = points[i].x - points[i - 1].x; const dy = points[i].y - points[i - 1].y; const distance = Math.hypot(dx, dy); pathLength += distance; const dt = Math.max(0.1, points[i].t - points[i - 1].t); speeds.push(distance / dt); } const directDistance = points.length > 1 ? Math.hypot(points.at(-1).x - points[0].x, points.at(-1).y - points[0].y) : 0; const meanSpeed = speeds.length ? speeds.reduce((a, b) => a + b, 0) / speeds.length : 0; const speedVariance = speeds.length ? speeds.reduce((sum, value) => sum + (value - meanSpeed) ** 2, 0) / speeds.length : 0; const straightLineRatio = pathLength > 0 ? directDistance / pathLength : 0;
    const signals = { renderSeed: String(renderSeed || '').slice(0, 64), webdriver: navigator.webdriver === true, headless: /HeadlessChrome|Playwright|PhantomJS/i.test(navigator.userAgent), automationFlag: Boolean(window.__playwright || window.__webdriver_evaluate || window.__selenium_unwrapped || window.callPhantom), bidiChannelDetected: Boolean(window.__bidi_channel || window.__webdriver_bidi || navigator.webdriver === true && !window.chrome), cdpRuntimeLeak: Boolean(window.cdc_adoQpoasnfa76pfcZLmcfl_Array || window.__pw_manual || window.__nightmare), screenMismatch: screenWidth <= 0 || screenHeight <= 0 || screen.availWidth <= 0 || screen.availHeight <= 0 || screen.availWidth > screenWidth || screen.availHeight > screenHeight, eventTimingAnomaly: eventStats.count >= 4 && eventStats.minInterval < 2, interactionCountBucket: eventStats.count >= 20 ? '20+' : eventStats.count >= 5 ? '5-19' : String(eventStats.count), touchAvailable: navigator.maxTouchPoints > 0, hardwareConcurrencyBucket: (navigator.hardwareConcurrency || 0) >= 8 ? '8+' : (navigator.hardwareConcurrency || 0) >= 4 ? '4-7' : '0-3', hardwareConcurrency: Math.max(0, Math.min(256, Number(navigator.hardwareConcurrency) || 0)), platform: String(navigator.platform || '').slice(0, 80), canvasAvailable: Boolean(context && canvasPixels.length), webglAvailable: Boolean(gl && webglPixels.length), webglRenderer, canvasPixelHash, keyboardSamples: eventStats.keyboardSamples, keyboardDwellVariance: Math.round(keyboardDwellVariance), focusTransitions: eventStats.focusTransitions, prototypeTampered, pointerSamples: points.length, straightLineRatio: Math.round(straightLineRatio * 10000) / 10000, pointerSpeedVariance: Math.round(speedVariance * 10000) / 10000, kinematicAnomaly: points.length >= 8 && (straightLineRatio > 0.997 || speedVariance < 0.0001) };
    canvas.remove(); renderer.remove(); eventStats = { count: 0, first: 0, last: 0, minInterval: Infinity, points: [], keyDownAt: new Map(), keyboardDwells: [], keyboardSamples: 0, focusTransitions: 0 }; return signals;
  }
  async function solvePow(token) { const payload = JSON.parse(decoder.decode(unb64(token.split('.')[0]))); const difficulty = Math.max(8, Math.min(20, Number(payload.difficulty) || 12)); for (let nonce = 0; nonce < 2000000; nonce++) { const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(`${payload.nonce}:${payload.binding}:${nonce}`))); if (digest[0] === 0 && (digest[1] & ((0xff << (8 - Math.max(0, difficulty - 8))) & 0xff)) === 0) return String(nonce); } throw new Error('Proof-of-work challenge exceeded the local work budget.'); }
  async function run() { if (document.visibilityState !== 'visible') return; try { const pair = await getKeyPair(); if (!clearance) { clearance = await loadClearanceKey(pair); await syncClientConfig(pair); } const started = performance.now(); const telemetry = { projectId: clearance.projectId, path: location.pathname.slice(0, 180), latencyMs: 0, iat: Date.now(), signals: await collectSignals(clearance.renderSeed) }; telemetry.clearanceVersion = 1; const clearanceJwe = await encryptJwe(clearance.publicJwk, telemetry); let response = await send(pair, { clearanceJwe }); let result = await response.json(); if (result.challenge) { const solution = await solvePow(result.challenge); telemetry.latencyMs = Math.round(performance.now() - started); const refreshedJwe = await encryptJwe(clearance.publicJwk, telemetry); response = await send(pair, { clearanceJwe: refreshedJwe, powToken: result.challenge, powSolution: solution }); result = await response.json(); } if (response.ok && typeof result.clearanceTicket === 'string') { clearanceTicket = result.clearanceTicket; clearanceExpiresAt = Date.now() + Math.max(1, Math.min(60, Number(result.expiresInSeconds) || 60)) * 1000 - 5000; await installFetchGuard(pair); } if (!response.ok && script.dataset.debug === 'true') console.warn('[ArixShield] telemetry rejected', response.status, result?.error); } catch (error) { if (script.dataset.debug === 'true') console.warn('[ArixShield] telemetry unavailable', error); } }
  function start() { verifyScriptHashManifest(); if (timer) clearInterval(timer); run(); timer = setInterval(run, 60000); }
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') start(); else if (timer) { clearInterval(timer); timer = null; } });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true }); else start();
})();
