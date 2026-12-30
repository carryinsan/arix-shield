import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import childProcess from 'node:child_process';
import Module from 'node:module';
import diagnosticsChannel from 'node:diagnostics_channel';
import { getArixContext } from './context.js';
import { isIP } from 'node:net';

const runtimeEventChannel = diagnosticsChannel.channel('arixshield:runtime');

const PRIVATE_V4_RE = /^(?:0\.|10\.|127\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/;
const PRIVATE_V6_RE = /^(?:::1$|::|fc|fd|fe[89ab]|::ffff:(?:10\.|127\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.))/i;

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function extractAutoAllowedHosts(env = process.env) {
  const hosts = new Set();
  for (const key of ['DATABASE_URL', 'UPSTASH_REDIS_REST_URL', 'ARIX_CONTROL_PLANE_URL', 'REDIS_URL']) {
    const raw = env?.[key];
    if (!raw) continue;
    try {
      const u = new URL(raw);
      if (u.hostname) hosts.add(u.hostname.toLowerCase());
    } catch {}
  }
  for (const item of String(env?.ARIX_ALLOWED_EGRESS_HOSTS || '').split(',')) {
    const h = item.trim().toLowerCase();
    if (h) hosts.add(h);
  }
  return hosts;
}

export function isPrivateOrMetadataAddress(host) {
  const cleaned = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!cleaned) return false;
  if (cleaned === 'localhost' || cleaned === 'metadata.google.internal' || cleaned === '169.254.169.254') return true;
  const family = isIP(cleaned);
  if (family === 4) return PRIVATE_V4_RE.test(cleaned);
  if (family === 6) return PRIVATE_V6_RE.test(cleaned);
  return false;
}

/**
 * Inspects a DNS hostname before lookup/resolve.
 * Blocks NUL-byte truncation (CVE-2026-105482), control chars, and high-entropy DNS tunneling.
 */
export function inspectDnsHostname(hostname, { allowedHosts = new Set() } = {}) {
  const raw = String(hostname ?? '');
  if (!raw || raw.length > 253) return { allowed: false, code: 'DNS_INVALID_LENGTH' };
  if (/[\u0000-\u001f\u007f]/.test(raw)) return { allowed: false, code: 'DNS_NUL_OR_CONTROL_CHAR' };
  const lower = raw.toLowerCase().replace(/\.$/, '');
  if (allowedHosts.has(lower)) return { allowed: true, reason: 'allowlisted' };
  const labels = lower.split('.');
  for (const label of labels) {
    if (label.length > 63) return { allowed: false, code: 'DNS_LABEL_TOO_LONG' };
    if (label.length >= 28 && shannonEntropy(label) >= 4.25) {
      return { allowed: false, code: 'DNS_TUNNELING_ENTROPY', label };
    }
  }
  return { allowed: true };
}

function freezeWrappedMethod(obj, prop, wrapped) {
  try {
    Object.defineProperty(obj, prop, { value: wrapped, writable: false, configurable: false, enumerable: true });
    return true;
  } catch {
    try { obj[prop] = wrapped; return true; } catch { return false; }
  }
}

/**
 * Instruments node:net, node:tls, node:dns, and node:child_process.
 * - child_process is blocked ONLY inside live HTTP requests (when getArixContext() is active),
 *   so boot scripts, migrations, and CLI tools keep working with 0% false positives.
 * - net/tls block private/loopback/metadata IPs unless in auto-extracted infrastructure allowlist.
 * - dns blocks NUL-byte truncation (CVE-2026-105482) and high-entropy tunneling labels.
 */
export function installRuntimeInstrumentation({
  allowedHosts = extractAutoAllowedHosts(process.env),
  targetNet = net,
  targetTls = tls,
  targetDns = dns,
  targetChildProcess = childProcess,
  getRequestContext = getArixContext,
  freezeWrappers = false
} = {}) {
  const allowSet = new Set([...allowedHosts].map((h) => String(h).toLowerCase()));
  const orig = {
    netConnect: targetNet?.connect,
    netCreateConnection: targetNet?.createConnection,
    tlsConnect: targetTls?.connect,
    dnsLookup: targetDns?.lookup,
    dnsResolve: targetDns?.resolve,
    dnsPromisesLookup: targetDns?.promises?.lookup,
    dnsPromisesResolve: targetDns?.promises?.resolve,
    spawn: targetChildProcess?.spawn,
    exec: targetChildProcess?.exec,
    execFile: targetChildProcess?.execFile,
    fork: targetChildProcess?.fork,
    spawnSync: targetChildProcess?.spawnSync,
    execSync: targetChildProcess?.execSync,
    execFileSync: targetChildProcess?.execFileSync
  };

  const publish = (event) => {
    try { if (runtimeEventChannel.hasSubscribers) runtimeEventChannel.publish(event); } catch {}
  };

  const checkNetHost = (args) => {
    let host = '';
    if (typeof args[0] === 'object' && args[0] !== null) host = args[0].host || args[0].servername || '';
    else if (typeof args[1] === 'string') host = args[1];
    const lower = String(host || '').toLowerCase();
    if (lower && !allowSet.has(lower) && isPrivateOrMetadataAddress(lower)) {
      publish({ type: 'NET_EGRESS_BLOCKED', host: lower });
      const err = new Error(`ArixShield runtime guard blocked raw socket connection to restricted host "${lower}".`);
      err.code = 'ARIX_NET_EGRESS_BLOCKED';
      throw err;
    }
  };

  const assign = (obj, prop, fn) => {
    if (!obj || typeof obj[prop] !== 'function') return;
    if (freezeWrappers) freezeWrappedMethod(obj, prop, fn);
    else obj[prop] = fn;
  };

  if (typeof orig.netConnect === 'function') {
    assign(targetNet, 'connect', function arixNetConnect(...args) {
      checkNetHost(args);
      return orig.netConnect.apply(this, args);
    });
  }
  if (typeof orig.netCreateConnection === 'function') {
    assign(targetNet, 'createConnection', function arixNetCreateConnection(...args) {
      checkNetHost(args);
      return orig.netCreateConnection.apply(this, args);
    });
  }
  if (typeof orig.tlsConnect === 'function') {
    assign(targetTls, 'connect', function arixTlsConnect(...args) {
      checkNetHost(args);
      return orig.tlsConnect.apply(this, args);
    });
  }
  if (typeof orig.dnsLookup === 'function') {
    assign(targetDns, 'lookup', function arixDnsLookup(hostname, ...rest) {
      const check = inspectDnsHostname(hostname, { allowedHosts: allowSet });
      if (!check.allowed) {
        publish({ type: 'DNS_BLOCKED', code: check.code });
        const err = new Error(`ArixShield DNS guard blocked lookup (${check.code}).`);
        err.code = check.code;
        throw err;
      }
      return orig.dnsLookup.call(this, hostname, ...rest);
    });
  }
  if (typeof orig.dnsResolve === 'function') {
    assign(targetDns, 'resolve', function arixDnsResolve(hostname, ...rest) {
      const check = inspectDnsHostname(hostname, { allowedHosts: allowSet });
      if (!check.allowed) {
        publish({ type: 'DNS_BLOCKED', code: check.code });
        const err = new Error(`ArixShield DNS guard blocked resolve (${check.code}).`);
        err.code = check.code;
        throw err;
      }
      return orig.dnsResolve.call(this, hostname, ...rest);
    });
  }

  const guardChildProcess = (name, originalFn) => function arixChildProcessGuard(...args) {
    const ctx = typeof getRequestContext === 'function' ? getRequestContext() : null;
    if (ctx) {
      publish({ type: 'CHILD_PROCESS_BLOCKED', api: name, route: ctx.route || ctx.path || '/' });
      const err = new Error(`ArixShield runtime guard blocked child_process.${name}() inside an active HTTP request.`);
      err.code = 'ARIX_CHILD_PROCESS_BLOCKED';
      throw err;
    }
    return originalFn.apply(this, args);
  };

  if (typeof orig.dnsPromisesLookup === 'function') {
    assign(targetDns.promises, 'lookup', async function arixDnsPromisesLookup(hostname, ...rest) {
      const check = inspectDnsHostname(hostname, { allowedHosts: allowSet });
      if (!check.allowed) {
        publish({ type: 'DNS_BLOCKED', code: check.code });
        const err = new Error(`ArixShield DNS guard blocked promises.lookup (${check.code}).`);
        err.code = check.code;
        throw err;
      }
      return orig.dnsPromisesLookup.call(this, hostname, ...rest);
    });
  }
  if (typeof orig.dnsPromisesResolve === 'function') {
    assign(targetDns.promises, 'resolve', async function arixDnsPromisesResolve(hostname, ...rest) {
      const check = inspectDnsHostname(hostname, { allowedHosts: allowSet });
      if (!check.allowed) {
        publish({ type: 'DNS_BLOCKED', code: check.code });
        const err = new Error(`ArixShield DNS guard blocked promises.resolve (${check.code}).`);
        err.code = check.code;
        throw err;
      }
      return orig.dnsPromisesResolve.call(this, hostname, ...rest);
    });
  }

  for (const [key, fn] of [
    ['spawn', orig.spawn],
    ['exec', orig.exec],
    ['execFile', orig.execFile],
    ['fork', orig.fork],
    ['spawnSync', orig.spawnSync],
    ['execSync', orig.execSync],
    ['execFileSync', orig.execFileSync]
  ]) {
    if (typeof fn === 'function') assign(targetChildProcess, key, guardChildProcess(key, fn));
  }

  const touchesRealBuiltins = targetNet === net || targetTls === tls || targetDns === dns || targetChildProcess === childProcess;
  if (touchesRealBuiltins && typeof Module.syncBuiltinESMExports === 'function') {
    try { Module.syncBuiltinESMExports(); } catch {}
  }

  return {
    allowedHosts: allowSet,
    esmSynced: touchesRealBuiltins && typeof Module.syncBuiltinESMExports === 'function',
    restore() {
      if (freezeWrappers) return false;
      if (orig.netConnect) targetNet.connect = orig.netConnect;
      if (orig.netCreateConnection) targetNet.createConnection = orig.netCreateConnection;
      if (orig.tlsConnect) targetTls.connect = orig.tlsConnect;
      if (orig.dnsLookup) targetDns.lookup = orig.dnsLookup;
      if (orig.dnsResolve) targetDns.resolve = orig.dnsResolve;
      if (orig.dnsPromisesLookup && targetDns?.promises) targetDns.promises.lookup = orig.dnsPromisesLookup;
      if (orig.dnsPromisesResolve && targetDns?.promises) targetDns.promises.resolve = orig.dnsPromisesResolve;
      if (orig.spawn) targetChildProcess.spawn = orig.spawn;
      if (orig.exec) targetChildProcess.exec = orig.exec;
      if (orig.execFile) targetChildProcess.execFile = orig.execFile;
      if (orig.fork) targetChildProcess.fork = orig.fork;
      if (orig.spawnSync) targetChildProcess.spawnSync = orig.spawnSync;
      if (orig.execSync) targetChildProcess.execSync = orig.execSync;
      if (orig.execFileSync) targetChildProcess.execFileSync = orig.execFileSync;
      if (touchesRealBuiltins && typeof Module.syncBuiltinESMExports === 'function') {
        try { Module.syncBuiltinESMExports(); } catch {}
      }
      return true;
    }
  };
}
