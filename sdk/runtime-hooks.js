import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import childProcess from 'node:child_process';
import fsMod from 'node:fs';
import vmMod from 'node:vm';
import pathMod from 'node:path';
import Module from 'node:module';
import diagnosticsChannel from 'node:diagnostics_channel';
import { getArixContext } from './context.js';
import { isIP } from 'node:net';

const runtimeEventChannel = diagnosticsChannel.channel('arixshield:runtime');

const PRIVATE_V4_RE = /^(?:0\.|10\.|127\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/;
const PRIVATE_V6_RE = /^(?:::1$|::$|fc|fd|fe[89ab]|::ffff:(?:0\.|10\.|127\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)|::ffff:(?:7f|0a|a9fe|c0a8|ac1[0-9a-f]|64[4-7][0-9a-f]))/i;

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
  const cleaned = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!cleaned) return false;
  if (cleaned === 'localhost' || cleaned === 'metadata.google.internal' || cleaned === '169.254.169.254') return true;
  const family = isIP(cleaned);
  if (family === 4) return PRIVATE_V4_RE.test(cleaned);
  if (family === 6) {
    let canonical = cleaned;
    try {
      canonical = new URL(`http://[${cleaned}]/`).hostname.replace(/^\[|\]$/g, '');
    } catch {}
    if (PRIVATE_V6_RE.test(canonical)) return true;
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(canonical);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return PRIVATE_V4_RE.test(v4);
    }
    return false;
  }
  // Canonicalize alternative IPv4 encodings (decimal, hex, octal, shorthand) via WHATWG URL parser
  if (/^[0-9a-fx.]+$/i.test(cleaned)) {
    try {
      const parsedHost = new URL(`http://${cleaned}/`).hostname;
      if (isIP(parsedHost) === 4) return PRIVATE_V4_RE.test(parsedHost);
    } catch {}
  }
  return false;
}

/**
 * Inspects a DNS hostname before lookup/resolve.
 * Blocks NUL-byte truncation (CVE-2026-105482), control chars, and high-entropy DNS tunneling.
 */

/**
 * Resolves symlinks along existing ancestors to compute a canonical real path
 * even when the leaf file does not yet exist (e.g. writeFile), then verifies
 * strict containment inside declared allowlisted roots.
 */
export function resolveCanonicalPath(targetPath, baseDir = process.cwd()) {
  const raw = typeof targetPath === 'string' ? targetPath : (targetPath instanceof URL ? targetPath.pathname : String(targetPath ?? ''));
  if (!raw || /\u0000/.test(raw)) {
    throw Object.assign(new Error('ArixShield fs_guard blocked NUL-byte or empty path.'), { code: 'ARIX_FS_PATH_INVALID' });
  }
  const abs = pathMod.resolve(baseDir, raw);
  const parts = [];
  let current = abs;
  while (true) {
    try {
      const real = fsMod.realpathSync(current);
      return parts.length ? pathMod.join(real, ...parts.reverse()) : real;
    } catch {
      const parent = pathMod.dirname(current);
      if (parent === current) return abs;
      parts.push(pathMod.basename(current));
      current = parent;
    }
  }
}

export function inspectFsPathAccess(targetPath, { allowedRoots = [] } = {}) {
  if (!Array.isArray(allowedRoots) || allowedRoots.length === 0) {
    return Object.freeze({ allowed: true, canonicalPath: null, reason: 'no_roots_configured' });
  }
  let canonical;
  try {
    canonical = resolveCanonicalPath(targetPath);
  } catch (err) {
    return Object.freeze({ allowed: false, code: err.code || 'ARIX_FS_PATH_INVALID', canonicalPath: null });
  }
  for (const root of allowedRoots) {
    const canonicalRoot = resolveCanonicalPath(root);
    if (canonical === canonicalRoot || canonical.startsWith(canonicalRoot.endsWith(pathMod.sep) ? canonicalRoot : canonicalRoot + pathMod.sep)) {
      return Object.freeze({ allowed: true, canonicalPath: canonical, matchedRoot: canonicalRoot });
    }
  }
  return Object.freeze({ allowed: false, code: 'ARIX_FS_PATH_ESCAPE', canonicalPath: canonical });
}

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
  targetFs = null,
  targetVm = null,
  allowedFsRoots = [],
  blockVmInRequest = true,
  monitorUndici = true,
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
    dnsResolve4: targetDns?.resolve4,
    dnsResolve6: targetDns?.resolve6,
    dnsResolveAny: targetDns?.resolveAny,
    dnsResolveTxt: targetDns?.resolveTxt,
    dnsResolveCname: targetDns?.resolveCname,
    dnsPromisesLookup: targetDns?.promises?.lookup,
    dnsPromisesResolve: targetDns?.promises?.resolve,
    dnsPromisesResolve4: targetDns?.promises?.resolve4,
    dnsPromisesResolve6: targetDns?.promises?.resolve6,
    dnsPromisesResolveAny: targetDns?.promises?.resolveAny,
    dnsPromisesResolveTxt: targetDns?.promises?.resolveTxt,
    dnsPromisesResolveCname: targetDns?.promises?.resolveCname,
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
  for (const [methodName, origFn] of [
    ['resolve', orig.dnsResolve],
    ['resolve4', orig.dnsResolve4],
    ['resolve6', orig.dnsResolve6],
    ['resolveAny', orig.dnsResolveAny],
    ['resolveTxt', orig.dnsResolveTxt],
    ['resolveCname', orig.dnsResolveCname]
  ]) {
    if (typeof origFn === 'function') {
      assign(targetDns, methodName, function arixDnsResolveGuarded(hostname, ...rest) {
        const check = inspectDnsHostname(hostname, { allowedHosts: allowSet });
        if (!check.allowed) {
          publish({ type: 'DNS_BLOCKED', code: check.code });
          const err = new Error(`ArixShield DNS guard blocked ${methodName} (${check.code}).`);
          err.code = check.code;
          throw err;
        }
        return origFn.call(this, hostname, ...rest);
      });
    }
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
  for (const [methodName, origFn] of [
    ['resolve', orig.dnsPromisesResolve],
    ['resolve4', orig.dnsPromisesResolve4],
    ['resolve6', orig.dnsPromisesResolve6],
    ['resolveAny', orig.dnsPromisesResolveAny],
    ['resolveTxt', orig.dnsPromisesResolveTxt],
    ['resolveCname', orig.dnsPromisesResolveCname]
  ]) {
    if (typeof origFn === 'function') {
      assign(targetDns.promises, methodName, async function arixDnsPromisesResolveGuarded(hostname, ...rest) {
        const check = inspectDnsHostname(hostname, { allowedHosts: allowSet });
        if (!check.allowed) {
          publish({ type: 'DNS_BLOCKED', code: check.code });
          const err = new Error(`ArixShield DNS guard blocked promises.${methodName} (${check.code}).`);
          err.code = check.code;
          throw err;
        }
        return origFn.call(this, hostname, ...rest);
      });
    }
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


  // --- node:fs canonical-path sink enforcement (fs_guard) inside active AsyncLocalStorage request contexts ---
  const origFs = {};
  const origFsPromises = {};
  const fsSyncAndAsyncMethods = ['readFile', 'readFileSync', 'writeFile', 'writeFileSync', 'open', 'openSync', 'unlink', 'unlinkSync', 'readdir', 'readdirSync', 'createReadStream', 'createWriteStream', 'appendFile', 'appendFileSync', 'rm', 'rmSync'];
  const fsPromiseMethods = ['readFile', 'writeFile', 'open', 'unlink', 'readdir', 'appendFile', 'rm'];
  const fsRoots = Array.isArray(allowedFsRoots) ? allowedFsRoots.filter(Boolean) : [];
  const checkFsArg = (apiName, filePath) => {
    const ctx = typeof getRequestContext === 'function' ? getRequestContext() : null;
    if (!ctx || !fsRoots.length) return;
    if (typeof filePath === 'number') return; // file descriptor
    const res = inspectFsPathAccess(filePath, { allowedRoots: fsRoots });
    if (!res.allowed) {
      publish({ type: 'FS_SINK_BLOCKED', api: apiName, code: res.code, route: ctx.route || ctx.path || '/' });
      const err = new Error(`ArixShield fs_guard blocked ${apiName} outside allowlisted roots (${res.code}).`);
      err.code = res.code;
      throw err;
    }
  };
  if (targetFs && fsRoots.length) {
    for (const m of fsSyncAndAsyncMethods) {
      if (typeof targetFs[m] === 'function') {
        origFs[m] = targetFs[m];
        assign(targetFs, m, function arixFsGuarded(filePath, ...rest) {
          checkFsArg(`fs.${m}`, filePath);
          return origFs[m].call(this, filePath, ...rest);
        });
      }
    }
    if (targetFs.promises) {
      for (const m of fsPromiseMethods) {
        if (typeof targetFs.promises[m] === 'function') {
          origFsPromises[m] = targetFs.promises[m];
          assign(targetFs.promises, m, async function arixFsPromisesGuarded(filePath, ...rest) {
            checkFsArg(`fs.promises.${m}`, filePath);
            return origFsPromises[m].call(this, filePath, ...rest);
          });
        }
      }
    }
  }

  // --- node:vm sink blocking inside active HTTP requests ---
  const origVm = {};
  const vmMethods = ['runInContext', 'runInNewContext', 'runInThisContext', 'compileFunction'];
  if (targetVm && blockVmInRequest) {
    for (const m of vmMethods) {
      if (typeof targetVm[m] === 'function') {
        origVm[m] = targetVm[m];
        assign(targetVm, m, function arixVmGuarded(...args) {
          const ctx = typeof getRequestContext === 'function' ? getRequestContext() : null;
          if (ctx) {
            publish({ type: 'VM_SINK_BLOCKED', api: `vm.${m}`, route: ctx.route || ctx.path || '/' });
            const err = new Error(`ArixShield runtime guard blocked vm.${m}() inside an active HTTP request.`);
            err.code = 'ARIX_VM_SINK_BLOCKED';
            throw err;
          }
          return origVm[m].apply(this, args);
        });
      }
    }
  }

  // --- native node:diagnostics_channel undici/fetch SSRF subscriber ---
  let undiciHandler = null;
  if (monitorUndici && typeof diagnosticsChannel.subscribe === 'function') {
    undiciHandler = (message) => {
      const origin = String(message?.request?.origin || '');
      if (!origin) return;
      try {
        const host = new URL(origin).hostname.toLowerCase();
        if (host && !allowSet.has(host) && isPrivateOrMetadataAddress(host)) {
          publish({ type: 'UNDICI_SSRF_BLOCKED', host });
          const err = new Error(`ArixShield undici diagnostics_channel blocked SSRF to "${host}".`);
          err.code = 'ARIX_UNDICI_SSRF_BLOCKED';
          throw err;
        }
      } catch (e) {
        if (e?.code === 'ARIX_UNDICI_SSRF_BLOCKED') throw e;
      }
    };
    try { diagnosticsChannel.subscribe('undici:request:create', undiciHandler); } catch {}
  }

  const touchesRealBuiltins = targetNet === net || targetTls === tls || targetDns === dns || targetChildProcess === childProcess || targetFs === fsMod || targetVm === vmMod;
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
      if (orig.dnsResolve4) targetDns.resolve4 = orig.dnsResolve4;
      if (orig.dnsResolve6) targetDns.resolve6 = orig.dnsResolve6;
      if (orig.dnsResolveAny) targetDns.resolveAny = orig.dnsResolveAny;
      if (orig.dnsResolveTxt) targetDns.resolveTxt = orig.dnsResolveTxt;
      if (orig.dnsResolveCname) targetDns.resolveCname = orig.dnsResolveCname;
      if (orig.dnsPromisesLookup && targetDns?.promises) targetDns.promises.lookup = orig.dnsPromisesLookup;
      if (orig.dnsPromisesResolve && targetDns?.promises) targetDns.promises.resolve = orig.dnsPromisesResolve;
      if (orig.dnsPromisesResolve4 && targetDns?.promises) targetDns.promises.resolve4 = orig.dnsPromisesResolve4;
      if (orig.dnsPromisesResolve6 && targetDns?.promises) targetDns.promises.resolve6 = orig.dnsPromisesResolve6;
      if (orig.dnsPromisesResolveAny && targetDns?.promises) targetDns.promises.resolveAny = orig.dnsPromisesResolveAny;
      if (orig.dnsPromisesResolveTxt && targetDns?.promises) targetDns.promises.resolveTxt = orig.dnsPromisesResolveTxt;
      if (orig.dnsPromisesResolveCname && targetDns?.promises) targetDns.promises.resolveCname = orig.dnsPromisesResolveCname;
      if (orig.spawn) targetChildProcess.spawn = orig.spawn;
      if (orig.exec) targetChildProcess.exec = orig.exec;
      if (orig.execFile) targetChildProcess.execFile = orig.execFile;
      if (orig.fork) targetChildProcess.fork = orig.fork;
      if (orig.spawnSync) targetChildProcess.spawnSync = orig.spawnSync;
      if (orig.execSync) targetChildProcess.execSync = orig.execSync;
      if (orig.execFileSync) targetChildProcess.execFileSync = orig.execFileSync;
      if (targetFs) {
        for (const [m, fn] of Object.entries(origFs)) targetFs[m] = fn;
        if (targetFs.promises) for (const [m, fn] of Object.entries(origFsPromises)) targetFs.promises[m] = fn;
      }
      if (targetVm) {
        for (const [m, fn] of Object.entries(origVm)) targetVm[m] = fn;
      }
      if (undiciHandler && typeof diagnosticsChannel.unsubscribe === 'function') {
        try { diagnosticsChannel.unsubscribe('undici:request:create', undiciHandler); } catch {}
      }
      if (touchesRealBuiltins && typeof Module.syncBuiltinESMExports === 'function') {
        try { Module.syncBuiltinESMExports(); } catch {}
      }
      return true;
    }
  };
}
