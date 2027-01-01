import { installRuntimeInstrumentation, extractAutoAllowedHosts, inspectDnsHostname } from './runtime-hooks.js';
import Module from 'node:module';

let bootstrapLocked = false;

function makeDenyTrap(name) {
  return function arixBootstrapBlocked() {
    const err = new Error(`ArixShield bootstrap-lock denied native escape hatch '${name}'.`);
    err.code = 'ARIX_BOOTSTRAP_NATIVE_BLOCKED';
    err.escapeHatch = name;
    throw err;
  };
}

function lockProperty(target, prop, replacement) {
  if (!target || (typeof target !== 'object' && typeof target !== 'function')) return false;
  const desc = Object.getOwnPropertyDescriptor(target, prop);
  if (desc && desc.configurable === false && desc.writable === false) {
    return true;
  }
  try {
    Object.defineProperty(target, prop, {
      value: replacement,
      writable: false,
      configurable: false,
      enumerable: desc ? Boolean(desc.enumerable) : false
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Layer 11: Pre-Load Lockdown (--import arixshield/bootstrap-lock)
 * Locks process.binding, process._linkedBinding, process.dlopen, and
 * Module._extensions['.node'] as non-configurable/frozen deny traps.
 *
 * Accepts explicit targetProcess/targetModule so tests can verify lockdown
 * semantics without mutating the shared test-runner process globals.
 */
export function lockNativeEscapeHatches({
  targetProcess = process,
  targetModule = Module,
  lockBinding = true,
  lockLinkedBinding = true,
  lockDlopen = true,
  lockNativeExtension = true
} = {}) {
  const locked = [];

  if (lockBinding && targetProcess) {
    if (lockProperty(targetProcess, 'binding', makeDenyTrap('process.binding'))) {
      locked.push('process.binding');
    }
  }
  if (lockLinkedBinding && targetProcess) {
    if (lockProperty(targetProcess, '_linkedBinding', makeDenyTrap('process._linkedBinding'))) {
      locked.push('process._linkedBinding');
    }
  }
  if (lockDlopen && targetProcess) {
    if (lockProperty(targetProcess, 'dlopen', makeDenyTrap('process.dlopen'))) {
      locked.push('process.dlopen');
    }
  }
  if (lockNativeExtension && targetModule && targetModule._extensions && typeof targetModule._extensions === 'object') {
    if (lockProperty(targetModule._extensions, '.node', makeDenyTrap("Module._extensions['.node']"))) {
      locked.push("Module._extensions['.node']");
    }
  }

  if (targetProcess === process && targetModule === Module) {
    bootstrapLocked = true;
  }

  return Object.freeze({
    locked: Object.freeze(locked),
    count: locked.length
  });
}


/**
 * Verifies whether Node.js was started with --disable-proto=throw (or delete)
 * to eliminate V8 Object.prototype.__proto__ gadget paths at startup.
 */
export function verifyDisableProtoFlag({ execArgv = process.execArgv, strict = false } = {}) {
  const args = Array.isArray(execArgv) ? execArgv.map(String) : [];
  const hasThrow = args.some((a) => a === '--disable-proto=throw');
  const hasDelete = args.some((a) => a === '--disable-proto=delete');
  const protoDesc = Object.getOwnPropertyDescriptor(Object.prototype, '__proto__');
  const runtimeDisabled = !protoDesc || (typeof protoDesc.set === 'function' && (() => {
    try { const o = {}; o.__proto__ = {}; return false; } catch { return true; }
  })());
  const ok = hasThrow || hasDelete || runtimeDisabled;
  if (strict && !ok) {
    const err = new Error('ArixShield bootstrap-lock requires Node.js --disable-proto=throw in strict mode.');
    err.code = 'ARIX_DISABLE_PROTO_REQUIRED';
    throw err;
  }
  return Object.freeze({
    ok,
    mode: hasThrow ? 'throw' : (hasDelete ? 'delete' : (runtimeDisabled ? 'runtime-disabled' : 'enabled')),
    recommendedFlag: '--disable-proto=throw'
  });
}

/**
 * Freezes critical intrinsic prototypes (Object.prototype, Array.prototype)
 * or supplied target prototypes so prototype-pollution writes throw in strict mode.
 */
export function freezeCriticalPrototypes({
  targets = [Object.prototype, Array.prototype]
} = {}) {
  const frozen = [];
  for (const target of targets) {
    if (!target || (typeof target !== 'object' && typeof target !== 'function')) continue;
    try {
      Object.freeze(target);
      if (Object.isFrozen(target)) frozen.push(target.constructor?.name ? `${target.constructor.name}.prototype` : 'prototype');
    } catch {}
  }
  return Object.freeze({ frozen: Object.freeze(frozen), count: frozen.length });
}

export function isBootstrapLocked() {
  return bootstrapLocked;
}

// Automatically engage when loaded via `ARIX_BOOTSTRAP_LOCK=1 node --import arixshield/bootstrap-lock app.js`
export function registerPreImportLockdown({ freezeWrappers = true, registerEsmLoader = true, freezePrototypes = false, requireDisableProto = false } = {}) {
  const disableProto = verifyDisableProtoFlag({ strict: requireDisableProto });
  const native = lockNativeEscapeHatches();
  const prototypes = freezePrototypes ? freezeCriticalPrototypes() : Object.freeze({ frozen: Object.freeze([]), count: 0 });
  const runtime = installRuntimeInstrumentation({ freezeWrappers });
  let esmHookRegistered = false;
  if (registerEsmLoader && typeof Module.register === 'function') {
    try {
      Module.register(new URL('./runtime-loader.mjs', import.meta.url));
      esmHookRegistered = true;
    } catch {}
  }
  return Object.freeze({ native, disableProto, prototypes, allowedHosts: [...runtime.allowedHosts], esmSynced: runtime.esmSynced, esmHookRegistered });
}

export { installRuntimeInstrumentation, extractAutoAllowedHosts, inspectDnsHostname };

// Automatically engage when loaded via `ARIX_BOOTSTRAP_LOCK=1 node --import arixshield/bootstrap-lock app.js`
if (process.env.ARIX_BOOTSTRAP_LOCK === '1') {
  registerPreImportLockdown({ freezeWrappers: true });
}
