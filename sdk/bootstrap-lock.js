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

export function isBootstrapLocked() {
  return bootstrapLocked;
}

// Automatically engage when loaded via `ARIX_BOOTSTRAP_LOCK=1 node --import arixshield/bootstrap-lock app.js`
export function registerPreImportLockdown({ freezeWrappers = true, registerEsmLoader = true } = {}) {
  const native = lockNativeEscapeHatches();
  const runtime = installRuntimeInstrumentation({ freezeWrappers });
  let esmHookRegistered = false;
  if (registerEsmLoader && typeof Module.register === 'function') {
    try {
      Module.register(new URL('./runtime-loader.mjs', import.meta.url));
      esmHookRegistered = true;
    } catch {}
  }
  return Object.freeze({ native, allowedHosts: [...runtime.allowedHosts], esmSynced: runtime.esmSynced, esmHookRegistered });
}

export { installRuntimeInstrumentation, extractAutoAllowedHosts, inspectDnsHostname };

// Automatically engage when loaded via `ARIX_BOOTSTRAP_LOCK=1 node --import arixshield/bootstrap-lock app.js`
if (process.env.ARIX_BOOTSTRAP_LOCK === '1') {
  registerPreImportLockdown({ freezeWrappers: true });
}
