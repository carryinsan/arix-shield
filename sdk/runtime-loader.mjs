/**
 * Node.js 20.6+ / 22+ ESM loader hook registered via module.register().
 * Ensures builtin ESM named imports (e.g. `import { spawn, spawnSync } from 'node:child_process'`,
 * `import { connect, createConnection } from 'node:net'`) route through ArixShield's
 * synchronized builtin exports rather than bypassing default-export instrumentation.
 */
const GUARDED_BUILTINS = new Set([
  'node:child_process',
  'child_process',
  'node:net',
  'net',
  'node:tls',
  'tls',
  'node:dns',
  'dns',
  'node:fs',
  'fs',
  'node:fs/promises',
  'fs/promises',
  'node:vm',
  'vm',
  'undici'
]);

export async function resolve(specifier, context, nextResolve) {
  return nextResolve(specifier, context);
}

export async function load(url, context, nextLoad) {
  const result = await nextLoad(url, context);
  if (GUARDED_BUILTINS.has(url)) {
    // Builtin modules are loaded via Node's internal builtin loader;
    // Module.syncBuiltinESMExports() in sdk/runtime-hooks.js keeps their live
    // ESM named-export bindings synchronized with the frozen guarded wrappers.
    return result;
  }
  return result;
}
