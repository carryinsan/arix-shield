/**
 * Zero-dependency lexical + scope-aware token-stream auditor for direct/aliased
 * database client construction and dynamic driver imports in api/ and sdk/.
 */

export function lexicalMask(source) {
  let out = '';
  let i = 0;
  let state = 'code';
  let quote = '';
  let escaped = false;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (state === 'line') {
      if (ch === '\n') { state = 'code'; out += '\n'; } else out += ' ';
      i++;
      continue;
    }
    if (state === 'block') {
      if (ch === '*' && next === '/') { out += '  '; i += 2; state = 'code'; }
      else { out += ch === '\n' ? '\n' : ' '; i++; }
      continue;
    }
    if (state === 'string') {
      out += ch === '\n' ? '\n' : ' ';
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) state = 'code';
      i++;
      continue;
    }
    if (ch === '/' && next === '/') { out += '  '; i += 2; state = 'line'; continue; }
    if (ch === '/' && next === '*') { out += '  '; i += 2; state = 'block'; continue; }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; state = 'string'; out += ' '; i++; continue; }
    out += ch;
    i++;
  }
  return out;
}

export function tokenizeJsCode(source) {
  const masked = lexicalMask(source);
  const tokens = [];
  const re = /[A-Za-z_$][\w$]*|\d+(?:\.\d+)?|[(){}[\].,;:?=]/g;
  let match;
  while ((match = re.exec(masked)) !== null) {
    tokens.push(match[0]);
  }
  return tokens;
}

const RESTRICTED_DRIVER_MODULES = new Set([
  '@prisma/client',
  'pg',
  'mysql',
  'mysql2',
  'mysql2/promise',
  'mongodb'
]);

const BASE_CLIENT_CTORS = new Set(['PrismaClient', 'Pool', 'MongoClient']);
const BASE_DRIVER_NAMESPACES = new Set(['pg', 'mysql', 'mysql2', 'mongodb']);

/**
 * Audits JS source for direct, aliased, destructured, or dynamically imported
 * database driver construction outside reviewed tenant-scope adapters.
 */
export function auditJsSourceForDirectDb(source) {
  const hits = new Set();
  const tokens = tokenizeJsCode(source);
  const ctorAliases = new Set(BASE_CLIENT_CTORS);
  const nsAliases = new Set(BASE_DRIVER_NAMESPACES);

  // 1. Scan raw source (outside comments) for dynamic import('pg') / require('pg')
  const commentFree = source
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/(^|[^:\\])\/\/[^\n]*/g, '$1 ');
  const dynImportRe = /\b(?:import|require)\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  let m;
  while ((m = dynImportRe.exec(commentFree)) !== null) {
    const mod = m[1].trim();
    if (RESTRICTED_DRIVER_MODULES.has(mod)) {
      hits.add(`DYNAMIC_DB_IMPORT:${mod}`);
    }
  }

  // 2. Scan ESM static imports for aliased constructors or namespace bindings
  // e.g. import { PrismaClient as DB } from '@prisma/client'
  //      import * as PgMod from 'pg'
  const staticImportRe = /\bimport\s+([\s\S]*?)\s+from\s+['"]([^'"]+)['"]/g;
  while ((m = staticImportRe.exec(commentFree)) !== null) {
    const clause = m[1];
    const mod = m[2].trim();
    if (!RESTRICTED_DRIVER_MODULES.has(mod)) continue;
    const nsMatch = clause.match(/\*\s+as\s+([A-Za-z_$][\w$]*)/);
    if (nsMatch) nsAliases.add(nsMatch[1]);
    const defaultMatch = clause.match(/^([A-Za-z_$][\w$]*)/);
    if (defaultMatch && defaultMatch[1] !== 'type') nsAliases.add(defaultMatch[1]);
    const namedBlock = clause.match(/\{([\s\S]*?)\}/);
    if (namedBlock) {
      for (const spec of namedBlock[1].split(',')) {
        const parts = spec.trim().split(/\s+as\s+/);
        const imported = parts[0]?.trim();
        const local = (parts[1] || parts[0])?.trim();
        if (imported && local && BASE_CLIENT_CTORS.has(imported)) {
          ctorAliases.add(local);
        }
      }
    }
  }

  // 3. Propagate variable aliases & destructuring in token stream:
  //    const DB = PrismaClient;  const P = pg.Pool;  const { Pool: MyPool } = pg;
  for (let pass = 0; pass < 2; pass++) {
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      // const/let/var Alias = KnownCtor
      if ((t === 'const' || t === 'let' || t === 'var') && tokens[i + 2] === '=') {
        const lhs = tokens[i + 1];
        const rhs = tokens[i + 3];
        if (ctorAliases.has(rhs)) ctorAliases.add(lhs);
        if (nsAliases.has(rhs)) {
          if (tokens[i + 4] === '.' && BASE_CLIENT_CTORS.has(tokens[i + 5])) {
            ctorAliases.add(lhs);
          } else {
            nsAliases.add(lhs);
          }
        }
      }
      // const { Pool: MyPool } = pg  or  const { PrismaClient } = mod
      if ((t === 'const' || t === 'let' || t === 'var') && tokens[i + 1] === '{') {
        let j = i + 2;
        const pairs = [];
        while (j < tokens.length && tokens[j] !== '}') {
          if (tokens[j] === ',') { j++; continue; }
          if (tokens[j + 1] === ':') {
            pairs.push([tokens[j], tokens[j + 2]]);
            j += 3;
          } else {
            pairs.push([tokens[j], tokens[j]]);
            j += 1;
          }
        }
        if (tokens[j] === '}' && tokens[j + 1] === '=' && nsAliases.has(tokens[j + 2])) {
          for (const [origName, localName] of pairs) {
            if (BASE_CLIENT_CTORS.has(origName) && localName) ctorAliases.add(localName);
          }
        }
      }
    }
  }

  // 4. Detect direct or aliased constructor / factory invocations
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === 'new' && ctorAliases.has(tokens[i + 1]) && tokens[i + 2] === '(') {
      hits.add(`DB_CLIENT_CTOR:${tokens[i + 1]}`);
    }
    if (t === 'new' && nsAliases.has(tokens[i + 1]) && tokens[i + 2] === '.' && ctorAliases.has(tokens[i + 3]) && tokens[i + 4] === '(') {
      hits.add(`DB_NS_CTOR:${tokens[i + 1]}.${tokens[i + 3]}`);
    }
    if (nsAliases.has(t) && tokens[i + 1] === '.' && (tokens[i + 2] === 'createPool' || tokens[i + 2] === 'createConnection') && tokens[i + 3] === '(') {
      hits.add(`DB_FACTORY:${t}.${tokens[i + 2]}`);
    }
    if (ctorAliases.has(t) && t.toLowerCase().includes('mongo') && tokens[i + 1] === '.' && tokens[i + 2] === 'connect' && tokens[i + 3] === '(') {
      hits.add(`MONGO_CONNECT:${t}`);
    }
  }

  return [...hits];
}
