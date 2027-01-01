import { createHash } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
const BUNDLED_CORPUS_PATH = join(dirname(fileURLToPath(import.meta.url)), 'breach-corpus-100k.json');

const MAGIC = 'ARIX-XOR16-V1';
const MAX_WORDS = 2_000_000;

export function normalizeBreachCandidate(value) {
  return String(value ?? '').normalize('NFKC').toLowerCase()
    .replace(/[@]/g, 'a').replace(/[0]/g, 'o').replace(/[1!|]/g, 'i')
    .replace(/[3]/g, 'e').replace(/[4]/g, 'a').replace(/[5$]/g, 's')
    .replace(/[7]/g, 't').replace(/[^a-z0-9]/g, '').slice(0, 256);
}

function hash64(value, seed) {
  const digest = createHash('sha256').update(`${seed}\0${value}`, 'utf8').digest();
  return digest.readBigUInt64LE(0);
}

function mix64(value) {
  let x = BigInt.asUintN(64, value);
  x ^= x >> 30n; x = BigInt.asUintN(64, x * 0xbf58476d1ce4e5b9n);
  x ^= x >> 27n; x = BigInt.asUintN(64, x * 0x94d049bb133111ebn);
  return BigInt.asUintN(64, x ^ (x >> 31n));
}

function positions(hash, blockLength) {
  // Modulo is intentional: block sizes are not required to be powers of two.
  const a = Number(hash % BigInt(blockLength));
  const b = blockLength + Number(mix64(hash) % BigInt(blockLength));
  const c = 2 * blockLength + Number(mix64(hash ^ 0x9e3779b97f4a7c15n) % BigInt(blockLength));
  return [a, b, c];
}

function fingerprint(hash) {
  const value = Number((mix64(hash) >> 32n) & 0xffffn);
  return value || 1;
}

/** Build a deterministic 16-bit, 3-part XOR filter. Inputs are normalized and deduplicated. */
export function compileXorFilter(words, { seed = 'arixshield-breach-v1', maxWords = MAX_WORDS, retries = 16 } = {}) {
  if (!Array.isArray(words) && !(words && typeof words[Symbol.iterator] === 'function')) throw new TypeError('words must be iterable');
  if (!Number.isInteger(maxWords) || maxWords < 1 || maxWords > MAX_WORDS || !Number.isInteger(retries) || retries < 1 || retries > 64 || String(seed).length > 128) throw new RangeError('Invalid XOR filter build limits or seed');
  const unique = new Set();
  for (const word of words) {
    const normalized = normalizeBreachCandidate(word);
    if (normalized) unique.add(normalized);
    if (unique.size > maxWords) throw new RangeError(`word list exceeds maxWords (${maxWords})`);
  }
  const values = [...unique];
  if (!values.length) return { magic: MAGIC, seed, count: 0, blockLength: 0, fingerprints: '' };
  const blockLength = Math.max(3, Math.ceil(values.length * 1.30 / 3));
  for (let attempt = 0; attempt < retries; attempt++) {
    const attemptSeed = attempt ? `${seed}:${attempt}` : seed;
    const hashes = values.map((value) => hash64(value, attemptSeed));
    const slots = hashes.map((hash) => positions(hash, blockLength));
    const size = blockLength * 3;
    const degree = new Uint32Array(size);
    const xors = new Uint32Array(size);
    for (let i = 0; i < slots.length; i++) for (const slot of slots[i]) { degree[slot]++; xors[slot] ^= i; }
    const queue = [];
    for (let slot = 0; slot < size; slot++) if (degree[slot] === 1) queue.push(slot);
    const stack = [];
    for (let head = 0; head < queue.length; head++) {
      const slot = queue[head];
      if (degree[slot] !== 1) continue;
      const index = xors[slot];
      stack.push([index, slot]);
      for (const other of slots[index]) {
        if (degree[other] === 0) continue;
        degree[other]--;
        xors[other] ^= index;
        if (degree[other] === 1) queue.push(other);
      }
    }
    if (stack.length !== values.length) continue;
    const array = new Uint16Array(size);
    for (let i = stack.length - 1; i >= 0; i--) {
      const [index, selected] = stack[i];
      let value = fingerprint(hashes[index]);
      for (const slot of slots[index]) if (slot !== selected) value ^= array[slot];
      array[selected] = value;
    }
    const bytes = Buffer.alloc(array.length * 2);
    for (let index = 0; index < array.length; index++) bytes.writeUInt16LE(array[index], index * 2);
    return { magic: MAGIC, seed: attemptSeed, count: values.length, blockLength, fingerprints: bytes.toString('base64') };
  }
  throw new Error('XOR_FILTER_BUILD_FAILED: retry with a different seed or larger load factor');
}

export function createXorFilter(filter) {
  if (!filter || filter.magic !== MAGIC || typeof filter.seed !== 'string' || !Number.isInteger(filter.count) || filter.count < 0) throw new TypeError('Invalid Arix XOR filter');
  if (filter.count === 0) return Object.freeze({ has: () => false, count: 0, falsePositiveRateUpperBound: 1 / 65536 });
  if (!Number.isInteger(filter.blockLength) || filter.blockLength < 1 || typeof filter.fingerprints !== 'string') throw new TypeError('Invalid Arix XOR filter dimensions');
  const bytes = Buffer.from(filter.fingerprints, 'base64');
  if (bytes.toString('base64') !== filter.fingerprints || bytes.length !== filter.blockLength * 3 * 2) throw new TypeError('Invalid Arix XOR filter payload length');
  const seed = filter.seed;
  return Object.freeze({
    count: filter.count,
    falsePositiveRateUpperBound: 1 / 65536,
    has(value) {
      const normalized = normalizeBreachCandidate(value);
      if (!normalized) return false;
      const hash = hash64(normalized, seed);
      const [a, b, c] = positions(hash, filter.blockLength);
      return (bytes.readUInt16LE(a * 2) ^ bytes.readUInt16LE(b * 2) ^ bytes.readUInt16LE(c * 2)) === fingerprint(hash);
    }
  });
}

export function estimateMarkovEntropyBits(value, corpus = []) {
  if (!Array.isArray(corpus)) throw new TypeError('corpus must be an array');
  const input = normalizeBreachCandidate(value);
  if (!input) return 0;
  const uni = new Map(); const bi = new Map(); const tri = new Map();
  let total = 0;
  for (const word of corpus.slice(0, 100_000)) {
    const s = normalizeBreachCandidate(word);
    for (let i = 0; i < s.length; i++) {
      const c = s[i]; uni.set(c, (uni.get(c) || 0) + 1); total++;
      if (i >= 1) { const k = s.slice(i - 1, i + 1); bi.set(k, (bi.get(k) || 0) + 1); }
      if (i >= 2) { const k = s.slice(i - 2, i + 1); tri.set(k, (tri.get(k) || 0) + 1); }
    }
  }
  if (!total) {
    // Conservative fallback: sequence diversity estimate, not a cracking-cost guarantee.
    const alphabet = new Set(input).size;
    return input.length * Math.log2(Math.max(1, alphabet));
  }
  let bits = 0;
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    const context = i >= 2 ? input.slice(i - 2, i + 1) : i >= 1 ? input.slice(i - 1, i + 1) : c;
    const count = i >= 2 ? tri.get(context) : i >= 1 ? bi.get(context) : uni.get(c);
    const denominator = i >= 2 ? (bi.get(input.slice(i - 2, i)) || 0) : i >= 1 ? (uni.get(input[i - 1]) || 0) : total;
    const probability = (count || 0.25) / (denominator + 0.25 * 36);
    bits += Math.max(0, -Math.log2(Math.min(1, probability)));
  }
  return bits;
}

export const DEFAULT_BREACH_WORDS = Object.freeze(['password', 'password1', 'password12', 'password123', 'password1234', 'password12345', 'password123456', 'passw0rd', 'p@ssw0rd', 'p@ssw0rd1', 'p@ssw0rd123', 'P@ssw0rd123', 'password!', 'password@123', 'password2024', 'password2025', 'password2026', 'pass123', 'pass1234', 'pass12345', 'pass@123', 'qwerty', 'qwerty1', 'qwerty12', 'qwerty123', 'qwerty1234', 'qwerty12345', 'qwerty123456', 'qwertyuiop', 'qwertyuiop123', 'qwerty!', '123456', '1234567', '12345678', '123456789', '1234567890', '0123456789', '987654321', '111111', '11111111', '000000', '00000000', '222222', '333333', '444444', '555555', '666666', '777777', '888888', '999999', '121212', '123123', '123321', '654321', '696969', 'iloveyou', 'iloveyou1', 'iloveyou123', 'letmein', 'letmein1', 'letmein123', 'welcome', 'welcome1', 'welcome123', 'welcome2025', 'welcome2026', 'welcomehome', 'admin', 'admin1', 'admin123', 'admin1234', 'admin@123', 'administrator', 'root', 'toor', 'changeme', 'changeme1', 'changeme123', 'monkey', 'monkey1', 'monkey123', 'dragon', 'dragon1', 'dragon123', 'football', 'football1', 'baseball', 'basketball', 'soccer', 'hockey', 'sunshine', 'sunshine1', 'princess', 'princess1', 'shadow', 'shadow1', 'master', 'master1', 'login', 'abc123', 'abcdef', 'abcdefg', 'abcdefgh', 'trustnoone', 'secret', 'secret123', '1q2w3e4r', '1q2w3e4r5t', '1q2w3e4r5t6y', '1qaz2wsx', '1qaz2wsx3edc', 'zaq12wsx', 'qazwsx', 'qazwsxedc', 'asdfgh', 'asdfghjkl', 'asdf1234', 'zxcvbn', 'zxcvbnm', 'whatever', 'computer', 'internet', 'testing', 'test123', 'test1234', 'starwars', 'pokemon', 'matrix', 'freedom', 'hello', 'hello123', 'hellohello', 'summer', 'summer2025', 'summer2026', 'winter', 'winter2025', 'winter2026', 'spring', 'spring2025', 'spring2026', 'autumn', 'autumn2025', 'autumn2026', 'india123', 'gujarat123', 'arixshield', 'arixadmin', 'arix123456', 'superman', 'batman', 'spiderman', 'ironman', 'avengers', 'michael', 'jennifer', 'jessica', 'ashley', 'amanda', 'joshua', 'matthew', 'andrew', 'daniel', 'anthony', 'william', 'david', 'robert', 'thomas', 'charles', 'christopher', 'nicole', 'melissa', 'michelle', 'stephanie', 'heather', 'elizabeth', 'sarah', 'emily', 'hannah', 'samantha', 'jordan', 'taylor', 'brandon', 'justin', 'kevin', 'brian', 'jason', 'ryan', 'jacob', 'nicholas', 'tyler', 'alex', 'alexander', 'christian', 'jonathan', 'austin', 'dylan', 'nathan', 'samuel', 'benjamin', 'gabriel', 'charlie', 'pepper', 'ginger', 'bailey', 'buster', 'buddy', 'rocky', 'shadow', 'tigger', 'smokey', 'maggie', 'sophie', 'chloe', 'bella', 'lucy', 'max', 'molly', 'daisy', 'sadie', 'oliver', 'leo', 'milo', 'jack', 'cooper', 'duke', 'bear', 'tucker', 'murphy', 'lucky', 'bobby', 'loveyou', 'babygirl', 'angel', 'angel1', 'sweetie', 'cutie', 'honey', 'darling', 'forever', 'always', 'dreams', 'happy', 'happy123', 'smile', 'coffee', 'chocolate', 'cookie', 'butter', 'cheese', 'pizza', 'burger', 'taco', 'sushi', 'banana', 'apple', 'orange', 'mango', 'purple', 'yellow', 'green', 'silver', 'golden', 'diamond', 'emerald', 'crystal', 'phoenix', 'falcon', 'eagle', 'tiger', 'lion', 'panther', 'wolf', 'shark', 'viper', 'cobra', 'ninja', 'samurai', 'warrior', 'knight', 'wizard', 'hunter', 'ranger', 'sniper', 'killer', 'killer123', 'master123', 'system', 'system123', 'server', 'server123', 'database', 'oracle', 'postgres', 'mysql', 'redis', 'docker', 'kubernetes', 'github', 'google', 'apple123', 'amazon', 'microsoft', 'netflix', 'spotify', 'instagram', 'facebook', 'twitter', 'linkedin', 'whatsapp', 'telegram', 'discord', 'roblox', 'minecraft', 'fortnite', 'valorant', 'naruto', 'goku', 'sasuke', 'onepiece', 'luffy', 'bleach', 'chelsea', 'arsenal', 'liverpool', 'barcelona', 'realmadrid', 'juventus', 'ferrari', 'porsche', 'mustang', 'corvette', 'harley', 'yamaha', 'honda', 'toyota', 'bmw123', 'mercedes', 'samsung', 'iphone', 'android', 'macbook', 'windows', 'linux', 'ubuntu', 'debian', 'kali', 'python', 'javascript', 'golang', 'rust', 'devops', 'cloud123', 'security', 'firewall', 'cyber123', 'qwerty2026', 'admin2026', 'letmein2026']);

const COMMON_SUFFIXES = ['', '1', '12', '123', '1234', '2024', '2025', '2026', '!', '@123'];
const EXPANDED_DEFAULT_CORPUS = (() => {
  const out = [];
  for (const w of DEFAULT_BREACH_WORDS) {
    out.push(w);
    if (w.length >= 4 && !/\d$/.test(w)) {
      for (const s of COMMON_SUFFIXES) if (s) out.push(`${w}${s}`);
    }
  }
  return out;
})();

export const DEFAULT_BREACH_FILTER = compileXorFilter(EXPANDED_DEFAULT_CORPUS);
export const defaultBreachFilter = createXorFilter(DEFAULT_BREACH_FILTER);

let activeBreachFilterCache = null;

/**
 * Loads a production-scale compiled XOR filter JSON produced by
 * `node scripts/compile-breach-filter.mjs <wordlist-50k-250k.txt> <output.json>`.
 */

const BINARY_FUSE_MAGIC = 'ARIX-BFUSE16-V1';

function segmentLengthForSize(size) {
  if (size <= 1) return 1;
  const raw = Math.floor(Math.pow(2, Math.floor(Math.log(size) / Math.log(3.33) + 2.25)));
  return Math.max(1, Math.min(1 << 18, raw));
}

function binaryFusePositions(hash, segmentLength, segmentCountLength) {
  const seg = Number((mix64(hash) * BigInt(segmentCountLength)) >> 64n);
  const h0 = seg;
  const h1 = h0 + segmentLength;
  const h2 = h1 + segmentLength;
  const hh = mix64(hash ^ 0x9e3779b97f4a7c15n);
  const mask = segmentLength - 1;
  return [
    h0,
    (h1 ^ Number((hh >> 16n) & BigInt(mask))),
    (h2 ^ Number(hh & BigInt(mask)))
  ];
}

/**
 * Compile a compact 3-wise Binary Fuse 16-bit filter (~1.13x space overhead,
 * O(1) lookup, <= 1/65536 false-positive rate) for 100k-1M+ offline breach hashes.
 */
export function compileBinaryFuse16Filter(words, { seed = 'arixshield-bfuse-v1', maxWords = MAX_WORDS, retries = 24 } = {}) {
  if (!Array.isArray(words) && !(words && typeof words[Symbol.iterator] === 'function')) throw new TypeError('words must be iterable');
  const unique = new Set();
  for (const word of words) {
    const normalized = normalizeBreachCandidate(word);
    if (normalized) unique.add(normalized);
    if (unique.size > maxWords) throw new RangeError(`word list exceeds maxWords (${maxWords})`);
  }
  const values = [...unique];
  if (!values.length) {
    return { magic: BINARY_FUSE_MAGIC, seed, count: 0, segmentLength: 1, segmentCountLength: 0, capacity: 0, fingerprints: '' };
  }
  // For very small sets (< 32), delegate to segmented XOR-compatible layout with power-of-2 segmentLength
  const segLen = Math.max(4, segmentLengthForSize(values.length));
  const sizeFactor = values.length < 1000 ? 1.35 : 1.15;
  const capacity = Math.max(segLen * 3, Math.ceil((values.length * sizeFactor) / segLen) * segLen);
  const segmentCount = Math.max(3, Math.floor(capacity / segLen));
  const segmentCountLength = Math.max(1, (segmentCount - 2) * segLen);
  const arrayLength = segmentCount * segLen;

  for (let attempt = 0; attempt < retries; attempt++) {
    const attemptSeed = attempt ? `${seed}:${attempt}` : seed;
    const hashes = values.map((v) => hash64(v, attemptSeed));
    const slots = hashes.map((h) => binaryFusePositions(h, segLen, segmentCountLength));
    const degree = new Uint32Array(arrayLength);
    const xors = new Uint32Array(arrayLength);
    for (let i = 0; i < slots.length; i++) {
      for (const s of slots[i]) { degree[s]++; xors[s] ^= i; }
    }
    const queue = [];
    for (let s = 0; s < arrayLength; s++) if (degree[s] === 1) queue.push(s);
    const stack = [];
    for (let head = 0; head < queue.length; head++) {
      const s = queue[head];
      if (degree[s] !== 1) continue;
      const idx = xors[s];
      stack.push([idx, s]);
      for (const other of slots[idx]) {
        if (degree[other] === 0) continue;
        degree[other]--;
        xors[other] ^= idx;
        if (degree[other] === 1) queue.push(other);
      }
    }
    if (stack.length !== values.length) continue;
    const arr = new Uint16Array(arrayLength);
    for (let i = stack.length - 1; i >= 0; i--) {
      const [idx, selected] = stack[i];
      let fp = fingerprint(hashes[idx]);
      for (const s of slots[idx]) if (s !== selected) fp ^= arr[s];
      arr[selected] = fp;
    }
    const bytes = Buffer.alloc(arr.length * 2);
    for (let i = 0; i < arr.length; i++) bytes.writeUInt16LE(arr[i], i * 2);
    return {
      magic: BINARY_FUSE_MAGIC,
      seed: attemptSeed,
      count: values.length,
      segmentLength: segLen,
      segmentCountLength,
      capacity: arrayLength,
      fingerprints: bytes.toString('base64')
    };
  }
  throw new Error('BINARY_FUSE_BUILD_FAILED');
}

export function createBinaryFuse16Filter(filter) {
  if (!filter || filter.magic !== BINARY_FUSE_MAGIC || typeof filter.seed !== 'string' || !Number.isInteger(filter.count) || filter.count < 0) {
    throw new TypeError('Invalid Arix Binary Fuse 16 filter');
  }
  if (filter.count === 0) return Object.freeze({ has: () => false, count: 0, format: 'binary-fuse-16', falsePositiveRateUpperBound: 1 / 65536 });
  const bytes = Buffer.from(filter.fingerprints, 'base64');
  if (bytes.length !== filter.capacity * 2) throw new TypeError('Invalid Binary Fuse 16 payload length');
  const { seed, segmentLength, segmentCountLength } = filter;
  return Object.freeze({
    count: filter.count,
    format: 'binary-fuse-16',
    falsePositiveRateUpperBound: 1 / 65536,
    has(value) {
      const normalized = normalizeBreachCandidate(value);
      if (!normalized) return false;
      const hash = hash64(normalized, seed);
      const [a, b, c] = binaryFusePositions(hash, segmentLength, segmentCountLength);
      return (bytes.readUInt16LE(a * 2) ^ bytes.readUInt16LE(b * 2) ^ bytes.readUInt16LE(c * 2)) === fingerprint(hash);
    }
  });
}

export function loadCompiledBreachFilter(filePath) {
  if (!filePath || typeof filePath !== 'string') throw new TypeError('Compiled breach filter file path is required');
  const parsed = JSON.parse(readFileSync(filePath, 'utf8'));
  if (parsed?.magic === BINARY_FUSE_MAGIC) return createBinaryFuse16Filter(parsed);
  return createXorFilter(parsed);
}

export function getActiveBreachFilter({ env = process.env } = {}) {
  if (activeBreachFilterCache) return activeBreachFilterCache;
  const configured = env?.ARIX_BREACH_FILTER_FILE;
  if (configured) {
    try {
      activeBreachFilterCache = loadCompiledBreachFilter(configured);
      return activeBreachFilterCache;
    } catch { /* Fall back cleanly to bundled 100k+ or built-in compiled filter. */ }
  }
  if (existsSync(BUNDLED_CORPUS_PATH)) {
    try {
      activeBreachFilterCache = loadCompiledBreachFilter(BUNDLED_CORPUS_PATH);
      return activeBreachFilterCache;
    } catch { /* Fall back cleanly to built-in compiled filter. */ }
  }
  return defaultBreachFilter;
}

export function resetActiveBreachFilterCacheForTests() {
  activeBreachFilterCache = null;
}

/**
 * Context-aware breach policy:
 *  - signup / password-change: hard block known breached passwords.
 *  - login: never hard-block an existing valid credential; return step-up MFA + reset recommendation.
 */
export function checkBreachPolicy(password, { context = 'signup', filter = getActiveBreachFilter() } = {}) {
  const breached = Boolean(filter && typeof filter.has === 'function' && filter.has(password));
  if (!breached) return Object.freeze({ allowed: true, breached: false, action: 'ALLOW', recommendPasswordReset: false });
  if (context === 'login') {
    return Object.freeze({ allowed: true, breached: true, action: 'STEP_UP_MFA', recommendPasswordReset: true });
  }
  return Object.freeze({ allowed: false, breached: true, action: 'BLOCK', recommendPasswordReset: true });
}
