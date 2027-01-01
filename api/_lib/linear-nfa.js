/**
 * ArixShield Linear-Time Thompson / Pike-NFA Regular Expression Engine
 *
 * Guarantees O(n * m) worst-case matching time (immune to catastrophic
 * backtracking / ReDoS) with hard per-evaluation step and time budgets.
 * Zero external dependencies.
 */

const OP = Object.freeze({
  CHAR: 1,
  ANY: 2,
  CLASS: 3,
  SPLIT: 4,
  JMP: 5,
  MATCH: 6,
  BOL: 7,
  EOL: 8,
  WORD_BOUNDARY: 9
});

function isWordChar(code) {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95;
}

function makeCharClass(ranges, negated, ignoreCase) {
  return {
    test(code) {
      let matched = false;
      const c = ignoreCase && code >= 65 && code <= 90 ? code + 32 : code;
      for (let i = 0; i < ranges.length; i++) {
        const r = ranges[i];
        if (typeof r === 'function') {
          if (r(code)) { matched = true; break; }
        } else if (c >= r[0] && c <= r[1]) {
          matched = true;
          break;
        }
      }
      return negated ? !matched : matched;
    }
  };
}

function shorthandPred(ch) {
  if (ch === 'd') return (c) => c >= 48 && c <= 57;
  if (ch === 'D') return (c) => !(c >= 48 && c <= 57);
  if (ch === 'w') return isWordChar;
  if (ch === 'W') return (c) => !isWordChar(c);
  if (ch === 's') return (c) => c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 11 || c === 0xa0;
  if (ch === 'S') return (c) => !(c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 11 || c === 0xa0);
  return null;
}

function parsePatternToAst(source, ignoreCase) {
  let pos = 0;
  const len = source.length;

  function parseAlternation() {
    const branches = [parseConcat()];
    while (pos < len && source[pos] === '|') {
      pos++;
      branches.push(parseConcat());
    }
    return branches.length === 1 ? branches[0] : { type: 'alt', branches };
  }

  function parseConcat() {
    const items = [];
    while (pos < len && source[pos] !== ')' && source[pos] !== '|') {
      items.push(parseQuantified());
    }
    return items.length === 1 ? items[0] : { type: 'seq', items };
  }

  function parseQuantified() {
    const atom = parseAtom();
    if (pos >= len) return atom;
    const ch = source[pos];
    if (ch === '*' || ch === '+' || ch === '?') {
      pos++;
      if (pos < len && source[pos] === '?') pos++; // non-greedy marker (same acceptance language for search)
      return { type: 'quant', op: ch, atom };
    }
    if (ch === '{') {
      const save = pos;
      pos++;
      let minStr = '';
      while (pos < len && source[pos] >= '0' && source[pos] <= '9') minStr += source[pos++];
      let maxStr = minStr;
      let hasComma = false;
      if (pos < len && source[pos] === ',') {
        hasComma = true;
        pos++;
        maxStr = '';
        while (pos < len && source[pos] >= '0' && source[pos] <= '9') maxStr += source[pos++];
      }
      if (minStr.length > 0 && pos < len && source[pos] === '}') {
        pos++;
        if (pos < len && source[pos] === '?') pos++;
        const min = Math.min(256, Number.parseInt(minStr, 10));
        const max = hasComma ? (maxStr.length ? Math.min(256, Number.parseInt(maxStr, 10)) : Infinity) : min;
        return { type: 'repeat', min, max, atom };
      }
      pos = save;
    }
    return atom;
  }

  function parseClass() {
    pos++; // skip '['
    let negated = false;
    if (pos < len && source[pos] === '^') { negated = true; pos++; }
    const ranges = [];
    while (pos < len && source[pos] !== ']') {
      let startCode;
      if (source[pos] === '\\' && pos + 1 < len) {
        pos++;
        const esc = source[pos++];
        const pred = shorthandPred(esc);
        if (pred) { ranges.push(pred); continue; }
        startCode = decodeEscapeChar(esc);
      } else {
        startCode = source.charCodeAt(pos++);
      }
      if (pos + 1 < len && source[pos] === '-' && source[pos + 1] !== ']') {
        pos++; // skip '-'
        let endCode;
        if (source[pos] === '\\' && pos + 1 < len) {
          pos++;
          endCode = decodeEscapeChar(source[pos++]);
        } else {
          endCode = source.charCodeAt(pos++);
        }
        const lo = ignoreCase && startCode >= 65 && startCode <= 90 ? startCode + 32 : startCode;
        const hi = ignoreCase && endCode >= 65 && endCode <= 90 ? endCode + 32 : endCode;
        ranges.push([Math.min(lo, hi), Math.max(lo, hi)]);
      } else {
        const c = ignoreCase && startCode >= 65 && startCode <= 90 ? startCode + 32 : startCode;
        ranges.push([c, c]);
      }
    }
    if (pos < len && source[pos] === ']') pos++;
    return { type: 'class', cls: makeCharClass(ranges, negated, ignoreCase) };
  }

  function decodeEscapeChar(esc) {
    if (esc === 'n') return 10;
    if (esc === 'r') return 13;
    if (esc === 't') return 9;
    if (esc === 'f') return 12;
    if (esc === 'v') return 11;
    if (esc === '0') return 0;
    if (esc === 'x' && pos + 2 <= len) {
      const hex = source.slice(pos, pos + 2);
      if (/^[0-9a-f]{2}$/i.test(hex)) { pos += 2; return Number.parseInt(hex, 16); }
    }
    if (esc === 'u' && pos + 4 <= len) {
      const hex = source.slice(pos, pos + 4);
      if (/^[0-9a-f]{4}$/i.test(hex)) { pos += 4; return Number.parseInt(hex, 16); }
    }
    return esc.charCodeAt(0);
  }

  function parseAtom() {
    if (pos >= len) return { type: 'empty' };
    const ch = source[pos];
    if (ch === '(') {
      pos++;
      if (source[pos] === '?' && source[pos + 1] === ':') pos += 2;
      const inner = parseAlternation();
      if (pos < len && source[pos] === ')') pos++;
      return inner;
    }
    if (ch === '[') return parseClass();
    if (ch === '.') { pos++; return { type: 'any' }; }
    if (ch === '^') { pos++; return { type: 'bol' }; }
    if (ch === '$') { pos++; return { type: 'eol' }; }
    if (ch === '\\' && pos + 1 < len) {
      pos++;
      const esc = source[pos++];
      if (esc === 'b') return { type: 'wb' };
      const pred = shorthandPred(esc);
      if (pred) return { type: 'class', cls: makeCharClass([pred], false, ignoreCase) };
      const code = decodeEscapeChar(esc);
      const norm = ignoreCase && code >= 65 && code <= 90 ? code + 32 : code;
      return { type: 'char', code: norm };
    }
    pos++;
    const code = ch.charCodeAt(0);
    const norm = ignoreCase && code >= 65 && code <= 90 ? code + 32 : code;
    return { type: 'char', code: norm };
  }

  return parseAlternation();
}

function compileAstToProg(ast) {
  const prog = [];

  function emit(node) {
    if (!node || node.type === 'empty') return;
    if (node.type === 'char') {
      prog.push({ op: OP.CHAR, code: node.code });
      return;
    }
    if (node.type === 'any') {
      prog.push({ op: OP.ANY });
      return;
    }
    if (node.type === 'class') {
      prog.push({ op: OP.CLASS, cls: node.cls });
      return;
    }
    if (node.type === 'bol') {
      prog.push({ op: OP.BOL });
      return;
    }
    if (node.type === 'eol') {
      prog.push({ op: OP.EOL });
      return;
    }
    if (node.type === 'wb') {
      prog.push({ op: OP.WORD_BOUNDARY });
      return;
    }
    if (node.type === 'seq') {
      for (const item of node.items) emit(item);
      return;
    }
    if (node.type === 'alt') {
      const jmps = [];
      for (let i = 0; i < node.branches.length; i++) {
        if (i < node.branches.length - 1) {
          const splitIdx = prog.length;
          prog.push({ op: OP.SPLIT, x: splitIdx + 1, y: 0 });
          emit(node.branches[i]);
          const jmpIdx = prog.length;
          prog.push({ op: OP.JMP, x: 0 });
          jmps.push(jmpIdx);
          prog[splitIdx].y = prog.length;
        } else {
          emit(node.branches[i]);
        }
      }
      const end = prog.length;
      for (const j of jmps) prog[j].x = end;
      return;
    }
    if (node.type === 'quant') {
      if (node.op === '?') {
        const splitIdx = prog.length;
        prog.push({ op: OP.SPLIT, x: splitIdx + 1, y: 0 });
        emit(node.atom);
        prog[splitIdx].y = prog.length;
      } else if (node.op === '*') {
        const start = prog.length;
        const splitIdx = prog.length;
        prog.push({ op: OP.SPLIT, x: splitIdx + 1, y: 0 });
        emit(node.atom);
        prog.push({ op: OP.JMP, x: start });
        prog[splitIdx].y = prog.length;
      } else if (node.op === '+') {
        const start = prog.length;
        emit(node.atom);
        prog.push({ op: OP.SPLIT, x: start, y: prog.length + 1 });
      }
      return;
    }
    if (node.type === 'repeat') {
      for (let i = 0; i < node.min; i++) emit(node.atom);
      if (node.max === Infinity) {
        emit({ type: 'quant', op: '*', atom: node.atom });
      } else {
        for (let i = node.min; i < node.max; i++) {
          emit({ type: 'quant', op: '?', atom: node.atom });
        }
      }
    }
  }

  emit(ast);
  prog.push({ op: OP.MATCH });
  return prog;
}

/**
 * Compile a regex pattern into a guaranteed linear-time O(n*m) Pike-NFA matcher.
 */
export function compileLinearRegex(pattern, { ignoreCase = true, maxInputBytes = 65_536 } = {}) {
  const source = pattern instanceof RegExp ? pattern.source : String(pattern || '');
  const ic = pattern instanceof RegExp ? pattern.ignoreCase : Boolean(ignoreCase);
  const ast = parsePatternToAst(source, ic);
  const prog = compileAstToProg(ast);
  const nStates = prog.length;
  const anchoredStart = source.startsWith('^');

  function runChunk(str, { maxSteps = null, deadlineMs = null } = {}) {
    const effectiveMaxSteps = maxSteps !== null && maxSteps !== undefined ? maxSteps : Math.max(500_000, str.length * 32);
    const limit = str.length;
    const seen = new Int32Array(nStates);
    let gen = 0;
    let current = [];
    let next = [];
    let steps = 0;

    function addState(list, pc, idx) {
      if (pc < 0 || pc >= nStates || seen[pc] === gen) return;
      seen[pc] = gen;
      const inst = prog[pc];
      if (inst.op === OP.JMP) {
        addState(list, inst.x, idx);
      } else if (inst.op === OP.SPLIT) {
        addState(list, inst.x, idx);
        addState(list, inst.y, idx);
      } else if (inst.op === OP.BOL) {
        if (idx === 0 || str.charCodeAt(idx - 1) === 10) addState(list, pc + 1, idx);
      } else if (inst.op === OP.EOL) {
        if (idx === limit || str.charCodeAt(idx) === 10) addState(list, pc + 1, idx);
      } else if (inst.op === OP.WORD_BOUNDARY) {
        const before = idx > 0 && isWordChar(str.charCodeAt(idx - 1));
        const after = idx < limit && isWordChar(str.charCodeAt(idx));
        if (before !== after) addState(list, pc + 1, idx);
      } else {
        list.push(pc);
      }
    }

    gen++;
    addState(current, 0, 0);

    for (let i = 0; i <= limit; i++) {
      if (deadlineMs !== null && (i & 255) === 0 && Date.now() > deadlineMs) {
        return { matched: false, budgetExceeded: true, truncated: true, reason: 'deadline' };
      }
      for (let k = 0; k < current.length; k++) {
        if (prog[current[k]].op === OP.MATCH) return { matched: true, budgetExceeded: false, truncated: false, reason: 'match' };
      }
      if (i === limit) break;
      const rawCode = str.charCodeAt(i);
      const code = ic && rawCode >= 65 && rawCode <= 90 ? rawCode + 32 : rawCode;
      next.length = 0;
      gen++;
      for (let k = 0; k < current.length; k++) {
        steps++;
        if (steps > effectiveMaxSteps) return { matched: false, budgetExceeded: true, truncated: true, reason: 'step_limit' };
        const pc = current[k];
        const inst = prog[pc];
        if (inst.op === OP.CHAR && inst.code === code) {
          addState(next, pc + 1, i + 1);
        } else if (inst.op === OP.ANY && rawCode !== 10 && rawCode !== 13) {
          addState(next, pc + 1, i + 1);
        } else if (inst.op === OP.CLASS && inst.cls.test(rawCode)) {
          addState(next, pc + 1, i + 1);
        }
      }
      if (!anchoredStart) {
        addState(next, 0, i + 1);
      }
      const tmp = current;
      current = next;
      next = tmp;
    }

    for (let k = 0; k < current.length; k++) {
      if (prog[current[k]].op === OP.MATCH) return { matched: true, budgetExceeded: false, truncated: false, reason: 'match' };
    }
    return { matched: false, budgetExceeded: false, truncated: false, reason: 'none' };
  }

  function testWithStatus(input, { maxSteps = null, deadlineMs = null } = {}) {
    const str = String(input ?? '');
    if (str.length <= maxInputBytes) {
      return runChunk(str, { maxSteps, deadlineMs });
    }
    const overlap = Math.min(1024, Math.floor(maxInputBytes / 4));
    const step = Math.max(1, maxInputBytes - overlap);
    for (let offset = 0; offset < str.length; offset += step) {
      const slice = str.slice(offset, offset + maxInputBytes);
      const res = runChunk(slice, { maxSteps, deadlineMs });
      if (res.matched || res.budgetExceeded) return res;
      if (offset + maxInputBytes >= str.length) break;
    }
    return { matched: false, budgetExceeded: false, truncated: false, reason: 'none' };
  }

  function test(input, opts = {}) {
    return testWithStatus(input, opts).matched;
  }

  return Object.freeze({
    source,
    ignoreCase: ic,
    stateCount: nStates,
    engine: 'pike-nfa-linear',
    test,
    testWithStatus
  });
}

export function testLinearRegex(pattern, input, options = {}) {
  return compileLinearRegex(pattern, options).test(input, options);
}
