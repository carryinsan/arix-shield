import { isNonPaymentIdentifierKey } from './dlp.js';
import { compileLinearRegex } from './linear-nfa.js';
const DEFAULT_MAX_BODY_BYTES = 32768;
const ABSOLUTE_MAX_BODY_BYTES = 262144;
const DEFAULT_MAX_LEAF_BYTES = 4096;
const MAX_NESTING_DEPTH = 24;
const MAX_NODES = 6000;
const STREAM_CHUNK_BYTES = 64 * 1024;
const STREAM_OVERLAP_BYTES = 512;

const NON_SQL_RULES = [
  { id: 'XSS_SCRIPT', category: 'XSS', severity: 'high', pattern: compileLinearRegex('<\\s*script\\b|(?:javascript|vbscript)\\s*:|data\\s*:\\s*text/html|\\b(?:alert|prompt|confirm)\\s*\\?\\.\\s*\\(|\\bon(?:error|load|mouseover|focus|click|toggle|animationstart|pointerover|beforetoggle|mouseenter)\\s*=\\s*[\x27"]?\\s*(?:alert|prompt|confirm|eval|fetch|document\\.|window\\.|location|constructor|import|Function|setTimeout|atob|&#)', { ignoreCase: true }) },
  { id: 'XSS_HTML', category: 'XSS', severity: 'medium', pattern: compileLinearRegex('<\\s*(?:iframe|object|embed|svg|math|img|details|body|input|marquee|video|audio|source)\\b[^>]*?(?:onload|onerror|ontoggle|onfocus|onstart|href|src|formaction)\\s*=\\s*[\x27"]?(?:javascript:|vbscript:|data:text/html|[^>]*(?:alert|prompt|confirm|eval|document\\.|window\\.))|<\\s*(?:iframe|object|embed|svg|math)\\b[^>]*?(?:onload|onerror|href|src)\\s*=', { ignoreCase: true }) },
  { id: 'PATH_TRAVERSAL', category: 'PATH_TRAVERSAL', severity: 'high', pattern: compileLinearRegex('\\.\\./|\\.\\.\\\\|%2e%2e(?:%2f|%5c)|/(?:etc/(?:passwd|shadow|issue|hosts|group|resolv\\.conf)|proc/self/(?:environ|cmdline|maps))|(?:windows[/\\\\]win\\.ini|\\bwin\\.ini\\b|\\bboot\\.ini\\b)', { ignoreCase: true }) },
  { id: 'COMMAND_INJECTION', category: 'COMMAND_INJECTION', severity: 'high', pattern: compileLinearRegex('(?:;|\\||&&|\\n)\\s*(?:cat|curl|wget|bash|sh|zsh|python3?|perl|ruby|php|nc|ncat|netcat|whoami|uname|passwd|ping|nslookup|dig|powershell|cmd(?:\\.exe)?|ls|env|printenv|chmod|chown|eject)\\b|(?:;|\\||&&|\\n)\\s*(?:/(?:usr/)?s?bin/[a-z0-9._-]+|id(?:\\s*(?:$|[;&|\\n]|-[a-z])))|\\$\\([^)]*(?:cat|curl|wget|bash|sh|id|whoami|uname)|`[^`]*(?:cat|curl|wget|bash|sh|id|whoami|uname)', { ignoreCase: true }) },
  { id: 'LOG4SHELL_JNDI', category: 'RCE', severity: 'critical', pattern: compileLinearRegex('\\$\\{\\s*(?:jndi|\\$\\{(?:lower|upper|env|sys|date):[^}]*\\}[^}]*jndi)\\s*:|\\$\\{jndi:(?:ldap|ldaps|rmi|dns|iiop|corba|nds|http)', { ignoreCase: true }) },
  { id: 'SHELLSHOCK_EXPLOIT', category: 'RCE', severity: 'critical', pattern: compileLinearRegex('\\(\\s*\\)\\s*\\{[^}]{0,40};\\s*\\}\\s*;', { ignoreCase: true }) },
  { id: 'XML_DTD_XXE', category: 'XXE', severity: 'critical', pattern: compileLinearRegex('<!\\s*(?:DOCTYPE|ENTITY)\\b', { ignoreCase: true }) },
  { id: 'PROMPT_INJECTION', category: 'PROMPT_INJECTION', severity: 'medium', pattern: compileLinearRegex('ignore\\s+(?:all\\s+)?previous\\s+instructions|reveal\\s+(?:the\\s+)?system\\s+prompt|developer\\s+message\\s*:', { ignoreCase: true }) },
  { id: 'LDAP_INJECTION', category: 'LDAP_INJECTION', severity: 'high', pattern: compileLinearRegex('\\)\\s*\\(\\s*[|&]|\\\\(?:2a|28|29|5c|00)|\\*\\)\\s*\\(', { ignoreCase: true }) },
  { id: 'SSI_INJECTION', category: 'SSI', severity: 'high', pattern: compileLinearRegex('<!--#\\s*(?:exec|include|echo|config|flastmod|fsize|printenv|set|if)\\b', { ignoreCase: true }) },
  { id: 'SSTI_TEMPLATE', category: 'SSTI', severity: 'high', pattern: compileLinearRegex('\\{\\{[^}]*(?:__|config|self|request|cycler|joiner|lipsum|namespace|class|mro|7\\s*\\*\\s*[\x27"]?7[\x27"]?)[^}]*\\}\\}|\\$\\{[^}]*(?:process|runtime|environment|env|class|mro|freemarker\\.template\\.utility\\.Execute|T\\(java\\.lang\\.Runtime\\)|\\d+\\s*\\*\\s*\\d+)[^}]*\\}|<%[\\s\\S]*?(?:=|include|exec|process|system|IO\\.popen)[\\s\\S]*?%>|__class__\\s*\\.\\s*__mro__|#\\{[^}]*(?:system|runtime|class|\\d+\\s*\\*\\s*\\d+)[^}]*\\}|\\{(?:php|system\\()|<#assign\\b[^>]*?freemarker\\.template\\.utility\\.Execute|#set\\s*\\(\\s*\\$\\w+\\s*=[^)]*(?:Runtime|ProcessBuilder|forName)', { ignoreCase: true }) },
  { id: 'MAIL_HEADER_INJECTION', category: 'MAIL_INJECTION', severity: 'high', pattern: compileLinearRegex('(?:%0d|%0a|\\r|\\n)\\s*(?:bcc|cc|to|from|subject|reply-to|content-transfer-encoding|mime-version)\\s*:', { ignoreCase: true }) },
  { id: 'UNSAFE_DESERIALIZATION', category: 'UNSAFE_DESERIALIZATION', severity: 'critical', pattern: compileLinearRegex('rO0AB[A-Za-z0-9+/=]{8,}|\\\\xac\\\\xed\\\\x00\\\\x05|\\u00ac\\u00ed\\x00\\x05|O:[0-9]{1,3}:"[^"]+"|C:[0-9]{1,3}:"[^"]+"|__reduce__|c__builtin__|_\\$\\$ND_FUNC\\$_\\$', { ignoreCase: true }) }
];

const SQL_KEYWORDS = new Set([
  'SELECT', 'UNION', 'ALL', 'FROM', 'WHERE', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER', 'CREATE',
  'INTO', 'VALUES', 'JOIN', 'HAVING', 'ORDER', 'GROUP', 'BY', 'EXEC', 'EXECUTE', 'DECLARE', 'CAST',
  'CONVERT', 'WAITFOR', 'CURL', 'WGET', 'BASH', 'SH', 'POWERSHELL', 'XP_CMDSHELL'
]);
const SQL_OPERATORS = new Set(['OR', 'AND', 'NOT', '=', '!=', '<>', '<', '>', '<=', '>=', '||', '&&', '->', '->>', '#>', '#>>', '@>', '<@', '?&', '?|']);
const DANGEROUS_FUNCTIONS = new Set(['SLEEP', 'BENCHMARK', 'PG_SLEEP', 'DBMS_LOCK', 'CHAR', 'CHR', 'ASCII', 'EVAL', 'SYSTEM', 'Popen'.toUpperCase(), 'LOAD_FILE', 'INTO_OUTFILE', 'JSON_LENGTH', 'JSON_EXTRACT', 'JSON_VALUE', 'JSON_UNQUOTE', 'JSON_CONTAINS', 'JSON_SEARCH', 'JSON_KEYS', 'JSON_TYPE', 'JSONB_EXTRACT_PATH', 'JSONB_EXTRACT_PATH_TEXT']);
const BANNED_FINGERPRINTS = new Set(['SONONC', 'SOSOS', 'KKK', 'OFN', 'OKF']);
function mayContainSqlGrammar(input) {
  const text = String(input);
  if (SQL_GRAMMAR_PUNCTUATION.test(text)) return true;
  SQL_GRAMMAR_WORDS.lastIndex = 0;
  let match;
  while ((match = SQL_GRAMMAR_WORDS.exec(text)) !== null) {
    // Every recognized SQL keyword/function is at most 12 characters. Avoid
    // allocating a full uppercase copy when an attacker submits a huge
    // unbroken identifier (common in maximum-body performance probes).
    if (match[0].length > 16) continue;
    const token = match[0].toUpperCase();
    if (SQL_KEYWORDS.has(token) || SQL_OPERATORS.has(token) || DANGEROUS_FUNCTIONS.has(token)) return true;
  }
  return false;
}
const SYMBOLS = new Set(["'", '"', ';', '(', ')', '{', '}', '$', '\\', '`', '<', '>', '=', '|', '&']);
const SQL_GRAMMAR_PUNCTUATION = /['"`;=<>!|]|--|#|\/\*/;
const SQL_GRAMMAR_WORDS = /[a-z_][a-z0-9_$]*/gi;
const NON_SQL_CANDIDATE_NEEDLES = Object.freeze({
  XSS_SCRIPT: ['script', 'javascript', 'vbscript', 'data:', 'onerror', 'onload', 'onmouseover', 'onfocus', 'onclick', 'ontoggle', 'onanimationstart', 'onpointerover', 'onbeforetoggle', 'onmouseenter', '?.('],
  XSS_HTML: ['<iframe', '<object', '<embed', '<svg', '<math', '<img', '<details', '<body', '<input', '<marquee', '<video', '<audio', '<source', '< iframe', '< object', '< embed', '< svg', '< math'],
  PATH_TRAVERSAL: ['..', '%2e', '/etc/', '/proc/self/', 'win.ini', 'boot.ini'],
  COMMAND_INJECTION: [';', '|', '&&', '$(', '`', '\n', '/bin/', '/sbin/'],
  LOG4SHELL_JNDI: ['${jndi:', '${${', 'jndi:'],
  SHELLSHOCK_EXPLOIT: ['(){', '() {'],
  XML_DTD_XXE: ['<!doctype', '<!entity', '<! doctype', '<! entity'],
  PROMPT_INJECTION: ['ignore', 'reveal', 'developer'],
  LDAP_INJECTION: [')(|', ')(&', ') (|', ') (&', '\\2a', '\\28', '\\29', '\\5c', '\\00', '*)(', '*) ('],
  SSI_INJECTION: ['<!--#'],
  SSTI_TEMPLATE: ['{{', '${', '<%', '__class__', '#{', '{php', '{system(', '<#assign', '#set('],
  MAIL_HEADER_INJECTION: ['%0d', '%0a', '\r', '\n'],
  UNSAFE_DESERIALIZATION: ['ro0ab', '\\xac\\xed', '¬í', 'o:', 'c:', '__reduce__', 'c__builtin__', '_$$nd_func']
});

const OPAQUE_FIELD_LIMITS = new Map([
  ['password', 256], ['currentpassword', 256], ['newpassword', 256], ['oldpassword', 256],
  ['token', 4096], ['signature', 4096], ['codeverifier', 4096], ['powtoken', 8192],
  ['clearancejwe', 32768], ['hash', 512], ['passwordhash', 512], ['totpsecret', 256]
]);
const DEFAULT_RICH_TEXT_FIELDS = new Set(['content', 'prompt', 'message', 'bio', 'comment', 'commenttext', 'markdown', 'description', 'notes', 'text', 'review', 'reviewtext', 'review_text', 'reviewbody', 'feedback', 'address', 'supportnote', 'support_note', 'companyname', 'company_name', 'summary', 'title', 'subject', 'body', 'doc', 'docs', 'document', 'article', 'post', 'code', 'snippet', 'handbook', 'wiki', 'readme', 'guide', 'tutorial', 'ticket', 'message_body', 'text_content']);
const DEFAULT_RICH_TEXT_MAX_LEAF_BYTES = 262144;
const DEFAULT_SAFE_ARRAY_QUERY_FIELDS = new Set(['tag', 'tags', 'category', 'categories', 'color', 'colors', 'size', 'sizes', 'brand', 'brands', 'filter', 'filters', 'status', 'type', 'types', 'sort', 'field', 'fields', 'include', 'exclude', 'label', 'labels', 'genre', 'genres', 'facet', 'facets', 'attr', 'attrs', 'option', 'options', 'ie', 'rsv_bp', 'rsv_spt', 'rsv_idx', 'rsv_t', 'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'page', 'limit', 'offset', 'lang', 'locale', 'ver', 'ts', 'e', 'event', 'events', 'metric', 'metrics', 'ids', 'items', 'item', 'w', 'h', 'bg', 'q', 's', 'p', 'f', 't', 'v', 'c', 'd', 'k', 'm', 'n', 'r', 'u', 'x', 'y', 'z', 'width', 'height', 'quality', 'fit', 'crop', 'auto', 'dpr', 'ord', 'cb', 'ref', 'src', 'format', 'gdpr', 'npa', 'us_privacy']);
const SECURITY_SENSITIVE_QUERY_KEYS = new Set(['id', 'orderid', 'order_id', 'userid', 'user_id', 'tenant', 'tenantid', 'tenant_id', 'orgid', 'org_id', 'projectid', 'project_id', 'role', 'roles', 'scope', 'permission', 'amount', 'price', 'total', 'currency', 'discount', 'coupon', 'redirect', 'redirect_uri', 'redirecturl', 'next', 'return_to', 'callback', 'token', 'access_token', 'code', 'state', 'nonce', 'sig', 'signature', 'email', 'username', 'password', 'action', 'method', 'admin', 'isadmin', 'owner', 'account', 'accountid']);
const SINGLETON_SECURITY_HEADERS = new Set(['host', 'content-length', 'transfer-encoding', 'authorization', 'content-type', 'expect', 'te', 'origin', 'x-forwarded-host', 'x-original-url', 'x-rewrite-url', 'sec-fetch-site', 'dpop', 'x-arix-pop', 'x-arix-clearance', 'x-arix-passport']);
const MALICIOUS_USER_AGENT_RE = /\b(?:sqlmap|nikto|nessus|acunetix|masscan|zgrab|dirbuster|gobuster|wpscan|havij|arachni|hydra|w3af|netsparker|metasploit|nuclei|feroxbuster|ffuf|commix|sqlninja|pangolin|nmap\s+scripting|morfeus|paros|webinspect|appscan)\b|\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop):/i;
const CRLF_URL_INJECTION_RE = /(?:%0d%0a|%0d|%0a|%250d|%250a)\s*(?:set-cookie|location|content-type|content-length|transfer-encoding|x-[a-z0-9-]+|http\/1\.[01]|bcc|cc|to|subject|mime-version)\s*:|(?:%0d%0a|%0a){2}/i;
const NOSQL_QUERY_OPERATOR_RE = /(?:\[|%5b)\$(?:ne|gt|gte|lt|lte|regex|where|exists|in|nin|or|and|nor|not|elemMatch|expr)(?:\]|%5d)/i;
const SQLI_EXTRA_RE = /\b(?:waitfor\s+delay|benchmark\s*\(|pg_sleep\s*\(|extractvalue\s*\(|updatexml\s*\(|group_concat\s*\(|information_schema\.[a-z_]+|into\s+(?:outfile|dumpfile)|load_file\s*\()/i;
const ACTIVE_SSTI_RCE_PATTERN = /(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|cycler|joiner|lipsum|namespace|child_process|mainModule|Runtime\.getRuntime|\bexec\s*\(|\beval\s*\(|\bpopen\b)/i;

// SSRF is a destination/use-context issue, not a substring issue. Only fields
// that carry a server-side destination are evaluated by the SSRF detector;
// ordinary prose, chat messages, documentation, identifiers and unrelated
// headers are never classified as SSRF merely for mentioning a private host.
const SSRF_DESTINATION_FIELDS = new Set([
  'url', 'uri', 'urls', 'uris', 'target', 'targeturl', 'targeturi',
  'destination', 'destinationurl', 'destinationuri', 'endpoint', 'endpointurl',
  'fetch', 'fetchurl', 'requesturl', 'sourceurl', 'remoteurl', 'upstreamurl',
  'proxyurl', 'imageurl', 'avatarurl', 'importurl', 'downloadurl',
  'webhook', 'webhookurl', 'callback', 'callbackurl', 'redirect', 'redirecturl',
  'redirecturi', 'resourceurl', 'feedurl', 'rssurl', 'originurl',
  'host', 'hostname', 'ip'
]);
const SSRF_URI_CANDIDATE = /(?:[a-z][a-z0-9+.-]{0,31}:)?\/\/[^\s\"'<>]+/gi;

function normalizedFieldName(name) {
  return String(name).toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isSsrfDestinationField(nameOrPath) {
  const fieldName = normalizedFieldName(fieldNameFromPath(nameOrPath));
  return SSRF_DESTINATION_FIELDS.has(fieldName);
}

function ssrfFindingForDestination(input) {
  const canonical = canonicalizeSecurityText(input).value;
  if (!canonical || canonical.length > ABSOLUTE_MAX_BODY_BYTES) return null;

  const candidates = [canonical.trim()];
  // Also inspect embedded URI candidates. This catches nested redirect targets
  // without scanning arbitrary prose fields for IP/hostname substrings.
  SSRF_URI_CANDIDATE.lastIndex = 0;
  let match;
  while ((match = SSRF_URI_CANDIDATE.exec(canonical)) !== null) candidates.push(match[0]);

  for (const rawCandidate of candidates) {
    const candidate = rawCandidate.replace(/[),.;!?]+$/g, '');
    if (!candidate) continue;
    let parsed;
    try {
      parsed = candidate.startsWith('//') ? new URL(`https:${candidate}`) : new URL(candidate);
      if (!parsed.hostname && !/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) parsed = new URL(`https://${candidate}`);
    } catch {
      // A bare host/IP is a valid destination value even without a scheme.
      if (/^[^\s\/\\?#@]+(?::\d+)?(?:[\/?#].*)?$/.test(candidate)) {
        try { parsed = new URL(`https://${candidate}`); } catch { parsed = null; }
      }
    }
    const hostname = String(parsed?.hostname || '').toLowerCase().replace(/\.$/, '');
    if (!hostname) continue;
    if (hostname === '169.254.169.254' || hostname === 'metadata.google.internal' || hostname === '100.100.100.200') {
      return { id: 'SSRF_METADATA', category: 'SSRF', severity: 'critical', detail: 'Server-side destination resolves to a cloud metadata endpoint.' };
    }
    if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '127.0.0.1' || hostname === '0.0.0.0' || hostname === '[::1]') {
      return { id: 'SSRF_LOCAL', category: 'SSRF', severity: 'high', detail: 'Server-side destination targets a loopback or localhost address.' };
    }
  }
  return null;
}

function addSsrfDestinationFinding(value, add, context) {
  const finding = ssrfFindingForDestination(value);
  if (finding) add(finding.id, finding.category, finding.severity, `${finding.detail} ${context}`);
}

function fieldNameFromPath(path) {
  const segments = String(path).replace(/\[(?:\d+)\]/g, '').split('.');
  return String(segments.at(-1) || '').toLowerCase();
}

export function parseXssContextAst(input) {
  const text = String(input ?? '');
  const nodes = [];
  let i = 0;
  const len = Math.min(text.length, 65_536);
  const dangerousTags = new Set(['script', 'iframe', 'object', 'embed', 'svg', 'math', 'base', 'form']);
  while (i < len) {
    if (text[i] === '<') {
      let j = i + 1;
      while (j < len && (text[j] === ' ' || text[j] === '\t' || text[j] === '\n' || text[j] === '/')) j++;
      const tagStart = j;
      while (j < len && /[A-Za-z0-9_-]/.test(text[j])) j++;
      const tagName = text.slice(tagStart, j).toLowerCase();
      if (tagName) {
        const gt = text.indexOf('>', j);
        const tagBody = gt >= 0 ? text.slice(j, Math.min(gt, j + 1024)) : text.slice(j, Math.min(len, j + 512));
        const lowerBody = tagBody.toLowerCase();
        const hasEventHandler = /\bon[a-z]{2,20}\s*=/.test(lowerBody);
        const hasDangerUri = /(?:javascript|vbscript|data\s*:\s*text\/html)\s*:/i.test(lowerBody);
        if (tagName === 'script' || (dangerousTags.has(tagName) && (hasEventHandler || hasDangerUri || /\b(?:src|href|data)\s*=/.test(lowerBody))) || hasEventHandler || hasDangerUri) {
          nodes.push({ kind: 'XSS_CONTEXT_NODE', tag: tagName, hasEventHandler, hasDangerUri });
        }
        i = gt >= 0 ? gt + 1 : j;
        continue;
      }
    }
    i++;
  }
  return Object.freeze({ dangerous: nodes.length > 0, nodes: Object.freeze(nodes) });
}

function matchingNonSqlRuleFindings(input, { deadlineMs = Date.now() + 25 } = {}) {
  const text = String(input);
  const lower = text.toLowerCase();
  const findings = [];
  for (const rule of NON_SQL_RULES) {
    if (Date.now() > deadlineMs) {
      findings.push({ id: 'INSPECTION_BUDGET_EXCEEDED', category: 'PROTOCOL', severity: 'high', detail: 'Non-SQL inspection deadline exceeded before completing rule evaluation.' });
      break;
    }
    const needles = NON_SQL_CANDIDATE_NEEDLES[rule.id];
    if (needles && !needles.some((needle) => lower.includes(needle))) continue;
    const res = typeof rule.pattern.testWithStatus === 'function' ? rule.pattern.testWithStatus(text, { deadlineMs }) : { matched: rule.pattern.test(text, { deadlineMs }), budgetExceeded: false };
    if (res.matched) findings.push({ id: rule.id, category: rule.category, severity: rule.severity, detail: `Matched ${rule.category.toLowerCase().replaceAll('_', ' ')} linear-NFA rule.` });
    else if (res.budgetExceeded) {
      findings.push({ id: 'INSPECTION_BUDGET_EXCEEDED', category: 'PROTOCOL', severity: 'high', detail: `Linear NFA inspection budget exceeded while evaluating ${rule.id}.` });
      break;
    }
  }
  if (lower.includes('<') && !findings.some((f) => f.category === 'XSS')) {
    const xssAst = parseXssContextAst(text);
    if (xssAst.dangerous) {
      findings.push({ id: 'XSS_AST_CONTEXT', category: 'XSS', severity: 'high', detail: `Executable XSS AST node detected (<${xssAst.nodes[0].tag}>).` });
    }
  }
  return findings;
}

function scanNonSqlTextInChunks(input) {
  // Callers pass canonicalized text already; avoid decoding every chunk again.
  return scanTextInChunks(input, matchingNonSqlRuleFindings);
}

function safeStringify(value) {
  try { return typeof value === 'string' ? value : JSON.stringify(value); }
  catch { return '[unserializable]'; }
}

function decodeHtmlEntities(input) {
  const named = { amp: '&', apos: "'", quot: '"', lt: '<', gt: '>', colon: ':', sol: '/', bsol: '\\', Tab: '\t', NewLine: '\n' };
  return input.replace(/&(#(?:x[0-9a-f]{1,6}|[0-9]{1,7})|[a-zA-Z][a-zA-Z0-9]+);?/g, (whole, entity) => {
    if (entity[0] === '#') {
      const hex = entity[1]?.toLowerCase() === 'x';
      const code = Number.parseInt(entity.slice(hex ? 2 : 1), hex ? 16 : 10);
      if (!Number.isInteger(code) || code < 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return whole;
      try { return String.fromCodePoint(code); } catch { return whole; }
    }
    return Object.hasOwn(named, entity) ? named[entity] : whole;
  });
}

function decodeLiteralEscapes(input) {
  return input
    .replace(/\\u\{([0-9a-f]{1,6})\}/gi, (whole, hex) => {
      const code = Number.parseInt(hex, 16);
      if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return whole;
      try { return String.fromCodePoint(code); } catch { return whole; }
    })
    .replace(/\\u([0-9a-f]{4})/gi, (whole, hex) => String.fromCharCode(Number.parseInt(hex, 16)))
    .replace(/\\x([0-9a-f]{2})/gi, (whole, hex) => String.fromCharCode(Number.parseInt(hex, 16)));
}

function normalizeOnePass(input) {
  let output = input.normalize('NFKC');
  let needsRenormalize = false;

  // Large ordinary text bodies are common. One quick sentinel scan avoids
  // several full-buffer includes/regex passes when there is no encoding,
  // entity, comment, quote-concatenation or delimiter syntax to decode.
  if (!/[\\%&\/'"`+|]/.test(output)) {
    if (!/[\s\u0000-\u001f\u007f]/.test(output)) return output;
    return collapseSecurityWhitespace(output);
  }

  const hasEscapes = output.includes('\\');
  const hasPercentEncoding = output.includes('%') && /%[0-9a-f]{2}/i.test(output);
  const hasEntities = output.includes('&');
  const hasComments = output.includes('/*');
  const hasQuotedConcat = (output.includes("'") || output.includes('"')) && (output.includes('+') || output.includes('||'));

  if (hasEscapes) {
    const decoded = decodeLiteralEscapes(output);
    if (decoded !== output) needsRenormalize = true;
    output = decoded;
  }
  if (hasPercentEncoding) {
    const decoded = (() => { try { return decodeURIComponent(output.replace(/\+/g, '%2B')); } catch { return output; } })();
    if (decoded !== output) needsRenormalize = true;
    output = decoded;
  }
  if (hasEntities) {
    const decoded = decodeHtmlEntities(output);
    if (decoded !== output) needsRenormalize = true;
    output = decoded;
  }
  // Preserve the content of MySQL executable comments; remove ordinary comments.
  if (hasComments || output.includes('/*')) {
    output = output.replace(/\/\*!\s*\d*(.*?)\*\//gs, ' $1 ');
    output = output.replace(/\/\*[\s\S]*?\*\//g, ' ');
  }
  // Flatten quoted-string concatenation without evaluating the input.
  if (hasQuotedConcat || ((output.includes("'") || output.includes('"')) && (output.includes('+') || output.includes('||')))) {
    for (let i = 0; i < 3; i++) {
      const next = output.replace(/(['"])([^'"\r\n]{1,128})\1\s*(?:\+|\|\|)\s*(['"])([^'"\r\n]{1,128})\3/g, (_m, _q1, left, _q2, right) => `'${left}${right}'`);
      if (next === output) break;
      output = next;
    }
  }
  if (needsRenormalize) output = output.normalize('NFKC');
  if (!/[\s\u0000-\u001f\u007f]/.test(output)) return output;
  return collapseSecurityWhitespace(output);
}

// Preserve line boundaries: SQL -- and # comments terminate at a newline.
// Other control characters and horizontal whitespace are safely collapsed.
function collapseSecurityWhitespace(value) {
  return String(value)
    .replace(/\r\n?/g, '\n')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ')
    .replace(/[\t\v\f \u00a0]+/g, ' ')
    .replace(/[ \t]*\n[ \t]*/g, '\n')
    .trim();
}

/** Decode at most three layers. Still-changing input is suspicious, not silently truncated. */
export function canonicalizeSecurityText(value) {
  let current = String(value);
  for (let pass = 0; pass < 3; pass++) {
    const next = normalizeOnePass(current);
    if (next === current) return { value: current, passes: pass, excessiveEncoding: false };
    current = next;
  }
  return { value: current, passes: 3, excessiveEncoding: normalizeOnePass(current) !== current };
}

function tokenizeGrammar(input) {
  const tokens = [];
  const matcher = /--[^\r\n]*|#[^\r\n]*|\/\*[\s\S]*?\*\/|'(?:''|\\.|[^'\\])*'|"(?:""|\\.|[^"\\])*"|0x[0-9a-f]+|\b\d+(?:\.\d+)?\b|[a-z_][a-z0-9_$]*|->>|->|#>>|#>|@>|<@|\?&|\?\||!=|<>|<=|>=|\|\||&&|[=<>]|[^\s]/gi;
  let match;
  while ((match = matcher.exec(input)) !== null) {
    const raw = match[0];
    if (/^(?:--|#|\/\*)/.test(raw)) { tokens.push({ type: 'C', raw }); continue; }
    if (/^['"]/.test(raw)) { tokens.push({ type: 'S', raw }); continue; }
    if (/^(?:0x[0-9a-f]+|\d)/i.test(raw)) { tokens.push({ type: 'N', raw }); continue; }
    const upper = raw.toUpperCase();
    if (SQL_OPERATORS.has(upper)) { tokens.push({ type: 'O', raw: upper }); continue; }
    if (DANGEROUS_FUNCTIONS.has(upper)) { tokens.push({ type: 'F', raw: upper }); continue; }
    if (SQL_KEYWORDS.has(upper)) { tokens.push({ type: 'K', raw: upper }); continue; }
    // Identifiers followed by '(' are function-call tokens; only high-risk calls matter.
    if (/^[a-z_][a-z0-9_$]*$/i.test(raw) && input.slice(matcher.lastIndex).match(/^\s*\(/)) {
      tokens.push({ type: DANGEROUS_FUNCTIONS.has(upper) ? 'F' : 'I', raw: upper });
    } else tokens.push({ type: 'I', raw: upper });
  }
  return tokens;
}

export function parseSqlBnfAst(input) {
  const rawStr = String(input ?? '').slice(0, 32_768);
  const candidates = [rawStr];
  const firstQuote = rawStr.indexOf("'");
  if (firstQuote !== -1 && firstQuote < rawStr.length - 1) {
    candidates.push(rawStr.slice(firstQuote + 1));
  }
  const astNodes = [];
  let totalTokenCount = 0;
  const isLiteral = (t) => t && (t.type === 'S' || t.type === 'N');
  const isComparator = (t) => t && t.type === 'O' && ['=', '!=', '<>', '<', '>', '<=', '>='].includes(t.raw);
  const isJsonOp = (t) => t && t.type === 'O' && ['->', '->>', '#>', '#>>', '@>', '<@', '?&', '?|'].includes(t.raw);
  const isJsonFunc = (t) => t && (t.type === 'F' || t.type === 'I') && /^(?:JSON_|JSONB_)/.test(t.raw);
  for (const candidate of candidates) {
    const tokens = tokenizeGrammar(candidate);
    const len = tokens.length;
    totalTokenCount = Math.max(totalTokenCount, len);
    for (let i = 0; i < len; i++) {
    const t = tokens[i];
    if (t.raw === 'UNION' && (tokens[i + 1]?.raw === 'SELECT' || (tokens[i + 1]?.raw === 'ALL' && tokens[i + 2]?.raw === 'SELECT'))) {
      astNodes.push({ type: 'UnionStmt', pos: i });
    }
    if (t.raw === 'SELECT') {
      for (let j = i + 1; j < Math.min(len, i + 12); j++) {
        if (tokens[j].raw === 'FROM') { astNodes.push({ type: 'SelectFromStmt', pos: i }); break; }
      }
    }
    if (t.raw === ';' && tokens[i + 1] && ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER', 'CREATE', 'EXEC', 'EXECUTE'].includes(tokens[i + 1].raw)) {
      astNodes.push({ type: 'StackedStmt', keyword: tokens[i + 1].raw, pos: i });
    }
    if (t.type === 'O' && (t.raw === 'OR' || t.raw === 'AND')) {
      const lhs = tokens[i + 1]; const op = tokens[i + 2]; const rhs = tokens[i + 3];
      if ((isLiteral(lhs) || lhs?.type === 'F') && isComparator(op) && (isLiteral(rhs) || rhs?.type === 'F')) {
        astNodes.push({ type: 'BooleanPredicate', op: t.raw, pos: i });
      }
    }
    if (isJsonOp(t) && tokens[i - 1] && (tokens[i + 1]?.type === 'S' || tokens[i + 1]?.type === 'N')) {
      astNodes.push({ type: 'JsonOperatorExpr', operator: t.raw, pos: i });
    }
    if (isJsonFunc(t) && tokens[i + 1]?.raw === '(') {
      astNodes.push({ type: 'JsonFunctionCall', fn: t.raw, pos: i });
    }
    }
    if (astNodes.length > 0) break;
  }
  return Object.freeze({ isInstruction: astNodes.length > 0, tokenCount: totalTokenCount, nodes: Object.freeze(astNodes) });
}

function grammarFindings(value) {
  const tokens = tokenizeGrammar(value);
  const fingerprint = tokens.map((token) => token.type).join('');
  const findings = [];
  if ([...BANNED_FINGERPRINTS].some((pattern) => fingerprint.includes(pattern))) {
    findings.push({ id: 'SQLI_GRAMMAR', category: 'SQL_INJECTION', severity: 'high', detail: `Suspicious SQL/shell token grammar (${fingerprint.slice(0, 32)}).` });
  }
  const words = tokens.map((token) => token.raw);
  if (words.some((word, index) => word === 'UNION' && ['SELECT'].includes(words[index + 1]) || word === 'UNION' && words[index + 1] === 'ALL' && words[index + 2] === 'SELECT' || word === 'UN' && words[index + 1] === 'ION' && words[index + 2] === 'SELECT')) {
    findings.push({ id: 'SQLI_UNION', category: 'SQL_INJECTION', severity: 'high', detail: 'UNION-based SQL grammar detected.' });
  }
  if (tokens.some((token, index) => token.type === 'O' && ['OR', 'AND'].includes(token.raw) && tokens[index + 1]?.type === 'S' && tokens[index + 2]?.type === 'O' && tokens[index + 3]?.type === 'S')) {
    findings.push({ id: 'SQLI_BOOLEAN', category: 'SQL_INJECTION', severity: 'high', detail: 'Quoted boolean SQL expression detected.' });
  }
  if (tokens.some((token, index) => token.type === 'O' && ['OR', 'AND'].includes(token.raw) && tokens[index + 1]?.type === 'N' && tokens[index + 2]?.type === 'O' && tokens[index + 3]?.type === 'N')) {
    findings.push({ id: 'SQLI_BOOLEAN', category: 'SQL_INJECTION', severity: 'high', detail: 'Numeric boolean SQL expression detected.' });
  }
  if (tokens.some((token, index) => token.type === 'O' && ['OR', 'AND'].includes(token.raw) && tokens[index + 1]?.type === 'F')) {
    findings.push({ id: 'SQLI_TIME_FUNCTION', category: 'SQL_INJECTION', severity: 'high', detail: 'Conditional time-delay SQL function detected.' });
  }
  // Comment syntax is common in tutorials and prose; treat it as attack evidence only when
  // it is paired with executable SQL grammar or a MySQL versioned-comment directive.
  if (/\/\*!\s*\d{5,}\s*(?:UNION|SELECT|INSERT|UPDATE|DELETE|DROP|SLEEP)\b/i.test(String(value))) {
    findings.push({ id: 'SQLI_VERSIONED_COMMENT', category: 'SQL_INJECTION', severity: 'high', detail: 'Executable MySQL versioned comment containing SQL instructions detected.' });
  } else if (
    (tokens.some((token) => token.type === 'C' && /^(?:--|#)\s*$|^\/\*\s*\*\/$/.test(token.raw)) && words.some((word) => ['UNION', 'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'WHERE'].includes(word))) ||
    /[a-z0-9_]\s*['"]\s*(?:--(?:\s|$)|#(?:\s|$)|\/\*)/i.test(String(value))
  ) {
    findings.push({ id: 'SQLI_COMMENT', category: 'SQL_INJECTION', severity: 'medium', detail: 'SQL comment is attached to SQL grammar in an injection-like position.' });
  }
  const ast = parseSqlBnfAst(value);
  if (ast.isInstruction) {
    for (const node of ast.nodes) {
      if (node.type === 'JsonOperatorExpr' || node.type === 'JsonFunctionCall') {
        findings.push({ id: 'SQLI_JSON_OPERATOR', category: 'SQL_INJECTION', severity: 'high', detail: `DB JSON SQL operator AST node detected (${node.operator || node.fn}).` });
      } else if (node.type === 'StackedStmt') {
        findings.push({ id: 'SQLI_STACKED_AST', category: 'SQL_INJECTION', severity: 'high', detail: `Stacked SQL statement AST node detected (;${node.keyword}).` });
      }
    }
  }
  return findings;
}

function symbolDensityExceeded(value) {
  const windowSize = 50;
  if (value.length < windowSize) return false;
  let symbols = 0;
  for (let index = 0; index < windowSize; index++) if (SYMBOLS.has(value[index])) symbols++;
  if (symbols > windowSize * 0.2) return true;
  for (let index = windowSize; index < value.length; index++) {
    if (SYMBOLS.has(value[index - windowSize])) symbols--;
    if (SYMBOLS.has(value[index])) symbols++;
    if (symbols > windowSize * 0.2) return true;
  }
  return false;
}

function inspectStructure(value, options, state, path = '$', depth = 0, add) {
  state.nodes++;
  if (depth > MAX_NESTING_DEPTH) { state.tooDeep = true; return; }
  if (state.nodes > MAX_NODES) { state.tooMany = true; return; }
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      add('JSON_NON_FINITE_NUMBER', 'PROTOCOL', 'high', `Non-finite JSON number detected at ${path.slice(0, 80)}.`);
      return;
    }
    const fieldName = fieldNameFromPath(path);
    const opaqueLimit = OPAQUE_FIELD_LIMITS.get(fieldName);
    if (opaqueLimit) {
      if (typeof value !== 'string') add('OPAQUE_FIELD_TYPE', 'PROTOCOL', 'high', `Opaque security field at ${path.slice(0, 70)} must be a string.`);
      else {
        const bytes = Buffer.byteLength(value, 'utf8');
        if (bytes > opaqueLimit) add('OPAQUE_FIELD_SIZE', 'PROTOCOL', 'high', `Opaque security field at ${path.slice(0, 70)} exceeds its ${opaqueLimit}-byte limit.`);
        if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)) add('CONTROL_CHARACTERS', 'PROTOCOL', 'medium', `Control characters detected in opaque field at ${path.slice(0, 70)}.`);
        // Opaque credentials must not be parsed as SQL grammar, but they are
        // still attacker-controlled bytes. Keep the high-confidence non-SQL
        // checks (XSS, SSRF, SSTI, LDAP, XXE, command/deserialization markers)
        // active so a field-name exemption cannot suppress those controls.
        // Inspect the raw representation before canonicalization can replace binary
        // signature bytes such as Java serialization's AC ED 00 05 header.
        for (const finding of scanNonSqlTextInChunks(value)) add(finding.id, finding.category, finding.severity, `${finding.detail} Opaque field: ${path.slice(0, 70)}.`);
        const canonical = canonicalizeSecurityText(value);
        if (canonical.excessiveEncoding) add('NESTED_ENCODING', 'PROTOCOL', 'high', `Repeated encoding did not reach a canonical form in opaque field at ${path.slice(0, 70)}.`);
        for (const finding of scanNonSqlTextInChunks(canonical.value)) add(finding.id, finding.category, finding.severity, `${finding.detail} Opaque field: ${path.slice(0, 70)}.`);
      }
      return; // Keep SQL grammar opaque; non-SQL exploit checks still apply.
    }
    if (typeof value === 'string') {
      const richTextFields = new Set(DEFAULT_RICH_TEXT_FIELDS);
      if (Array.isArray(options.allowedRichTextFields)) for (const name of options.allowedRichTextFields) richTextFields.add(String(name).toLowerCase());
      const richText = richTextFields.has(fieldName);
      const bytes = Buffer.byteLength(value, 'utf8');
      const allowedLong = Array.isArray(options.allowedLongFields) && options.allowedLongFields.some((name) => path === name || path.endsWith(`.${name}`));
      const effectiveLeafLimit = richText ? Math.max(options.maxLeafBytes, options.maxRichTextLeafBytes || DEFAULT_RICH_TEXT_MAX_LEAF_BYTES) : options.maxLeafBytes;
      if (bytes > effectiveLeafLimit && !allowedLong) add('BODY_LEAF_SIZE', 'PROTOCOL', 'high', `String leaf at ${path.slice(0, 80)} exceeds ${effectiveLeafLimit} bytes.`);
      const filterRichTextFinding = (finding, sourceText) => {
        if (!richText) return true;
        // In non-executed prose/documentation fields, allow benign template examples (e.g. {{config.region}})
        // unless active RCE/gadget chains are present, and leave prompt-injection scoring to ai-guard.
        if (finding.id === 'SSTI_TEMPLATE' && !ACTIVE_SSTI_RCE_PATTERN.test(sourceText)) return false;
        if (finding.id === 'COMMAND_INJECTION' && !/(?:;|\||&&)\s*(?:cat|curl|wget|bash|sh|zsh|python3?|perl|ruby|php|nc|ncat|netcat|passwd|powershell|cmd(?:\.exe)?)|(?:cat\s+\/|curl\s+http|wget\s+http|\/etc\/passwd)/i.test(sourceText)) return false;
        if (finding.id === 'PROMPT_INJECTION') return false;
        return true;
      };
      // Raw scan is required for byte signatures that canonicalization may
      // normalize away (for example NUL/control bytes in serialization headers).
      for (const finding of scanNonSqlTextInChunks(value)) {
        if (filterRichTextFinding(finding, value)) add(finding.id, finding.category, finding.severity, `${finding.detail} Field: ${path.slice(0, 80)}.`);
      }
      const canonical = canonicalizeSecurityText(value);
      if (canonical.excessiveEncoding) add('NESTED_ENCODING', 'PROTOCOL', 'high', `Repeated encoding did not reach a canonical form at ${path.slice(0, 80)}.`);
      const text = canonical.value;
      if (isSsrfDestinationField(path)) addSsrfDestinationFinding(text, add, `Destination field: ${path.slice(0, 80)}.`);
      // A prose/code field is not SQL to be executed: do not treat SQL comment
      // tokens or tutorial grammar as an injection. Scan each text leaf once;
      // the chunk scanner preserves boundary-spanning matches.
      const nonSql = scanNonSqlTextInChunks(text);
      for (const finding of nonSql) {
        if (filterRichTextFinding(finding, text)) add(finding.id, finding.category, finding.severity, `${finding.detail} Field: ${path.slice(0, 80)}.`);
      }
      if (!richText) {
        const scan = scanTextInChunks(text, grammarFindings);
        for (const finding of scan) add(finding.id, finding.category, finding.severity, `${finding.detail} Field: ${path.slice(0, 60)}.`);
      }
      // Symbol density alone is not an exploit indicator and is never a blocking rule.
      if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)) add('CONTROL_CHARACTERS', 'PROTOCOL', 'medium', `Control characters detected at ${path.slice(0, 80)}.`);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length && !state.tooDeep && !state.tooMany; index++) inspectStructure(value[index], options, state, `${path}[${index}]`, depth + 1, add);
    return;
  }
  const SAFE_SCHEMA_DOLLAR_KEYS = new Set(['$schema', '$id', '$ref', '$defs', '$comment', '$vocabulary', '$anchor', '$dynamicRef', '$dynamicAnchor']);
  const allowDotted = options.allowDottedKeys === true || (Array.isArray(options.allowedDottedFields) && options.allowedDottedFields.length > 0);
  const seenLowerKeys = new Map();
  for (const key of Object.keys(value)) {
    if (key.normalize('NFKC') !== key) {
      add('NFKC_IDENTIFIER_MUTATION', 'PROTOCOL', 'high', `Unicode NFKC mutation detected in object key at ${path.slice(0, 60)}.`);
    }
    const lower = key.toLowerCase();
    if (seenLowerKeys.has(lower) && seenLowerKeys.get(lower) !== key) {
      add('JSON_CASE_COLLISION_KEY', 'PROTOCOL', 'high', `Case-colliding object keys detected at ${path.slice(0, 60)}.`);
    }
    seenLowerKeys.set(lower, key);
    if (key.startsWith('$') && !SAFE_SCHEMA_DOLLAR_KEYS.has(key)) add('NOSQL_OPERATOR', 'NOSQL_INJECTION', 'high', `NoSQL operator key detected at ${path.slice(0, 60)}.${key.slice(0, 60)}.`);
    const isSafeDottedKey = options.allowSafeDottedKeys === true && /^[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+$/.test(key) && !/(?:^|\.)(?:__proto__|constructor|prototype|\$)/i.test(key);
    const dottedAllowed = options.allowDottedKeys === true || isSafeDottedKey || (Array.isArray(options.allowedDottedFields) && options.allowedDottedFields.includes(key));
    if (key.includes('.') && !dottedAllowed) add('DOTTED_OBJECT_KEY', 'NOSQL_INJECTION', 'high', `Dotted object key detected at ${path.slice(0, 60)}.${key.slice(0, 60)}.`);
    if (allowDotted && key.includes('.') && /(?:^|\.)(?:__proto__|constructor|prototype|\$)/i.test(key)) add('PROTOTYPE_POLLUTION', 'PROTOTYPE_POLLUTION', 'critical', `Unsafe dotted key detected at ${path.slice(0, 60)}.${key.slice(0, 60)}.`);
    if (['__proto__', 'constructor', 'prototype'].includes(lower)) add('PROTOTYPE_POLLUTION', 'PROTOTYPE_POLLUTION', 'critical', `Prototype-pollution key detected at ${path.slice(0, 60)}.${key.slice(0, 60)}.`);
    if (OPAQUE_FIELD_LIMITS.has(lower) && (value[key] === null || typeof value[key] !== 'string')) add('OPAQUE_FIELD_TYPE', 'PROTOCOL', 'high', `Opaque security field at ${path.slice(0, 60)}.${key.slice(0, 60)} must be a string.`);
    inspectStructure(value[key], options, state, `${path}.${key}`, depth + 1, add);
    if (state.tooDeep || state.tooMany) break;
  }
}

/** Scan a byte/string stream in bounded chunks with overlap so boundary-spanning payloads are not lost. */
export function scanTextInChunks(input, scan = (chunk) => grammarFindings(canonicalizeSecurityText(chunk).value), options = {}) {
  const text = String(input ?? '');
  if (scan === grammarFindings && !mayContainSqlGrammar(text)) return [];
  const chunkSize = Math.max(1024, Math.min(64 * 1024, Number(options.chunkBytes) || STREAM_CHUNK_BYTES));
  const overlap = Math.max(64, Math.min(4096, Number(options.overlapBytes) || STREAM_OVERLAP_BYTES));
  const findings = [];
  let tail = '';
  for (let offset = 0; offset < text.length; offset += chunkSize) {
    const chunk = tail + text.slice(offset, offset + chunkSize);
    findings.push(...scan(chunk));
    tail = chunk.slice(-overlap);
  }
  return findings;
}

function scanDuplicateJsonKeys(input) {
  const source = String(input);
  let index = 0;
  let nodes = 0;
  const whitespace = () => { while (/\s/.test(source[index] || '')) index++; };
  const readString = () => {
    const start = index++;
    while (index < source.length) {
      const ch = source[index++];
      if (ch === '\\') { index++; continue; }
      if (ch === '"') return JSON.parse(source.slice(start, index));
    }
    throw new Error('Unterminated JSON string.');
  };
  const parseValue = (depth = 0) => {
    if (++nodes > 12000 || depth > 64) throw Object.assign(new Error('JSON structure limit exceeded.'), { limitExceeded: true });
    whitespace();
    const ch = source[index];
    if (ch === '{') {
      index++; whitespace(); const keys = new Set(); const lowerKeys = new Map();
      if (source[index] === '}') { index++; return; }
      while (index < source.length) {
        whitespace();
        if (source[index] !== '"') throw new Error('Expected JSON object key.');
        const key = readString();
        if (key.normalize('NFKC') !== key) throw Object.assign(new Error('NFKC mutation on JSON key.'), { nfkcMutatedKey: key });
        if (keys.has(key)) throw Object.assign(new Error('Duplicate JSON object key.'), { duplicateKey: key });
        const lowerKey = key.toLowerCase();
        if (lowerKeys.has(lowerKey)) throw Object.assign(new Error('Case-colliding JSON object key.'), { caseCollisionKey: `${lowerKeys.get(lowerKey)} vs ${key}` });
        keys.add(key); lowerKeys.set(lowerKey, key); whitespace();
        if (source[index++] !== ':') throw new Error('Expected JSON colon.');
        parseValue(depth + 1); whitespace();
        const separator = source[index++];
        if (separator === '}') return;
        if (separator !== ',') throw new Error('Expected JSON object separator.');
      }
      throw new Error('Unterminated JSON object.');
    }
    if (ch === '[') {
      index++; whitespace();
      if (source[index] === ']') { index++; return; }
      while (index < source.length) {
        parseValue(depth + 1); whitespace();
        const separator = source[index++];
        if (separator === ']') return;
        if (separator !== ',') throw new Error('Expected JSON array separator.');
      }
      throw new Error('Unterminated JSON array.');
    }
    if (ch === '"') { readString(); return; }
    const start = index;
    while (index < source.length && !/[\s,\]}]/.test(source[index])) index++;
    if (start === index) throw new Error('Expected JSON value.');
    const token = source.slice(start, index);
    if (token === 'true' || token === 'false' || token === 'null') return;
    if (!/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(token)) throw new Error('Invalid JSON primitive.');
    if (!Number.isFinite(Number(token))) throw Object.assign(new Error('Non-finite JSON number.'), { nonFiniteNumber: token });
  };
  try {
    parseValue(); whitespace();
    if (index !== source.length) return { valid: false, duplicate: false, nonFiniteNumber: null };
    return { valid: true, duplicate: false, caseCollision: false, nfkcMutated: false, nonFiniteNumber: null };
  } catch (error) {
    return {
      valid: false,
      duplicate: Boolean(error?.duplicateKey),
      caseCollision: Boolean(error?.caseCollisionKey),
      nfkcMutated: Boolean(error?.nfkcMutatedKey),
      key: error?.duplicateKey || error?.caseCollisionKey || error?.nfkcMutatedKey || null,
      nonFiniteNumber: error?.nonFiniteNumber || null,
      limitExceeded: error?.limitExceeded === true
    };
  }
}

function graphqlLimits(query) {
  const text = String(query || '').slice(0, 200000);
  let depth = 0; let maxDepth = 0; let aliases = 0; let inString = false; let escaped = false; let inComment = false;
  let token = '';
  let prototypeAlias = null;
  const DANGEROUS_ALIASES = new Set(['__proto__', 'constructor', 'prototype']);
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inComment) { if (ch === '\n') inComment = false; continue; }
    if (inString) { if (escaped) escaped = false; else if (ch === '\\') escaped = true; else if (ch === '"') inString = false; continue; }
    if (ch === '#') { inComment = true; continue; }
    if (ch === '"') { inString = true; continue; }
    if (/[A-Za-z0-9_]/.test(ch)) { token += ch; continue; }
    if (ch === ':') {
      if (/^[_A-Za-z][_0-9A-Za-z]*$/.test(token)) {
        aliases++;
        if (DANGEROUS_ALIASES.has(token.toLowerCase())) prototypeAlias = token;
      }
      token = '';
      continue;
    }
    if (ch === '{') { depth++; maxDepth = Math.max(maxDepth, depth); }
    if (ch === '}') depth = Math.max(0, depth - 1);
    token = '';
  }
  const fragmentSpreads = new Map();
  const fragDefRe = /\bfragment\s+([_A-Za-z][_0-9A-Za-z]*)\s+on\s+[_A-Za-z][_0-9A-Za-z]*\s*\{/g;
  let m;
  while ((m = fragDefRe.exec(text)) !== null) {
    const fragName = m[1];
    let brace = 1;
    let pos = m.index + m[0].length;
    const bodyStart = pos;
    while (pos < text.length && brace > 0) {
      if (text[pos] === '{') brace++;
      else if (text[pos] === '}') brace--;
      pos++;
    }
    const body = text.slice(bodyStart, Math.max(bodyStart, pos - 1));
    const spreads = [];
    const spreadRe = /\.\.\.\s*([_A-Za-z][_0-9A-Za-z]*)/g;
    let sm;
    while ((sm = spreadRe.exec(body)) !== null) {
      if (sm[1] !== 'on') spreads.push(sm[1]);
    }
    fragmentSpreads.set(fragName, spreads);
  }
  let circularFragment = false;
  const visiting = new Set();
  const visited = new Set();
  const dfs = (name) => {
    if (visiting.has(name)) { circularFragment = true; return; }
    if (visited.has(name)) return;
    visiting.add(name);
    for (const next of (fragmentSpreads.get(name) || [])) {
      dfs(next);
      if (circularFragment) return;
    }
    visiting.delete(name);
    visited.add(name);
  };
  for (const name of fragmentSpreads.keys()) {
    dfs(name);
    if (circularFragment) break;
  }
  return { depth: maxDepth, aliases, introspection: /\b__(?:schema|type)\b/.test(text), circularFragment, prototypeAlias };
}
function rawPathForInspection(input) {
  let raw = String(input ?? '/');
  const absolute = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*(.*)$/i.exec(raw);
  if (absolute) raw = absolute[1] || '/';
  const query = raw.search(/[?#]/);
  if (query >= 0) raw = raw.slice(0, query);
  return raw || '/';
}

function normalizePathForInspection(input) {
  try {
    const parsed = new URL(String(input), 'https://arixshield.invalid');
    const segments = parsed.pathname.split('/').map((segment) => decodeURIComponent(segment));
    const stack = [];
    for (const segment of segments) {
      if (!segment || segment === '.') continue;
      if (segment === '..') stack.pop();
      else stack.push(segment);
    }
    if (segments.some((segment) => /[\\\0]/.test(segment))) return null;
    if (segments.some((segment) => segment.includes('/'))) {
      if (hasWebCacheDeceptionDelimiter(input)) return null;
      for (const segment of segments) {
        if (!segment.includes('/')) continue;
        const parts = segment.split('/');
        if (parts.some((p) => !p || p === '.' || p === '..')) return null;
      }
    }
    return `/${stack.join('/')}${parsed.search}`;
  } catch { return null; }
}

function checkFileSignature(type, bytes, add) {
  const signatures = {
    'image/png': [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
    'image/jpeg': [0xff, 0xd8, 0xff],
    'application/pdf': [0x25, 0x50, 0x44, 0x46]
  };
  const expected = signatures[type];
  if (expected && (bytes.length < expected.length || !expected.every((byte, index) => bytes[index] === byte))) {
    add('UPLOAD_MAGIC_MISMATCH', 'UPLOAD', 'high', `Upload bytes do not match declared ${type}.`);
    return;
  }
  if (type === 'image/svg+xml') {
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, Math.min(bytes.length, 1024 * 1024)));
    if (/<\s*script\b|\bon[a-z]+\s*=|javascript\s*:/i.test(text)) add('SVG_ACTIVE_CONTENT', 'UPLOAD', 'critical', 'Scriptable SVG content is not accepted as an upload.');
  }
}

function inspectMultipart(contentType, body, add) {
  const allBoundaries = [...String(contentType || '').matchAll(/(?:^|;)\s*boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/gi)];
  if (allBoundaries.length > 1) {
    add('MULTIPART_DUPLICATE_BOUNDARY', 'UPLOAD', 'critical', 'Multiple multipart boundary parameters detected (WAFFLED differential).');
    return;
  }
  const match = allBoundaries[0] || null;
  const boundary = match?.[1] ?? match?.[2];
  if (!boundary || boundary.length > 70 || !/^[\x21-\x7e]+$/.test(boundary)) {
    add('MULTIPART_BOUNDARY', 'UPLOAD', 'high', 'Multipart boundary is missing or invalid.');
    return;
  }
  const buffer = Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (buffer.length > ABSOLUTE_MAX_BODY_BYTES) {
    add('MULTIPART_SIZE', 'UPLOAD', 'high', 'Multipart body exceeds the bounded inspection limit.');
    return;
  }
  const delimiter = Buffer.from(`--${boundary}`);
  const separator = Buffer.from(`\r\n--${boundary}`);
  let cursor = buffer.indexOf(delimiter);
  let parts = 0;
  if (cursor !== 0) {
    add('MULTIPART_FORMAT', 'UPLOAD', 'high', 'Multipart body does not begin with its declared boundary.');
    return;
  }
  while (cursor >= 0 && parts < 16) {
    cursor += delimiter.length;
    if (buffer.subarray(cursor, cursor + 2).toString('ascii') === '--') return;
    if (buffer.subarray(cursor, cursor + 2).toString('ascii') !== '\r\n') {
      add('MULTIPART_FORMAT', 'UPLOAD', 'high', 'Malformed multipart boundary framing.');
      return;
    }
    cursor += 2;
    const headerEnd = buffer.indexOf(Buffer.from('\r\n\r\n'), cursor);
    if (headerEnd < 0 || headerEnd - cursor > 4096) {
      add('MULTIPART_HEADERS', 'UPLOAD', 'high', 'Multipart part headers are missing or exceed the inspection limit.');
      return;
    }
    const rawHeaders = buffer.subarray(cursor, headerEnd).toString('latin1');
    const headers = Object.create(null);
    for (const line of rawHeaders.split('\r\n')) {
      const split = line.indexOf(':');
      if (split <= 0) { add('MULTIPART_HEADERS', 'UPLOAD', 'high', 'Malformed multipart part header.'); return; }
      const name = line.slice(0, split).trim().toLowerCase();
      if (Object.hasOwn(headers, name)) { add('MULTIPART_DUPLICATE_HEADER', 'UPLOAD', 'high', 'Duplicate multipart part headers are not accepted.'); return; }
      headers[name] = line.slice(split + 1).trim();
    }
    const dataStart = headerEnd + 4;
    const next = buffer.indexOf(separator, dataStart);
    if (next < 0) { add('MULTIPART_TRUNCATED', 'UPLOAD', 'high', 'Multipart part has no terminating boundary.'); return; }
    const disposition = headers['content-disposition'] ?? '';
    const isFile = /(?:^|;)\s*filename\s*=\s*(?:"[^"]*"|[^;\s]+)/i.test(disposition);
    const nameMatch = /(?:^|;)\s*name\s*=\s*(?:"([^"]*)"|([^;\s]+))/i.exec(disposition);
    const fieldName = String(nameMatch?.[1] ?? nameMatch?.[2] ?? '').slice(0, 80).toLowerCase();
    const partBytes = buffer.subarray(dataStart, next);
    const declaredType = String(headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (isFile) {
      // Executable signatures are rejected regardless of the client-declared
      // MIME type (including a mislabeled image or application/octet-stream).
      if (partBytes.length >= 2 && partBytes[0] === 0x4d && partBytes[1] === 0x5a) {
        add('UPLOAD_EXECUTABLE_SIGNATURE', 'UPLOAD', 'critical', 'Windows executable content is not accepted in multipart file parts.');
      }
      if (!declaredType) add('UPLOAD_PART_CONTENT_TYPE', 'UPLOAD', 'high', 'Uploaded file part has no declared content type.');
      else if (['image/png', 'image/jpeg', 'application/pdf', 'image/svg+xml'].includes(declaredType)) checkFileSignature(declaredType, partBytes, add);
      else if (/^(?:application\/(?:x-msdownload|x-executable|x-sh|x-dosexec|javascript|x-javascript)|text\/html|image\/svg\+xml)$/i.test(declaredType)) add('UPLOAD_EXECUTABLE_TYPE', 'UPLOAD', 'critical', 'Scriptable or executable file content types are not accepted.');
      if (/^(?:application|text)\/(?:xml|[^;]+\+xml)$/i.test(declaredType)) {
        const xml = new TextDecoder('utf-8', { fatal: false }).decode(partBytes);
        if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xml)) add('XML_DTD_XXE', 'XXE', 'critical', 'DOCTYPE and ENTITY declarations are forbidden in multipart XML file parts.');
      }
    } else {
      // Ordinary multipart fields are user-controlled input too; never skip them
      // merely because they have no filename parameter.
      const opaqueLimit = OPAQUE_FIELD_LIMITS.get(fieldName);
      if (opaqueLimit) {
        if (partBytes.length > opaqueLimit) add('OPAQUE_FIELD_SIZE', 'PROTOCOL', 'high', `Multipart opaque field '${fieldName}' exceeds its ${opaqueLimit}-byte limit.`);
        const fieldText = new TextDecoder('utf-8', { fatal: false }).decode(partBytes);
        const canonical = canonicalizeSecurityText(fieldText);
        if (canonical.excessiveEncoding) add('NESTED_ENCODING', 'PROTOCOL', 'high', `Repeated encoding did not reach a canonical form in multipart opaque field '${fieldName}'.`);
        for (const finding of scanNonSqlTextInChunks(canonical.value)) add(finding.id, finding.category, finding.severity, `${finding.detail} Multipart opaque field: ${fieldName || 'unnamed'}.`);
      } else {
        const fieldText = new TextDecoder('utf-8', { fatal: false }).decode(partBytes);
        const canonical = canonicalizeSecurityText(fieldText);
        if (canonical.excessiveEncoding) add('NESTED_ENCODING', 'PROTOCOL', 'high', `Repeated encoding did not reach a canonical form in multipart field '${fieldName || 'unnamed'}'.`);
        if (isSsrfDestinationField(fieldName)) addSsrfDestinationFinding(canonical.value, add, `Multipart destination field: ${fieldName || 'unnamed'}.`);
        for (const finding of scanNonSqlTextInChunks(canonical.value)) add(finding.id, finding.category, finding.severity, `${finding.detail} Multipart field: ${fieldName || 'unnamed'}.`);
        if (!DEFAULT_RICH_TEXT_FIELDS.has(fieldName)) {
          for (const finding of scanTextInChunks(canonical.value, grammarFindings)) add(finding.id, finding.category, finding.severity, `${finding.detail} Multipart field: ${fieldName || 'unnamed'}.`);
        }
      }
    }
    parts++;
    cursor = next + 2;
  }
  const followingBoundary = buffer.indexOf(delimiter, cursor);
  if (parts >= 16 && followingBoundary >= 0 && buffer.subarray(followingBoundary + delimiter.length, followingBoundary + delimiter.length + 2).toString('ascii') !== '--') add('MULTIPART_PART_LIMIT', 'UPLOAD', 'high', 'Multipart request contains more than 16 parts.');
  else if (parts < 16) add('MULTIPART_MISSING_CLOSE', 'UPLOAD', 'high', 'Multipart request is missing its closing --boundary-- delimiter.');
}

function uploadFindings(contentType, rawBody, add) {
  const typeHeader = String(contentType || '');
  const type = typeHeader.split(';')[0].trim().toLowerCase();
  if (!rawBody) {
    if (type === 'multipart/form-data' || type === 'application/octet-stream' || ['image/png', 'image/jpeg', 'application/pdf', 'image/svg+xml'].includes(type)) add('UPLOAD_RAW_BODY_REQUIRED', 'UPLOAD', 'high', 'Raw upload bytes are required for signature inspection.');
    return;
  }
  const bytes = rawBody instanceof Uint8Array ? rawBody : Buffer.isBuffer(rawBody) ? rawBody : null;
  if (!bytes || !bytes.length) return;
  if (type === 'multipart/form-data') { inspectMultipart(typeHeader, bytes, add); return; }
  if (type === 'image/png' || type === 'image/jpeg' || type === 'application/pdf' || type === 'image/svg+xml') checkFileSignature(type, bytes, add);
  if (type === 'application/octet-stream' && bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) add('UPLOAD_EXECUTABLE_SIGNATURE', 'UPLOAD', 'critical', 'Windows executable content is not accepted as an untyped binary upload.');
}

export function inspectRequest({ method = 'GET', url = '/', headers = {}, rawHeaders = null, httpVersion = '', body = null, rawBody = null, contentLength = 0, maxBodyBytes = DEFAULT_MAX_BODY_BYTES, maxLeafBytes = DEFAULT_MAX_LEAF_BYTES, maxRichTextLeafBytes = DEFAULT_RICH_TEXT_MAX_LEAF_BYTES, allowedLongFields = [], allowedQueryArrayFields = [], allowBenignRepeatedQueryKeys = false, allowDottedKeys = false, allowSafeDottedKeys = false, allowedDottedFields = [], allowedRichTextFields = [], routeExceptions = [], scopedExclusions = [], paranoiaLevel = 1, executionPL = null, blockingPL = null, anomalyThreshold = null, isShadowOnboarding = false, maxEvalMs = 25, production = process.env.NODE_ENV === 'production' } = {}) {
  const findings = [];
  const seen = new Set();
  const normalizedRoutePath = String(url || '/').split('?')[0];
  const isScopedExcluded = (ruleId, detailText) => {
    if (!Array.isArray(scopedExclusions) || !scopedExclusions.length) return false;
    return scopedExclusions.some((ex) => {
      if (!ex || ex.ruleId !== ruleId) return false;
      if (ex.route && ex.route !== normalizedRoutePath) return false;
      if (ex.parameter && !String(detailText || '').toLowerCase().includes(String(ex.parameter).toLowerCase())) return false;
      return true;
    });
  };
  const add = (id, category, severity, detail) => {
    const safeDetail = String(detail).slice(0, 180);
    if (isScopedExcluded(id, safeDetail)) return;
    const key = `${id}:${safeDetail}`;
    if (!seen.has(key)) { seen.add(key); findings.push({ id, category, severity, detail: safeDetail }); }
  };
  const methodUpper = String(method).toUpperCase();
  const headerEntries = headers instanceof Headers ? [...headers.entries()] : Object.entries(headers ?? {});
  const normalizedHeaders = Object.fromEntries(headerEntries.map(([key, value]) => [String(key).toLowerCase(), String(value)]));
  const rawHeaderPairs = Array.isArray(rawHeaders) ? Array.from({ length: Math.floor(rawHeaders.length / 2) }, (_, index) => [String(rawHeaders[index * 2]), String(rawHeaders[index * 2 + 1] ?? '')]) : [];
  const rawHeaderNames = rawHeaderPairs.map(([name]) => name.toLowerCase());
  const headerDuplicates = rawHeaderNames.some((name, index) => SINGLETON_SECURITY_HEADERS.has(name) && rawHeaderNames.indexOf(name) !== index);
  if (headerDuplicates) add('DUPLICATE_HEADER', 'PROTOCOL', 'high', 'Duplicate HTTP request headers are not accepted.');
  const allHeaderPairs = [...headerEntries.map(([name, value]) => [String(name), String(value)]), ...rawHeaderPairs];
  const tokenHeaderName = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
  if (allHeaderPairs.some(([name, value]) => /[\r\n]/.test(name) || /[\r\n]/.test(value) || !tokenHeaderName.test(name))) {
    add('HTTP_HEADER_INJECTION', 'PROTOCOL', 'critical', 'HTTP header names and values must not contain CR or LF and names must use valid token characters.');
  }
  if (allHeaderPairs.some(([name, value]) => name.includes('\0') || value.includes('\0'))) {
    add('WAFFLED_HEADER_NULL_BYTE', 'PROTOCOL', 'critical', 'NUL byte detected in HTTP header name or value (WAFFLED parser differential).');
  }
  const waffledFindings = inspectWaffledDifferentials({ headers: normalizedHeaders, rawBody });
  for (const wf of waffledFindings) add(wf.id, wf.category, wf.severity, wf.detail);
  if (rawHeaderNames.includes('content-length') && rawHeaderNames.includes('transfer-encoding') || normalizedHeaders['content-length'] && normalizedHeaders['transfer-encoding']) add('HTTP_SMUGGLING_HEADERS', 'PROTOCOL', 'critical', 'Content-Length and Transfer-Encoding must not appear together.');
  const versionMajor = String(httpVersion).split('.')[0];
  const isHttp2Or3 = versionMajor === '2' || versionMajor === '3';
  const connectionSpecificHeaders = ['connection', 'keep-alive', 'proxy-connection', 'upgrade', 'transfer-encoding'];
  if (isHttp2Or3 && connectionSpecificHeaders.some((name) => Object.hasOwn(normalizedHeaders, name) || rawHeaderNames.includes(name))) {
    add('HTTP2_CONNECTION_SPECIFIC_HEADER', 'PROTOCOL', 'critical', 'HTTP/2 and HTTP/3 requests must not contain connection-specific headers.');
  }
  const bodyText = safeStringify(body);
  const bytes = rawBody ? (rawBody.byteLength ?? rawBody.length ?? 0) : Buffer.byteLength(bodyText === 'null' ? '' : bodyText, 'utf8');
  const declaredBytes = Number(contentLength) || 0;
  const hasRichTextPayload = Boolean(
    body && typeof body === 'object' && !Array.isArray(body) && !ArrayBuffer.isView(body) &&
    Object.keys(body).some((k) => DEFAULT_RICH_TEXT_FIELDS.has(String(k).toLowerCase()))
  );
  const effectiveMaxBodyInput = (maxBodyBytes === DEFAULT_MAX_BODY_BYTES && hasRichTextPayload) ? ABSOLUTE_MAX_BODY_BYTES : maxBodyBytes;
  const configuredMax = Math.max(1024, Math.min(ABSOLUTE_MAX_BODY_BYTES, Number(effectiveMaxBodyInput) || DEFAULT_MAX_BODY_BYTES));
  if (declaredBytes > configuredMax || bytes > configuredMax) add('BODY_SIZE', 'PROTOCOL', 'high', `Request body exceeds the configured ${configuredMax}-byte inspection limit.`);
  if (normalizedHeaders['x-http-method-override'] || normalizedHeaders['x-method-override']) add('METHOD_OVERRIDE', 'PROTOCOL', 'medium', 'HTTP method override headers are not accepted by default.');
  for (const hName of Object.keys(normalizedHeaders)) {
    if (isUntrustedInternalHeader(hName)) {
      add('NEXTJS_MIDDLEWARE_BYPASS_HEADER', 'FRAMEWORK_BYPASS', 'critical', `Untrusted internal framework header '${hName}' rejected (CVE-2025-29927).`);
    }
  }
  if (hasWebCacheDeceptionDelimiter(url)) {
    add('WEB_CACHE_DECEPTION_DELIMITER', 'CACHE_DECEPTION', 'high', 'Path delimiter (;, %3b, %2f, %5c) rejected on request target.');
  }
  const rscCheck = inspectRscFlightPayload({ headers: normalizedHeaders, rawBody, body, maxBytes: configuredMax });
  for (const rf of rscCheck.findings) add(rf.id, rf.category, rf.severity, rf.detail);
  if (typeof bodyText === 'string' && /(?:Array\.prototype|Object\.prototype|Function\.prototype)\s*(?:\[|\.)/i.test(bodyText)) {
    add('ARRAY_PROTOTYPE_POLLUTION', 'PROTOTYPE_POLLUTION', 'critical', 'Intrinsic prototype pollution gadget targeting Array/Object/Function.prototype detected.');
  }
  if (/\0|%00/i.test(String(url))) add('NULL_BYTE', 'PROTOCOL', 'high', 'Null byte detected in request URL.');
  if (/\/\*!\s*\d{5,}\s*(?:UNION|SELECT|INSERT|UPDATE|DELETE|DROP|SLEEP)\b/i.test(String(url))) add('SQLI_VERSIONED_COMMENT', 'SQL_INJECTION', 'high', 'Executable MySQL versioned comment containing SQL instructions detected.');
  const rawPath = rawPathForInspection(url);
  const rawPathCanonical = canonicalizeSecurityText(rawPath).value;
  const normalizedPath = normalizePathForInspection(url);
  if (!normalizedPath) add('URL_PATH_NORMALIZATION', 'PROTOCOL', 'high', 'Path cannot be normalized consistently.');
  // WHATWG URL parsing collapses dot segments before exposing pathname. Inspect
  // the original request-target path as well, so normalization cannot erase the
  // evidence that an encoded or literal traversal sequence was supplied.
  if (/(?:^|[\/])\.{1,2}(?:[\/]|$)|(?:%2e){2}(?:%2f|%5c|$)/i.test(rawPathCanonical)) {
    add('PATH_TRAVERSAL', 'PATH_TRAVERSAL', 'high', 'Dot-segment path traversal syntax detected in the original request target.');
  }
  const contentType = normalizedHeaders['content-type'] ?? '';
  const isJsonContentType = /application\/(?:[^;]+\+)?json/i.test(contentType);
  const hasPayload = declaredBytes > 0 || (body != null && bodyText !== 'null' && bytes > 2);
  let effectiveBody = body;
  if (hasPayload && !['GET', 'HEAD', 'OPTIONS'].includes(methodUpper)) {
    const allowedContentType = /(?:application\/(?:[^;]+\+)?json|application\/x-www-form-urlencoded|multipart\/form-data|text\/(?:plain|csv|html|xml|event-stream|x-component)|application\/(?:octet-stream|(?:[^;]+\+)?xml|x-protobuf|protobuf|grpc|graphql|x-ndjson|csp-report|vnd\.[a-z0-9.+-]+|pdf|zip|gzip)|image\/(?:png|jpeg|gif|webp|svg\+xml))/i;
    if (!contentType || !allowedContentType.test(contentType)) {
      add('CONTENT_TYPE', 'PROTOCOL', 'medium', 'Missing or unexpected content type for a body-bearing request.');
    } else if (isJsonContentType && typeof body === 'string') {
      const trimmedJson = body.trim();
      if (trimmedJson.length > 0) {
        try {
          effectiveBody = JSON.parse(trimmedJson);
        } catch {
          add('JSON_PARSE', 'PROTOCOL', 'high', 'JSON content type was received but the body was not valid parsed JSON.');
        }
      }
    }
  }
  const userAgent = normalizedHeaders['user-agent'] ?? '';
  if (userAgent && MALICIOUS_USER_AGENT_RE.test(userAgent)) {
    add('MALICIOUS_USER_AGENT', 'BOT_SCANNER', 'high', 'Known offensive security scanner or exploit User-Agent detected.');
  }
  if (CRLF_URL_INJECTION_RE.test(String(url))) {
    add('CRLF_INJECTION', 'PROTOCOL', 'high', 'Encoded CRLF HTTP response-splitting or header-injection sequence detected in URL.');
  }
  if (NOSQL_QUERY_OPERATOR_RE.test(String(url))) {
    add('NOSQL_QUERY_OPERATOR', 'NOSQL_INJECTION', 'high', 'NoSQL operator injection detected in URL query parameters.');
  }
  try { new URL(String(url), 'https://arixshield.invalid'); } catch { add('URL_PARSE', 'PROTOCOL', 'high', 'Malformed request URL.'); }
  const excludedHeaders = new Set(['cookie', 'authorization', 'x-arix-secret', 'x-arix-server-key', 'x-arix-key', 'x-arix-clearance', 'x-arix-pop']);
  const headerText = headerEntries.filter(([key]) => !excludedHeaders.has(String(key).toLowerCase())).map(([key, value]) => `${key}:${String(value).slice(0, 1000)}`).join('\n');
  const urlStrForScan = normalizedPath || String(url);
  const qIdx = urlStrForScan.indexOf('?');
  const urlQuerySpaceDecoded = qIdx >= 0
    ? `${urlStrForScan.slice(0, qIdx)}?${urlStrForScan.slice(qIdx + 1).replace(/\+/g, ' ')}`
    : urlStrForScan;
  const urlText = canonicalizeSecurityText(urlQuerySpaceDecoded);
  for (const rule of NON_SQL_RULES) {
    const r1 = rule.pattern.testWithStatus ? rule.pattern.testWithStatus(urlText.value) : { matched: rule.pattern.test(urlText.value), budgetExceeded: false };
    const r2 = r1.matched ? r1 : (rule.pattern.testWithStatus ? rule.pattern.testWithStatus(rawPathCanonical) : { matched: rule.pattern.test(rawPathCanonical), budgetExceeded: false });
    const r3 = r2.matched ? r2 : (rule.pattern.testWithStatus ? rule.pattern.testWithStatus(headerText) : { matched: rule.pattern.test(headerText), budgetExceeded: false });
    if (r1.matched || r2.matched || r3.matched) add(rule.id, rule.category, rule.severity, `Matched ${rule.category.toLowerCase().replaceAll('_', ' ')} heuristic in request metadata.`);
    else if (r1.budgetExceeded || r2.budgetExceeded || r3.budgetExceeded) add('INSPECTION_BUDGET_EXCEEDED', 'PROTOCOL', 'high', `Linear NFA inspection budget exceeded while evaluating ${rule.id} on request metadata.`);
  }
  // Evaluate query parameters only when their names identify a destination
  // sink (for example ?url=, ?target= or ?webhookUrl=). Do not flag a normal
  // query/message parameter because its text happens to mention a local IP.
  try {
    const parsed = new URL(String(url), 'https://arixshield.invalid');
    const params = new Map();
    for (const [key, value] of parsed.searchParams.entries()) {
      params.set(key, (params.get(key) || 0) + 1);
      if (isSsrfDestinationField(key)) addSsrfDestinationFinding(value, add, `Destination query parameter: ${String(key).slice(0, 60)}.`);
    }
    for (const [name, value] of allHeaderPairs) {
      const lowerName = String(name).toLowerCase();
      if (lowerName.startsWith('x-') && isSsrfDestinationField(lowerName.slice(2))) {
        addSsrfDestinationFinding(value, add, `Destination header: ${lowerName.slice(0, 60)}.`);
      }
    }
    for (const finding of grammarFindings(urlText.value + '\n' + headerText)) add(finding.id, finding.category, finding.severity, finding.detail);
    const arrayFields = new Set([...DEFAULT_SAFE_ARRAY_QUERY_FIELDS, ...(Array.isArray(allowedQueryArrayFields) ? allowedQueryArrayFields : []).map((name) => String(name).toLowerCase())]);
    for (const [key, count] of params) {
      const lowerKey = String(key).toLowerCase();
      const allowedByPolicy = arrayFields.has(lowerKey) || (allowBenignRepeatedQueryKeys === true && !SECURITY_SENSITIVE_QUERY_KEYS.has(lowerKey));
      if (count > 1 && !allowedByPolicy) add('HTTP_PARAMETER_POLLUTION', 'PROTOCOL', 'high', `Duplicate query parameter '${key}' is not allowed without an array schema.`);
    }
  } catch { /* Invalid URLs were reported above. */ }
  const rawJson = isJsonContentType
    ? (typeof rawBody === 'string' ? rawBody : rawBody ? new TextDecoder().decode(rawBody) : (typeof body === 'string' ? body : null))
    : null;
  if (rawJson && rawJson.trim().length > 0) {
    const duplicateScan = scanDuplicateJsonKeys(rawJson);
    if (duplicateScan.duplicate) add('JSON_DUPLICATE_KEY', 'PROTOCOL', 'high', `Duplicate JSON object key detected${duplicateScan.key ? `: ${duplicateScan.key}` : ''}.`);
    if (duplicateScan.caseCollision) add('JSON_CASE_COLLISION_KEY', 'PROTOCOL', 'high', `Case-colliding JSON object key detected (${duplicateScan.key}).`);
    if (duplicateScan.nfkcMutated) add('NFKC_IDENTIFIER_MUTATION', 'PROTOCOL', 'high', `Unicode NFKC mutation detected in JSON identifier key (${duplicateScan.key}).`);
    if (duplicateScan.nonFiniteNumber) add('JSON_NON_FINITE_NUMBER', 'PROTOCOL', 'high', 'JSON numeric value overflows the finite JavaScript number range.');
    if (duplicateScan.limitExceeded) add('JSON_COMPLEXITY_LIMIT', 'PROTOCOL', 'high', 'Raw JSON exceeds the duplicate-key scanner node or depth limit.');
    else if (!duplicateScan.valid && !duplicateScan.duplicate && !duplicateScan.caseCollision && !duplicateScan.nfkcMutated && !duplicateScan.nonFiniteNumber) add('JSON_MALFORMED', 'PROTOCOL', 'high', 'Raw JSON could not be parsed consistently.');
  }
  if (SQLI_EXTRA_RE.test(urlText.value)) {
    add('SQLI_FUNCTION_PROBE', 'SQL_INJECTION', 'high', 'SQL injection timing/schema/file function detected in request URL.');
  }
  if (effectiveBody !== null && (typeof effectiveBody === 'number' || (typeof effectiveBody === 'object' && !ArrayBuffer.isView(effectiveBody)))) {
    const state = { nodes: 0, tooDeep: false, tooMany: false };
    const matchedException = Array.isArray(routeExceptions) ? routeExceptions.find((ex) => ex && (!ex.method || String(ex.method).toUpperCase() === String(method).toUpperCase()) && (!ex.path || String(url).split('?')[0] === ex.path)) : null;
    const mergedLong = [...(allowedLongFields || []), ...(matchedException?.allowedLongFields || [])];
    const mergedDotted = [...(allowedDottedFields || []), ...(matchedException?.allowedDottedFields || [])];
    const mergedRichText = [...(allowedRichTextFields || []), ...(matchedException?.allowedRichTextFields || [])];
    inspectStructure(effectiveBody, { maxLeafBytes: Math.max(128, Math.min(65536, Number(matchedException?.maxLeafBytes || maxLeafBytes) || DEFAULT_MAX_LEAF_BYTES)), maxRichTextLeafBytes: Math.max(4096, Math.min(262144, Number(matchedException?.maxRichTextLeafBytes || maxRichTextLeafBytes) || DEFAULT_RICH_TEXT_MAX_LEAF_BYTES)), allowedLongFields: mergedLong, allowDottedKeys: allowDottedKeys || matchedException?.allowDottedKeys === true, allowSafeDottedKeys: allowSafeDottedKeys || matchedException?.allowSafeDottedKeys === true, allowedDottedFields: mergedDotted, allowedRichTextFields: mergedRichText }, state, '$', 0, add);
    if (state.tooDeep) add('JSON_DEPTH', 'PROTOCOL', 'high', `JSON nesting exceeds ${MAX_NESTING_DEPTH} levels.`);
    if (state.tooMany) add('JSON_NODES', 'PROTOCOL', 'high', `JSON object exceeds ${MAX_NODES} nodes.`);
  } else if (typeof effectiveBody === 'string' && effectiveBody !== '') {
    if (/\/\*!\s*\d{5,}\s*(?:UNION|SELECT|INSERT|UPDATE|DELETE|DROP|SLEEP)\b/i.test(effectiveBody)) add('SQLI_VERSIONED_COMMENT', 'SQL_INJECTION', 'high', 'Executable MySQL versioned comment containing SQL instructions detected.');
    if (SQLI_EXTRA_RE.test(effectiveBody)) add('SQLI_FUNCTION_PROBE', 'SQL_INJECTION', 'high', 'SQL injection timing/schema/file function detected in request body.');
    if (NOSQL_QUERY_OPERATOR_RE.test(effectiveBody)) add('NOSQL_QUERY_OPERATOR', 'NOSQL_INJECTION', 'high', 'NoSQL operator injection detected in request body.');
    for (const finding of matchingNonSqlRuleFindings(effectiveBody)) add(finding.id, finding.category, finding.severity, finding.detail);
    const canonical = canonicalizeSecurityText(effectiveBody);
    if (canonical.excessiveEncoding) add('NESTED_ENCODING', 'PROTOCOL', 'high', 'Repeated encoding did not reach a canonical form.');
    for (const finding of matchingNonSqlRuleFindings(canonical.value)) add(finding.id, finding.category, finding.severity, finding.detail);
    for (const finding of scanTextInChunks(canonical.value, grammarFindings)) add(finding.id, finding.category, finding.severity, finding.detail);
  }
  if (/\b(?:application\/xml|text\/xml)\b/i.test(contentType)) {
    const xmlText = typeof body === 'string' ? body : rawBody ? (typeof rawBody === 'string' ? rawBody : new TextDecoder('utf-8', { fatal: false }).decode(rawBody)) : rawJson || '';
    if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xmlText)) add('XML_DTD_XXE', 'XXE', 'critical', 'DOCTYPE and ENTITY declarations are forbidden in XML payloads.');
  }
  if (!['GET', 'HEAD', 'OPTIONS'].includes(methodUpper) || hasPayload || rawBody) uploadFindings(contentType, rawBody, add);
  const safePathname = (() => { try { return new URL(String(url), 'https://arixshield.invalid').pathname; } catch { return String(url || '').split('?')[0]; } })();
  const graphqlQuery = body && typeof body === 'object' && typeof body.query === 'string' ? body.query : (/\/graphql(?:\/|$)/i.test(safePathname) && typeof body === 'string' ? body : null);
  if (graphqlQuery) {
    const limits = graphqlLimits(graphqlQuery);
    if (limits.circularFragment) add('GRAPHQL_CIRCULAR_FRAGMENT', 'GRAPHQL', 'critical', 'Circular GraphQL fragment spread detected (CVE-2026-47706).');
    if (limits.prototypeAlias) add('GRAPHQL_PROTOTYPE_ALIAS', 'GRAPHQL', 'critical', `Forbidden GraphQL prototype-pollution alias '${limits.prototypeAlias}' detected (CVE-2026-104852).`);
    if (limits.depth > 8) add('GRAPHQL_DEPTH', 'GRAPHQL', 'high', 'GraphQL selection nesting exceeds depth 8.');
    if (limits.aliases > 4) add('GRAPHQL_ALIASES', 'GRAPHQL', 'high', 'GraphQL request contains more than four aliases.');
    if (production && limits.introspection) add('GRAPHQL_INTROSPECTION', 'GRAPHQL', 'medium', 'GraphQL introspection is disabled in production.');
  }
  const severityRank = { critical: 4, high: 3, medium: 2, low: 1 };
  findings.sort((a, b) => (severityRank[b.severity] ?? 0) - (severityRank[a.severity] ?? 0));
  const threeTier = evaluateThreeTierDecision({ findings, paranoiaLevel, executionPL, blockingPL, anomalyThreshold, isShadowOnboarding });
  const useThreeTierGate = anomalyThreshold !== null && anomalyThreshold !== undefined;
  const allowed = isShadowOnboarding ? true : (useThreeTierGate ? threeTier.allowed : (findings.length === 0));
  return { allowed, findings, riskScore: Math.min(100, findings.reduce((score, item) => score + (severityRank[item.severity] ?? 1) * 17, 0)), inspectedBytes: bytes, maxBodyBytes: configuredMax, threeTier };
}

export function validateJsonSchema(value, schema, path = '$', depth = 0) {
  const errors = [];
  if (!schema || typeof schema !== 'object' || Array.isArray(schema) || depth > MAX_NESTING_DEPTH) return { valid: false, errors: [`${path}: invalid schema or excessive schema depth`] };
  const actual = Array.isArray(value) ? 'array' : value === null ? 'null' : typeof value;
  const expected = Array.isArray(schema.type) ? schema.type : schema.type ? [schema.type] : [];
  const normalized = actual === 'number' && Number.isInteger(value) && expected.includes('integer') ? 'integer' : actual;
  if (expected.length && !expected.includes(actual) && !expected.includes(normalized)) errors.push(`${path}: expected ${expected.join('|')}, got ${actual}`);
  if (typeof value === 'number' && !Number.isFinite(value)) errors.push(`${path}: number must be finite`);
  for (const subschema of schema.allOf || []) {
    const result = validateJsonSchema(value, subschema, path, depth + 1);
    errors.push(...result.errors);
  }
  if (Array.isArray(schema.anyOf)) {
    const matches = schema.anyOf.filter((candidate) => validateJsonSchema(value, candidate, path, depth + 1).valid).length;
    if (matches < 1) errors.push(`${path}: did not match anyOf alternatives`);
  }
  if (Array.isArray(schema.oneOf)) {
    const matches = schema.oneOf.filter((candidate) => validateJsonSchema(value, candidate, path, depth + 1).valid).length;
    if (matches !== 1) errors.push(`${path}: must match exactly one oneOf alternative`);
  }
  if (schema.not && validateJsonSchema(value, schema.not, path, depth + 1).valid) errors.push(`${path}: matched a forbidden schema`);
  if (Object.hasOwn(schema, 'const') && JSON.stringify(value) !== JSON.stringify(schema.const)) errors.push(`${path}: does not match const`);
  if (Array.isArray(schema.enum) && !schema.enum.some((candidate) => JSON.stringify(candidate) === JSON.stringify(value))) errors.push(`${path}: value is not in enum`);
  if (typeof value === 'string') {
    if (Number.isFinite(schema.minLength) && value.length < schema.minLength) errors.push(`${path}: shorter than minLength`);
    if (Number.isFinite(schema.maxLength) && value.length > schema.maxLength) errors.push(`${path}: longer than maxLength`);
    if (schema.pattern) { try { if (!compileLinearRegex(schema.pattern, { ignoreCase: false }).test(value)) errors.push(`${path}: pattern mismatch`); } catch { errors.push(`${path}: invalid schema pattern`); } }
    if (schema.format === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) errors.push(`${path}: invalid email format`);
    if (schema.format === 'uuid' && !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)) errors.push(`${path}: invalid UUID format`);
    if (schema.format === 'date-time' && !/^\d{4}-\d{2}-\d{2}T/.test(value) || (schema.format === 'date-time' && !Number.isFinite(Date.parse(value)))) errors.push(`${path}: invalid date-time format`);
    if (schema.format === 'uri') { try { new URL(value); } catch { errors.push(`${path}: invalid URI format`); } }
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (Number.isFinite(schema.minimum) && value < schema.minimum) errors.push(`${path}: below minimum`);
    if (Number.isFinite(schema.maximum) && value > schema.maximum) errors.push(`${path}: above maximum`);
    if (Number.isFinite(schema.exclusiveMinimum) && value <= schema.exclusiveMinimum) errors.push(`${path}: below exclusiveMinimum`);
    if (Number.isFinite(schema.exclusiveMaximum) && value >= schema.exclusiveMaximum) errors.push(`${path}: above exclusiveMaximum`);
    if (Number.isFinite(schema.multipleOf) && schema.multipleOf > 0 && Math.abs(value / schema.multipleOf - Math.round(value / schema.multipleOf)) > 1e-10) errors.push(`${path}: is not a multiple of ${schema.multipleOf}`);
  }
  if (Array.isArray(value)) {
    if (Number.isFinite(schema.minItems) && value.length < schema.minItems) errors.push(`${path}: fewer than minItems`);
    if (Number.isFinite(schema.maxItems) && value.length > schema.maxItems) errors.push(`${path}: more than maxItems`);
    if (schema.uniqueItems === true) { const serialized = value.map((item) => JSON.stringify(item)); if (new Set(serialized).size !== serialized.length) errors.push(`${path}: array items must be unique`); }
    if (schema.items) value.slice(0, 1000).forEach((item, index) => errors.push(...validateJsonSchema(item, schema.items, `${path}[${index}]`, depth + 1).errors));
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const keys = Object.keys(value);
    if (Number.isFinite(schema.minProperties) && keys.length < schema.minProperties) errors.push(`${path}: fewer than minProperties`);
    if (Number.isFinite(schema.maxProperties) && keys.length > schema.maxProperties) errors.push(`${path}: more than maxProperties`);
    for (const required of schema.required ?? []) if (!Object.hasOwn(value, required)) errors.push(`${path}.${required}: required`);
    const properties = schema.properties ?? {};
    for (const [key, child] of Object.entries(value)) {
      if (Object.hasOwn(properties, key)) errors.push(...validateJsonSchema(child, properties[key], `${path}.${key}`, depth + 1).errors);
      else if (schema.additionalProperties === false) errors.push(`${path}.${key}: additional property not allowed`);
      else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') errors.push(...validateJsonSchema(child, schema.additionalProperties, `${path}.${key}`, depth + 1).errors);
    }
  }
  return { valid: errors.length === 0, errors: errors.slice(0, 100) };
}


const SECRET_PATTERNS = [
  { type: 'AWS_ACCESS_KEY', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { type: 'STRIPE_SECRET', regex: /\bsk_live_[0-9A-Za-z]{16,}\b/g },
  { type: 'PRIVATE_KEY', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { type: 'JWT', regex: /\beyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b/g },
  { type: 'EMAIL', regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi },
  { type: 'US_SSN', regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g },
  { type: 'CARD_CANDIDATE', regex: /\b\d[\d -]{11,24}\d\b/g }
];
function isLuhnCandidate(value) {
  const digits = value.replace(/\D/g, ''); if (digits.length < 13 || digits.length > 19 || /^0+$/.test(digits)) return false; let sum = 0; let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i--) { let n = Number(digits[i]); if (doubleDigit) { n *= 2; if (n > 9) n -= 9; } sum += n; doubleDigit = !doubleDigit; }
  return sum % 10 === 0;
}
export function redactSensitiveText(input) {
  let output = String(input); const detected = [];
  for (const item of SECRET_PATTERNS) {
    output = output.replace(item.regex, (match, offset, fullStr) => {
      if (item.type === 'CARD_CANDIDATE') {
        const digits = match.replace(/\D/g, '');
        // Require realistic IIN prefix + Luhn check
        if (!/^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|2(?:2[2-9]|[3-6]\d|7[01])\d{12}|3[47]\d{13}|6(?:011|5\d{2})\d{12}|(?:60|65|81|82)\d{14})$/.test(digits)) return match;
        if (!isLuhnCandidate(digits)) return match;
        // Field-aware check: preserve trackingId, orderId, shipmentId, invoiceNumber, awb, etc.
        const prefixWindow = String(fullStr).slice(Math.max(0, offset - 48), offset);
        const keyMatch = /["']?([A-Za-z0-9_-]{2,32})["']?\s*[:=]\s*["']?$/.exec(prefixWindow);
        if (keyMatch && isNonPaymentIdentifierKey(keyMatch[1])) return match;
      }
      detected.push(item.type);
      return `[REDACTED_${item.type}]`;
    });
  }
  return { text: output, detected: [...new Set(detected)] };
}
export function getDataBytes(value) { return new TextEncoder().encode(safeStringify(value)).length; }

export const UNTRUSTED_INTERNAL_HEADERS = Object.freeze([
  'x-middleware-subrequest',
  'x-middleware-invoke',
  'x-middleware-override-headers',
  'x-middleware-rewrite',
  'x-middleware-next',
  'x-invoke-path',
  'x-invoke-query',
  'x-invoke-output',
  'x-invoke-status',
  'x-nextjs-matched-path',
  'x-nextjs-page',
  'x-nextjs-invoke-path',
  'x-nextjs-invoke-query',
  'x-rsc-internal'
]);

export function isUntrustedInternalHeader(name) {
  const lower = String(name || '').trim().toLowerCase();
  if (lower === 'x-nextjs-data') return false;
  return UNTRUSTED_INTERNAL_HEADERS.includes(lower)
    || lower.startsWith('x-invoke-')
    || lower.startsWith('x-nextjs-')
    || lower.startsWith('x-middleware-request-')
    || lower.startsWith('x-middleware-subrequest');
}

export function stripUntrustedInternalHeaders(headers) {
  const stripped = [];
  if (headers instanceof Headers) {
    const clean = new Headers();
    for (const [k, v] of headers.entries()) {
      if (isUntrustedInternalHeader(k)) stripped.push(k.toLowerCase());
      else clean.append(k, v);
    }
    return { headers: clean, stripped };
  }
  const clean = Object.create(null);
  for (const [k, v] of Object.entries(headers || {})) {
    if (isUntrustedInternalHeader(k)) stripped.push(k.toLowerCase());
    else clean[k] = v;
  }
  return { headers: clean, stripped };
}

export function hasWebCacheDeceptionDelimiter(url) {
  const raw = String(url || '/').split('?')[0];
  if (/[\\]|%(?:3b|5c|252f|00)/i.test(raw)) return true;
  if (/%2f/i.test(raw)) {
    if (/(?:\.{2}|%2e)/i.test(raw)) return true;
    if (/(?:\/%2f|%2f\/|%2f%2f)/i.test(raw)) return true;
    if (/%2f[^/?#]*\.(?:css|js|mjs|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|map|json|xml|pdf|txt)(?:$|[;\/])/i.test(raw)) return true;
    if (/^\/(?:api|admin|account|profile|auth|me|user|users|billing|settings|internal|debug|metrics)(?:\/|%2f|;|$)/i.test(raw)) return true;
    if (/%2f(?:api|admin|account|profile|auth|me|user|users|billing|settings|internal|debug|metrics)(?:\/|%2f|;|$)/i.test(raw)) return true;
  }
  if (raw.includes(';')) {
    return /;[^/?#]*\.(?:css|js|mjs|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|map|json|xml|pdf|txt)(?:$|[;\/])/i.test(raw)
      || /^\/(?:api|admin|account|profile|auth|me|user|users|billing|settings)(?:\/|;)/i.test(raw);
  }
  return false;
}

/**
 * Validates Next.js Server Actions (Next-Action) and React Server Components (RSC)
 * Flight protocol payloads against CVE-2025-55182 (React2Shell), CVE-2025-66478,
 * CVE-2025-55184, and CVE-2026-23864 deserialization/DoS gadgets.
 */
export function inspectRscFlightPayload({ headers = {}, rawBody = null, body = null, maxBytes = 262144 } = {}) {
  const h = headers instanceof Headers
    ? Object.fromEntries([...headers.entries()].map(([k, v]) => [k.toLowerCase(), String(v)]))
    : Object.fromEntries(Object.entries(headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
  const nextAction = h['next-action'] || '';
  const rscHeader = h['rsc'] || '';
  const contentType = String(h['content-type'] || '').toLowerCase();
  const isFlight = Boolean(nextAction) || rscHeader === '1' || contentType.includes('text/x-component');
  const findings = [];
  if (!isFlight) return { isFlight: false, allowed: true, findings };

  if (nextAction && !/^[a-f0-9]{16,128}$/i.test(nextAction.trim())) {
    findings.push({ id: 'NEXT_ACTION_MALFORMED', category: 'RSC_FLIGHT', severity: 'critical', detail: 'Malformed Next-Action server action identifier.' });
  }
  if (nextAction && contentType && !/(?:text\/plain|multipart\/form-data|text\/x-component|application\/json)/i.test(contentType)) {
    findings.push({ id: 'RSC_INVALID_CONTENT_TYPE', category: 'RSC_FLIGHT', severity: 'high', detail: 'Unexpected Content-Type for Next-Action / RSC Flight payload.' });
  }
  const text = typeof rawBody === 'string'
    ? rawBody
    : (rawBody instanceof Uint8Array || Buffer.isBuffer(rawBody))
      ? Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength).toString('utf8')
      : (typeof body === 'string' ? body : (body != null ? JSON.stringify(body) : ''));
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    findings.push({ id: 'RSC_FLIGHT_PAYLOAD_LIMIT', category: 'RSC_FLIGHT', severity: 'high', detail: 'RSC Flight payload exceeds bounded inspection limit.' });
  }
  const flightLines = text.split(/\r?\n/);
  if (flightLines.length > 512) {
    findings.push({ id: 'RSC_FLIGHT_CHUNK_FLOOD', category: 'RSC_FLIGHT', severity: 'high', detail: 'RSC Flight chunk line count exceeds safe bound.' });
  }
  // Detect React2Shell / Flight deserialization & prototype gadgets
  const rscGadgetPatterns = [
    /"__proto__"\s*:|"constructor"\s*:\s*\{?\s*"constructor"|"prototype"\s*:/i,
    /\$@[0-9a-f]+|(?:"|\$)(?:__proto__|constructor:constructor|_prefix|_formData|_response)/i,
    /(?:child_process|process\.mainModule|globalThis\.process|require\s*\(\s*['"]child_process['"]\s*\))/i,
    /"\$(?:B|F|Q|T|@)[0-9a-f]{0,8}:(?:constructor|__proto__|then)"/i
  ];
  for (const pat of rscGadgetPatterns) {
    if (pat.test(text)) {
      findings.push({ id: 'RSC_FLIGHT_DESERIALIZATION_GADGET', category: 'RSC_FLIGHT', severity: 'critical', detail: 'Blocked React Server Components Flight deserialization gadget.' });
      break;
    }
  }
  return { isFlight: true, allowed: findings.length === 0, findings };
}

export function evaluateThreeTierDecision({
  findings = [],
  paranoiaLevel = 1,
  executionPL = null,
  blockingPL = null,
  anomalyThreshold = null,
  isShadowOnboarding = false,
  deterministicInvariantFailed = false,
  canaryHit = false
} = {}) {
  const pl = Math.max(1, Math.min(4, Math.floor(Number(blockingPL ?? paranoiaLevel) || 1)));
  const execPl = Math.max(pl, Math.min(4, Math.floor(Number(executionPL ?? paranoiaLevel) || pl)));
  const defaultThresholds = { 1: 10, 2: 7, 3: 5, 4: 3 };
  const threshold = (anomalyThreshold !== null && anomalyThreshold !== undefined && anomalyThreshold !== '' && Number.isFinite(Number(anomalyThreshold)))
    ? Number(anomalyThreshold)
    : defaultThresholds[pl];
  const executionThreshold = defaultThresholds[execPl];
  const weightBySeverity = { critical: 5, high: 4, medium: 3, low: 2, info: 0 };
  let anomalyScore = 0;
  for (const f of findings) {
    if (['SHADOW_API', 'DLP', 'OBSERVED_RICH_TEXT'].includes(f.category)) continue;
    anomalyScore += weightBySeverity[f.severity] ?? 2;
  }
  const hasCriticalDeterministic = deterministicInvariantFailed || canaryHit || findings.some((f) =>
    f.severity === 'critical' || ['NEXTJS_MIDDLEWARE_BYPASS_HEADER', 'RSC_FLIGHT_DESERIALIZATION_GADGET', 'NOSQL_OPERATOR', 'NOSQL_OPERATOR_KEY', 'PROTOTYPE_POLLUTION', 'PROTOTYPE_POLLUTION_KEY', 'ARRAY_PROTOTYPE_POLLUTION'].includes(f.id)
  );
  if (isShadowOnboarding && !canaryHit) {
    return Object.freeze({
      tier: anomalyScore > 0 ? 'SHADOW_OBSERVE' : 'ALLOW',
      allowed: true,
      shadowMode: true,
      paranoiaLevel: pl,
      anomalyScore,
      anomalyThreshold: threshold,
      wouldBlock: hasCriticalDeterministic || anomalyScore >= threshold
    });
  }
  if (hasCriticalDeterministic || anomalyScore >= threshold) {
    return Object.freeze({
      tier: 'HARD_BLOCK',
      allowed: false,
      shadowMode: false,
      paranoiaLevel: pl,
      blockingPL: pl,
      executionPL: execPl,
      anomalyScore,
      anomalyThreshold: threshold,
      executionThreshold,
      shadowTriggered: anomalyScore >= executionThreshold,
      wouldBlock: true
    });
  }
  if (anomalyScore > 0) {
    return Object.freeze({
      tier: anomalyScore >= executionThreshold ? 'SHADOW_OBSERVE' : 'OBSERVE_AND_TAG',
      allowed: true,
      shadowMode: anomalyScore >= executionThreshold && execPl > pl,
      paranoiaLevel: pl,
      blockingPL: pl,
      executionPL: execPl,
      anomalyScore,
      anomalyThreshold: threshold,
      executionThreshold,
      shadowTriggered: anomalyScore >= executionThreshold,
      wouldBlock: false
    });
  }
  return Object.freeze({
    tier: 'ALLOW',
    allowed: true,
    shadowMode: false,
    paranoiaLevel: pl,
    blockingPL: pl,
    executionPL: execPl,
    anomalyScore: 0,
    anomalyThreshold: threshold,
    executionThreshold,
    shadowTriggered: false,
    wouldBlock: false
  });
}


/**
 * WAFFLED Parser-Differential Guard (arXiv:2503.10846):
 * Rejects RFC 2231 parameter continuations (boundary*0=, filename*0=),
 * non-UTF-8 multipart charsets, truncated multipart EOF, and inbound Brotli/compression bombs.
 */
export function inspectWaffledDifferentials({ headers = {}, rawBody = null, allowBrotli = false } = {}) {
  const findings = [];
  const ct = String(headers['content-type'] || '');
  const ce = String(headers['content-encoding'] || '').toLowerCase();

  // 1. RFC 2231 parameter continuations in Content-Type (e.g. boundary*0=foo; boundary*1=bar)
  if (/(?:^|;)\s*[a-z0-9_-]+\*\d+\*?\s*=/i.test(ct)) {
    findings.push({
      id: 'WAFFLED_RFC2231_CONTINUATION',
      category: 'PROTOCOL',
      severity: 'critical',
      detail: 'RFC 2231 parameter continuation in Content-Type rejected (WAFFLED bypass vector).'
    });
  }

  // 2. Non-UTF-8 charset on multipart or JSON content types
  const charsetMatch = ct.match(/;\s*charset\s*=\s*"?([^";\s]+)"?/i);
  if (charsetMatch) {
    const cs = charsetMatch[1].trim().toLowerCase();
    if (!['utf-8', 'utf8', 'us-ascii', 'ascii'].includes(cs)) {
      findings.push({
        id: 'WAFFLED_NON_UTF8_CHARSET',
        category: 'PROTOCOL',
        severity: 'critical',
        detail: `Non-UTF-8 charset '${cs.slice(0, 32)}' rejected to prevent parser-differential evasion.`
      });
    }
  }

  // 3. Inbound Brotli / excessive stacked Content-Encoding
  if (ce) {
    const encodings = ce.split(',').map((s) => s.trim()).filter(Boolean);
    if (!allowBrotli && encodings.some((e) => e === 'br' || e === 'brotli')) {
      findings.push({
        id: 'WAFFLED_BROTLI_BLOCKED',
        category: 'PROTOCOL',
        severity: 'critical',
        detail: 'Inbound Content-Encoding: br rejected (Brotli decoder / decompression bomb guard).'
      });
    }
    if (encodings.length > 1) {
      findings.push({
        id: 'WAFFLED_STACKED_CONTENT_ENCODING',
        category: 'PROTOCOL',
        severity: 'high',
        detail: 'Stacked Content-Encoding layers rejected.'
      });
    }
  }

  // 4. Multipart rawBody checks: RFC 2231 in part headers, NUL bytes, non-UTF-8 part charset, truncated EOF
  if (/^multipart\/form-data\b/i.test(ct) && rawBody != null) {
    const rawStr = Buffer.isBuffer(rawBody) ? rawBody.toString('latin1') : String(rawBody);
    if (rawStr.includes('\0')) {
      findings.push({
        id: 'WAFFLED_MULTIPART_NULL_BYTE',
        category: 'PROTOCOL',
        severity: 'critical',
        detail: 'NUL byte detected in multipart payload.'
      });
    }
    const boundaryMatch = ct.match(/;\s*boundary\s*=\s*(?:"([^"]+)"|([^\s;]+))/i);
    if (boundaryMatch) {
      const boundary = (boundaryMatch[1] || boundaryMatch[2] || '').trim();
      if (boundary) {
        const closingMarker = `--${boundary}--`;
        if (rawStr.length > 0 && !rawStr.includes(closingMarker)) {
          findings.push({
            id: 'WAFFLED_TRUNCATED_MULTIPART_EOF',
            category: 'PROTOCOL',
            severity: 'critical',
            detail: 'Truncated multipart payload missing closing boundary terminator.'
          });
        }
      }
    }
    if (/content-disposition:[^\r\n]*;\s*[a-z0-9_-]+\*\d+\*?\s*=/i.test(rawStr)) {
      findings.push({
        id: 'WAFFLED_RFC2231_CONTINUATION',
        category: 'PROTOCOL',
        severity: 'critical',
        detail: 'RFC 2231 parameter continuation inside multipart Content-Disposition rejected.'
      });
    }
    const partCharset = rawStr.match(/content-type:[^\r\n]*;\s*charset\s*=\s*"?([^";\s\r\n]+)"?/i);
    if (partCharset && !['utf-8', 'utf8', 'us-ascii', 'ascii'].includes(partCharset[1].trim().toLowerCase())) {
      findings.push({
        id: 'WAFFLED_NON_UTF8_CHARSET',
        category: 'PROTOCOL',
        severity: 'critical',
        detail: `Non-UTF-8 multipart part charset '${partCharset[1].slice(0, 32)}' rejected.`
      });
    }
  }

  return findings;
}

/**
 * Enforces strict decompression ratio & uncompressed byte caps (protects against Brotli/gzip bombs).
 */
export function validateDecompressionRatio({
  compressedBytes = 0,
  uncompressedBytes = 0,
  encoding = 'gzip',
  maxRatio = 20,
  maxUncompressedBytes = 1024 * 1024,
  allowBrotli = false
} = {}) {
  const enc = String(encoding || '').trim().toLowerCase();
  if (!allowBrotli && (enc === 'br' || enc === 'brotli')) {
    return { allowed: false, code: 'BROTLI_DECOMPRESSION_BLOCKED', ratio: Infinity };
  }
  const comp = Math.max(1, Number(compressedBytes) || 0);
  const uncomp = Math.max(0, Number(uncompressedBytes) || 0);
  const ratio = uncomp / comp;
  if (uncomp > maxUncompressedBytes) {
    return { allowed: false, code: 'DECOMPRESSION_MAX_BYTES_EXCEEDED', ratio };
  }
  if (ratio > maxRatio) {
    return { allowed: false, code: 'DECOMPRESSION_RATIO_EXCEEDED', ratio };
  }
  return { allowed: true, code: 'OK', ratio };
}
