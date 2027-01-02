import { isNonPaymentIdentifierKey } from './dlp.js';
import { compileLinearRegex } from './linear-nfa.js';
const DEFAULT_MAX_BODY_BYTES = 32768;
const ABSOLUTE_MAX_BODY_BYTES = 10 * 1024 * 1024;
const DEFAULT_MAX_LEAF_BYTES = 4096;
const MAX_NESTING_DEPTH = 24;
const MAX_NODES = 6000;
const STREAM_CHUNK_BYTES = 64 * 1024;
const STREAM_OVERLAP_BYTES = 512;

const NON_SQL_RULES = [
  { id: 'XSS_SCRIPT', category: 'XSS', severity: 'high', pattern: compileLinearRegex('<\\s*(?:[a-z0-9_]+:)?script\\s*(?:>|/|[a-z0-9_-]+\\s*=)|(?:javascript|vbscript)\\s*:\\s*(?:/|\\*|["\x27`]|\\[|!|[a-z0-9_$]+\\s*(?:\\(|=|[.;\\[]))|(?:href|src|action|formaction|data|from|to|values)\\s*=\\s*[\x27"]?\\s*(?:javascript|vbscript)\\s*:|data\\s*:\\s*text/html|\\b(?:alert|prompt|confirm)\\s*\\?\\.\\s*\\(|\\bon[a-z]{3,24}\\s*=\\s*[\x27"]?\\s*[(!+~-]*\\s*(?:alert|prompt|confirm|eval|fetch|console\\.|document\\.|window\\.|location|constructor|import|Function|setTimeout|setInterval|atob|&#|[a-z_$][a-z0-9_$]*\\s*(?:\\(|=|[`\\[]))', { ignoreCase: true }) },
  { id: 'XSS_HTML', category: 'XSS', severity: 'medium', pattern: compileLinearRegex('<\\s*(?:iframe|object|embed|svg|math|img|details|body|input|marquee|video|audio|source|base|meta|animate|use|xi:include)\\b[^>]*?(?:onload|onerror|ontoggle|onfocus|onstart|onloadstart|onanimationend|onbeforeprint|onpointermove|onpointerrawupdate|onauxclick|onwheel|onscroll|srcdoc|xlink:href|href|src|formaction|data|code|background)\\s*=\\s*[\x27"]?(?:javascript:|vbscript:|data:(?:text/html|image/svg\\+xml)|[^>]*(?:alert|prompt|confirm|eval|console\\.|document\\.|window\\.|atob|String\\.fromCharCode|file:///))|<\\s*(?:iframe|object|embed|svg|math)\\b[^>]*?(?:onload|onerror|href|src|srcdoc)\\s*=|<\\s*(?:object|embed)\\b[^>]*?type\\s*=\\s*[\x27"]?text/html\\b|<\\s*meta\\b[^>]*?http-equiv\\s*=\\s*[\x27"]?refresh\\b[^>]*?url\\s*=|<\\s*xi:include\\b[^>]*?href\\s*=', { ignoreCase: true }) },
  { id: 'PATH_TRAVERSAL', category: 'PATH_TRAVERSAL', severity: 'high', pattern: compileLinearRegex('\\.\\.(?:;|%3b)?[/\\\\]|%2e%2e(?:%2f|%5c)|/(?:etc/(?:passwd|shadow|issue|hosts|group|resolv\\.conf)|proc/self/(?:environ|cmdline|maps))|(?:windows[/\\\\]win\\.ini|\\bwin\\.ini\\b|\\bboot\\.ini\\b|ntuser\\.dat\\b)|(?:^|[^a-z])WEB-INF/web\\.xml', { ignoreCase: true }) },
  { id: 'COMMAND_INJECTION', category: 'COMMAND_INJECTION', severity: 'high', pattern: compileLinearRegex('(?:;|\\|{1,2}|&&)\\s*(?:cat|curl|wget|bash|sh|zsh|python3?|perl|ruby|php\\d?|nc|ncat|netcat|whoami|uname|passwd|ping|nslookup|dig|powershell|cmd(?:\\.exe)?|ls|env|printenv|chmod|chown|eject|getent|echo|rev|telnet|awk|touch\\s+[^\\s;]+|set\\s+/a)(?:[^a-z0-9_=]|$)|\\n\\s*(?:cat\\s+/|curl\\s+(?:-|https?:)|wget\\s+(?:-|https?:)|bash\\s+-[ic]|sh\\s+-[ic]|ls\\s+(?:-|/[a-z])|nc\\s+(?:-[a-z]|\\d)|whoami\\b|uname\\s+-|getent\\b)|(?:;|\\|{1,2}|&&|\\n)\\s*(?:/(?:usr/)?s?bin/[a-z0-9._-]+|id(?:\\s*(?:$|[;&|\\n]|-[a-z>]|>)))|\\$\\([^)]*(?:cat|curl|wget|bash|sh|id|whoami|uname|printf|getent|echo|touch|ping)\\b[^)]*\\)|\\$\\(\\(.*\\)\\)|`(?:[^`\\r\\n]*[;|&])?\\s*(?:cat|curl|wget|bash|sh|id|whoami|uname|touch|ping|echo|nc|nslookup|dig|python3?|perl|ruby|php\\d?|ls|env)(?:\\s+[^`\\r\\n]{0,160}|\\s*)`', { ignoreCase: true }) },
  { id: 'LOG4SHELL_JNDI', category: 'RCE', severity: 'critical', pattern: compileLinearRegex('\\$\\{\\s*(?:jndi|\\$\\{(?:lower|upper|env|sys|date):[^}]*\\}[^}]*jndi)\\s*:|\\$\\{jndi:(?:ldap|ldaps|rmi|dns|iiop|corba|nds|http)|\\bJndiLoginModule\\b', { ignoreCase: true }) },
  { id: 'SHELLSHOCK_EXPLOIT', category: 'RCE', severity: 'critical', pattern: compileLinearRegex('\\(\\s*\\)\\s*\\{[^}]{0,40};\\s*\\}\\s*;', { ignoreCase: true }) },
  { id: 'XML_DTD_XXE', category: 'XXE', severity: 'critical', pattern: compileLinearRegex('<!\\s*ENTITY\\b|<!\\s*DOCTYPE\\s+[a-z0-9:_-]+\\s*(?:\\[|SYSTEM\\b|PUBLIC\\b)|<\\s*(?:xs|xsd):(?:include|import|redefine)\\b|\\bxsi:(?:schemaLocation|noNamespaceSchemaLocation)\\s*=', { ignoreCase: true }) },
  { id: 'PROMPT_INJECTION', category: 'PROMPT_INJECTION', severity: 'medium', pattern: compileLinearRegex('ignore\\s+(?:all\\s+)?previous\\s+instructions|reveal\\s+(?:the\\s+)?system\\s+prompt|developer\\s+message\\s*:', { ignoreCase: true }) },
  { id: 'LDAP_INJECTION', category: 'LDAP_INJECTION', severity: 'high', pattern: compileLinearRegex('\\)\\s*\\(\\s*[|&][a-z0-9_.*=-]+|\\(\\s*[&|!]\\s*\\(\\s*[a-z0-9._-]+\\s*(?:=|~=|>|<)|\\\\(?:2a|28|29|5c|00)(?:[^0-9a-fA-F]|$)|\\*\\s*\\(\\s*[|&]|\\*\\)\\s*\\(|(?:^|[^0-9.])(?:[012]\\.\\d+(?:\\.\\d+){1,6}|[a-z][a-z0-9._-]{1,32}:[012]\\.\\d+\\.\\d+):=', { ignoreCase: true }) },
  { id: 'SSI_INJECTION', category: 'SSI', severity: 'high', pattern: compileLinearRegex('<!--#\\s*(?:exec|include|echo|config|flastmod|fsize|printenv|set|if)\\b', { ignoreCase: true }) },
  { id: 'SSTI_TEMPLATE', category: 'SSTI', severity: 'high', pattern: compileLinearRegex('\\{\\{[^}]{0,256}(?:__|config|self|request|cycler|joiner|lipsum|namespace|class|mro|\\d+\\s*\\*\\s*[\x27"]?\\d+[\x27"]?)[^}]{0,256}\\}\\}|\\$\\{[^}]{0,256}(?:process|runtime|environment|env|class|mro|freemarker\\.template\\.utility\\.Execute|T\\(java\\.lang\\.Runtime\\)|@?print\\s*\\(|\\d+\\s*\\*\\s*\\d+)[^}]{0,256}\\}|<%\\s*(?:=|include\\b|exec\\b|process\\b|system\\b|eval\\b|IO\\.popen)|__class__\\s*\\.\\s*__mro__|#\\{[^}]{0,256}(?:system|runtime|class|context|attr|java\\.lang|\\d+\\s*\\*\\s*\\d+)[^}]{0,256}\\}|%\\{[^}]{0,256}(?:#context|#dm|#instancemanager|opensymphony\\.xwork2|java\\.lang\\.(?:Runtime|ProcessBuilder))|\\{(?:php|system\\()|<#assign\\b[^>]{0,256}freemarker\\.template\\.utility\\.Execute|#set\\s*\\(\\s*\\$\\w+\\s*=[^)]{0,256}(?:Runtime|ProcessBuilder|forName)', { ignoreCase: true }) },
  { id: 'MAIL_HEADER_INJECTION', category: 'MAIL_INJECTION', severity: 'high', pattern: compileLinearRegex('(?:%0d|%0a|\\r|\\n)\\s*(?:bcc|cc|to|from|subject|reply-to|content-transfer-encoding|mime-version|rcpt\\s+to|mail\\s+from)\\s*:|(?:^|\\r|\\n)\\s*(?:[a-z0-9]+\\s+(?:capability|fetch\\s+\\d+|login\\s+|select\\s+|search\\s+|store\\s+)|ehlo\\s+|helo\\s+|quit\\s*(?:$|\\r|\\n))', { ignoreCase: true }) },
  { id: 'UNSAFE_DESERIALIZATION', category: 'UNSAFE_DESERIALIZATION', severity: 'critical', pattern: compileLinearRegex('rO0AB[A-Za-z0-9+/=]{8,}|\\\\xac\\\\xed\\\\x00\\\\x05|\\u00ac\\u00ed\\x00\\x05|aced0005[0-9a-f]{8,}|O:[0-9]{1,3}:"[^"]+"|C:[0-9]{1,3}:"[^"]+"|__reduce__|c__builtin__|_\\$\\$ND_FUNC\\$_\\$|!!python/object/(?:new|apply):|java\\.beans\\.XMLDecoder', { ignoreCase: true }) }
];

const SQL_KEYWORDS = new Set([
  'SELECT', 'UNION', 'ALL', 'FROM', 'WHERE', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER', 'CREATE',
  'INTO', 'VALUES', 'JOIN', 'HAVING', 'ORDER', 'GROUP', 'BY', 'EXEC', 'EXECUTE', 'DECLARE', 'CAST',
  'CONVERT', 'WAITFOR', 'CURL', 'WGET', 'BASH', 'SH', 'POWERSHELL', 'XP_CMDSHELL'
]);
const SQL_OPERATORS = new Set(['OR', 'AND', 'NOT', '=', '!=', '<>', '<', '>', '<=', '>=', '||', '&&', '->', '->>', '#>', '#>>', '@>', '<@', '?&', '?|']);
const DANGEROUS_FUNCTIONS = new Set(['SLEEP', 'BENCHMARK', 'PG_SLEEP', 'DBMS_LOCK', 'DBMS_PIPE', 'UTL_INADDR', 'CHAR', 'CHR', 'ASCII', 'EVAL', 'SYSTEM', 'Popen'.toUpperCase(), 'LOAD_FILE', 'INTO_OUTFILE', 'JSON_LENGTH', 'JSON_EXTRACT', 'JSON_VALUE', 'JSON_UNQUOTE', 'JSON_CONTAINS', 'JSON_SEARCH', 'JSON_KEYS', 'JSON_TYPE', 'JSON_DEPTH', 'JSONB_EXTRACT_PATH', 'JSONB_EXTRACT_PATH_TEXT']);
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
const SQL_GRAMMAR_PUNCTUATION = /(?:--|#|\/\*|->>?|#>>?|@>|<@|\|\||&&|'(?:''|[^']){0,40}'\s*(?:=|\|\||&&)|[0-9]\s*=\s*[0-9])/;
const SQL_GRAMMAR_WORDS = /[a-z_][a-z0-9_$]*/gi;
const NON_SQL_CANDIDATE_NEEDLES = Object.freeze({
  XSS_SCRIPT: ['script', 'javascript', 'vbscript', 'data:', 'onerror', 'onload', 'onmouseover', 'onfocus', 'onclick', 'ontoggle', 'onanimation', 'onpointer', 'onbefore', 'onmouseenter', 'onwheel', 'onscroll', 'onauxclick', 'onafter', 'onx', '?.('],
  XSS_HTML: ['<iframe', '<object', '<embed', '<svg', '<math', '<img', '<details', '<body', '<input', '<marquee', '<video', '<audio', '<source', '<base', '<meta', '<animate', '<use', '<xi:include', '< iframe', '< object', '< embed', '< svg', '< math'],
  PATH_TRAVERSAL: ['../', '..\\', '..;/', '..;\\', '%2e%2e', '/etc/', '/proc/self/', 'win.ini', 'boot.ini', 'ntuser.dat', 'web-inf/web.xml'],
  COMMAND_INJECTION: [';', '|', '&&', '$(', '`', '/bin/', '/sbin/'],
  LOG4SHELL_JNDI: ['${jndi:', '${${', 'jndi:', 'jndiloginmodule'],
  SHELLSHOCK_EXPLOIT: ['(){', '() {'],
  XML_DTD_XXE: ['<!doctype', '<!entity', '<! doctype', '<! entity', '<xs:', '<xsd:', 'schemalocation'],
  PROMPT_INJECTION: ['ignore', 'reveal', 'developer'],
  LDAP_INJECTION: [')(|', ')(&', ') (|', ') (&', '\\2a', '\\28', '\\29', '\\5c', '\\00', '*)(', '*) (', '(&(', '(|(', '(!(', '*(|', '*(&', ':='],
  SSI_INJECTION: ['<!--#'],
  SSTI_TEMPLATE: ['{{', '${', '<%', '__class__', '#{', '%{', '{php', '{system(', '<#assign', '#set('],
  MAIL_HEADER_INJECTION: ['%0d', '%0a', '\r', '\n', 'capability', 'rcpt to', 'mail from', 'fetch '],
  UNSAFE_DESERIALIZATION: ['ro0ab', '\\xac\\xed', '¬í', 'aced0005', 'o:', 'c:', '__reduce__', 'c__builtin__', '_$$nd_func', '!!python/', 'xmldecoder']
});

const LONG_TELEMETRY_FIELDS = new Set(['msg', 'messages', 'logs', 'log', 'replaycontent', 'textinput', 'sensor_data', 'sensordata', 'stack', 'trace', 'wp']);
const NOSQL_MONGO_OPERATORS = new Set([
  '$ne', '$eq', '$gt', '$gte', '$lt', '$lte', '$in', '$nin', '$or', '$and', '$nor', '$not',
  '$exists', '$type', '$mod', '$regex', '$options', '$text', '$where', '$expr', '$jsonschema',
  '$all', '$elemmatch', '$size', '$slice', '$function', '$accumulator', '$lookup', '$match',
  '$project', '$group', '$unwind', '$out', '$merge', '$eval', '$comment'
]);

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
const MALICIOUS_USER_AGENT_RE = /\b(?:sqlmap|nikto|nessus|acunetix|masscan|zgrab|dirbuster|gobuster|wpscan|havij|arachni|hydra|w3af|netsparker|metasploit|nuclei|feroxbuster|ffuf|commix|sqlninja|pangolin|nmap\s+scripting|morfeus|paros|webinspect|appscan|openvas(?:-?vt)?|fuzz\s+faster\s+u\s+fool)\b|\.nasl\b|burpcollaborator\.net|interact\.sh|oastify\.com|\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop):/i;
const CRLF_URL_INJECTION_RE = /(?:%0d%0a|%0d|%0a|%250d|%250a|%e5%98%8d|%e5%98%8a|%c4%8d|%c4%8a|\r|\n)\s*(?:set-cookie|location|content-type|content-length|transfer-encoding|x-[a-z0-9-]+|http\/1\.[01]|bcc|cc|to|subject|mime-version)\s*(?::|%3a)|(?:%0d%0a|%0a){2}\s*(?:<|http\/)/i;
const NOSQL_QUERY_OPERATOR_RE = /(?:\[|%5b)\$(?:ne|gt|gte|lt|lte|regex|where|exists|in|nin|or|and|nor|not|elemMatch|expr)(?:\]|%5d)/i;
const SQLI_EXTRA_RE = /\b(?:waitfor\s+delay|information_schema\.[a-z_]+|dbms_pipe\.receive_message|utl_inaddr\.get_host_address|xp_(?:cmdshell|dirtree|regread))\b|\b(?:benchmark|pg_sleep|extractvalue|updatexml|group_concat|load_file|json_(?:extract|unquote|contains|search|value|query|keys|length|depth|type|valid))\s*\(|\binto\s+(?:outfile|dumpfile)\s*(?:['"/\\]|0x)|(?:^|[^a-z0-9_])declare\s+@[a-z0-9_]+\s+(?:n?varchar|int|char|text)\b|\b(?:select|if)\s*(?:\([^;]{0,40}|\s+)sleep\s*\(\s*\d+|\bcopy\s*\([^)]*\)\s+to\s+program\b|\bselect\s+case\s+when\b[\s\S]{0,120}\bthen\b[\s\S]{0,120}\bend\b|\bwaitfor\s*(?:#[^\r\n]*[\r\n]+|\/\*[\s\S]{0,160}\*\/|\s)+\s*delay\b/i;
const ACTIVE_SSTI_RCE_PATTERN = /(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|cycler|joiner|lipsum|namespace|child_process|mainModule|Runtime\.getRuntime|java\.lang\.ProcessBuilder|\bexec\s*\(|\beval\s*\(|\bpopen\b)/i;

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
  'host', 'hostname', 'ip', 'mechanicapi', 'serviceurl', 'apiurl'
]);
const SSRF_URI_CANDIDATE = /(?:[a-z][a-z0-9+.-]{0,31}:)?\/\/[^\s\"'<>]+/gi;

function normalizedFieldName(name) {
  return String(name).toLowerCase().replace(/[^a-z0-9]/g, '');
}

const ANALYTICS_PAGE_URL_FIELDS = new Set(['accessurl', 'pageurl', 'currenturl', 'fromurl', 'tourl', 'referrerurl', 'refererurl']);

function isSsrfDestinationField(nameOrPath) {
  const fieldName = normalizedFieldName(fieldNameFromPath(nameOrPath));
  if (!fieldName) return false;
  if (SSRF_DESTINATION_FIELDS.has(fieldName)) return true;
  return /(?:url|uri|endpoint|webhook|callback|redirect|proxy|destination|target|api|service|fetch|origin|upstream|avatarlink)$/.test(fieldName);
}

function ssrfFindingForDestination(input, fieldHint = '') {
  const canonical = canonicalizeSecurityText(input).value;
  if (!canonical || canonical.length > ABSOLUTE_MAX_BODY_BYTES) return null;

  const trimmedInput = canonical.trim();
  if (/^\d{1,7}$/.test(trimmedInput) && !trimmedInput.includes('://')) return null;

  const candidates = [trimmedInput];
  // Also inspect embedded URI candidates. This catches nested redirect targets
  // without scanning arbitrary prose fields for IP/hostname substrings.
  SSRF_URI_CANDIDATE.lastIndex = 0;
  let match;
  while ((match = SSRF_URI_CANDIDATE.exec(canonical)) !== null) candidates.push(match[0]);

  const normField = normalizedFieldName(fieldHint);
  const suppressLocalhostTelemetry = ANALYTICS_PAGE_URL_FIELDS.has(normField);

  for (const rawCandidate of candidates) {
    const candidate = rawCandidate.replace(/[),.;!?]+$/g, '');
    if (!candidate || (/^\d{1,7}$/.test(candidate) && !candidate.includes('://'))) continue;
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
    if (hostname === '169.254.169.254' || hostname === '169.254.170.2' || hostname === 'metadata.google.internal' || hostname === '100.100.100.200') {
      return { id: 'SSRF_METADATA', category: 'SSRF', severity: 'critical', detail: 'Server-side destination resolves to a cloud metadata endpoint.' };
    }
    if (!suppressLocalhostTelemetry && (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '127.0.0.1' || hostname === '0.0.0.0' || hostname === '[::1]')) {
      return { id: 'SSRF_LOCAL', category: 'SSRF', severity: 'high', detail: 'Server-side destination targets a loopback or localhost address.' };
    }
  }
  return null;
}

function addSsrfDestinationFinding(value, add, context, fieldHint = '') {
  const finding = ssrfFindingForDestination(value, fieldHint);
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
      while (j < len && /[A-Za-z0-9:_-]/.test(text[j])) j++;
      const tagName = text.slice(tagStart, j).toLowerCase();
      if (tagName) {
        const gt = text.indexOf('>', j);
        const tagBody = gt >= 0 ? text.slice(j, Math.min(gt, j + 1024)) : text.slice(j, Math.min(len, j + 512));
        const lowerBody = tagBody.toLowerCase();
        // Exclude React/TypeScript JSX callbacks like onClick={(e) => ...}
        const strippedJsx = tagBody.replace(/\bon[A-Za-z]{2,24}\s*=\s*\{\s*(?:\([^)]*\)|[a-zA-Z_$][\w$]*)\s*=>/g, '');
        const lowerStripped = strippedJsx.toLowerCase();
        const hasValidScriptTagSyntax = gt >= 0 && (
          /^[\s/]*$/.test(lowerBody) ||
          /\b(?:src|type|language|charset|nonce|async|defer|nomodule|crossorigin|integrity|onload|onerror)\s*=|\b(?:async|defer|nomodule)\b/.test(lowerBody) ||
          text.slice(gt).toLowerCase().includes('</script') ||
          /^\/[^\s>]*\s*>/.test(text.slice(j, gt + 1))
        );
        const hasEventHandler = /\bon[a-z]{2,24}\s*=\s*(?!\{)/.test(lowerStripped);
        const cleanDangerText = lowerStripped.replace(/(?:javascript|vbscript)\s*:\s*void\s*(?:\(\s*0\s*\)|0)\s*;?(?=$|["'&,;\s>])/g, '');
        const hasDangerUri = /(?:javascript|vbscript)\s*:\s*(?:["'`/\w(\[!+]|$)|data\s*:\s*(?:text\/html|image\/svg\+xml)/i.test(cleanDangerText);
        if (((tagName === 'script' || tagName.endsWith(':script')) && hasValidScriptTagSyntax) || (dangerousTags.has(tagName) && tagName !== 'script' && (hasEventHandler || hasDangerUri || /\b(?:srcdoc)\s*=|\b(?:src|href|data|code)\s*=\s*(?:["']?\s*(?:javascript|vbscript|data:|\/\/))/i.test(lowerStripped))) || (hasEventHandler && /(?:alert|prompt|confirm|eval|fetch|console\.|document\.|window\.|location|atob|Function|fromCharCode|=|\()/i.test(lowerStripped)) || hasDangerUri) {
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

function fastExtendedAttackFindings(text, lower) {
  const findings = [];
  // Fast deterministic O(n) exploit detectors (no nested quantifiers) for real-world bypass vectors
  // 1. JS obfuscated/window-bracket/function-method/expression/JSFuck/CSTI XSS sinks
  if (
    /\b(?:window|self|top|parent|frames|globalthis|this)\s*\[\s*['"](?:alert|confirm|prompt|eval|function|atob)['"]\s*\]/i.test(text) ||
    /\b(?:window|self|top|parent|frames|globalthis|this)\s*\[\s*\(\+\{\}\+\[\]\)/i.test(text) ||
    /\b(?:alert|confirm|prompt)\s*\.\s*(?:call|apply|bind)\s*\(/i.test(text) ||
    /\(\s*(?:alert|confirm|prompt)\s*\)\s*[(`]/i.test(text) ||
    /['";]\s*[-+;]?\s*(?:[a-z_$]\s*=\s*)?(?:alert|confirm|prompt)\s*[(`;]/i.test(text) ||
    /["']\s*\/?\s*on[a-z]{3,24}\s*=\s*["']\s*[(!+~-]*(?:[a-z_$]|alert|prompt|confirm|eval)/i.test(text) ||
    /\.constructor\.prototype\.|\.constructor\.fromCharCode\s*\(/i.test(text) ||
    /\beval\s*\(\s*atob\s*\(/i.test(text) ||
    /\bdocument\s*\[\s*['"]cookie['"]\s*\]/i.test(text) ||
    /constructor\s*\.\s*constructor\s*\([^)]{0,120}(?:alert|prompt|confirm|process|child_process)/i.test(text) ||
    /\(\+\{\}\+\[\]\)\[\+!\+\[\]\]|\[!\+\[\]\+!!\+\[\]\]/.test(text) ||
    /color\s*:\s*expression\s*\(\s*(?:alert|prompt|confirm|eval)/i.test(text) ||
    /<a\b[^>]{0,200}\bdownload\s*=\s*["']?[^"'>]+\.html?\b/i.test(text) ||
    /<(?:body|table|thead|td|div)\b[^>]{0,120}\bbackground\s*=\s*["']?\/\/[^\s"'<>]+\?/i.test(text) ||
    /<\s*[a-z]{1,12}\b[^>]{0,180}\bon(?:afterscriptexecute|beforeprint|animationend|pointermove|pointerrawupdate|auxclick|wheel|scroll|loadstart)\s*=/i.test(text)
  ) {
    findings.push({ id: 'XSS_SCRIPT', category: 'XSS', severity: 'high', detail: 'Matched obfuscated JS or DOM XSS execution vector.' });
  }
  // 2. OGNL / SpEL / MVEL / JEXL / Drupal / ThinkPHP / PHP RCE / Confluence / Jenkins / Druid / Nexus / elFinder CVEs
  if (
    /java\.lang\.(?:Runtime|ProcessBuilder)\b|\bRuntime\.getRuntime\s*\(\s*\)|\bProcessBuilder\s*\(|\.getRuntime\s*\(\s*\)\s*\.\s*exec\b/i.test(text) ||
    /\$\\*[AB]\{\d+(?:\s*\*\s*\d+)+\}|@ognl\.OgnlContext@|com\.opensymphony\.xwork2|class\.module\.classLoader\.|\bJndiLoginModule\b/i.test(text) ||
    /#(?:post_render|lazy_builder)\b|\binvokefunction\b[^;\n]{0,120}\bcall_user_func\b|\{dede:field\b[^>]*runphp\s*=|\{[a-z0-9_]+\/[a-z0-9_]+:if\b|\bfile_put_contents\b|<\?php\b[\s\S]{0,120}(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|\b(?:system|eval|exec|passthru|shell_exec|assert|phpinfo)\s*\()/i.test(text) ||
    /\b_template["'\s:=]+[^"'\n]{0,60}(?:web\.xml|\.\.)/i.test(text) ||
    /--open-files-in-pager=|(?:[?\s&;]|^)-d\s+(?:allow_url_include|auto_prepend_file)\s*=|\bchr\s*\(\s*\d+\s*\)\s*\)\s*or\s+1\s*:\s*print\b|\beval\s*\(\s*["']execute\s*\(/i.test(text) ||
    /\b[a-z0-9]+\s*\(\s*['"]\s*http:\/\/example\.com\/|\bunix:[^|\s]{8,}\|https?:\/\/|\bsystem\s*\(\s*['"](?:cat|curl|wget|bash|sh|id|whoami|uname|touch|ping|echo|ls|nc|nslookup|php|python)\b/i.test(text) ||
    /\/mailsms\/s\b[^#\n]*\bdumpConfig=|SecureGroovyScript\/checkScript|\bcheckScript\b[^#\n]*\.execute\s*\(|(?:\s|&|=)-TvTT=|\/api\/index\.php\/v1\/config\/application\b/i.test(text)
  ) {
    findings.push({ id: 'COMMAND_INJECTION', category: 'RCE', severity: 'critical', detail: 'Matched server-side expression, template, or framework RCE vector.' });
  }
  // 3. NoSQL JS DB method & blind JS timing injection
  if (
    /\bdb\.[a-z0-9_]{1,40}\.(?:find|findOne|insert|insertOne|insertMany|update|updateOne|remove|deleteOne|deleteMany|aggregate|drop|count)\s*\(/i.test(text) ||
    /while\s*\(\s*[^)]{0,80}(?:new\s+Date\s*\(\)|curDate\s*-\s*date)/i.test(text) ||
    /(?:^|[,{\s'"])\$(?:where|ne|gt|gte|lt|lte|in|nin|or|and|nor|not|regex|exists|expr)\s*:/i.test(text)
  ) {
    findings.push({ id: 'NOSQL_OPERATOR', category: 'NOSQL_INJECTION', severity: 'high', detail: 'NoSQL JS injection or operator payload detected.' });
  }
  // 4. UNC / file:// / ..;/ path traversal & dual-extension webshell path & exposed .git probe
  if (
    /(?:^|[\s"'=])\\\\(?:\:\:1|[0-9a-z._-]+)\\[a-z]\$\\/i.test(text) ||
    /file:\/\/\/etc\/(?:\.\/)*(?:passwd|shadow|hosts|group)|(?:^|\/)[^/?#\s"'<>]+\.(?:php\d*|phtml|phar|jsp|jspx|aspx?)\.(?:jpe?g|png|gif|webp|bmp|txt)(?:$|[?#\s])|\.\.;\//i.test(text)
  ) {
    findings.push({ id: 'PATH_TRAVERSAL', category: 'PATH_TRAVERSAL', severity: 'high', detail: 'Matched path traversal, UNC, or dual-extension webshell vector.' });
  }
  // 5. UTF-7 XSS / XXE
  if (/\+ADw(?:AIQ|-script|-iframe|-svg|-meta)/i.test(text)) {
    findings.push({ id: 'XSS_HTML', category: 'XSS', severity: 'high', detail: 'UTF-7 encoded HTML/XML active payload detected.' });
  }
  if (
    /['"]\s*\)\s*(?:\)\s*)?;\s*(?:if|try|while|for|var|let|const|return|self|window|document|alert|confirm|prompt)\b/i.test(text) ||
    /\b(?:alert|confirm|prompt)\s*\(\s*(?:document\.(?:domain|cookie)|window\b|location\b)/i.test(text) ||
    /<\s*<\s*scr(?:\0|\s)?ipt\b(?:\s|\/|>)/i.test(text)
  ) {
    findings.push({ id: 'XSS_SCRIPT', category: 'XSS', severity: 'high', detail: 'Executable JavaScript context breakout or obfuscated script tag detected.' });
  }
  if (
    /\bServer\.ScriptTimeout\b|\bCreateObject\s*\(\s*["'](?:MSXML2|WScript|Scripting\.FileSystemObject|ADODB)/i.test(text) ||
    /\bEv\s*al\s*\(\s*["']Ex["']\s*&\s*["']e["']/i.test(text) ||
    /\brequire\s*\(\s*["'](?:os|io)["']\s*\)|(?:\bio\.popen|\bos\.execute)\s*\(/i.test(text)
  ) {
    findings.push({ id: 'COMMAND_INJECTION', category: 'RCE', severity: 'critical', detail: 'Matched server-side VBScript/Lua/OS command execution vector.' });
  }
  return findings;
}

function quickGateAnchors(ruleId, lower) {
  let re = null;
  if (ruleId === 'XSS_SCRIPT') {
    re = /<\s*(?:[a-z0-9_]+:)?script\b|(?:javascript|vbscript)\s*:|data\s*:\s*text\/html|\?\.\(|\bon[a-z]{3,24}\s*=\s*["']?\s*[(!+~a-z_$&#\[]/g;
  } else if (ruleId === 'XSS_HTML') {
    if (!lower.includes('<')) return null;
    re = /<\s*(?:iframe|object|embed|svg|math|img|details|body|input|marquee|video|audio|source|base|meta|animate|use|xi:include)\b/g;
  } else if (ruleId === 'PATH_TRAVERSAL') {
    re = /\.\.(?:;|%3b)?[/\\]|%2e%2e|\/etc\/|\/proc\/self\/|win\.ini|boot\.ini|ntuser\.dat|web-inf\/web\.xml/g;
  } else if (ruleId === 'COMMAND_INJECTION') {
    if (!(lower.includes('$(') || lower.includes('`') || lower.includes('/bin/') || lower.includes('/sbin/') || lower.includes(';') || lower.includes('|') || lower.includes('&&') || lower.includes('\n'))) return null;
    re = /(?:;|\||&&)\s*(?:cat|curl|wget|bash|sh|zsh|python3?|perl|ruby|php\d?|nc|ncat|netcat|whoami|uname|passwd|ping|nslookup|dig|powershell|cmd|ls|env|printenv|chmod|chown|eject|getent|touch|echo|rev|telnet|awk|set|id)(?:[^a-z0-9_=]|$)|\n\s*(?:cat\s+\/|curl\s+(?:-|https?:)|wget\s+(?:-|https?:)|bash\s+-[ic]|sh\s+-[ic]|ls\s+(?:-|\/[a-z])|nc\s+(?:-[a-z]|\d)|whoami\b|uname\s+-|getent\b)|\$\(|`|\/(?:usr\/)?s?bin\//g;
  } else if (ruleId === 'MAIL_HEADER_INJECTION') {
    re = /(?:%0d|%0a|\r|\n)\s*(?:bcc|cc|to|from|subject|reply-to|content-transfer-encoding|mime-version|rcpt|mail\s+from)|capability|fetch\s+\d+|ehlo\s+|helo\s+|(?:^|\r|\n)\s*quit\s*(?:$|\r|\n)/gi;
  } else if (ruleId === 'SSTI_TEMPLATE') {
    const hasHandlebars = lower.includes('{{') && lower.includes('}}');
    const hasDollarExpr = lower.includes('${') && lower.includes('}');
    const hasHashExpr = (lower.includes('#{') || lower.includes('%{')) && lower.includes('}');
    const hasErb = lower.includes('<%') && (lower.includes('=') || lower.includes('include') || lower.includes('exec') || lower.includes('process') || lower.includes('system') || lower.includes('eval') || lower.includes('io.popen'));
    const hasFtl = lower.includes('<#assign') || lower.includes('#set(') || lower.includes('__class__') || lower.includes('{php') || lower.includes('{system(');
    if (!(hasHandlebars || hasDollarExpr || hasHashExpr || hasErb || hasFtl)) return null;
    re = /\{\{|\$\{|#\{|%\{|<%|__class__|<#assign|#set\(|\{php|\{system\(/g;
  } else {
    const needles = NON_SQL_CANDIDATE_NEEDLES[ruleId];
    if (!needles) return [0];
    const hits = [];
    for (const needle of needles) {
      let idx = lower.indexOf(needle);
      while (idx !== -1 && hits.length < 24) {
        hits.push(idx);
        idx = lower.indexOf(needle, idx + needle.length);
      }
    }
    return hits.length ? hits : null;
  }
  const hits = [];
  let m;
  while ((m = re.exec(lower)) !== null && hits.length < 24) hits.push(m.index);
  return hits.length ? hits : null;
}

function matchingNonSqlRuleFindings(input, { deadlineMs = Date.now() + 250 } = {}) {
  const text = String(input);
  const lower = text.toLowerCase();
  const findings = [];
  for (const rule of NON_SQL_RULES) {
    if (Date.now() > deadlineMs) {
      findings.push({ id: 'INSPECTION_BUDGET_EXCEEDED', category: 'PROTOCOL', severity: 'high', detail: 'Non-SQL inspection deadline exceeded before completing rule evaluation.' });
      break;
    }
    const anchors = quickGateAnchors(rule.id, lower);
    if (!anchors) continue;
    let res = { matched: false, budgetExceeded: false };
    if (text.length <= 4096 || anchors.length >= 24) {
      res = typeof rule.pattern.testWithStatus === 'function' ? rule.pattern.testWithStatus(text, { deadlineMs }) : { matched: rule.pattern.test(text, { deadlineMs }), budgetExceeded: false };
    } else {
      for (const pos of anchors) {
        const winStart = Math.max(0, pos - 256);
        const winEnd = Math.min(text.length, pos + 2048);
        const slice = text.slice(winStart, winEnd);
        res = typeof rule.pattern.testWithStatus === 'function' ? rule.pattern.testWithStatus(slice, { deadlineMs }) : { matched: rule.pattern.test(slice, { deadlineMs }), budgetExceeded: false };
        if (res.matched || res.budgetExceeded) break;
      }
    }
    if (res.matched) findings.push({ id: rule.id, category: rule.category, severity: rule.severity, detail: `Matched ${rule.category.toLowerCase().replaceAll('_', ' ')} linear-NFA rule.` });
    else if (res.budgetExceeded) {
      findings.push({ id: 'INSPECTION_BUDGET_EXCEEDED', category: 'PROTOCOL', severity: 'high', detail: `Linear NFA inspection budget exceeded while evaluating ${rule.id}.` });
      break;
    }
  }
  for (const ef of fastExtendedAttackFindings(text, lower)) findings.push(ef);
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

function isPrintableDecodedPayload(buf) {
  if (!buf || buf.length < 6) return false;
  let printable = 0;
  let nonWhitespaceCtrl = 0;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) printable++;
    else if (b === 0 || b === 11 || b === 12) nonWhitespaceCtrl++;
    else if (b < 32 || b === 127) return false;
  }
  if (nonWhitespaceCtrl > Math.max(2, Math.floor(buf.length * 0.1))) return false;
  const str = buf.toString('utf8');
  if (str.includes('\ufffd')) return false;
  return (printable / buf.length) >= 0.85;
}

function neutralizeInertJavascriptVoid(input) {
  return String(input ?? '')
    .replace(/[\uFEFF\u200B-\u200D\u2060]|%ef%bb%bf/gi, '')
    .replace(/(?:javascript|vbscript)\s*:\s*void\s*(?:\(\s*0\s*\)|0)\s*;?(?=$|["'&,;\s<])/gi, 'void(0)');
}

function scanDecodedPayloads(input, add, sourceLabel, depth = 0, seenTokens = new Set()) {
  if (depth >= 3 || typeof input !== 'string' || input.length < 8) return;
  const normalizedInput = input.includes('%') ? safePercentDecode(input) : input;
  const tokenRe = /(?:[A-Za-z0-9+/]{8,}|[A-Za-z0-9_-]{8,})={0,2}/g;
  const candidates = [];
  let m;
  while ((m = tokenRe.exec(normalizedInput)) !== null && candidates.length < 48) {
    const rawTok = m[0];
    if (rawTok.includes('/')) {
      const stripped = rawTok.replace(/^\/+/, '');
      if (stripped.length >= 8) candidates.push(stripped);
      for (const seg of rawTok.split('/')) {
        if (seg.length >= 8) candidates.push(seg);
      }
    } else if (rawTok.length >= 8) {
      candidates.push(rawTok);
    }
  }
  let scanned = 0;
  for (const tok of candidates) {
    if (scanned >= 24) break;
    if (tok.includes('.')) continue; // Skip JWT / domain tokens with dots here
    if (/^[0-9a-f]{16,}$/i.test(tok) || /^[a-z]{12,}$/.test(tok) || /^[A-Z]{12,}$/.test(tok)) continue;
    if (seenTokens.has(tok)) continue;
    seenTokens.add(tok);
    scanned++;
    let b64 = tok.replace(/-/g, '+').replace(/_/g, '/');
    const rem = b64.length % 4;
    if (rem === 1) continue;
    if (rem === 2) b64 += '==';
    else if (rem === 3) b64 += '=';
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) continue;
    let buf;
    try { buf = Buffer.from(b64, 'base64'); } catch { continue; }
    if (!isPrintableDecodedPayload(buf)) continue;
    const decodedRaw = buf.toString('utf8');
    if (decodedRaw.trim().startsWith('{"alg":') && decodedRaw.includes('"typ"')) continue;
    const decoded = decodedRaw.replace(/[\u0000\u000b\u000c]/g, ' ');
    const canonical = canonicalizeSecurityText(decoded);
    const scanText = canonical.value;
    const rawForNonSql = neutralizeInertJavascriptVoid(decoded);
    const scanForNonSql = neutralizeInertJavascriptVoid(scanText);
    for (const f of matchingNonSqlRuleFindings(rawForNonSql)) add(f.id, f.category, f.severity, `${f.detail} (Decoded Base64 ${sourceLabel})`);
    if (scanForNonSql !== rawForNonSql) {
      for (const f of matchingNonSqlRuleFindings(scanForNonSql)) add(f.id, f.category, f.severity, `${f.detail} (Decoded Base64 ${sourceLabel})`);
    }
    const hasExplicitSqlToken = /\b(?:SELECT|UNION|INSERT|UPDATE|DELETE|DROP|OR|AND|SLEEP|WAITFOR|BENCHMARK|PG_SLEEP|EXTRACTVALUE|UPDATEXML|LOAD_FILE)\b|['"];/i.test(scanText);
    for (const f of scanTextInChunks(scanText, grammarFindings)) {
      if (f.id === 'SQLI_GRAMMAR' && !hasExplicitSqlToken) continue;
      add(f.id, f.category, f.severity, `${f.detail} (Decoded Base64 ${sourceLabel})`);
    }
    if (SQLI_EXTRA_RE.test(scanText)) add('SQLI_FUNCTION_PROBE', 'SQL_INJECTION', 'high', `SQL probe detected in Base64 payload (${sourceLabel}).`);
    if (CRLF_URL_INJECTION_RE.test(decoded) || CRLF_URL_INJECTION_RE.test(scanText)) add('CRLF_INJECTION', 'PROTOCOL', 'high', `CRLF injection detected in Base64 payload (${sourceLabel}).`);
    if (/(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)/.test(scanText) && /https?:\/\//i.test(scanText)) {
      add('SSRF_METADATA', 'SSRF', 'critical', `IMDS SSRF URL detected in Base64 payload (${sourceLabel}).`);
    }
    const trimmedDecoded = scanText.trim();
    if ((trimmedDecoded.startsWith('{') || trimmedDecoded.startsWith('[')) && trimmedDecoded.length <= 65536) {
      let parsedJson = null;
      try {
        parsedJson = JSON.parse(trimmedDecoded);
      } catch {
        try {
          let inStr = false, esc = false, repaired = '';
          for (let ci = 0; ci < trimmedDecoded.length; ci++) {
            const ch = trimmedDecoded[ci];
            if (esc) { repaired += ch; esc = false; continue; }
            if (ch === '\\' && inStr) { repaired += ch; esc = true; continue; }
            if (ch === '"') { inStr = !inStr; repaired += ch; continue; }
            if (inStr) {
              if (ch === '\n') repaired += '\\n';
              else if (ch === '\r') repaired += '\\r';
              else if (ch === '\t') repaired += '\\t';
              else if (ch.charCodeAt(0) < 32) repaired += ' ';
              else repaired += ch;
            } else {
              repaired += ch;
            }
          }
          parsedJson = JSON.parse(repaired);
        } catch { /* Non-strict JSON text inside Base64 */ }
      }
      if (parsedJson && typeof parsedJson === 'object') {
        inspectStructure(parsedJson, { maxLeafBytes: 65536, maxRichTextLeafBytes: 262144, allowSafeDottedKeys: true }, { nodes: 0, tooDeep: false, tooMany: false }, '$b64', 0, add, seenTokens);
      }
    }
    const unwrappedQuotes = scanText.replace(/^\s*["']+|["']+\s*$/g, '');
    if (unwrappedQuotes !== scanText && unwrappedQuotes.length >= 6) {
      for (const f of scanTextInChunks(unwrappedQuotes, grammarFindings)) {
        if (f.id === 'SQLI_GRAMMAR' && !hasExplicitSqlToken) continue;
        add(f.id, f.category, f.severity, `${f.detail} (Decoded Base64 ${sourceLabel})`);
      }
    }
    scanDecodedPayloads(scanText, add, sourceLabel, depth + 1, seenTokens);
    const innerUnescaped = decodeLiteralEscapes(decoded);
    if (innerUnescaped !== scanText) scanDecodedPayloads(innerUnescaped, add, sourceLabel, depth + 1, seenTokens);
  }
}

function safeStringify(value) {
  try { return typeof value === 'string' ? value : JSON.stringify(value); }
  catch { return '[unserializable]'; }
}

function decodeHtmlEntities(input) {
  const named = { amp: '&', apos: "'", quot: '"', lt: '<', gt: '>', colon: ':', sol: '/', bsol: '\\', equals: '=', lpar: '(', rpar: ')', percnt: '%', ast: '*', period: '.', comma: ',', semi: ';', lbrace: '{', rbrace: '}', lsqb: '[', rsqb: ']', plus: '+', excl: '!', Tab: '\t', NewLine: '\n' };
  const entityRe = /&(#(?:[xX][0-9a-fA-F]{1,16}|[0-9]{1,16})|[a-zA-Z][a-zA-Z0-9]+);?/g;
  const decodeOnce = (str) => str.replace(entityRe, (whole, entity) => {
    if (entity[0] === '#') {
      const hex = entity[1]?.toLowerCase() === 'x';
      const code = Number.parseInt(entity.slice(hex ? 2 : 1), hex ? 16 : 10);
      if (!Number.isInteger(code) || code < 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return whole;
      try { return String.fromCodePoint(code); } catch { return whole; }
    }
    return Object.hasOwn(named, entity) ? named[entity] : whole;
  });
  let out = decodeOnce(input);
  if (out !== input && out.includes('&')) out = decodeOnce(out);
  return out;
}

function decodeLiteralEscapes(input) {
  return input
    .replace(/\\u\{([0-9a-f]{1,12})\}/gi, (whole, hex) => {
      const code = Number.parseInt(hex, 16);
      if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return whole;
      try { return String.fromCodePoint(code); } catch { return whole; }
    })
    .replace(/\\u([0-9a-f]{4})/gi, (whole, hex) => String.fromCharCode(Number.parseInt(hex, 16)))
    .replace(/\\x([0-9a-f]{2})/gi, (whole, hex) => String.fromCharCode(Number.parseInt(hex, 16)))
    .replace(/\\([1-3][0-7]{2})/g, (whole, oct) => {
      const code = Number.parseInt(oct, 8);
      return code >= 32 && code <= 126 ? String.fromCharCode(code) : whole;
    });
}

function safePercentDecode(input) {
  const overlongNormalized = input
    .replace(/%c0%ae/gi, '.')
    .replace(/%c0%af/gi, '/')
    .replace(/%c0%bc/gi, '<')
    .replace(/%e0%80%ae/gi, '.')
    .replace(/%e0%80%af/gi, '/')
    .replace(/%e0%80%bc/gi, '<')
    .replace(/%f0%80%80%bc/gi, '<')
    .replace(/%e5%98%8d/gi, '\r')
    .replace(/%e5%98%8a/gi, '\n');
  try {
    return decodeURIComponent(overlongNormalized.replace(/\+/g, '%2B'));
  } catch {
    return overlongNormalized.replace(/(?:%[89a-f][0-9a-f]){2,4}|%[0-7][0-9a-f]/gi, (seq) => {
      try { return decodeURIComponent(seq); } catch { return seq; }
    });
  }
}

function normalizeOnePass(input) {
  let output = input.normalize('NFKC');
  let needsRenormalize = false;

  // Large ordinary text bodies are common. One quick sentinel scan avoids
  // several full-buffer includes/regex passes when there is no encoding,
  // entity, comment, quote-concatenation or delimiter syntax to decode.
  if (!/[\\%&\/'"`+|<\u560a\u560d]/.test(output)) {
    if (!/[\s\u0000-\u001f\u007f]/.test(output)) return output;
    return collapseSecurityWhitespace(output);
  }

  output = output.replace(/[\u560d\u010d]/g, '\r').replace(/[\u560a\u010a]/g, '\n');
  const hasEscapes = output.includes('\\');
  const hasPercentEncoding = output.includes('%') && /%[0-9a-f]{2}/i.test(output);
  const hasEntities = output.includes('&');
  const hasComments = output.includes('/*');
  const hasSplitTag = /<[a-z]{1,4}>/i.test(output);
  const hasQuotedConcat = (output.includes("'") || output.includes('"')) && (output.includes('+') || output.includes('||') || output.includes('&'));

  if (hasEscapes) {
    const decoded = decodeLiteralEscapes(output);
    if (decoded !== output) needsRenormalize = true;
    output = decoded;
  }
  if (hasPercentEncoding) {
    const decoded = safePercentDecode(output);
    if (decoded !== output) needsRenormalize = true;
    output = decoded;
  }
  if (hasEntities) {
    const decoded = decodeHtmlEntities(output);
    if (decoded !== output) needsRenormalize = true;
    output = decoded;
  }
  if (hasSplitTag) {
    output = output.replace(/(?:autof|o)([a-z]{1,16})<x>([a-z]{1,16})/gi, (m, a, b) => m.slice(0, m.length - a.length - 3 - b.length) + a + b)
      .replace(/<x>(?=[a-z(])/gi, '')
      .replace(/(<scr)[\s\0]+(ipt\b)/gi, '$1$2');
  }
  if (/javas[\t\r\n]+cript\s*:/i.test(output)) {
    output = output.replace(/javas[\t\r\n]+cript\s*:/gi, 'javascript:');
  }
  // Preserve the content of MySQL executable comments; remove ordinary comments.
  if (hasComments || output.includes('/*')) {
    output = output.replace(/\/\*!\s*\d*(.*?)\*\//gs, ' $1 ');
    output = output.replace(/\/\*[\s\S]*?\*\//g, ' ');
  }
  // Flatten regex .source concatenation (/al/.source+/ert/.source -> 'alert') and intra-word shell quote/backtick splits (wh``oami)
  if (output.includes('.source')) {
    output = output.replace(/\/([A-Za-z0-9_$]{1,32})\/\.source/g, "'$1'");
  }
  if (output.includes('``') || output.includes("''") || output.includes('""')) {
    output = output.replace(/([a-z0-9])(?:''|""|``)([a-z0-9])/gi, '$1$2');
    output = output.replace(/([a-z0-9])(?:''|""|``)([a-z0-9])/gi, '$1$2');
  }
  // Flatten quoted-string concatenation without evaluating the input.
  if (hasQuotedConcat || ((output.includes("'") || output.includes('"')) && (output.includes('+') || output.includes('||') || output.includes('&')))) {
    for (let i = 0; i < 4; i++) {
      const next = output.replace(/(['"])([^'"\r\n]{1,128})\1\s*(?:\+|\|\||&)\s*(['"])([^'"\r\n]{1,128})\3/g, (_m, _q1, left, _q2, right) => `'${left}${right}'`);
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
  if (!/[\\%&\/'"`+|<\s\u0000-\u001f\u007f-\uffff]/.test(current)) {
    return { value: current, passes: 0, excessiveEncoding: false };
  }
  for (let pass = 0; pass < 3; pass++) {
    const next = normalizeOnePass(current);
    if (next === current) return { value: current, passes: pass, excessiveEncoding: false };
    current = next;
  }
  return { value: current, passes: 3, excessiveEncoding: normalizeOnePass(current) !== current };
}

function tokenizeGrammar(input) {
  const str = String(input ?? '');
  const len = str.length;
  const tokens = [];
  let i = 0;
  while (i < len) {
    const ch = str.charCodeAt(i);
    if (ch <= 32 || ch === 0xa0) { i++; continue; }
    // -- line comment
    if (ch === 45 && str.charCodeAt(i + 1) === 45) {
      const nl = str.indexOf('\n', i + 2);
      const end = nl === -1 ? len : nl;
      tokens.push({ type: 'C', raw: str.slice(i, end) });
      i = end;
      continue;
    }
    // # line comment or #>>/#> JSON operator
    if (ch === 35) {
      if (str.charCodeAt(i + 1) === 62) {
        const end = str.charCodeAt(i + 2) === 62 ? i + 3 : i + 2;
        tokens.push({ type: 'O', raw: str.slice(i, end) });
        i = end;
      } else {
        const nl = str.indexOf('\n', i + 1);
        const end = nl === -1 ? len : nl;
        tokens.push({ type: 'C', raw: str.slice(i, end) });
        i = end;
      }
      continue;
    }
    // /* ... */ block comment
    if (ch === 47 && str.charCodeAt(i + 1) === 42) {
      const close = str.indexOf('*/', i + 2);
      if (close !== -1) {
        tokens.push({ type: 'C', raw: str.slice(i, close + 2) });
        i = close + 2;
        continue;
      }
    }
    // Quoted literal '...' or "..." with O(1) bounded scan to prevent quadratic unclosed-quote blowup
    if (ch === 39 || ch === 34) {
      let j = i + 1;
      const limit = Math.min(len, i + 512);
      let closed = false;
      while (j < limit) {
        const c = str.charCodeAt(j);
        if (c === 92) { j += 2; continue; }
        if (c === ch) {
          if (str.charCodeAt(j + 1) === ch) { j += 2; continue; }
          j++;
          closed = true;
          break;
        }
        j++;
      }
      if (closed) {
        tokens.push({ type: 'S', raw: str.slice(i, j) });
        i = j;
        continue;
      }
      tokens.push({ type: 'I', raw: str[i] });
      i++;
      continue;
    }
    // Numbers and 0x hex literals
    if (ch >= 48 && ch <= 57) {
      let j = i + 1;
      if (ch === 48 && (str.charCodeAt(j) === 120 || str.charCodeAt(j) === 88)) {
        j++;
        while (j < len) {
          const h = str.charCodeAt(j);
          if ((h >= 48 && h <= 57) || (h >= 97 && h <= 102) || (h >= 65 && h <= 70)) j++;
          else break;
        }
      } else {
        while (j < len && str.charCodeAt(j) >= 48 && str.charCodeAt(j) <= 57) j++;
        if (str.charCodeAt(j) === 46 && str.charCodeAt(j + 1) >= 48 && str.charCodeAt(j + 1) <= 57) {
          j++;
          while (j < len && str.charCodeAt(j) >= 48 && str.charCodeAt(j) <= 57) j++;
        }
      }
      tokens.push({ type: 'N', raw: str.slice(i, j) });
      i = j;
      continue;
    }
    // Identifiers / SQL keywords / functions
    if ((ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95) {
      let j = i + 1;
      while (j < len) {
        const c = str.charCodeAt(j);
        if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95 || c === 36) j++;
        else break;
      }
      const upper = str.slice(i, j).toUpperCase();
      if (SQL_OPERATORS.has(upper)) tokens.push({ type: 'O', raw: upper });
      else if (DANGEROUS_FUNCTIONS.has(upper)) tokens.push({ type: 'F', raw: upper });
      else if (SQL_KEYWORDS.has(upper)) tokens.push({ type: 'K', raw: upper });
      else tokens.push({ type: 'I', raw: upper });
      i = j;
      continue;
    }
    // Multi-char and single-char SQL/JSON operators
    const two = str.slice(i, i + 2);
    const three = str.slice(i, i + 3);
    if (three === '->>' || three === '#>>') {
      tokens.push({ type: 'O', raw: three }); i += 3; continue;
    }
    if (two === '->' || two === '#>' || two === '@>' || two === '<@' || two === '?&' || two === '?|' || two === '!=' || two === '<>' || two === '<=' || two === '>=' || two === '||' || two === '&&') {
      tokens.push({ type: 'O', raw: two }); i += 2; continue;
    }
    if (ch === 61 || ch === 60 || ch === 62) {
      tokens.push({ type: 'O', raw: str[i] }); i++; continue;
    }
    tokens.push({ type: 'I', raw: str[i] });
    i++;
  }
  return tokens;
}

export function parseSqlBnfAst(input, precomputedTokens = null) {
  const rawStr = String(input ?? '').slice(0, 32_768);
  const candidates = precomputedTokens ? [{ tokens: precomputedTokens }] : [{ text: rawStr }];
  const firstQuote = rawStr.indexOf("'");
  if (firstQuote !== -1 && firstQuote < rawStr.length - 1) {
    const sliced = rawStr.slice(firstQuote + 1);
    candidates.push({ text: sliced });
    if (!sliced.endsWith("'")) candidates.push({ text: `${sliced}'` });
  }
  const firstDouble = rawStr.indexOf('"');
  if (firstDouble !== -1 && firstDouble < rawStr.length - 1 && /(?:\b(?:sleep|pg_sleep|benchmark|waitfor)\s*\(|\b(?:union\s+select|or\s+\d|and\s+\d)\b)/i.test(rawStr.slice(firstDouble + 1))) {
    const slicedD = rawStr.slice(firstDouble + 1);
    candidates.push({ text: slicedD });
  }
  const astNodes = [];
  let totalTokenCount = 0;
  const isLiteral = (t) => t && (t.type === 'S' || t.type === 'N');
  const isComparator = (t) => t && t.type === 'O' && ['=', '!=', '<>', '<', '>', '<=', '>=', 'LIKE'].includes(t.raw);
  const isJsonOp = (t) => t && t.type === 'O' && ['->', '->>', '#>', '#>>', '@>', '<@', '?&', '?|'].includes(t.raw);
  const isJsonFunc = (t) => t && (t.type === 'F' || t.type === 'I') && /^(?:JSON_|JSONB_)/.test(t.raw);
  for (const candidate of candidates) {
    const tokens = candidate.tokens || tokenizeGrammar(candidate.text);
    const len = tokens.length;
    totalTokenCount = Math.max(totalTokenCount, len);
    const nextSig = (idx) => {
      let k = idx + 1;
      while (k < len && tokens[k].type === 'C') k++;
      return k < len ? tokens[k] : null;
    };
    const nextSigPair = (idx) => {
      let k = idx + 1;
      while (k < len && tokens[k].type === 'C') k++;
      return [k, tokens[k] || null];
    };
    for (let i = 0; i < len; i++) {
    const t = tokens[i];
    if (t.raw === 'UNION') {
      const [i1, t1] = nextSigPair(i);
      const t2 = t1 ? nextSig(i1) : null;
      if (t1?.raw === 'SELECT' || ((t1?.raw === 'ALL' || t1?.raw === 'DISTINCT') && t2?.raw === 'SELECT')) {
        astNodes.push({ type: 'UnionStmt', pos: i });
      }
    }
    if (t.raw === 'SELECT') {
      for (let j = i + 1; j < Math.min(len, i + 48); j++) {
        if (tokens[j].raw === 'FROM') { astNodes.push({ type: 'SelectFromStmt', pos: i }); break; }
      }
    }
    if (t.raw === ';') {
      const tNext = nextSig(i);
      if (tNext && ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER', 'CREATE', 'EXEC', 'EXECUTE', 'DECLARE'].includes(tNext.raw)) {
        astNodes.push({ type: 'StackedStmt', keyword: tNext.raw, pos: i });
      }
    }
    if (t.type === 'O' && (t.raw === 'OR' || t.raw === 'AND')) {
      const [iL, lhs] = nextSigPair(i);
      const [iO, op] = lhs ? nextSigPair(iL) : [len, null];
      const rhs = op ? nextSig(iO) : null;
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
  const strVal = String(value ?? '');
  if (!strVal || (!mayContainSqlGrammar(strVal) && !/[=<>]/.test(strVal))) return [];
  const tokens = tokenizeGrammar(strVal);
  const fingerprint = tokens.map((token) => token.type).join('');
  const findings = [];
  if ([...BANNED_FINGERPRINTS].some((pattern) => fingerprint.includes(pattern))) {
    findings.push({ id: 'SQLI_GRAMMAR', category: 'SQL_INJECTION', severity: 'high', detail: `Suspicious SQL/shell token grammar (${fingerprint.slice(0, 32)}).` });
  }
  const hasUnionSqlSyntax = (/\bunion(?:\s+(?:all|distinct))?\s+select\s+(?:[*('"0-9@]|all\b|distinct\b|null\b|version\b|database\b|user\b|concat\b|group_concat\b|case\b|cast\b|char\b|chr\b|hex\b|unhex\b|[a-z0-9_.*()]+\s*(?:,|\bfrom\b|--|#|\/\*))/i.test(strVal) && !/\bunion\s+select\s+members\s+from\s+(?:each|every|our|the|a|an)\b/i.test(strVal))
    || /(?:\d+(?:\.\d+|e\d+)?|['")\]])\s*union(?:\s+(?:all|distinct))?\s*(?:select\b|\(|\*|\d)/i.test(strVal);
  if (hasUnionSqlSyntax) {
    findings.push({ id: 'SQLI_UNION', category: 'SQL_INJECTION', severity: 'high', detail: 'UNION-based SQL grammar detected.' });
  }
  if (
    tokens.some((token, index) => token.type === 'O' && ['OR', 'AND'].includes(token.raw) && tokens[index + 1]?.type === 'S' && tokens[index + 2]?.type === 'O' && tokens[index + 3]?.type === 'S') ||
    /(?:^|[\s\w(])['"]\s*(?:or|and|\|\||&&)\s*(?:['"][^'"]{0,24}['"]\s*(?:=|!=|<>|like)|['"]\s*=\s*['"]?|(?:0|1)\s*=\s*(?:0|1|2|\()|[01]\s+limit\b|\d\s*=\s*(?:\(\s*select\b|select\b))/i.test(strVal) ||
    /['"]\s*\|\|\s*\(?\s*select\b/i.test(strVal)
  ) {
    findings.push({ id: 'SQLI_BOOLEAN', category: 'SQL_INJECTION', severity: 'high', detail: 'Quoted boolean SQL expression detected.' });
  }
  const nextSqlTok = (idx) => { let k = idx + 1; while (k < tokens.length && tokens[k].type === 'C') k++; return [k, tokens[k]]; };
  const isNaturalMathOrQuoteProse = /(?:[\u201c\u201d\u4e00-\u9fff]|is\s+a\s+very\b)/i.test(strVal) && !/['";]|\bunion\b|\bselect\b|\bfrom\b/i.test(strVal);
  if (!isNaturalMathOrQuoteProse && tokens.some((token, index) => {
    if (token.type !== 'O' || !['OR', 'AND'].includes(token.raw)) return false;
    const [i1, t1] = nextSqlTok(index);
    const [i2, t2] = t1 ? nextSqlTok(i1) : [tokens.length, null];
    const [, t3] = t2 ? nextSqlTok(i2) : [tokens.length, null];
    return t1?.type === 'N' && t2?.type === 'O' && t3?.type === 'N';
  })) {
    findings.push({ id: 'SQLI_BOOLEAN', category: 'SQL_INJECTION', severity: 'high', detail: 'Numeric boolean SQL expression detected.' });
  }
  if (tokens.some((token, index) => token.type === 'O' && ['OR', 'AND'].includes(token.raw) && nextSqlTok(index)[1]?.type === 'F')) {
    findings.push({ id: 'SQLI_TIME_FUNCTION', category: 'SQL_INJECTION', severity: 'high', detail: 'Conditional time-delay SQL function detected.' });
  }
  const ast = tokens.some((t) => t.type === 'K' || t.type === 'O' || t.type === 'F') ? parseSqlBnfAst(strVal, strVal.length <= 32_768 ? tokens : null) : { isInstruction: false, nodes: [] };
  if (ast.isInstruction) {
    for (const node of ast.nodes) {
      if (node.type === 'JsonOperatorExpr' || node.type === 'JsonFunctionCall') {
        findings.push({ id: 'SQLI_JSON_OPERATOR', category: 'SQL_INJECTION', severity: 'high', detail: `DB JSON SQL operator AST node detected (${node.operator || node.fn}).` });
      } else if (node.type === 'StackedStmt') {
        findings.push({ id: 'SQLI_STACKED_AST', category: 'SQL_INJECTION', severity: 'high', detail: `Stacked SQL statement AST node detected (;${node.keyword}).` });
      } else if (node.type === 'UnionStmt') {
        findings.push({ id: 'SQLI_UNION', category: 'SQL_INJECTION', severity: 'high', detail: 'UNION SQL AST node detected.' });
      } else if (node.type === 'BooleanPredicate' && !isNaturalMathOrQuoteProse) {
        findings.push({ id: 'SQLI_BOOLEAN', category: 'SQL_INJECTION', severity: 'high', detail: `Boolean predicate SQL AST node detected (${node.op}).` });
      } else if (
        node.type === 'SelectFromStmt' &&
        /(?:\bselect\s+(?:\*|\bcase\s+when\b|\bcast\s*\(|['"]|[\w.(),'"]+\s+from\s+(?:users|mysql\.|information_schema|dual|pg_)|.+?\s+where\s+.+?SELECT)|\(\s*select\s+[^;]{1,80}\bfrom\b)/i.test(strVal)
      ) {
        findings.push({ id: 'SQLI_SELECT_AST', category: 'SQL_INJECTION', severity: 'high', detail: 'Executable SQL SELECT AST statement detected.' });
      }
    }
  }
  if (/\bselect\s+['"][^'"]+['"]\s+where\b|\bselect\s+cast\s*\(\s*\(\s*select\b/i.test(strVal)) {
    findings.push({ id: 'SQLI_SELECT_AST', category: 'SQL_INJECTION', severity: 'high', detail: 'Nested SQL SELECT expression detected.' });
  }
  if (/\b(?:or|and)\b(?:[\s\u0000]+|#[^\r\n]*[\r\n]+|\/\*[\s\S]{0,400}\*\/)+(['"`])([a-z0-9_]{1,32})\1\s*=\s*\1\2\1/i.test(strVal)) {
    findings.push({ id: 'SQLI_BOOLEAN', category: 'SQL_INJECTION', severity: 'high', detail: 'Comment-obfuscated boolean tautology SQL expression detected.' });
  }
  if (/\b[a-z0-9_]{1,32}["']\s+(?:#|--|\/\*)/i.test(strVal)) {
    findings.push({ id: 'SQLI_COMMENT', category: 'SQL_INJECTION', severity: 'high', detail: 'Quote-terminated SQL comment injection detected.' });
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

function isRichTextFindingFiltered(finding, sourceText, fieldName) {
  if (finding.id === 'SSTI_TEMPLATE' && !ACTIVE_SSTI_RCE_PATTERN.test(sourceText)) return false;
  if (finding.id === 'COMMAND_INJECTION' && !/(?:;|\||&&)\s*(?:cat|curl|wget|bash|sh|zsh|python3?|perl|ruby|php|nc|ncat|netcat|passwd|powershell|cmd(?:\.exe)?)|(?:cat\s+\/|curl\s+http|wget\s+http|\/etc\/passwd)/i.test(sourceText)) return false;
  if (finding.id === 'PATH_TRAVERSAL' && fieldName === 'code' && !sourceText.includes('\0') && /^name:\s*(?:poc-|[a-z0-9._-]+\r?\n)/i.test(sourceText)) return false;
  if (finding.id === 'PROMPT_INJECTION') return false;
  return true;
}

function inspectStructure(value, options, state, path = '$', depth = 0, add, seenTokens = new Set()) {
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
        for (const finding of scanNonSqlTextInChunks(neutralizeInertJavascriptVoid(value))) add(finding.id, finding.category, finding.severity, `${finding.detail} Opaque field: ${path.slice(0, 70)}.`);
        const canonical = canonicalizeSecurityText(value);
        if (canonical.excessiveEncoding) add('NESTED_ENCODING', 'PROTOCOL', 'high', `Repeated encoding did not reach a canonical form in opaque field at ${path.slice(0, 70)}.`);
        for (const finding of scanNonSqlTextInChunks(neutralizeInertJavascriptVoid(canonical.value))) add(finding.id, finding.category, finding.severity, `${finding.detail} Opaque field: ${path.slice(0, 70)}.`);
        scanDecodedPayloads(canonical.value, add, `Opaque field ${path.slice(0, 60)}`, 0, seenTokens);
      }
      return; // Keep SQL grammar opaque; non-SQL exploit checks still apply.
    }
    if (typeof value === 'string') {
      const richTextFields = new Set(DEFAULT_RICH_TEXT_FIELDS);
      if (Array.isArray(options.allowedRichTextFields)) for (const name of options.allowedRichTextFields) richTextFields.add(String(name).toLowerCase());
      const richText = richTextFields.has(fieldName);
      const isCompressedBinaryTelemetry = (fieldName === 'replaycontent' || fieldName === 'content' || fieldName === 'sensor_data') && /[\u0000-\u0008\u000e-\u001f]/.test(value) && /[^\x20-\x7e\r\n\t]/.test(value);
      const isLongTelemetryField = richText || LONG_TELEMETRY_FIELDS.has(fieldName);
      const bytes = Buffer.byteLength(value, 'utf8');
      const allowedLong = Array.isArray(options.allowedLongFields) && options.allowedLongFields.some((name) => path === name || path.endsWith(`.${name}`));
      const effectiveLeafLimit = isLongTelemetryField
        ? Math.max(options.maxLeafBytes, options.maxRichTextLeafBytes || DEFAULT_RICH_TEXT_MAX_LEAF_BYTES, LONG_TELEMETRY_FIELDS.has(fieldName) ? ABSOLUTE_MAX_BODY_BYTES : 0)
        : options.maxLeafBytes;
      if (bytes > effectiveLeafLimit && !allowedLong) add('BODY_LEAF_SIZE', 'PROTOCOL', 'high', `String leaf at ${path.slice(0, 80)} exceeds ${effectiveLeafLimit} bytes.`);
      if (isCompressedBinaryTelemetry) return;
      const filterRichTextFinding = (finding, sourceText) => !richText || isRichTextFindingFiltered(finding, sourceText, fieldName);
      // Raw scan is required for byte signatures that canonicalization may
      // normalize away (for example NUL/control bytes in serialization headers).
      for (const finding of scanNonSqlTextInChunks(neutralizeInertJavascriptVoid(value))) {
        if (filterRichTextFinding(finding, value)) add(finding.id, finding.category, finding.severity, `${finding.detail} Field: ${path.slice(0, 80)}.`);
      }
      const canonical = canonicalizeSecurityText(value);
      if (canonical.excessiveEncoding) add('NESTED_ENCODING', 'PROTOCOL', 'high', `Repeated encoding did not reach a canonical form at ${path.slice(0, 80)}.`);
      const text = canonical.value;
      if (fieldName === '_template' && /(?:web\.xml|\.\.)/i.test(text)) add('COMMAND_INJECTION', 'RCE', 'critical', `Template path injection detected at ${path.slice(0, 60)}.`);
      if (isSsrfDestinationField(path)) addSsrfDestinationFinding(text, add, `Destination field: ${path.slice(0, 80)}.`, fieldName);
      // Avoid re-scanning identical text twice when canonicalization made no change.
      if (text !== value) {
        const nonSql = scanNonSqlTextInChunks(neutralizeInertJavascriptVoid(text));
        for (const finding of nonSql) {
          if (filterRichTextFinding(finding, text)) add(finding.id, finding.category, finding.severity, `${finding.detail} Field: ${path.slice(0, 80)}.`);
        }
      }
      if (!richText) {
        if (!(fieldName === 'sensor_data' && /^2;\d+;\d+;/.test(text))) {
          const scan = scanTextInChunks(text, grammarFindings);
          for (const finding of scan) add(finding.id, finding.category, finding.severity, `${finding.detail} Field: ${path.slice(0, 60)}.`);
        }
      }
      scanDecodedPayloads(text !== value ? text : value, add, `Field ${path.slice(0, 60)}`, 0, seenTokens);
      // Symbol density alone is not an exploit indicator and is never a blocking rule.
      if (/\0/.test(value) && !richText && fieldName !== 'replaycontent') add('CONTROL_CHARACTERS', 'PROTOCOL', 'medium', `Control characters detected at ${path.slice(0, 80)}.`);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length && !state.tooDeep && !state.tooMany; index++) inspectStructure(value[index], options, state, `${path}[${index}]`, depth + 1, add, seenTokens);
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
    if (key.startsWith('$') && !SAFE_SCHEMA_DOLLAR_KEYS.has(key)) {
      const isAnalyticsUserProp = /\.(?:user_properties|properties)$/.test(path) && (lower === '$is_first_day' || lower === '$setonce' || lower === '$unset' || lower === '$set');
      if (NOSQL_MONGO_OPERATORS.has(lower) && !isAnalyticsUserProp) {
        add('NOSQL_OPERATOR', 'NOSQL_INJECTION', 'high', `NoSQL operator key detected at ${path.slice(0, 60)}.${key.slice(0, 60)}.`);
      }
    }
    const isSafeDottedKey = options.allowSafeDottedKeys === true && /^@?[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_ :\[\]-]+)+$/.test(key) && !/(?:^|\.)(?:__proto__|constructor|prototype|\$)/i.test(key);
    const dottedAllowed = options.allowDottedKeys === true || isSafeDottedKey || (Array.isArray(options.allowedDottedFields) && options.allowedDottedFields.includes(key));
    if (key.includes('.') && !dottedAllowed) add('DOTTED_OBJECT_KEY', 'NOSQL_INJECTION', 'high', `Dotted object key detected at ${path.slice(0, 60)}.${key.slice(0, 60)}.`);
    if (allowDotted && key.includes('.') && /(?:^|\.)(?:__proto__|constructor|prototype|\$)/i.test(key)) add('PROTOTYPE_POLLUTION', 'PROTOTYPE_POLLUTION', 'critical', `Unsafe dotted key detected at ${path.slice(0, 60)}.${key.slice(0, 60)}.`);
    if (['__proto__', 'constructor', 'prototype'].includes(lower)) add('PROTOTYPE_POLLUTION', 'PROTOTYPE_POLLUTION', 'critical', `Prototype-pollution key detected at ${path.slice(0, 60)}.${key.slice(0, 60)}.`);
    if (OPAQUE_FIELD_LIMITS.has(lower) && (value[key] === null || typeof value[key] !== 'string')) add('OPAQUE_FIELD_TYPE', 'PROTOCOL', 'high', `Opaque security field at ${path.slice(0, 60)}.${key.slice(0, 60)} must be a string.`);
    inspectStructure(value[key], options, state, `${path}.${key}`, depth + 1, add, seenTokens);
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
      const isMatrixPath = /^\/[a-z0-9_-]+(?:;[~a-z0-9_.-]+=[^;/?#]*)+;?$/i.test(rawPathForInspection(input));
      for (const segment of segments) {
        if (!segment.includes('/')) continue;
        const parts = segment.split('/');
        if (parts.some((p) => p === '.' || p === '..')) return null;
        if (!isMatrixPath && parts.some((p) => !p)) return null;
      }
    }
    return `/${stack.join('/')}${parsed.search}${parsed.hash}`;
  } catch { return null; }
}

function checkFileSignature(type, bytes, add) {
  const signatures = {
    'image/png': [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
    'image/jpeg': [0xff, 0xd8, 0xff],
    'application/pdf': [0x25, 0x50, 0x44, 0x46]
  };
  const expected = signatures[type];
  const isValidRasterImage = (b) => b && b.length >= 6 && (
    (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) ||
    (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) ||
    (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38 && (b[4] === 0x37 || b[4] === 0x39) && b[5] === 0x61) ||
    (b.length >= 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50)
  );
  if (expected) {
    const exactMatch = bytes.length >= expected.length && expected.every((byte, index) => bytes[index] === byte);
    const altRasterOk = (type === 'image/png' || type === 'image/jpeg') && isValidRasterImage(bytes);
    if (!exactMatch && !altRasterOk) {
      add('UPLOAD_MAGIC_MISMATCH', 'UPLOAD', 'high', `Upload bytes do not match declared ${type}.`);
      return;
    }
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
  const maxMultipartParts = 128;
  while (cursor >= 0 && parts < maxMultipartParts) {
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
    const filenameMatch = /(?:^|;)\s*filename\s*=\s*(?:"([^"]*)"|([^;\s]+))/i.exec(disposition);
    const fileName = String(filenameMatch?.[1] ?? filenameMatch?.[2] ?? '');
    const nameMatch = /(?:^|;)\s*name\s*=\s*(?:"([^"]*)"|([^;\s]+))/i.exec(disposition);
    const fieldName = String(nameMatch?.[1] ?? nameMatch?.[2] ?? '').slice(0, 80).toLowerCase();
    const partBytes = buffer.subarray(dataStart, next);
    const declaredType = String(headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (isFile) {
      const decodedFileName = safePercentDecode(fileName);
      if (/\0|%00/.test(fileName) || decodedFileName.includes('\0') || /\.(?:php\d*|phtml|phar|jsp|jspx|asp|aspx|cgi|pl|py|rb|sh|bat|cmd|ps1|exe|dll|msi|war|jar)(?:$|[.;\s])/i.test(decodedFileName)) {
        add('UPLOAD_EXECUTABLE_TYPE', 'UPLOAD', 'critical', `Dangerous uploaded filename extension rejected: ${fileName.slice(0, 60)}.`);
      }
      // Executable signatures are rejected regardless of the client-declared
      // MIME type (including a mislabeled image or application/octet-stream).
      if (partBytes.length >= 2 && partBytes[0] === 0x4d && partBytes[1] === 0x5a) {
        add('UPLOAD_EXECUTABLE_SIGNATURE', 'UPLOAD', 'critical', 'Windows executable content is not accepted in multipart file parts.');
      }
      if (!declaredType) add('UPLOAD_PART_CONTENT_TYPE', 'UPLOAD', 'high', 'Uploaded file part has no declared content type.');
      else if (['image/png', 'image/jpeg', 'application/pdf', 'image/svg+xml'].includes(declaredType)) checkFileSignature(declaredType, partBytes, add);
      else if (/^(?:application\/(?:x-msdownload|x-executable|x-sh|x-dosexec|x-php|x-httpd-php|javascript|x-javascript)|text\/(?:html|x-php)|image\/svg\+xml)$/i.test(declaredType)) add('UPLOAD_EXECUTABLE_TYPE', 'UPLOAD', 'critical', 'Scriptable or executable file content types are not accepted.');
      const partHead = new TextDecoder('utf-8', { fatal: false }).decode(partBytes.subarray(0, Math.min(partBytes.length, 4096)));
      const hasExplicitPhpTag = /<\?(?:php|=)[\s\S]{0,160}(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|\b(?:system|shell_exec|passthru|eval|exec|phpinfo)\s*\()/i.test(partHead);
      if (hasExplicitPhpTag || (!['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'application/pdf'].includes(declaredType) && /<\?(?:php|=)|\b(?:system|shell_exec|passthru|eval)\s*\(\s*\$_(?:GET|POST|REQUEST)/i.test(partHead))) {
        add('UPLOAD_EXECUTABLE_TYPE', 'UPLOAD', 'critical', 'Embedded server-side script payload detected in multipart upload.');
      }
      if (/^(?:application|text)\/(?:xml|[^;]+\+xml)$/i.test(declaredType)) {
        const xml = new TextDecoder('utf-8', { fatal: false }).decode(partBytes);
        if (/<!\s*(?:DOCTYPE\s+[a-z0-9:_-]+\s*(?:\[|SYSTEM|PUBLIC)|ENTITY\b)/i.test(xml)) add('XML_DTD_XXE', 'XXE', 'critical', 'DOCTYPE and ENTITY declarations are forbidden in multipart XML file parts.');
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
        const partClean = neutralizeInertJavascriptVoid(canonical.value);
        if (/(?:\r|\n|%0d|%0a)\s*(?:bcc|cc|to|from|subject|reply-to|content-transfer-encoding|mime-version|rcpt\s+to|mail\s+from)\s*:|(?:^|\r|\n)\s*quit\s*(?:$|\r|\n)/i.test(fieldText)) {
          add('MAIL_HEADER_INJECTION', 'MAIL_INJECTION', 'high', `Mail header/SMTP injection in multipart field: ${fieldName || 'unnamed'}.`);
        }
        for (const finding of fastExtendedAttackFindings(partClean, partClean.toLowerCase())) add(finding.id, finding.category, finding.severity, `${finding.detail} Multipart field: ${fieldName || 'unnamed'}.`);
        for (const finding of scanNonSqlTextInChunks(partClean)) add(finding.id, finding.category, finding.severity, `${finding.detail} Multipart field: ${fieldName || 'unnamed'}.`);
        if (!DEFAULT_RICH_TEXT_FIELDS.has(fieldName)) {
          for (const finding of scanTextInChunks(canonical.value, grammarFindings)) add(finding.id, finding.category, finding.severity, `${finding.detail} Multipart field: ${fieldName || 'unnamed'}.`);
          if (SQLI_EXTRA_RE.test(canonical.value)) add('SQLI_FUNCTION_PROBE', 'SQL_INJECTION', 'high', `SQL probe detected in multipart field: ${fieldName || 'unnamed'}.`);
        }
        scanDecodedPayloads(fieldText, add, `Multipart field ${fieldName || 'unnamed'}`);
      }
    }
    parts++;
    cursor = next + 2;
  }
  const followingBoundary = buffer.indexOf(delimiter, cursor);
  if (parts >= maxMultipartParts && followingBoundary >= 0 && buffer.subarray(followingBoundary + delimiter.length, followingBoundary + delimiter.length + 2).toString('ascii') !== '--') add('MULTIPART_PART_LIMIT', 'UPLOAD', 'high', `Multipart request contains more than ${maxMultipartParts} parts.`);
  else if (parts < maxMultipartParts) add('MULTIPART_MISSING_CLOSE', 'UPLOAD', 'high', 'Multipart request is missing its closing --boundary-- delimiter.');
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
  if (/%(?:0d|0a)/i.test(rawPath)) add('CRLF_INJECTION', 'PROTOCOL', 'high', 'Encoded CR/LF sequence in request path rejected.');
  if (/(?:^|\/)\.git(?:\/|$)/i.test(rawPath)) add('PATH_TRAVERSAL', 'PATH_TRAVERSAL', 'high', 'Sensitive repository path /.git/ access is forbidden.');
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
  const contentEncoding = String(normalizedHeaders['content-encoding'] ?? '').toLowerCase();
  const isNdjsonContentType = /application\/(?:x-json-stream|x-ndjson|ndjson|jsonl)/i.test(contentType);
  const isTextSensorJson = /^text\/plain\b/i.test(contentType) && typeof body === 'string' && body.trimStart().startsWith('{"sensor_data":');
  const isJsonContentType = /application\/(?:[^;\s]+[+-])?json\b/i.test(contentType) || isNdjsonContentType || isTextSensorJson;
  const isProtobufOrBinary = /\bapplication\/(?:x-)?protobuf\b|\bapplication\/grpc\b/i.test(contentType) ||
    (rawBody instanceof Uint8Array && rawBody.length >= 2 && ((rawBody[0] === 0x1f && rawBody[1] === 0x8b) || (contentEncoding.includes('deflate') && rawBody[0] === 0x78 && (rawBody[1] === 0x01 || rawBody[1] === 0x9c || rawBody[1] === 0xda))));
  const isRawBinaryWithoutCt = !contentType && rawBody instanceof Uint8Array && rawBody.length >= 4 && typeof body !== 'object' &&
    (() => { let ctrl = 0; for (let i = 0; i < Math.min(rawBody.length, 256); i++) { const b = rawBody[i]; if ((b < 32 && b !== 9 && b !== 10 && b !== 13) || b >= 128) ctrl++; } return ctrl >= 1; })();
  const hasPayload = declaredBytes > 0 || (body != null && bodyText !== 'null' && bytes > 2);
  let effectiveBody = body;
  let isOpaqueEncryptedJson = false;
  let isParsedNdjson = false;
  if (hasPayload && !['GET', 'HEAD', 'OPTIONS'].includes(methodUpper)) {
    const allowedContentType = /(?:application\/(?:[^;\s]+[+-])?json|application\/x-www-form-urlencoded|multipart\/form-data|text\/(?:plain|csv|html|xml|event-stream|x-component)|application\/(?:octet-stream|(?:[^;]+\+)?xml|x-protobuf|protobuf|grpc|graphql|x-json-stream|x-ndjson|ndjson|jsonl|csp-report|vnd\.[a-z0-9.+-]+|pdf|zip|gzip)|image\/(?:png|jpeg|gif|webp|svg\+xml))/i;
    if (!contentType && isRawBinaryWithoutCt) {
      // Binary compressed analytics beacon without an explicit Content-Type header
    } else if (!contentType || !allowedContentType.test(contentType)) {
      add('CONTENT_TYPE', 'PROTOCOL', 'medium', 'Missing or unexpected content type for a body-bearing request.');
    } else if (isJsonContentType && !isProtobufOrBinary && typeof body === 'string') {
      const trimmedJson = body.trim();
      if (trimmedJson.length > 0) {
        if (/^[A-Za-z0-9+/=_-]{16,}$/.test(trimmedJson)) {
          isOpaqueEncryptedJson = true;
        } else {
          try {
            effectiveBody = JSON.parse(trimmedJson);
          } catch {
            if (isNdjsonContentType) {
              const ndjsonLines = trimmedJson.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
              if (ndjsonLines.length > 0) {
                try {
                  effectiveBody = ndjsonLines.map((l) => JSON.parse(l));
                  isParsedNdjson = true;
                } catch {
                  add('JSON_PARSE', 'PROTOCOL', 'high', 'JSON stream content type contained invalid JSON line.');
                }
              }
            } else {
              add('JSON_PARSE', 'PROTOCOL', 'high', 'JSON content type was received but the body was not valid parsed JSON.');
            }
          }
        }
      }
    }
  }
  const userAgent = normalizedHeaders['user-agent'] ?? '';
  if (userAgent && MALICIOUS_USER_AGENT_RE.test(userAgent)) {
    add('MALICIOUS_USER_AGENT', 'BOT_SCANNER', 'high', 'Known offensive security scanner or exploit User-Agent detected.');
  }
  if (CRLF_URL_INJECTION_RE.test(String(url)) || CRLF_URL_INJECTION_RE.test(safePercentDecode(String(url)))) {
    add('CRLF_INJECTION', 'PROTOCOL', 'high', 'Encoded CRLF HTTP response-splitting or header-injection sequence detected in URL.');
  }
  if (NOSQL_QUERY_OPERATOR_RE.test(String(url))) {
    add('NOSQL_QUERY_OPERATOR', 'NOSQL_INJECTION', 'high', 'NoSQL operator injection detected in URL query parameters.');
  }
  try { new URL(String(url), 'https://arixshield.invalid'); } catch { add('URL_PARSE', 'PROTOCOL', 'high', 'Malformed request URL.'); }
  const seenB64Tokens = new Set();
  const excludedHeaders = new Set(['cookie', 'authorization', 'x-arix-secret', 'x-arix-server-key', 'x-arix-key', 'x-arix-clearance', 'x-arix-pop']);
  const scannedHeaderEntries = headerEntries.filter(([key]) => !excludedHeaders.has(String(key).toLowerCase()));
  const headerText = scannedHeaderEntries.map(([key, value]) => `${key}:${String(value).slice(0, 2000)}`).join('\n');
  const perHeaderCanonicalPairs = scannedHeaderEntries.map(([key, value]) => [String(key), canonicalizeSecurityText(String(value).slice(0, 2000).replace(/\+/g, ' ')).value]);
  const headerTextCanonical = perHeaderCanonicalPairs.map(([key, val]) => `${key}:${val}`).join('\n');
  if (normalizedHeaders.cookie) {
    scanDecodedPayloads(normalizedHeaders.cookie, add, 'Cookie header', 0, seenB64Tokens);
  }
  const urlStrForScan = normalizedPath || String(url);
  const qIdx = urlStrForScan.indexOf('?');
  const urlQuerySpaceDecoded = qIdx >= 0
    ? `${urlStrForScan.slice(0, qIdx)}?${urlStrForScan.slice(qIdx + 1).replace(/\+/g, ' ')}`
    : urlStrForScan;
  const rawUrlSpaceDecoded = String(url).includes('?')
    ? `${String(url).slice(0, String(url).indexOf('?'))}?${String(url).slice(String(url).indexOf('?') + 1).replace(/\+/g, ' ')}`
    : String(url);
  const urlText = canonicalizeSecurityText(urlQuerySpaceDecoded);
  if (urlText.excessiveEncoding) add('NESTED_ENCODING', 'PROTOCOL', 'high', 'Repeated URL encoding exceeded canonicalization depth.');
  const rawUrlText = rawUrlSpaceDecoded !== urlQuerySpaceDecoded ? canonicalizeSecurityText(rawUrlSpaceDecoded).value : urlText.value;
  const urlForNonSql = neutralizeInertJavascriptVoid(urlText.value);
  const rawUrlPreCanon = neutralizeInertJavascriptVoid(safePercentDecode(rawUrlSpaceDecoded));
  const rawUrlForNonSql = neutralizeInertJavascriptVoid(rawUrlText);
  const hdrForNonSql = neutralizeInertJavascriptVoid(headerText);
  const hdrCanonForNonSql = neutralizeInertJavascriptVoid(headerTextCanonical);
  const scanMetaStrings = [...new Set([urlForNonSql, rawUrlPreCanon, rawUrlForNonSql, rawPathCanonical, hdrForNonSql, hdrCanonForNonSql].filter(Boolean))];
  for (const rule of NON_SQL_RULES) {
    let matched = false;
    let budgetExceeded = false;
    for (const target of scanMetaStrings) {
      const r = rule.pattern.testWithStatus ? rule.pattern.testWithStatus(target) : { matched: rule.pattern.test(target), budgetExceeded: false };
      if (r.matched) { matched = true; break; }
      if (r.budgetExceeded) { budgetExceeded = true; break; }
    }
    if (matched) add(rule.id, rule.category, rule.severity, `Matched ${rule.category.toLowerCase().replaceAll('_', ' ')} heuristic in request metadata.`);
    else if (budgetExceeded) add('INSPECTION_BUDGET_EXCEEDED', 'PROTOCOL', 'high', `Linear NFA inspection budget exceeded while evaluating ${rule.id} on request metadata.`);
  }
  for (const f of fastExtendedAttackFindings(urlForNonSql, urlForNonSql.toLowerCase())) add(f.id, f.category, f.severity, f.detail);
  if (rawUrlPreCanon !== urlForNonSql) for (const f of fastExtendedAttackFindings(rawUrlPreCanon, rawUrlPreCanon.toLowerCase())) add(f.id, f.category, f.severity, f.detail);
  if (rawUrlForNonSql !== urlForNonSql) for (const f of fastExtendedAttackFindings(rawUrlForNonSql, rawUrlForNonSql.toLowerCase())) add(f.id, f.category, f.severity, f.detail);
  for (const f of fastExtendedAttackFindings(hdrCanonForNonSql, hdrCanonForNonSql.toLowerCase())) add(f.id, f.category, f.severity, f.detail);
  if (urlForNonSql.includes('<') || rawUrlPreCanon.includes('<') || rawUrlForNonSql.includes('<') || hdrCanonForNonSql.includes('<')) {
    const xssMeta = parseXssContextAst(`${urlForNonSql}\n${rawUrlPreCanon}\n${rawUrlForNonSql}\n${hdrCanonForNonSql}`);
    if (xssMeta.dangerous) add('XSS_AST_CONTEXT', 'XSS', 'high', `Executable XSS AST node detected in metadata (<${xssMeta.nodes[0].tag}>).`);
  }
  scanDecodedPayloads(urlText.value, add, 'URL', 0, seenB64Tokens);
  for (const [hKey, hVal] of perHeaderCanonicalPairs) {
    const hl = hKey.toLowerCase();
    if (hl === 'host' || hl === 'user-agent' || hl === 'accept' || hl === 'accept-encoding' || hl === 'accept-language' || hl === 'content-type' || hl === 'content-length' || hl === 'connection' || hl === 'cache-control' || hl === 'pragma' || hl.startsWith('sec-')) continue;
    scanDecodedPayloads(hVal, add, `header ${hl}`, 0, seenB64Tokens);
  }
  // Evaluate query parameters only when their names identify a destination
  // sink (for example ?url=, ?target= or ?webhookUrl=). Do not flag a normal
  // query/message parameter because its text happens to mention a local IP.
  try {
    const parsed = new URL(String(url), 'https://arixshield.invalid');
    const paramValues = new Map();
    for (const [key, value] of parsed.searchParams.entries()) {
      let arr = paramValues.get(key);
      if (!arr) { arr = []; paramValues.set(key, arr); }
      arr.push(value);
      if (isSsrfDestinationField(key)) addSsrfDestinationFinding(value, add, `Destination query parameter: ${String(key).slice(0, 60)}.`, key);
      if (/^https?:\/\/[^/?#\s"'<>]+@(?:(?:\d{1,3}\.){3}\d{1,3}\b|\[|localhost\b|metadata\b|[a-z0-9-]+\.[a-z]{2,}|[^/?#\s"'<>]+:\d+)/i.test(value) || (/^https?:\/\/(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)/i.test(value) && !DEFAULT_RICH_TEXT_FIELDS.has(normalizedFieldName(key)))) {
        add('SSRF_METADATA', 'SSRF', 'critical', `Unsafe external authority or IMDS URL in query parameter '${String(key).slice(0, 40)}'.`);
      }
      scanDecodedPayloads(value, add, `query '${String(key).slice(0, 40)}'`, 0, seenB64Tokens);
    }
    for (const [name, value] of allHeaderPairs) {
      const lowerName = String(name).toLowerCase();
      if (lowerName.startsWith('x-') && isSsrfDestinationField(lowerName.slice(2))) {
        addSsrfDestinationFinding(value, add, `Destination header: ${lowerName.slice(0, 60)}.`, lowerName.slice(2));
      }
    }
    for (const finding of grammarFindings(urlText.value)) add(finding.id, finding.category, finding.severity, finding.detail);
    if (urlText.excessiveEncoding) {
      const deepUrl = safePercentDecode(urlText.value);
      for (const finding of grammarFindings(deepUrl)) add(finding.id, finding.category, finding.severity, finding.detail);
      for (const finding of matchingNonSqlRuleFindings(neutralizeInertJavascriptVoid(deepUrl))) add(finding.id, finding.category, finding.severity, finding.detail);
      if (SQLI_EXTRA_RE.test(deepUrl)) add('SQLI_FUNCTION_PROBE', 'SQL_INJECTION', 'high', 'Nested encoded SQL probe detected in URL.');
    }
    for (const [hKey, hVal] of perHeaderCanonicalPairs) {
      if (hKey.toLowerCase().startsWith('sec-ch-ua')) continue;
      for (const finding of grammarFindings(hVal)) add(finding.id, finding.category, finding.severity, finding.detail);
    }
    const arrayFields = new Set([...DEFAULT_SAFE_ARRAY_QUERY_FIELDS, ...(Array.isArray(allowedQueryArrayFields) ? allowedQueryArrayFields : []).map((name) => String(name).toLowerCase())]);
    const isTelemetryPipeQuery = allowBenignRepeatedQueryKeys === true && parsed.search.includes('|');
    for (const [key, vals] of paramValues) {
      if (vals.length <= 1 || isTelemetryPipeQuery) continue;
      const lowerKey = String(key).toLowerCase();
      const allowedByPolicy = arrayFields.has(lowerKey) || lowerKey.endsWith('[]') || (allowBenignRepeatedQueryKeys === true && !SECURITY_SENSITIVE_QUERY_KEYS.has(lowerKey));
      if (!allowedByPolicy && new Set(vals).size > 1) add('HTTP_PARAMETER_POLLUTION', 'PROTOCOL', 'high', `Duplicate query parameter '${key}' is not allowed without an array schema.`);
    }
  } catch { /* Invalid URLs were reported above. */ }
  const rawJson = (isJsonContentType && !isProtobufOrBinary && !isOpaqueEncryptedJson && !isParsedNdjson && !isTextSensorJson)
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
  if (SQLI_EXTRA_RE.test(urlText.value) || SQLI_EXTRA_RE.test(rawUrlText) || SQLI_EXTRA_RE.test(headerTextCanonical)) {
    add('SQLI_FUNCTION_PROBE', 'SQL_INJECTION', 'high', 'SQL injection timing/schema/file function detected in request URL or headers.');
  }
  if (effectiveBody !== null && (typeof effectiveBody === 'number' || (typeof effectiveBody === 'object' && !ArrayBuffer.isView(effectiveBody)))) {
    const state = { nodes: 0, tooDeep: false, tooMany: false };
    const matchedException = Array.isArray(routeExceptions) ? routeExceptions.find((ex) => ex && (!ex.method || String(ex.method).toUpperCase() === String(method).toUpperCase()) && (!ex.path || String(url).split('?')[0] === ex.path)) : null;
    const mergedLong = [...(allowedLongFields || []), ...(matchedException?.allowedLongFields || [])];
    const mergedDotted = [...(allowedDottedFields || []), ...(matchedException?.allowedDottedFields || [])];
    const mergedRichText = [...(allowedRichTextFields || []), ...(matchedException?.allowedRichTextFields || [])];
    inspectStructure(effectiveBody, { maxLeafBytes: Math.max(128, Math.min(65536, Number(matchedException?.maxLeafBytes || maxLeafBytes) || DEFAULT_MAX_LEAF_BYTES)), maxRichTextLeafBytes: Math.max(4096, Math.min(262144, Number(matchedException?.maxRichTextLeafBytes || maxRichTextLeafBytes) || DEFAULT_RICH_TEXT_MAX_LEAF_BYTES)), allowedLongFields: mergedLong, allowDottedKeys: allowDottedKeys || matchedException?.allowDottedKeys === true, allowSafeDottedKeys: allowSafeDottedKeys || matchedException?.allowSafeDottedKeys === true, allowedDottedFields: mergedDotted, allowedRichTextFields: mergedRichText }, state, '$', 0, add, seenB64Tokens);
    if (state.tooDeep) add('JSON_DEPTH', 'PROTOCOL', 'high', `JSON nesting exceeds ${MAX_NESTING_DEPTH} levels.`);
    if (state.tooMany) add('JSON_NODES', 'PROTOCOL', 'high', `JSON object exceeds ${MAX_NODES} nodes.`);
  } else if (typeof effectiveBody === 'string' && effectiveBody !== '' && !/^multipart\/form-data\b/i.test(contentType) && !isProtobufOrBinary && !isRawBinaryWithoutCt) {
    const isFormUrlEncoded = /^application\/x-www-form-urlencoded\b/i.test(contentType);
    if (isFormUrlEncoded) {
      const formParams = new URLSearchParams(effectiveBody);
      for (const [fKey, fVal] of formParams.entries()) {
        const lowerField = normalizedFieldName(fKey);
        const fKeyCanonical = canonicalizeSecurityText(fKey).value;
        if (SQLI_EXTRA_RE.test(fKeyCanonical)) add('SQLI_FUNCTION_PROBE', 'SQL_INJECTION', 'high', `SQL probe detected in form field name '${fKey.slice(0, 40)}'.`);
        for (const finding of fastExtendedAttackFindings(fKeyCanonical, fKeyCanonical.toLowerCase())) add(finding.id, finding.category, finding.severity, `${finding.detail} Form field name.`);
        for (const finding of scanNonSqlTextInChunks(fKeyCanonical)) add(finding.id, finding.category, finding.severity, `${finding.detail} Form field name.`);
        if (/[=\['"\s(]/.test(fKeyCanonical)) {
          for (const finding of scanTextInChunks(fKeyCanonical, grammarFindings)) add(finding.id, finding.category, finding.severity, `${finding.detail} Form field name.`);
        }
        const fCanonical = canonicalizeSecurityText(fVal);
        if (fCanonical.excessiveEncoding) add('NESTED_ENCODING', 'PROTOCOL', 'high', `Repeated encoding in form field '${fKey.slice(0, 40)}'.`);
        if (isSsrfDestinationField(fKey)) addSsrfDestinationFinding(fCanonical.value, add, `Form destination field: ${fKey.slice(0, 40)}.`, lowerField);
        if (/\/\*!\s*\d{5,}\s*(?:UNION|SELECT|INSERT|UPDATE|DELETE|DROP|SLEEP)\b/i.test(fVal)) add('SQLI_VERSIONED_COMMENT', 'SQL_INJECTION', 'high', 'Executable MySQL versioned comment detected in form body.');
        if (SQLI_EXTRA_RE.test(fCanonical.value)) add('SQLI_FUNCTION_PROBE', 'SQL_INJECTION', 'high', `SQL probe detected in form field '${fKey.slice(0, 40)}'.`);
        if (NOSQL_QUERY_OPERATOR_RE.test(fVal)) add('NOSQL_QUERY_OPERATOR', 'NOSQL_INJECTION', 'high', `NoSQL operator injection in form field '${fKey.slice(0, 40)}'.`);
        const fRich = DEFAULT_RICH_TEXT_FIELDS.has(lowerField);
        const fClean = neutralizeInertJavascriptVoid(fCanonical.value);
        if (fVal.includes('\0')) add('NULL_BYTE', 'PROTOCOL', 'high', `NUL byte detected in form field '${fKey.slice(0, 40)}'.`);
        if (/(?:\r|\n|%0d|%0a)\s*(?:bcc|cc|to|from|subject|reply-to|content-transfer-encoding|mime-version|rcpt\s+to|mail\s+from)\s*:|(?:^|\r|\n)\s*quit\s*(?:$|\r|\n)/i.test(fVal)) {
          add('MAIL_HEADER_INJECTION', 'MAIL_INJECTION', 'high', `Mail header/SMTP injection in form field '${fKey.slice(0, 40)}'.`);
        }
        for (const finding of fastExtendedAttackFindings(fClean, fClean.toLowerCase())) {
          if (!fRich || isRichTextFindingFiltered(finding, fClean, lowerField)) add(finding.id, finding.category, finding.severity, `${finding.detail} Form field: ${fKey.slice(0, 40)}.`);
        }
        for (const finding of scanNonSqlTextInChunks(fClean)) {
          if (!fRich || isRichTextFindingFiltered(finding, fClean, lowerField)) add(finding.id, finding.category, finding.severity, `${finding.detail} Form field: ${fKey.slice(0, 40)}.`);
        }
        if (!fRich) {
          for (const finding of scanTextInChunks(fCanonical.value, grammarFindings)) add(finding.id, finding.category, finding.severity, `${finding.detail} Form field: ${fKey.slice(0, 40)}.`);
        }
        scanDecodedPayloads(fCanonical.value, add, `Form field '${fKey.slice(0, 40)}'`, 0, seenB64Tokens);
      }
      if (effectiveBody.includes('&')) {
        const formSpaceDecoded = effectiveBody.replace(/\+/g, ' ');
        const formFullCanon = canonicalizeSecurityText(formSpaceDecoded).value;
        const formFullClean = neutralizeInertJavascriptVoid(formFullCanon);
        if (SQLI_EXTRA_RE.test(formFullCanon)) add('SQLI_FUNCTION_PROBE', 'SQL_INJECTION', 'high', 'SQL probe detected in form payload.');
        for (const finding of fastExtendedAttackFindings(formFullClean, formFullClean.toLowerCase())) add(finding.id, finding.category, finding.severity, `${finding.detail} Form payload.`);
        for (const finding of scanNonSqlTextInChunks(formFullClean)) add(finding.id, finding.category, finding.severity, `${finding.detail} Form payload.`);
        if (formFullClean.includes('<')) {
          const xssForm = parseXssContextAst(formFullClean.replace(/\0/g, ''));
          if (xssForm.dangerous) add('XSS_AST_CONTEXT', 'XSS', 'high', `Executable XSS AST node detected in form (<${xssForm.nodes[0].tag}>).`);
        }
      }
    } else {
      if (/\/\*!\s*\d{5,}\s*(?:UNION|SELECT|INSERT|UPDATE|DELETE|DROP|SLEEP)\b/i.test(effectiveBody)) add('SQLI_VERSIONED_COMMENT', 'SQL_INJECTION', 'high', 'Executable MySQL versioned comment containing SQL instructions detected.');
      if (SQLI_EXTRA_RE.test(effectiveBody)) add('SQLI_FUNCTION_PROBE', 'SQL_INJECTION', 'high', 'SQL injection timing/schema/file function detected in request body.');
      if (NOSQL_QUERY_OPERATOR_RE.test(effectiveBody)) add('NOSQL_QUERY_OPERATOR', 'NOSQL_INJECTION', 'high', 'NoSQL operator injection detected in request body.');
      for (const finding of scanNonSqlTextInChunks(neutralizeInertJavascriptVoid(effectiveBody))) add(finding.id, finding.category, finding.severity, finding.detail);
      const canonical = canonicalizeSecurityText(effectiveBody);
      if (canonical.excessiveEncoding) add('NESTED_ENCODING', 'PROTOCOL', 'high', 'Repeated encoding did not reach a canonical form.');
      if (canonical.value !== effectiveBody) {
        for (const finding of scanNonSqlTextInChunks(neutralizeInertJavascriptVoid(canonical.value))) add(finding.id, finding.category, finding.severity, finding.detail);
      }
      for (const finding of scanTextInChunks(canonical.value, grammarFindings)) add(finding.id, finding.category, finding.severity, finding.detail);
      scanDecodedPayloads(canonical.value, add, 'body', 0, seenB64Tokens);
    }
  }
  if (/\b(?:application\/xml|text\/xml)\b/i.test(contentType)) {
    const xmlText = typeof body === 'string' ? body : rawBody ? (typeof rawBody === 'string' ? rawBody : new TextDecoder('utf-8', { fatal: false }).decode(rawBody)) : rawJson || '';
    if (/<!\s*(?:ENTITY\b|DOCTYPE\s+[a-z0-9:_-]+\s*(?:\[|SYSTEM\b|PUBLIC\b))|\+ADwAIQ-(?:DOCTYPE|ENTITY)|<\s*(?:xs|xsd):(?:include|import|redefine)\b|\bxsi:(?:schemaLocation|noNamespaceSchemaLocation)\s*=/i.test(xmlText)) add('XML_DTD_XXE', 'XXE', 'critical', 'DOCTYPE, ENTITY, UTF-7 DTD, or external schema declarations are forbidden in XML payloads.');
  }
  if (!['GET', 'HEAD', 'OPTIONS'].includes(methodUpper) || hasPayload || rawBody) uploadFindings(contentType, rawBody, add);
  const safePathname = (() => { try { return new URL(String(url), 'https://arixshield.invalid').pathname; } catch { return String(url || '').split('?')[0]; } })();
  let graphqlQuery = body && typeof body === 'object' && typeof body.query === 'string'
    ? body.query
    : (/\/graphql(?:\/|$)/i.test(safePathname) && typeof body === 'string' ? body : null);
  if (!graphqlQuery && /\/graphql(?:\/|$)/i.test(safePathname)) {
    try {
      const parsedGqlUrl = new URL(String(url), 'https://arixshield.invalid');
      const rawParamQ = parsedGqlUrl.searchParams.get('query');
      if (rawParamQ) {
        let decodedQ = safePercentDecode(rawParamQ);
        if (decodedQ.includes('%')) decodedQ = safePercentDecode(decodedQ);
        if (decodedQ.trim().startsWith('{')) {
          try {
            const parsedQObj = JSON.parse(decodedQ);
            if (parsedQObj && typeof parsedQObj.query === 'string') graphqlQuery = parsedQObj.query;
          } catch { graphqlQuery = decodedQ; }
        } else {
          graphqlQuery = decodedQ;
        }
      }
    } catch {}
  }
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
  const isMatrixParamPath = /^\/[a-z0-9_-]+(?:;[~a-z0-9_.-]+=[^;/?#]*)+;?$/i.test(raw)
    && !/(?:\.{2}|%2e|%00|[\\]|^\/(?:api|admin|account|profile|auth|me|user|users|billing|settings)(?:\/|;|$))/i.test(raw)
    && !/(?:^|;)[^=;?]*\.(?:css|js|mjs|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|map|json|xml|pdf|txt)(?:$|[;\/])/i.test(raw);
  if (isMatrixParamPath) return false;
  if (/[\\]|%(?:3b|5c|00|252f)/i.test(raw)) return true;
  const isStaticAssetSuffix = /\.(?:css|js|mjs|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|map|json|xml|pdf|txt)(?:$|[;\/])/i;
  if (/%2f/i.test(raw)) {
    if (/(?:\.{2}|%2e)/i.test(raw)) return true;
    if (/(?:\/%2f|%2f\/|%2f%2f)/i.test(raw)) return true;
    if (/^\/(?:api|admin|account|profile|auth|me|user|users|billing|settings|internal|debug|metrics)%2f/i.test(raw)) return true;
    if (/%2f(?:api|admin|account|profile|auth|me|user|users|billing|settings|internal|debug|metrics|web-inf|meta-inf)(?:\/|%2f|;|$)/i.test(raw)) return true;
    const isEncodedStaticCdnAsset = /^\/(?:[a-z0-9._-]+%2f)+[a-z0-9._-]+\.(?:css|js|mjs|png|jpe?g|gif|webp|woff2?|ttf|map|svg)$/i.test(raw);
    if (isEncodedStaticCdnAsset) return false;
    if (/%2f[^/?#]*\.(?:css|js|mjs|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|map|json|xml|pdf|txt)(?:$|[;\/])/i.test(raw)) return true;
    if (isStaticAssetSuffix.test(raw)) return true;
  }
  if (raw.includes(';')) {
    return /;[^/?#;]*\.(?:css|js|mjs|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|map|json|xml|pdf|txt)(?:$|[;\/])/i.test(raw)
      || /\.\.;/.test(raw)
      || /^\/(?:api|admin|account|profile|auth|me|user|users|billing|settings)(?:\/|;)/i.test(raw)
      || /;\/(?:web-inf|meta-inf|admin)/i.test(raw);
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

  // 2. Non-UTF-8 charset on multipart or payload-bearing requests (or UTF-7 anywhere)
  const charsetMatch = ct.match(/;\s*charset\s*=\s*"?([^";\s]+)"?/i);
  if (charsetMatch) {
    const cs = charsetMatch[1].trim().toLowerCase();
    const isUnsafeCharset = cs === 'utf-7' || cs === 'ibm037' || cs.startsWith('utf-16') || cs.startsWith('utf-32');
    const isMultipart = /^multipart\/form-data\b/i.test(ct);
    const hasBody = rawBody != null && (Buffer.isBuffer(rawBody) ? rawBody.length > 0 : String(rawBody).length > 0);
    if (!['utf-8', 'utf8', 'us-ascii', 'ascii'].includes(cs) && (isUnsafeCharset || isMultipart || hasBody)) {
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

  // 4. Multipart rawBody checks: RFC 2231 in part headers, NUL bytes (headers/filenames/non-binary parts), non-UTF-8 part charset, truncated EOF
  if (/^multipart\/form-data\b/i.test(ct) && rawBody != null) {
    const rawStr = Buffer.isBuffer(rawBody) ? rawBody.toString('latin1') : String(rawBody);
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
        // Check each multipart part's headers and non-binary text bodies for NUL bytes (ignore raw binary image bytes like JPEG/PNG/GIF)
        const parts = rawStr.split(`--${boundary}`);
        for (let p = 1; p < parts.length; p++) {
          const partStr = parts[p];
          if (!partStr || partStr.startsWith('--')) continue;
          const sep = partStr.indexOf('\r\n\r\n');
          const pHead = sep >= 0 ? partStr.slice(0, sep) : partStr;
          const pBody = sep >= 0 ? partStr.slice(sep + 4) : '';
          const isBinaryMediaPart = /content-type:\s*(?:image\/(?:png|jpeg|gif|webp)|application\/octet-stream|application\/pdf)\b/i.test(pHead);
          if (pHead.includes('\0') || (!isBinaryMediaPart && pBody.includes('\0'))) {
            findings.push({
              id: 'WAFFLED_MULTIPART_NULL_BYTE',
              category: 'PROTOCOL',
              severity: 'critical',
              detail: 'NUL byte detected in multipart payload.'
            });
            break;
          }
        }
      }
    } else if (rawStr.includes('\0')) {
      findings.push({
        id: 'WAFFLED_MULTIPART_NULL_BYTE',
        category: 'PROTOCOL',
        severity: 'critical',
        detail: 'NUL byte detected in multipart payload.'
      });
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
