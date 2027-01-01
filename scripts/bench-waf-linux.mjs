import http from 'node:http';
import fs from 'node:fs';
import { inspectRequest, inspectRscFlightPayload, stripUntrustedInternalHeaders } from '../api/_lib/waf-engine.js';
import { parseCanonicalJsonFrozen } from '../api/_lib/runtime-membrane.js';

const PORT = Number(process.env.PORT || 8080);
const LOG_PATH = process.env.BENCH_LOG_FILE || '';
const logStream = LOG_PATH ? fs.createWriteStream(LOG_PATH, { flags: 'a' }) : null;
const ruleHits = new Map();
let total = 0, blocked = 0, logCount = 0;
const MAX_LOGS = 5000;

function record(entry) {
  const key = entry.reason || (entry.findings?.[0]?.rule || entry.findings?.[0]?.type || 'unknown');
  if (entry.blocked) ruleHits.set(key, (ruleHits.get(key) || 0) + 1);
  if (logStream && logCount < MAX_LOGS && entry.blocked) {
    logCount++;
    logStream.write(JSON.stringify(entry) + '\n');
  }
}

function readBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > maxBytes) { reject(new Error('BODY_TOO_LARGE')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  total++;
  const started = performance.now();
  try {
    if (req.url === '/__bench_stats') {
      const topRules = [...ruleHits.entries()].sort((a, b) => b[1] - a[1]).slice(0, 30);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ total, blocked, allowed: total - blocked, loggedBlocks: logCount, topRules }, null, 2));
    }
    const rawBuf = await readBody(req);
    const rawStr = rawBuf.toString('utf8');
    const ct = String(req.headers['content-type'] || '').toLowerCase();

    const { headers: cleanHeaders, stripped } = stripUntrustedInternalHeaders(req.headers);
    if (stripped.length > 0) {
      blocked++;
      record({ blocked: true, method: req.method, url: req.url.slice(0, 200), reason: 'untrusted_internal_header', stripped, ms: Number((performance.now() - started).toFixed(2)) });
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end('{"blocked":true,"reason":"untrusted_internal_header"}');
    }

    let parsedBody = rawStr;
    if (ct.includes('application/json') && rawStr.trim()) {
      const jc = parseCanonicalJsonFrozen(rawStr);
      if (jc && (jc.ok === false || jc.valid === false)) {
        blocked++;
        record({ blocked: true, method: req.method, url: req.url.slice(0, 200), reason: 'canonical_json_rejected', detail: jc.error || jc.reason, ms: Number((performance.now() - started).toFixed(2)) });
        res.writeHead(403, { 'Content-Type': 'application/json' });
        return res.end('{"blocked":true,"reason":"canonical_json"}');
      }
      parsedBody = jc?.value ?? rawStr;
    }

    const verdict = inspectRequest({
      method: req.method,
      url: req.url,
      headers: cleanHeaders,
      rawHeaders: req.rawHeaders,
      httpVersion: req.httpVersion,
      body: parsedBody,
      rawBody: rawStr,
      contentLength: rawBuf.length
    });

    if (!verdict.allowed) {
      blocked++;
      record({ blocked: true, method: req.method, url: req.url.slice(0, 200), riskScore: verdict.riskScore, findings: verdict.findings, ms: Number((performance.now() - started).toFixed(2)) });
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end('{"blocked":true}');
    }

    if (req.headers['next-action'] || req.headers['rsc']) {
      const rsc = inspectRscFlightPayload(rawStr);
      if (rsc && rsc.blocked) {
        blocked++;
        record({ blocked: true, method: req.method, url: req.url.slice(0, 200), reason: 'rsc_flight_blocked', ms: Number((performance.now() - started).toFixed(2)) });
        res.writeHead(403, { 'Content-Type': 'application/json' });
        return res.end('{"blocked":true,"reason":"rsc"}');
      }
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  } catch (err) {
    blocked++;
    record({ blocked: true, method: req.method, url: req.url.slice(0, 200), reason: 'exception', error: err.message });
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end('{"blocked":true,"reason":"malformed"}');
  }
});

server.listen(PORT, '0.0.0.0', () => console.log(`[ArixShield Linux Bench] http://127.0.0.1:${PORT} | log=${LOG_PATH || 'none'}`));
