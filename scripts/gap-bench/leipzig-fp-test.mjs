import fs from 'node:fs';
import http from 'node:http';

const TARGET = process.env.TARGET_URL || 'http://127.0.0.1:8080';
const CORPUS_PATH = process.env.CORPUS_PATH || 'reports/leipzig-sentences.txt';
const OUT_JSON = process.env.OUT_JSON || 'reports/leipzig-fp-report.json';
const OUT_BLOCKS = process.env.OUT_BLOCKS || 'reports/leipzig-fp-blocks.jsonl';

const sentences = fs.readFileSync(CORPUS_PATH, 'utf8')
  .split(/\r?\n/)
  .map(s => s.replace(/^\d+\t/, '').trim())
  .filter(Boolean)
  .slice(0, Number(process.env.MAX_SENTENCES || 5000));

function send(sentence) {
  return new Promise((resolve) => {
    const url = new URL('/api/echo?q=' + encodeURIComponent(sentence), TARGET);
    const req = http.request(url, { method: 'GET', timeout: 5000 }, (res) => {
      let body = '';
      res.on('data', c => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode || 0, body }));
    });
    req.on('error', (err) => resolve({ status: 0, body: String(err.message) }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: 'TIMEOUT' }); });
    req.end();
  });
}

let total = 0;
let blocked = 0;
let errors = 0;
const blockStream = fs.createWriteStream(OUT_BLOCKS);
const CONCURRENCY = 20;

for (let i = 0; i < sentences.length; i += CONCURRENCY) {
  const batch = sentences.slice(i, i + CONCURRENCY);
  const results = await Promise.all(batch.map(async (s) => ({ s, r: await send(s) })));
  for (const { s, r } of results) {
    total++;
    if (r.status === 0) errors++;
    else if (r.status >= 400) {
      blocked++;
      blockStream.write(JSON.stringify({ status: r.status, sentence: s, response: r.body.slice(0, 300) }) + '\n');
    }
  }
}
blockStream.end();

const report = {
  total,
  passed: total - blocked - errors,
  falselyBlocked: blocked,
  errors,
  falsePositiveRatePct: total > 0 ? Number(((blocked / total) * 100).toFixed(3)) : 0
};
fs.writeFileSync(OUT_JSON, JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));
