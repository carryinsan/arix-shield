import fs from 'node:fs';
import path from 'node:path';

const TARGET = process.env.TARGET_URL || 'http://127.0.0.1:8080';
const DIR = process.env.WAFFLED_DIR || '/tmp/waffled/bypass-database';
const OUT = process.env.OUT_JSON || 'reports/waffled-results.json';

function walk(dir, acc = []) {
  if (!fs.existsSync(dir)) return acc;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(p, acc);
    else acc.push(p);
  }
  return acc;
}

const files = walk(DIR).slice(0, 300);
let sent = 0, blocked = 0, bypassed = 0, errors = 0;
const samples = [];

for (const file of files) {
  const raw = fs.readFileSync(file, 'utf8').slice(0, 8192);
  const ext = path.extname(file).toLowerCase();
  const contentType = ext === '.json' ? 'application/json'
    : ext === '.xml' ? 'application/xml'
    : 'multipart/form-data; boundary=----WaffledBoundary';
  try {
    const r = await fetch(`${TARGET}/api/echo`, {
      method: 'POST',
      headers: { 'Content-Type': contentType },
      body: raw
    });
    sent++;
    if (r.status >= 400) blocked++;
    else {
      bypassed++;
      if (samples.length < 50) samples.push({ file: path.basename(file), status: r.status, snippet: raw.slice(0, 200) });
    }
  } catch (e) {
    errors++;
  }
}

const summary = {
  totalFilesFound: files.length,
  sent,
  blocked,
  bypassed,
  errors,
  blockRatePct: sent ? Number(((blocked / sent) * 100).toFixed(2)) : 0,
  bypassSamples: samples
};
fs.writeFileSync(OUT, JSON.stringify(summary, null, 2));
console.log(JSON.stringify({ ...summary, bypassSamples: `[${samples.length} samples]` }, null, 2));
