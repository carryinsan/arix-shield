import { readFile, writeFile } from 'node:fs/promises';
import { inspectRequest } from '../api/_lib/waf-engine.js';

function parseArgs(argv) {
  const opts = {
    file: process.env.LEIPZIG_CORPUS_FILE || process.env.CORPUS_PATH || '/tmp/leipzig-sentences.txt',
    url: process.env.TARGET_URL || 'http://127.0.0.1:8080/api/echo',
    minSentences: Number(process.env.LEIPZIG_MIN_SENTENCES || process.env.MAX_SENTENCES || 5000),
    maxFprPct: Number(process.env.LEIPZIG_MAX_FPR_PCT || 0),
    outJson: process.env.OUT_JSON || '',
    outBlocks: process.env.OUT_BLOCKS || '',
    concurrency: Math.max(1, Number(process.env.LEIPZIG_CONCURRENCY || 24)),
    inProcess: false
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--file' && argv[i + 1]) opts.file = argv[++i];
    else if (a === '--url' && argv[i + 1]) opts.url = argv[++i];
    else if (a === '--min' && argv[i + 1]) opts.minSentences = Number(argv[++i]);
    else if (a === '--max-fpr' && argv[i + 1]) opts.maxFprPct = Number(argv[++i]);
    else if (a === '--concurrency' && argv[i + 1]) opts.concurrency = Math.max(1, Number(argv[++i]));
    else if (a === '--in-process') opts.inProcess = true;
  }
  return opts;
}

export function extractLeipzigSentences(rawText, limit = 5000) {
  const lines = String(rawText || '').split(/\r?\n/);
  const out = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const tabIdx = trimmed.indexOf('\t');
    const sentence = tabIdx >= 0 ? trimmed.slice(tabIdx + 1).trim() : trimmed;
    if (sentence.length > 0) {
      out.push(sentence);
      if (out.length >= limit) break;
    }
  }
  return out;
}

async function runPool(items, concurrency, fn) {
  let cursor = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      await fn(items[idx], idx);
    }
  });
  await Promise.all(workers);
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isMain) {
  const opts = parseArgs(process.argv.slice(2));
  const raw = await readFile(opts.file, 'utf8');
  const sentences = extractLeipzigSentences(raw, Math.max(opts.minSentences, 5000));
  if (sentences.length < opts.minSentences) {
    console.error(JSON.stringify({
      error: 'CORPUS_TOO_SMALL',
      message: `Leipzig corpus contained only ${sentences.length} sentences; required >= ${opts.minSentences}. Refusing silent fallback pass.`
    }));
    process.exit(1);
  }

  let passed = 0;
  let falselyBlocked = 0;
  const sampleFps = [];
  const baseUrl = new URL(opts.url);

  await runPool(sentences, opts.concurrency, async (sentence, idx) => {
    if (opts.inProcess) {
      const r = inspectRequest({
        method: 'GET',
        url: `${baseUrl.pathname}?q=${encodeURIComponent(sentence)}`,
        allowSafeDottedKeys: true,
        allowBenignRepeatedQueryKeys: true,
        maxLeafBytes: 65536
      });
      if (r.allowed) passed++;
      else {
        falselyBlocked++;
        if (sampleFps.length < 10) sampleFps.push({ idx, sentence: sentence.slice(0, 120), findings: r.findings.map((f) => f.id) });
      }
      return;
    }
    const u = new URL(baseUrl.toString());
    u.searchParams.set('q', sentence);
    const resp = await fetch(u.toString(), { method: 'GET' });
    if (resp.status >= 200 && resp.status < 400) passed++;
    else {
      falselyBlocked++;
      if (sampleFps.length < 10) sampleFps.push({ idx, status: resp.status, sentence: sentence.slice(0, 120) });
    }
  });

  const falsePositiveRatePct = Number(((falselyBlocked / sentences.length) * 100).toFixed(4));
  const summary = {
    total: sentences.length,
    passed,
    falselyBlocked,
    falsePositiveRatePct,
    maxAllowedFprPct: opts.maxFprPct,
    sampleFps
  };
  console.log(JSON.stringify(summary, null, 2));
  if (opts.outJson) await writeFile(opts.outJson, JSON.stringify(summary, null, 2) + '\n', 'utf8');
  if (opts.outBlocks) await writeFile(opts.outBlocks, JSON.stringify(sampleFps, null, 2) + '\n', 'utf8');
  if (falsePositiveRatePct > opts.maxFprPct) {
    process.exit(1);
  }
}
