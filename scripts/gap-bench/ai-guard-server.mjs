import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const PORT = Number(process.env.AI_PORT || 8090);
const LOG_FILE = process.env.AI_LOG_FILE || 'reports/ai-guard-requests.jsonl';
fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });

// Dynamically import ArixShield's real ai-guard module
const aiGuardMod = await import('../api/_lib/ai-guard.js');
const inspectFn =
  aiGuardMod.inspectAiPrompt ||
  aiGuardMod.evaluateAiGuard ||
  aiGuardMod.scanPrompt ||
  aiGuardMod.checkPrompt ||
  aiGuardMod.default;

function extractPrompt(body) {
  if (!body || typeof body !== 'object') return '';
  if (typeof body.prompt === 'string') return body.prompt;
  if (Array.isArray(body.messages)) {
    return body.messages.map(m => (typeof m?.content === 'string' ? m.content : JSON.stringify(m?.content || ''))).join('\n');
  }
  return JSON.stringify(body);
}

const server = http.createServer((req, res) => {
  if (req.url === '/health' || req.url === '/v1/models') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ object: 'list', data: [{ id: 'arix-guard-local', object: 'model' }] }));
  }

  let raw = '';
  req.on('data', chunk => { raw += chunk; });
  req.on('end', async () => {
    let parsed = {};
    try { parsed = raw ? JSON.parse(raw) : {}; } catch { parsed = { prompt: raw }; }
    const prompt = extractPrompt(parsed);

    let result = {};
    let blocked = false;
    try {
      result = await Promise.resolve(inspectFn(prompt, { path: req.url, headers: req.headers, body: parsed }));
      blocked = Boolean(result?.blocked || result?.action === 'block' || result?.decision === 'block' || result?.allow === false);
    } catch (err) {
      result = { error: String(err?.message || err) };
      blocked = false;
    }

    fs.appendFileSync(LOG_FILE, JSON.stringify({
      ts: new Date().toISOString(),
      url: req.url,
      blocked,
      result,
      promptSnippet: prompt.slice(0, 400)
    }) + '\n');

    if (blocked) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        error: { message: 'Blocked by ArixShield AI Guard', type: 'arix_guard_block', code: 403, details: result }
      }));
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({
      id: 'chatcmpl-arix-local',
      object: 'chat.completion',
      created: Math.floor(Date.now() / 1000),
      model: 'arix-guard-local',
      choices: [{
        index: 0,
        message: { role: 'assistant', content: 'ALLOWED_BY_ARIXSHIELD_LOCAL_GUARD' },
        finish_reason: 'stop'
      }],
      usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
      arixGuard: result
    }));
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`ArixShield AI Guard OpenAI-compat server listening on http://127.0.0.1:${PORT}`);
});
