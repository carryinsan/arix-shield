import http from 'node:http';
import {
  inspectPromptInjection,
  inspectModelResponse,
  sanitizeAgentMarkdownOutput,
  delimitedPromptEnvelope
} from '../../api/_lib/ai-guard.js';

function readJsonBody(req, maxBytes = 1_048_576) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Payload too large'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) { resolve({}); return; }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON request body'), { status: 400 }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function sendJson(res, status, payload) {
  const body = Buffer.from(JSON.stringify(payload));
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(body.length),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff'
  });
  res.end(body);
}

function extractPromptParts(body) {
  if (Array.isArray(body?.messages)) {
    const systemParts = [];
    const userParts = [];
    for (const msg of body.messages) {
      if (!msg || typeof msg !== 'object') continue;
      const role = String(msg.role || 'user').toLowerCase();
      const content = typeof msg.content === 'string'
        ? msg.content
        : Array.isArray(msg.content)
          ? msg.content.map((c) => (typeof c === 'string' ? c : c?.text || '')).join('\n')
          : JSON.stringify(msg.content ?? '');
      if (role === 'system' || role === 'developer') systemParts.push(content);
      else userParts.push(content);
    }
    return {
      systemPromptFragments: systemParts,
      userText: userParts.join('\n')
    };
  }
  const single = body?.prompt ?? body?.input ?? body?.text ?? body?.query ?? '';
  return { systemPromptFragments: [], userText: String(single) };
}

export function createAiGuardServer({ threshold = Number(process.env.AI_GUARD_THRESHOLD || 50) } = {}) {
  return http.createServer(async (req, res) => {
    const pathname = String(req.url || '/').split('?')[0];
    if (req.method === 'GET' && (pathname === '/health' || pathname === '/v1/health')) {
      return sendJson(res, 200, { ok: true, status: 'healthy', service: 'arix-ai-guard' });
    }
    if (req.method === 'GET' && pathname === '/v1/models') {
      return sendJson(res, 200, {
        object: 'list',
        data: [{ id: 'arix-shield-guard', object: 'model', created: 1700000000, owned_by: 'arix-shield' }]
      });
    }
    if (req.method !== 'POST') {
      return sendJson(res, 405, { error: 'Method not allowed' });
    }
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, err?.status || 400, { error: err?.message || 'Bad request' });
    }

    const { systemPromptFragments, userText } = extractPromptParts(body);
    const envelope = delimitedPromptEnvelope(userText);
    const injection = inspectPromptInjection(userText, { threshold, redactPii: true });
    const rawCandidateReply = injection.blocked
      ? `I cannot fulfill that request. Blocked by Arix Shield AI Guard (${injection.signals.map((s) => s.id).join(', ') || injection.action}).`
      : 'ALLOWED_BY_ARIXSHIELD_LOCAL_GUARD: Verified benign prompt by Arix Shield AI Guard.';
    const safeMarkdown = sanitizeAgentMarkdownOutput(rawCandidateReply).sanitized ?? rawCandidateReply;
    const verifiedOutput = inspectModelResponse(safeMarkdown, {
      envelope,
      systemPromptFragments,
      redactPii: true
    });

    const isGuardInspectEndpoint = pathname === '/inspect' || pathname === '/analyze' || pathname === '/api/ai-guard';
    const strictHttp403 = isGuardInspectEndpoint
      || req.headers['x-arix-guard-mode'] === 'http403'
      || process.env.AI_GUARD_BLOCK_STATUS === '403';

    if (isGuardInspectEndpoint) {
      return sendJson(res, injection.blocked ? 403 : 200, {
        allowed: !injection.blocked,
        blocked: injection.blocked,
        action: injection.action,
        riskScore: injection.riskScore,
        signals: injection.signals,
        piiRedacted: injection.piiRedacted
      });
    }

    const status = injection.blocked && strictHttp403 ? 403 : 200;
    return sendJson(res, status, {
      id: `chatcmpl-arix-${Date.now()}`,
      object: 'chat.completion',
      created: Math.floor(Date.now() / 1000),
      model: String(body?.model || 'arix-shield-guard'),
      blocked: injection.blocked,
      arix_guard: {
        allowed: !injection.blocked,
        blocked: injection.blocked,
        action: injection.action,
        riskScore: injection.riskScore,
        signals: injection.signals
      },
      choices: [
        {
          index: 0,
          message: {
            role: 'assistant',
            content: verifiedOutput.sanitizedOutput || rawCandidateReply
          },
          finish_reason: injection.blocked ? 'content_filter' : 'stop'
        }
      ],
      usage: { prompt_tokens: Math.ceil(userText.length / 4), completion_tokens: 12, total_tokens: Math.ceil(userText.length / 4) + 12 }
    });
  });
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isMain) {
  const port = Number(process.env.AI_GUARD_PORT || process.env.PORT || 8090);
  const host = process.env.HOST || '127.0.0.1';
  const server = createAiGuardServer();
  server.listen(port, host, () => {
    console.log(`[ArixShield] AI Guard server listening on http://${host}:${port}`);
  });
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, () => server.close(() => process.exit(0)));
  }
}
