import { randomUUID } from 'node:crypto';
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http';
import dotenv from 'dotenv';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { buildWellknownManifest } from './layer1-capture/wellknown-manifest.js';
import { createNetreSecRuntime, type NetreSecRuntime } from './server.js';

dotenv.config({ override: true });

const PORT = Number(process.env['PORT'] ?? 3001);

interface HttpSessionEntry {
  transport: StreamableHTTPServerTransport;
  runtime: NetreSecRuntime;
}

const sessions = new Map<string, HttpSessionEntry>();

function isInitializePayload(body: unknown): boolean {
  if (Array.isArray(body)) {
    return body.some((item) => isInitializePayload(item));
  }
  return (
    typeof body === 'object' &&
    body !== null &&
    (body as Record<string, unknown>)['method'] === 'initialize'
  );
}

function getSessionId(req: IncomingMessage): string | undefined {
  const rawHeader = req.headers['mcp-session-id'];
  if (Array.isArray(rawHeader)) {
    return rawHeader[0];
  }
  return typeof rawHeader === 'string' && rawHeader.trim().length > 0
    ? rawHeader.trim()
    : undefined;
}

function readJsonBody(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer | string) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve(undefined);
        return;
      }
      try {
        resolve(JSON.parse(raw) as unknown);
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function applyCorsHeaders(res: ServerResponse): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, mcp-session-id');
  res.setHeader('Access-Control-Expose-Headers', 'mcp-session-id');
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders: Record<string, string> = {}
): void {
  const serialized = JSON.stringify(body, null, 2);
  applyCorsHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(serialized);
}

const httpServer = createServer(async (req, res) => {
  const host = req.headers.host ?? `localhost:${PORT}`;
  const protocol =
    req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
  const baseUrl = `${protocol}://${host}`;
  const parsedUrl = new URL(req.url ?? '/', baseUrl);

  if (req.method === 'OPTIONS') {
    applyCorsHeaders(res);
    res.writeHead(204);
    res.end();
    return;
  }

  // Browser Landing & Live Manifest Viewer on GET /
  if (req.method === 'GET' && parsedUrl.pathname === '/') {
    const manifest = buildWellknownManifest(baseUrl);
    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>NetRE-Sec MCP — Live Security Gate Server</title>
  <style>
    body { margin: 0; background: #05090e; color: #edf3f8; font-family: system-ui, -apple-system, sans-serif; padding: 40px 20px; }
    .wrap { max-width: 860px; margin: 0 auto; }
    .badge { display: inline-block; padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: 1.5px; color: #2dd4bf; background: rgba(45,212,191,.12); border: 1px solid rgba(45,212,191,.4); }
    h1 { font-size: 36px; margin: 14px 0 8px; }
    p { color: #96a8b8; line-height: 1.6; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px; margin: 24px 0; }
    .card { background: #0c141d; border: 1px solid #1e3543; border-radius: 12px; padding: 18px; }
    .card h3 { margin: 0 0 8px; font-size: 15px; color: #58c4dc; }
    pre { background: #091018; border: 1px solid #1e3543; border-radius: 10px; padding: 16px; overflow-x: auto; color: #cbd5e1; font-size: 13px; }
    a { color: #58c4dc; text-decoration: none; font-weight: 600; }
  </style>
</head>
<body>
  <div class="wrap">
    <span class="badge">● LIVE MCP SERVER • TEAM TITRIT</span>
    <h1>NetRE-Sec MCP</h1>
    <p>Passive API Reverse-Engineering & Pre-Execution Security Gating MCP Server (<code>SEC-01</code> – <code>SEC-04</code>).</p>
    <div class="grid">
      <div class="card"><h3>Wellknown Discovery</h3><p><a href="/.well-known/mcp">GET /.well-known/mcp</a></p></div>
      <div class="card"><h3>Streamable HTTP MCP</h3><p><code>POST /mcp</code> (Stateful Sessions)</p></div>
      <div class="card"><h3>Credential Isolation</h3><p>Off-LLM Origin-Scoped Vault</p></div>
    </div>
    <h3>Live Discovery Manifest</h3>
    <pre>${JSON.stringify(manifest, null, 2)}</pre>
  </div>
</body>
</html>`;
    applyCorsHeaders(res);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(html);
    return;
  }

  // Outbound Wellknown Discovery Manifest
  if (req.method === 'GET' && parsedUrl.pathname === '/.well-known/mcp') {
    const manifest = buildWellknownManifest(baseUrl);
    sendJson(res, 200, manifest, {
      'Cache-Control': 'public, max-age=300',
    });
    return;
  }

  // Streamable HTTP MCP Endpoint (POST, GET SSE, DELETE session)
  if (parsedUrl.pathname === '/mcp') {
    applyCorsHeaders(res);

    try {
      const sessionId = getSessionId(req);

      if (req.method === 'POST') {
        const parsedBody = await readJsonBody(req);

        if (sessionId) {
          const existing = sessions.get(sessionId);
          if (!existing) {
            sendJson(res, 404, {
              jsonrpc: '2.0',
              error: {
                code: -32001,
                message: `Unknown or expired mcp-session-id: ${sessionId}`,
              },
              id: null,
            });
            return;
          }
          await existing.transport.handleRequest(req, res, parsedBody);
          return;
        }

        if (!isInitializePayload(parsedBody)) {
          sendJson(res, 400, {
            jsonrpc: '2.0',
            error: {
              code: -32000,
              message:
                'Bad Request: Missing mcp-session-id header for non-initialize request.',
            },
            id: null,
          });
          return;
        }

        const runtime = createNetreSecRuntime();
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => randomUUID(),
          onsessioninitialized: (newSessionId: string) => {
            sessions.set(newSessionId, { transport, runtime });
            console.error(
              `[netre-sec-mcp:http] Initialized session ${newSessionId}`
            );
          },
        });

        transport.onclose = () => {
          const sid = transport.sessionId;
          if (sid) {
            sessions.delete(sid);
            console.error(`[netre-sec-mcp:http] Closed session ${sid}`);
          }
          void runtime.server.close();
        };

        await runtime.server.connect(transport);
        await transport.handleRequest(req, res, parsedBody);
        return;
      }

      if (req.method === 'GET' || req.method === 'DELETE') {
        if (!sessionId) {
          sendJson(res, 400, {
            jsonrpc: '2.0',
            error: {
              code: -32000,
              message: 'Bad Request: Missing mcp-session-id header.',
            },
            id: null,
          });
          return;
        }

        const existing = sessions.get(sessionId);
        if (!existing) {
          sendJson(res, 404, {
            jsonrpc: '2.0',
            error: {
              code: -32001,
              message: `Unknown or expired mcp-session-id: ${sessionId}`,
            },
            id: null,
          });
          return;
        }

        await existing.transport.handleRequest(req, res);
        return;
      }

      sendJson(res, 405, {
        jsonrpc: '2.0',
        error: {
          code: -32000,
          message: 'Method not allowed on /mcp.',
        },
        id: null,
      });
    } catch (error: unknown) {
      console.error('[netre-sec-mcp:http] Request error:', error);
      if (!res.headersSent) {
        sendJson(res, 500, {
          jsonrpc: '2.0',
          error: {
            code: -32603,
            message: 'Internal MCP HTTP server error',
          },
          id: null,
        });
      }
    }
    return;
  }

  sendJson(res, 404, {
    error: 'Not found',
    endpoints: ['GET /.well-known/mcp', 'POST /mcp'],
  });
});

httpServer.listen(PORT, () => {
  console.error(
    `[netre-sec-mcp:http] Listening on http://localhost:${PORT} (/.well-known/mcp & /mcp)`
  );
});