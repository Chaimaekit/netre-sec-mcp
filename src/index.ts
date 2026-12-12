import type { IncomingMessage, ServerResponse } from 'node:http';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import dotenv from 'dotenv';
import { buildWellknownManifest } from './layer1-capture/wellknown-manifest.js';
import { createNetreSecRuntime } from './server.js';

if (!process.env['VERCEL']) {
  // Protect stdio JSON-RPC framing from any accidental stdout writes (including dotenv)
  console.log = (...args: unknown[]): void => {
    console.error(...args);
  };
}

dotenv.config({ override: true });

function applyCorsHeaders(res: ServerResponse): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, mcp-session-id');
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders: Record<string, string> = {}
): void {
  applyCorsHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(JSON.stringify(body, null, 2));
}

function readJsonBody(
  req: IncomingMessage & { body?: unknown }
): Promise<unknown> {
  if (req.body !== undefined) {
    return Promise.resolve(req.body);
  }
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

// Vercel Serverless HTTP Entrypoint (GET /, GET /.well-known/mcp, POST /mcp)
export default async function handler(
  req: IncomingMessage & { body?: unknown },
  res: ServerResponse
): Promise<void> {
  const forwardedHost = req.headers['x-forwarded-host'];
  const host =
    (Array.isArray(forwardedHost) ? forwardedHost[0] : forwardedHost) ??
    req.headers.host ??
    'localhost:3001';
  const protocol = req.headers['x-forwarded-proto'] === 'http' ? 'http' : 'https';
  const baseUrl = `${protocol}://${host}`;
  const pathname = (req.url ?? '/').split('?')[0] ?? '/';

  if (req.method === 'OPTIONS') {
    applyCorsHeaders(res);
    res.writeHead(204);
    res.end();
    return;
  }

  // Browser Status Dashboard on GET /
  if (req.method === 'GET' && pathname === '/') {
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
      <div class="card"><h3>Streamable HTTP MCP</h3><p><code>POST /mcp</code> (Streamable HTTP)</p></div>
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
  if (req.method === 'GET' && pathname === '/.well-known/mcp') {
    const manifest = buildWellknownManifest(baseUrl);
    sendJson(res, 200, manifest, {
      'Cache-Control': 'public, max-age=300',
    });
    return;
  }

  // Streamable HTTP MCP Endpoint
  if (pathname === '/mcp') {
    if (req.method !== 'POST') {
      sendJson(res, 405, {
        jsonrpc: '2.0',
        error: {
          code: -32000,
          message: 'Method not allowed. Use POST /mcp.',
        },
        id: null,
      });
      return;
    }

    try {
      const parsedBody = await readJsonBody(req);
      const runtime = createNetreSecRuntime();
      const transport = new StreamableHTTPServerTransport({});

      res.on('close', () => {
        void transport.close();
        void runtime.server.close();
      });

      await runtime.server.connect(transport);
      await transport.handleRequest(req, res, parsedBody);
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
    endpoints: ['GET /', 'GET /.well-known/mcp', 'POST /mcp'],
  });
}

// Local Stdio MCP Entrypoint (runs only when not hosted on Vercel)
async function startStdioServer(): Promise<void> {
  const runtime = createNetreSecRuntime();
  const transport = new StdioServerTransport();

  await runtime.server.connect(transport);
  console.error('[netre-sec-mcp] Stdio MCP server running and ready for requests.');

  const shutdown = async (signal: string): Promise<void> => {
    console.error(`[netre-sec-mcp] Received ${signal}, shutting down cleanly...`);
    await runtime.server.close();
    process.exit(0);
  };

  process.on('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.on('SIGTERM', () => {
    void shutdown('SIGTERM');
  });
}

if (!process.env['VERCEL']) {
  startStdioServer().catch((error: unknown) => {
    console.error('[netre-sec-mcp] Fatal startup error:', error);
    process.exit(1);
  });
}