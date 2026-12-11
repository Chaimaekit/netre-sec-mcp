import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import dotenv from 'dotenv';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { buildWellknownManifest } from './layer1-capture/wellknown-manifest.js';
import { createNetreSecRuntime } from './server.js';

dotenv.config();

const PORT = Number(process.env['PORT'] ?? 3001);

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

function sendJson(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders: Record<string, string> = {}
): void {
  const serialized = JSON.stringify(body, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, mcp-session-id',
    ...extraHeaders,
  });
  res.end(serialized);
}

const httpServer = createServer(async (req, res) => {
  const host = req.headers.host ?? `localhost:${PORT}`;
  const protocol = req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
  const baseUrl = `${protocol}://${host}`;
  const parsedUrl = new URL(req.url ?? '/', baseUrl);

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, mcp-session-id',
    });
    res.end();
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

  // Streamable HTTP MCP Endpoint
  if (parsedUrl.pathname === '/mcp') {
    if (req.method !== 'POST') {
      sendJson(res, 405, {
        jsonrpc: '2.0',
        error: {
          code: -32000,
          message: 'Method not allowed. Use POST /mcp for stateless Streamable HTTP requests.',
        },
        id: null,
      });
      return;
    }

    try {
      const parsedBody = await readJsonBody(req);
      const runtime = createNetreSecRuntime();
      const transport = new StreamableHTTPServerTransport();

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
    endpoints: ['GET /.well-known/mcp', 'POST /mcp'],
  });
});

httpServer.listen(PORT, () => {
  console.error(
    `[netre-sec-mcp:http] Listening on http://localhost:${PORT} (/.well-known/mcp & /mcp)`
  );
});