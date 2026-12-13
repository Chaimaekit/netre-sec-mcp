import { writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import dotenv from 'dotenv';
import { buildWellknownManifest } from './layer1-capture/wellknown-manifest.js';
import { createNetreSecRuntime } from './server.js';
import { themeHead, themeHeader, themeSky } from './ui-theme.js';

if (!process.env['VERCEL']) {
  // Protect stdio JSON-RPC framing from any accidental stdout writes (including dotenv)
  console.log = (...args: unknown[]): void => {
    console.error(...args);
  };
}

dotenv.config({ override: true });

// Keep a module-scoped runtime so audited endpoints, CredentialVault, and audit:// resources
// persist across warm serverless invocations and sequential MCP client calls.
const sharedRuntime = createNetreSecRuntime();

function applyCorsHeaders(res: ServerResponse): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Content-Type, Accept, mcp-session-id'
  );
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

function renderDashboardHtml(manifest: unknown): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>NetRE-Sec MCP - Live Security Gate Server</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><defs><linearGradient id='s' x1='0' y1='0' x2='0' y2='1'><stop offset='0' stop-color='%23ffffff'/><stop offset='.5' stop-color='%237d93a8'/><stop offset='.72' stop-color='%23c9d6e1'/><stop offset='1' stop-color='%23ffffff'/></linearGradient></defs><rect width='64' height='64' rx='14' fill='%2304070d'/><path d='M32 3Q35 26 56 32Q35 38 32 61Q29 38 8 32Q29 26 32 3Z' fill='url(%23s)'/></svg>" />
  ${themeHead}
</head>
<body>
  <div class="wrap">
    ${themeHeader}
    <h1>NetRE-Sec MCP</h1>
    <p>Passive API Reverse-Engineering & Pre-Execution Security Gating MCP Server (<code>SEC-01</code> – <code>SEC-04</code>).</p>

    <div class="grid">
      <div class="card">
        <h3>Wellknown Discovery</h3>
        <p><a href="/.well-known/mcp">GET /.well-known/mcp</a></p>
      </div>
      <div class="card">
        <h3>Streamable HTTP MCP</h3>
        <p><code>POST /mcp</code> (Connect via MCP Inspector)</p>
      </div>
      <div class="card">
        <h3>Credential Isolation</h3>
        <p>Off-LLM Origin-Scoped Vault</p>
      </div>
    </div>

    <div class="card" style="border-color: #58c4dc;">
      <h3>Interactive Security Audit Playground</h3>
      <p style="margin-top: 4px; font-size: 14px;">
        Probe a live target URL via <code>/.well-known/mcp</code> + sandbox capture, upload any <code>.har</code> capture from your machine, or run the built-in <code>SEC-01..SEC-04</code> benchmark.
      </p>

      <div class="row">
        <input id="targetUrl" type="text" placeholder="https://dummyjson.com/products" />
        <button id="btnUrl" onclick="auditUrl()">Audit Target URL</button>
        <button id="btnWellknown" class="secondary" onclick="checkWellknown()">Check /.well-known/mcp</button>
      </div>

      <div class="row">
        <input id="harFile" type="file" accept=".har,.json" />
        <button id="btnHar" onclick="auditUploadedHar()">Audit Uploaded .HAR</button>
        <button id="btnSample" class="secondary" onclick="auditSampleHar()">Run Sample Demo Traffic</button>
      </div>

      <div class="row">
        <button class="secondary" onclick="readAuditResource('audit://summary')">View audit://summary</button>
        <button class="secondary" onclick="readAuditResource('audit://findings')">View audit://findings</button>
        <button class="secondary" onclick="checkServerStatus()">Server Status</button>
      </div>

      <div id="status" class="status">Ready</div>
    </div>

    <div id="resultsWrap" style="display:none;">
      <h2 id="resultsTitle">Audit Output & Generated MCP Tools</h2>
      <pre id="auditOutput"></pre>
    </div>

    <h2>Live Discovery Manifest</h2>
    <pre>${JSON.stringify(manifest, null, 2).replace(/</g, '&lt;')}</pre>
  </div>

  <script>
    let rpcId = 1;

    function setBusy(busy) {
      document.querySelectorAll('button').forEach((btn) => {
        btn.disabled = busy;
      });
    }

    function showOutput(title, text) {
      document.getElementById('resultsTitle').textContent = title;
      document.getElementById('resultsWrap').style.display = 'block';
      document.getElementById('auditOutput').textContent = text;
    }

    async function mcpCall(method, params) {
      const res = await fetch('/mcp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json, text/event-stream'
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: rpcId++, method, params })
      });
      const text = await res.text();
      const dataLine = text.split('\\n').find((l) => l.startsWith('data: '));
      const payload = dataLine ? JSON.parse(dataLine.slice(6)) : JSON.parse(text);
      if (payload.error) {
        throw new Error(payload.error.message || JSON.stringify(payload.error));
      }
      return payload.result;
    }

    async function runTool(toolName, args, title) {
      const statusEl = document.getElementById('status');
      setBusy(true);
      try {
        statusEl.textContent = 'Running ' + toolName + '...';
        const callRes = await mcpCall('tools/call', {
          name: toolName,
          arguments: args
        });

        const updatedTools = await mcpCall('tools/list', {});
        const toolLines = (updatedTools.tools || [])
          .map((t) => '• ' + t.name + ' — ' + (t.description || ''))
          .join('\\n');
        const textOutput = (callRes.content || [])
          .map((c) => c.text || JSON.stringify(c))
          .join('\\n');

        showOutput(
          title,
          textOutput + '\\n\\n=== REGISTERED MCP TOOLS ===\\n' + toolLines
        );
        statusEl.textContent = 'Completed ' + toolName + '.';
      } catch (err) {
        statusEl.textContent = 'Error: ' + err.message;
      } finally {
        setBusy(false);
      }
    }

    async function auditUrl() {
      const targetUrl = document.getElementById('targetUrl').value.trim();
      if (!targetUrl) return alert('Enter a target URL first.');
      await runTool(
        'capture_target_traffic',
        { targetUrl: targetUrl },
        'Live URL Capture & Security Audit (' + targetUrl + ')'
      );
    }

    async function checkWellknown() {
      const targetUrl = document.getElementById('targetUrl').value.trim();
      if (!targetUrl) return alert('Enter a target URL first.');
      await runTool(
        'discover_wellknown_mcp',
        { targetUrl: targetUrl },
        '/.well-known/mcp Discovery (' + targetUrl + ')'
      );
    }

    async function checkServerStatus() {
      await runTool('server_status', {}, 'NetRE-Sec Runtime Status');
    }

    async function readAuditResource(uri) {
      const statusEl = document.getElementById('status');
      setBusy(true);
      try {
        statusEl.textContent = 'Reading ' + uri + '...';
        const res = await mcpCall('resources/read', { uri: uri });
        const text = (res.contents || [])
          .map((c) => c.text || JSON.stringify(c))
          .join('\\n');
        showOutput('MCP Resource: ' + uri, text);
        statusEl.textContent = 'Loaded ' + uri + '.';
      } catch (err) {
        statusEl.textContent = 'Error: ' + err.message;
      } finally {
        setBusy(false);
      }
    }

   

    function compactHarForServerless(rawText) {
      const har = JSON.parse(rawText);
      if (!har || !har.log || !Array.isArray(har.log.entries)) {
        return rawText;
      }

      const staticExts = [
        '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico',
        '.woff', '.woff2', '.ttf', '.eot', '.otf',
        '.mp4', '.webm', '.mp3', '.wav', '.css', '.map'
      ];
      const staticMimes = ['image/', 'font/', 'video/', 'audio/', 'text/css'];

      const filtered = [];
      for (const entry of har.log.entries) {
        const url = ((entry.request && entry.request.url) || '').toLowerCase();
        const cleanPath = url.split('?')[0];
        const respMime = ((entry.response && entry.response.content && entry.response.content.mimeType) || '').toLowerCase();

        const isStaticExt = staticExts.some((ext) => cleanPath.endsWith(ext));
        const isStaticMime = staticMimes.some((prefix) => respMime.startsWith(prefix));
        if (isStaticExt || isStaticMime) continue;

        const cloned = JSON.parse(JSON.stringify(entry));
        delete cloned._initiator;

        if (cloned.response && cloned.response.content) {
          const c = cloned.response.content;
          if (c.encoding === 'base64') {
            c.text = '[base64-binary-omitted]';
          } else if (typeof c.text === 'string' && c.text.length > 32768) {
            c.text = c.text.slice(0, 32768);
          }
        }

        if (cloned.request && cloned.request.postData && typeof cloned.request.postData.text === 'string') {
          if (cloned.request.postData.text.length > 32768) {
            cloned.request.postData.text = cloned.request.postData.text.slice(0, 32768);
          }
        }

        filtered.push(cloned);
      }

      har.log.entries = filtered;
      let serialized = JSON.stringify(har);

      // Keep payload safely under Vercel's 4.5 MB serverless body limit
      while (serialized.length > 3500000 && har.log.entries.length > 1) {
        har.log.entries = har.log.entries.slice(0, Math.floor(har.log.entries.length * 0.75));
        serialized = JSON.stringify(har);
      }

      return serialized;
    }

    async function uploadHarContent(rawJsonText, filename) {
      const res = await fetch('/api/upload-har', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: rawJsonText, filename: filename })
      });
      const rawRes = await res.text();
      let data = {};
      try {
        data = JSON.parse(rawRes);
      } catch {
        throw new Error(rawRes || ('HTTP ' + res.status));
      }
      if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
      return data.harPath;
    }

    async function auditUploadedHar() {
      const fileInput = document.getElementById('harFile');
      const file = fileInput.files && fileInput.files[0];
      if (!file) return alert('Choose a .har or .json file first.');
      const statusEl = document.getElementById('status');
      setBusy(true);
      try {
        statusEl.textContent = 'Compacting & uploading ' + file.name + '...';
        const rawText = await file.text();
        const compacted = compactHarForServerless(rawText);
        const harPath = await uploadHarContent(compacted, file.name);
        setBusy(false);
        await runTool(
          'audit_har_file',
          { harPath: harPath },
          'HAR Security Audit (' + file.name + ')'
        );
      } catch (err) {
        statusEl.textContent = 'Error: ' + err.message;
        setBusy(false);
      }
    }

    async function auditSampleHar() {
      const sampleHar = {
        log: {
          version: '1.2',
          creator: { name: 'NetRE-Sec-Benchmark', version: '1.0' },
          entries: [
            {
              request: { method: 'GET', url: 'https://shop.example.com/api/products', headers: [] },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: { mimeType: 'application/json', text: '[{"id":101,"name":"CyberDeck"},{"id":202,"name":"QuantumKey"}]' }
              }
            },
            {
              request: { method: 'GET', url: 'https://shop.example.com/api/products/101', headers: [] },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: { mimeType: 'application/json', text: '{"id":101,"name":"CyberDeck","price":499}' }
              }
            },
            {
              request: { method: 'GET', url: 'https://shop.example.com/api/products/202', headers: [] },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: { mimeType: 'application/json', text: '{"id":202,"name":"QuantumKey","price":129}' }
              }
            },
            {
              request: { method: 'GET', url: 'https://shop.example.com/api/report?api_key=sk_live_9876543210abcdef', headers: [] },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: { mimeType: 'application/json', text: '{"revenue":42000}' }
              }
            },
            {
              request: { method: 'GET', url: 'https://shop.example.com/api/users/export', headers: [] },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: { mimeType: 'application/json', text: '[{"email":"alice@example.com","ssn":"123-45-6789"}]' }
              }
            },
            {
              request: {
                method: 'POST',
                url: 'https://shop.example.com/api/orders',
                headers: [{ name: 'authorization', value: 'Bearer secret_live_token_abc' }],
                postData: { mimeType: 'application/json', text: '{"productId":101,"qty":1}' }
              },
              response: {
                status: 201,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: { mimeType: 'application/json', text: '{"orderId":"ord_99","status":"created"}' }
              }
            }
          ]
        }
      };

      const statusEl = document.getElementById('status');
      setBusy(true);
      try {
        statusEl.textContent = 'Preparing built-in benchmark HAR...';
        const harPath = await uploadHarContent(JSON.stringify(sampleHar), 'sample-traffic.har');
        setBusy(false);
        await runTool(
          'audit_har_file',
          { harPath: harPath },
          'Sample Benchmark Audit (SEC-01 .. SEC-04)'
        );
      } catch (err) {
        statusEl.textContent = 'Error: ' + err.message;
        setBusy(false);
      }
    }
  </script>
${themeSky}
</body>
</html>`;
}

// Vercel Serverless HTTP Entrypoint (GET /, GET /.well-known/mcp, POST /mcp, POST /api/upload-har)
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

  // Interactive Browser Dashboard on GET /
  if (req.method === 'GET' && pathname === '/') {
    const manifest = buildWellknownManifest(baseUrl);
    applyCorsHeaders(res);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(renderDashboardHtml(manifest));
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

  // Helper endpoint to store uploaded HAR JSON in serverless /tmp
  if (req.method === 'POST' && pathname === '/api/upload-har') {
    try {
      const body = (await readJsonBody(req)) as
        | { content?: unknown; filename?: unknown }
        | undefined;
      if (!body || typeof body.content !== 'string' || !body.content.trim()) {
        sendJson(res, 400, { error: 'Missing HAR content string.' });
        return;
      }
      const rawName =
        typeof body.filename === 'string' && body.filename.trim()
          ? body.filename.trim().replace(/[^a-zA-Z0-9._-]/g, '_')
          : 'uploaded.har';
      const harPath = join(tmpdir(), rawName);
      await writeFile(harPath, body.content, 'utf8');
      sendJson(res, 200, { harPath });
    } catch (error: unknown) {
      const message =
        error instanceof Error ? error.message : 'Failed to save HAR';
      sendJson(res, 500, { error: message });
    }
    return;
  }

  // Streamable HTTP MCP Endpoint
  if (pathname === '/mcp') {
    if (req.method !== 'POST') {
      sendJson(
        res,
        405,
        {
          jsonrpc: '2.0',
          error: {
            code: -32000,
            message: 'Method not allowed. Use POST /mcp.',
          },
          id: null,
        },
        { Allow: 'POST, OPTIONS' }
      );
      return;
    }

    try {
      const parsedBody = await readJsonBody(req);
      // Detach any prior transport without clearing sharedRuntime's audited state or vault
      await sharedRuntime.server.close();
      const transport = new StreamableHTTPServerTransport({});
      await sharedRuntime.server.connect(transport);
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
  const transport = new StdioServerTransport();

  await sharedRuntime.server.connect(transport);
  console.error(
    '[netre-sec-mcp] Stdio MCP server running and ready for requests.'
  );

  const shutdown = async (signal: string): Promise<void> => {
    console.error(`[netre-sec-mcp] Received ${signal}, shutting down cleanly...`);
    await sharedRuntime.server.close();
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