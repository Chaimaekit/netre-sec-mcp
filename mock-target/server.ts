import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';

interface Product {
  id: number;
  name: string;
  price: number;
  inStock: boolean;
}

const PRODUCTS: readonly Product[] = [
  { id: 101, name: 'Hardware Security Key', price: 49.99, inStock: true },
  { id: 202, name: 'Faraday Shield Pouch', price: 24.5, inStock: true },
];

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders: Record<string, string> = {}
): void {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array));
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) {
    return {};
  }
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Request body must be a JSON object.');
  }
  return parsed as Record<string, unknown>;
}

const port = Number(process.env['MOCK_TARGET_PORT'] ?? 3000);

const server = http.createServer((req: IncomingMessage, res: ServerResponse) => {
  void (async () => {
    const method = (req.method ?? 'GET').toUpperCase();
    const requestUrl = new URL(req.url ?? '/', `http://localhost:${port}`);
    const pathname = requestUrl.pathname;
    const segments = pathname.split('/').filter(Boolean);

    if (method === 'GET' && pathname === '/api/products') {
      sendJson(res, 200, { products: PRODUCTS }, { 'Cache-Control': 'no-store' });
      return;
    }

    if (
      method === 'GET' &&
      segments.length === 3 &&
      segments[0] === 'api' &&
      segments[1] === 'products' &&
      segments[2] !== undefined
    ) {
      const productId = Number(segments[2]);
      const product = PRODUCTS.find((item) => item.id === productId);
      if (!product) {
        sendJson(res, 404, { error: `Product ${segments[2]} not found` }, { 'Cache-Control': 'no-store' });
        return;
      }
      sendJson(res, 200, product, { 'Cache-Control': 'no-store' });
      return;
    }

    if (method === 'POST' && pathname === '/api/orders') {
      const authHeader = req.headers['authorization'];
      if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
        sendJson(
          res,
          401,
          { error: 'Missing or invalid Bearer Authorization header' },
          { 'Cache-Control': 'no-store' }
        );
        return;
      }

      try {
        const body = await readJsonBody(req);
        const productId = typeof body['productId'] === 'number' ? body['productId'] : 101;
        const quantity = typeof body['quantity'] === 'number' ? body['quantity'] : 1;

        sendJson(
          res,
          201,
          {
            orderId: 'ORD-502',
            status: 'created',
            productId,
            quantity,
          },
          { 'Cache-Control': 'no-store' }
        );
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Invalid JSON payload';
        sendJson(res, 400, { error: message }, { 'Cache-Control': 'no-store' });
      }
      return;
    }

    if (method === 'GET' && pathname === '/api/users/export') {
      sendJson(res, 200, {
        users: [
          {
            id: 1,
            fullName: 'Alice Mercer',
            email: 'alice.mercer@example.test',
            phone: '+1-555-0142',
            ssn: '000-12-3456',
          },
        ],
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/report') {
      const apiKey = requestUrl.searchParams.get('api_key');
      if (!apiKey) {
        sendJson(res, 401, { error: 'Missing api_key query parameter' });
        return;
      }
      sendJson(res, 200, {
        reportId: 'RPT-2026-Q4',
        revenue: 14820.5,
        status: 'ready',
      });
      return;
    }

    sendJson(res, 404, { error: `Route ${method} ${pathname} not found` });
  })();
});

server.listen(port, '127.0.0.1', () => {
  console.error(`[mock-target] Listening on http://localhost:${port}`);
});
