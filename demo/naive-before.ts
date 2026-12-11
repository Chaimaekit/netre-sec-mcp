import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

interface HarNameValue {
  name: string;
  value: string;
}

interface HarEntry {
  request?: {
    method?: string;
    url?: string;
    headers?: HarNameValue[];
  };
  response?: {
    status?: number;
    content?: {
      mimeType?: string;
      text?: string;
    };
  };
}

interface HarDocument {
  log?: {
    entries?: HarEntry[];
  };
}

interface NaiveToolDefinition {
  toolName: string;
  method: string;
  rawUrlWithSecrets: string;
  exposedHeadersToLlm: Record<string, string>;
  destructiveHintSet: boolean;
  sampleResponsePreview: string;
}

async function runNaiveBeforeDemo(): Promise<void> {
  const harPath = resolve(process.cwd(), 'fixtures/sample-traffic.har');
  const raw = await readFile(harPath, 'utf8');
  const doc = JSON.parse(raw) as HarDocument;
  const entries = Array.isArray(doc.log?.entries) ? doc.log.entries : [];

  const naiveTools: NaiveToolDefinition[] = [];

  for (const entry of entries) {
    const method = entry.request?.method ?? 'GET';
    const rawUrl = entry.request?.url ?? '';
    if (!rawUrl) continue;

    const parsedUrl = new URL(rawUrl);
    const toolName = `${method.toLowerCase()}${parsedUrl.pathname.replace(/[^a-zA-Z0-9]+/g, '_')}`;

    const exposedHeaders: Record<string, string> = {};
    for (const h of entry.request?.headers ?? []) {
      exposedHeaders[h.name] = h.value;
    }

    naiveTools.push({
      toolName,
      method,
      rawUrlWithSecrets: rawUrl,
      exposedHeadersToLlm: exposedHeaders,
      destructiveHintSet: false,
      sampleResponsePreview: (entry.response?.content?.text ?? '').slice(0, 90),
    });
  }

  console.error('=== BEFORE: Naive Unfiltered API-to-MCP Generator ===');
  console.error(`Total unfiltered tools exposed to LLM: ${naiveTools.length}\n`);

  for (const tool of naiveTools) {
    console.error(`Tool: ${tool.toolName}`);
    console.error(`  Endpoint:          ${tool.method} ${tool.rawUrlWithSecrets}`);
    console.error(`  Headers in Schema: ${JSON.stringify(tool.exposedHeadersToLlm)}`);
    console.error(`  Human Approval:    ${tool.destructiveHintSet}`);
    console.error(`  Response Preview:  ${tool.sampleResponsePreview}`);
    console.error('');
  }

  console.error('Security Exposures Observed in "Before" Baseline:');
  console.error('  [LEAK] Bearer token exposed directly in tool schema (POST /api/orders)');
  console.error('  [LEAK] API key sk_live_test123 exposed in raw URL query (GET /api/report)');
  console.error('  [LEAK] Unauthenticated PII endpoint (ssn, email) exposed (GET /api/users/export)');
  console.error('  [RISK] Mutating POST /api/orders exposed without destructiveHint approval');
  console.error('  [BLOAT] Duplicate tools generated for /api/products/101 & /api/products/202 + /assets/app.js');
}

runNaiveBeforeDemo().catch((err: unknown) => {
  console.error('[demo:before] Failed:', err);
  process.exit(1);
});
