import type {
  CapturedExchange,
  HarParseResult,
  HttpMethod,
} from '../types/contracts.js';

export interface BoxliteCaptureOptions {
  targetUrl: string;
  waitAfterLoadMs?: number;
  includeThirdPartyOrigins?: boolean;
}

interface BoxliteCapturedItem {
  timestamp?: string;
  method?: string;
  url?: string;
  requestHeaders?: Record<string, string>;
  requestBody?: string;
  statusCode?: number;
  responseHeaders?: Record<string, string>;
  responseBody?: string;
}

interface BoxliteRuntimeConfig {
  boxesBaseUrl: string;
  syncExecEnabled: boolean;
}

const DEFAULT_PLAYWRIGHT_IMAGE = 'node:22-alpine';

const VALID_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
]);

const STATIC_EXTENSIONS: readonly string[] = [
  '.js',
  '.mjs',
  '.cjs',
  '.css',
  '.map',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.svg',
  '.ico',
  '.webp',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.mp4',
  '.webm',
  '.pdf',
];

const SENSITIVE_HEADER_NAMES: ReadonlySet<string> = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'proxy-authorization',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token',
  'x-xsrf-token',
]);

const VAULTABLE_AUTH_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'cookie',
  'x-api-key',
  'x-auth-token',
]);

const SENSITIVE_QUERY_KEY_PATTERN =
  /^(api[-_]?key|apikey|token|access[-_]?token|id[-_]?token|refresh[-_]?token|secret|client[-_]?secret|password|passwd|pwd|jwt|auth|session[-_]?id|sid|private[-_]?key|key)$/i;

const SECRET_VALUE_PATTERN =
  /^(sk_live_|sk_test_|pk_live_|pk_test_|ghp_|gho_|github_pat_|xoxb-|xoxp-|Bearer\s+|eyJ[A-Za-z0-9_-]{10,}\.)/;

const REDACTED_MARKER = '[REDACTED]';

const IN_BOX_ALPINE_SCRIPT = `
set -e
TARGET_URL="$1"
WAIT_MS="$2"

if [ ! -x /usr/bin/chromium-browser ] && [ ! -x /usr/lib/chromium/chromium ]; then
  apk add --no-cache chromium >/dev/null 2>&1
fi

if [ ! -d /tmp/pw/node_modules/playwright-core ]; then
  mkdir -p /tmp/pw
  npm install --prefix /tmp/pw --no-save --no-audit --no-fund playwright-core >/dev/null 2>&1
fi

NODE_PATH=/tmp/pw/node_modules node --max-old-space-size=256 - "$TARGET_URL" "$WAIT_MS" <<'JS'
const fs = require('fs');
const pw = require('playwright-core');

const targetUrl = process.argv[2];
const waitMs = Number(process.argv[3] || '2500');

(async () => {
  const executablePath = fs.existsSync('/usr/lib/chromium/chromium')
    ? '/usr/lib/chromium/chromium'
    : '/usr/bin/chromium-browser';

  const browser = await pw.chromium.launch({
    executablePath,
    headless: true,
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--disable-gpu',
      '--disable-software-rasterizer',
      '--no-zygote',
      '--renderer-process-limit=1',
      '--disable-extensions',
      '--disable-background-networking',
      '--mute-audio',
      '--js-flags=--max-old-space-size=256',
    ],
  });

  const context = await browser.newContext({
    userAgent:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  });
  const page = await context.newPage();

  await page.route('**/*', (route) => {
    const rType = route.request().resourceType();
    if (rType === 'image' || rType === 'media' || rType === 'font') {
      return route.abort().catch(() => {});
    }
    return route.continue().catch(() => {});
  });

  const captured = [];
  const pending = [];

  page.on('response', (response) => {
    const task = (async () => {
      const req = response.request();
      const rType = req.resourceType();
      const headers = await response.allHeaders().catch(() => ({}));
      const ct = (headers['content-type'] || '').toLowerCase();

      if (
        rType === 'xhr' ||
        rType === 'fetch' ||
        ct.includes('application/json') ||
        ct.includes('application/graphql')
      ) {
        const reqHeaders = await req.allHeaders().catch(() => ({}));
        const bodyText = await response.text().catch(() => '');
        captured.push({
          timestamp: new Date().toISOString(),
          method: req.method(),
          url: req.url(),
          requestHeaders: reqHeaders,
          requestBody: req.postData() || undefined,
          statusCode: response.status(),
          responseHeaders: headers,
          responseBody: bodyText.slice(0, 16000),
        });
      }
    })();
    pending.push(task);
  });

  await page.goto(targetUrl, { waitUntil: 'networkidle', timeout: 25000 }).catch(() => {});
  await page.waitForTimeout(waitMs);
  await Promise.allSettled(pending);
  await browser.close();

  const serialized = JSON.stringify(captured);
  fs.writeFileSync('/tmp/netre_capture.json', serialized, 'utf8');
  process.stdout.write(serialized);
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
JS
`;

export function hasBoxliteCredentials(): boolean {
  return Boolean(
    process.env['BLK_API_KEY']?.trim() ||
      process.env['BOXLITE_API_KEY']?.trim()
  );
}

function tryParseJson(rawText: string | undefined): unknown {
  if (!rawText) {
    return undefined;
  }
  const trimmed = rawText.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) {
    return undefined;
  }
  try {
    return JSON.parse(trimmed) as unknown;
  } catch {
    return undefined;
  }
}

function isStaticPath(pathname: string): boolean {
  const lower = pathname.toLowerCase();
  return STATIC_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

function resolvePlaywrightImage(): string {
  const configured = process.env['BOXLITE_PLAYWRIGHT_IMAGE']?.trim();
  if (
    !configured ||
    configured === 'node:22-bookworm-slim' ||
    configured.startsWith('apify/actor-node-playwright-chrome')
  ) {
    return DEFAULT_PLAYWRIGHT_IMAGE;
  }
  return configured;
}

async function resolveRuntimeConfig(
  restUrl: string,
  apiKey: string
): Promise<BoxliteRuntimeConfig> {
  const explicitPrefix = process.env['BOXLITE_PATH_PREFIX']?.trim();
  let boxesBaseUrl = explicitPrefix
    ? `${restUrl}/v1/${encodeURIComponent(explicitPrefix.replace(/^\/+|\/+$/g, ''))}/boxes`
    : `${restUrl}/v1/boxes`;
  let syncExecEnabled = false;

  try {
    const cfgRes = await fetch(`${restUrl}/v1/config`, {
      headers: {
        Authorization: `Bearer ${apiKey}`,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(10000),
    });
    if (cfgRes.ok) {
      const cfg = (await cfgRes.json()) as Record<string, unknown>;
      if (!explicitPrefix) {
        const prefix =
          typeof cfg['path_prefix'] === 'string'
            ? cfg['path_prefix'].trim()
            : typeof (cfg['principal'] as Record<string, unknown> | undefined)?.[
                  'path_prefix'
                ] === 'string'
              ? String(
                  (cfg['principal'] as Record<string, unknown>)['path_prefix']
                ).trim()
              : '';
        if (prefix) {
          const clean = prefix.replace(/^\/+|\/+$/g, '');
          boxesBaseUrl = `${restUrl}/v1/${encodeURIComponent(clean)}/boxes`;
        }
      }
      const capabilities =
        typeof cfg['capabilities'] === 'object' && cfg['capabilities'] !== null
          ? (cfg['capabilities'] as Record<string, unknown>)
          : undefined;
      if (capabilities?.['sync_exec_enabled'] === true) {
        syncExecEnabled = true;
      }
    }
  } catch {
    // Use default /v1/boxes
  }

  return { boxesBaseUrl, syncExecEnabled };
}

async function waitForBoxReady(
  boxUrl: string,
  apiKey: string,
  initialRetryAfterMs = 3000
): Promise<void> {
  const deadline = Date.now() + 180000;
  let delayMs = Math.max(1500, Math.min(initialRetryAfterMs, 10000));
  let startTriggered = false;

  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, delayMs));

    const statusRes = await fetch(boxUrl, {
      headers: {
        Authorization: `Bearer ${apiKey}`,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(15000),
    });

    if (!statusRes.ok) {
      const errText = await statusRes.text();
      throw new Error(
        `BoxLite box status check failed (${statusRes.status}): ${errText}`
      );
    }

    const boxData = (await statusRes.json()) as Record<string, unknown>;
    const rawStatus =
      typeof boxData['status'] === 'string'
        ? boxData['status'].toLowerCase()
        : typeof boxData['state'] === 'string'
          ? boxData['state'].toLowerCase()
          : '';

    const progress =
      typeof boxData['progress'] === 'object' && boxData['progress'] !== null
        ? (boxData['progress'] as Record<string, unknown>)
        : undefined;
    const phase =
      typeof progress?.['phase'] === 'string' ? progress['phase'] : rawStatus;

    console.error(
      `[layer1:boxlite] Waiting for microVM readiness (status=${rawStatus || 'preparing'}, phase=${phase || 'starting'})...`
    );

    if (rawStatus === 'running' || rawStatus === 'started') {
      return;
    }

    if (
      (rawStatus === 'created' || rawStatus === 'stopped') &&
      !startTriggered
    ) {
      startTriggered = true;
      await fetch(`${boxUrl}/start`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(15000),
      }).catch(() => {});
    }

    if (
      rawStatus === 'failed' ||
      rawStatus === 'error' ||
      rawStatus === 'terminated'
    ) {
      throw new Error(
        `BoxLite microVM entered terminal state "${rawStatus}": ${JSON.stringify(boxData)}`
      );
    }

    if (typeof progress?.['retryAfterMs'] === 'number') {
      delayMs = Math.max(1500, Math.min(progress['retryAfterMs'], 10000));
    }
  }

  throw new Error(
    'Timed out after 180s waiting for BoxLite microVM image pull.'
  );
}

async function runBoxExec(
  boxUrl: string,
  apiKey: string,
  command: string,
  args: string[],
  syncExecEnabled: boolean
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const execEndpoint = `${boxUrl}/exec`;
  const requestBody: Record<string, unknown> = {
    command,
    args,
    ...(syncExecEnabled ? { sync: true, timeout_ms: 55000 } : {}),
  };

  const res = await fetch(execEndpoint, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(requestBody),
    signal: AbortSignal.timeout(70000),
  });

  if (!res.ok) {
    const errBody = await res.text();
    throw new Error(`BoxLite exec failed (${res.status}): ${errBody}`);
  }

  const data = (await res.json()) as Record<string, unknown>;

  const immediateExitCode =
    typeof data['exit_code'] === 'number'
      ? data['exit_code']
      : typeof data['exitCode'] === 'number'
        ? data['exitCode']
        : undefined;

  if (immediateExitCode !== undefined) {
    return {
      exitCode: immediateExitCode,
      stdout: typeof data['stdout'] === 'string' ? data['stdout'] : '',
      stderr: typeof data['stderr'] === 'string' ? data['stderr'] : '',
    };
  }

  const execId =
    typeof data['execution_id'] === 'string'
      ? data['execution_id']
      : typeof data['id'] === 'string'
        ? data['id']
        : '';

  if (!execId) {
    throw new Error(
      `BoxLite exec response missing exit_code and execution_id: ${JSON.stringify(data)}`
    );
  }

  const candidatePollUrls = [
    `${boxUrl}/executions/${encodeURIComponent(execId)}`,
    `${boxUrl}/exec/${encodeURIComponent(execId)}`,
  ];
  let activePollUrl = candidatePollUrls[0]!;
  const deadline = Date.now() + 65000;

  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 1500));

    let pollRes = await fetch(activePollUrl, {
      headers: {
        Authorization: `Bearer ${apiKey}`,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(15000),
    });

    if (pollRes.status === 404 && activePollUrl === candidatePollUrls[0]) {
      activePollUrl = candidatePollUrls[1]!;
      pollRes = await fetch(activePollUrl, {
        headers: {
          Authorization: `Bearer ${apiKey}`,
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(15000),
      });
    }

    if (!pollRes.ok) {
      const errBody = await pollRes.text();
      throw new Error(
        `BoxLite execution poll failed (${pollRes.status}): ${errBody}`
      );
    }

    const statusData = (await pollRes.json()) as Record<string, unknown>;
    const polledExitCode =
      typeof statusData['exit_code'] === 'number'
        ? statusData['exit_code']
        : typeof statusData['exitCode'] === 'number'
          ? statusData['exitCode']
          : undefined;
    const state =
      typeof statusData['status'] === 'string'
        ? statusData['status'].toLowerCase()
        : '';

    if (
      polledExitCode !== undefined ||
      state === 'completed' ||
      state === 'exited' ||
      state === 'failed' ||
      state === 'stopped'
    ) {
      return {
        exitCode: polledExitCode ?? (state === 'failed' ? 1 : 0),
        stdout:
          typeof statusData['stdout'] === 'string' ? statusData['stdout'] : '',
        stderr:
          typeof statusData['stderr'] === 'string' ? statusData['stderr'] : '',
      };
    }
  }

  throw new Error(`BoxLite execution ${execId} timed out after 65s.`);
}

async function readBoxFile(
  boxUrl: string,
  apiKey: string,
  filePath: string
): Promise<string | undefined> {
  try {
    const fileRes = await fetch(
      `${boxUrl}/files?path=${encodeURIComponent(filePath)}`,
      {
        headers: {
          Authorization: `Bearer ${apiKey}`,
          Accept: 'application/octet-stream, application/json, text/plain',
        },
        signal: AbortSignal.timeout(15000),
      }
    );
    if (!fileRes.ok) {
      return undefined;
    }
    return await fileRes.text();
  } catch {
    return undefined;
  }
}

function isFirstPartyHost(targetHost: string, candidateHost: string): boolean {
  const target = targetHost.toLowerCase();
  const candidate = candidateHost.toLowerCase();
  if (target === candidate) {
    return true;
  }
  const parts = target.split('.');
  if (parts.length >= 2) {
    const rootDomain = parts.slice(-2).join('.');
    return candidate === rootDomain || candidate.endsWith(`.${rootDomain}`);
  }
  return false;
}

export async function captureViaBoxlite(
  options: BoxliteCaptureOptions
): Promise<HarParseResult> {
  const apiKey =
    process.env['BLK_API_KEY']?.trim() ||
    process.env['BOXLITE_API_KEY']?.trim();

  if (!apiKey) {
    throw new Error(
      'BLK_API_KEY is not configured in .env. Set BLK_API_KEY or use audit_har_file.'
    );
  }

  const restUrl = (
    process.env['BOXLITE_REST_URL']?.trim() || 'https://app.boxlite.ai/api'
  ).replace(/\/+$/, '');

  const parsedTarget = new URL(options.targetUrl);
  const waitAfterLoadMs = options.waitAfterLoadMs ?? 2500;
  const { boxesBaseUrl, syncExecEnabled } = await resolveRuntimeConfig(
    restUrl,
    apiKey
  );
  const playwrightImage = resolvePlaywrightImage();

  console.error(
    `[layer1:boxlite] Creating ephemeral Playwright microVM (${playwrightImage}) for ${parsedTarget.origin}...`
  );

  const createRes = await fetch(boxesBaseUrl, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({
      image: playwrightImage,
      cpus: 1,
      memory_mib: 2048,
    }),
    signal: AbortSignal.timeout(60000),
  });

  const rawCreateText = await createRes.text();
  let created: Record<string, unknown> = {};
  try {
    created = JSON.parse(rawCreateText) as Record<string, unknown>;
  } catch {
    if (!createRes.ok) {
      throw new Error(
        `BoxLite create box failed (${createRes.status}): ${rawCreateText}`
      );
    }
  }

  const nestedBox =
    typeof created['box'] === 'object' && created['box'] !== null
      ? (created['box'] as Record<string, unknown>)
      : undefined;
  const boxId =
    typeof created['boxId'] === 'string'
      ? created['boxId']
      : typeof created['id'] === 'string'
        ? created['id']
        : typeof created['box_id'] === 'string'
          ? created['box_id']
          : typeof nestedBox?.['id'] === 'string'
            ? nestedBox['id']
            : '';

  const isPreparingImage =
    (createRes.status === 408 || createRes.status === 202) && Boolean(boxId);

  if (!createRes.ok && !isPreparingImage) {
    throw new Error(
      `BoxLite create box failed (${createRes.status}): ${rawCreateText}`
    );
  }

  if (!boxId) {
    throw new Error(
      `BoxLite create response missing box id: ${rawCreateText}`
    );
  }

  const boxUrl = `${boxesBaseUrl}/${encodeURIComponent(boxId)}`;

  try {
    const initialStatus =
      typeof created['status'] === 'string'
        ? created['status'].toLowerCase()
        : '';
    const progress =
      typeof created['progress'] === 'object' && created['progress'] !== null
        ? (created['progress'] as Record<string, unknown>)
        : undefined;
    const retryAfterMs =
      typeof progress?.['retryAfterMs'] === 'number'
        ? progress['retryAfterMs']
        : 3000;

    if (
      isPreparingImage ||
      (initialStatus !== 'running' && initialStatus !== 'started')
    ) {
      await waitForBoxReady(boxUrl, apiKey, retryAfterMs);
    }

    const execResult = await runBoxExec(
      boxUrl,
      apiKey,
      'sh',
      [
        '-c',
        IN_BOX_ALPINE_SCRIPT,
        'netre-capture',
        parsedTarget.toString(),
        String(waitAfterLoadMs),
      ],
      syncExecEnabled
    );

    if (execResult.exitCode !== 0) {
      throw new Error(
        `BoxLite Playwright capture exited with ${execResult.exitCode}: ${execResult.stderr}`
      );
    }

    let rawJsonPayload = execResult.stdout.trim();
    if (!rawJsonPayload.startsWith('[')) {
      const fileContent = await readBoxFile(
        boxUrl,
        apiKey,
        '/tmp/netre_capture.json'
      );
      if (fileContent && fileContent.trim().startsWith('[')) {
        rawJsonPayload = fileContent.trim();
      }
    }

    const rawItems = JSON.parse(
      rawJsonPayload || '[]'
    ) as BoxliteCapturedItem[];

    const exchanges: CapturedExchange[] = [];
    const extractedCredentials: Record<string, Record<string, string>> = {};
    let skippedEntriesCount = 0;

    for (let idx = 0; idx < rawItems.length; idx += 1) {
      const item = rawItems[idx];
      const upperMethod = (item?.method ?? '').toUpperCase();
      if (!item?.url || !VALID_METHODS.has(upperMethod)) {
        skippedEntriesCount += 1;
        continue;
      }

      let entryUrl: URL;
      try {
        entryUrl = new URL(item.url);
      } catch {
        skippedEntriesCount += 1;
        continue;
      }

      if (
        (entryUrl.protocol !== 'http:' && entryUrl.protocol !== 'https:') ||
        isStaticPath(entryUrl.pathname)
      ) {
        skippedEntriesCount += 1;
        continue;
      }
      if (
        !options.includeThirdPartyOrigins &&
        !isFirstPartyHost(parsedTarget.hostname, entryUrl.hostname)
      ) {
        skippedEntriesCount += 1;
        continue;
      }

      const origin = entryUrl.origin;
      const queryParams: Record<string, string> = {};
      const sensitiveQueryKeys: string[] = [];
      const sanitizedParts: string[] = [];

      for (const [key, value] of entryUrl.searchParams.entries()) {
        if (
          SENSITIVE_QUERY_KEY_PATTERN.test(key) ||
          SECRET_VALUE_PATTERN.test(value)
        ) {
          queryParams[key] = REDACTED_MARKER;
          if (!sensitiveQueryKeys.includes(key)) {
            sensitiveQueryKeys.push(key);
          }
          sanitizedParts.push(`${encodeURIComponent(key)}=${REDACTED_MARKER}`);
        } else {
          queryParams[key] = value;
          sanitizedParts.push(
            `${encodeURIComponent(key)}=${encodeURIComponent(value)}`
          );
        }
      }

      const sanitizedUrl =
        sanitizedParts.length > 0
          ? `${origin}${entryUrl.pathname}?${sanitizedParts.join('&')}`
          : `${origin}${entryUrl.pathname}`;

      const requestHeaders: Record<string, string> = {};
      let hasAuthHeader = false;

      for (const [rawKey, rawVal] of Object.entries(
        item.requestHeaders ?? {}
      )) {
        const lowerKey = rawKey.trim().toLowerCase();
        if (
          lowerKey === 'authorization' ||
          lowerKey === 'cookie' ||
          lowerKey === 'x-api-key'
        ) {
          hasAuthHeader = true;
        }
        if (SENSITIVE_HEADER_NAMES.has(lowerKey)) {
          requestHeaders[lowerKey] = REDACTED_MARKER;
          if (
            VAULTABLE_AUTH_HEADERS.has(lowerKey) &&
            rawVal.trim().length > 0
          ) {
            const originVault = extractedCredentials[origin] ?? {};
            originVault[lowerKey] = rawVal;
            extractedCredentials[origin] = originVault;
          }
        } else {
          requestHeaders[lowerKey] = rawVal;
        }
      }

      const responseHeaders: Record<string, string> = {};
      for (const [rawKey, rawVal] of Object.entries(
        item.responseHeaders ?? {}
      )) {
        const lowerKey = rawKey.trim().toLowerCase();
        responseHeaders[lowerKey] = SENSITIVE_HEADER_NAMES.has(lowerKey)
          ? REDACTED_MARKER
          : rawVal;
      }

      const parsedReqBody = tryParseJson(item.requestBody);
      const parsedResBody = tryParseJson(item.responseBody);

      exchanges.push({
        id: `boxlite-${idx + 1}`,
        timestamp: item.timestamp ?? new Date().toISOString(),
        source: 'boxlite',
        method: upperMethod as HttpMethod,
        url: sanitizedUrl,
        origin,
        pathname: entryUrl.pathname,
        queryParams,
        sensitiveQueryKeys,
        requestHeaders,
        hasAuthHeader,
        ...(parsedReqBody !== undefined ? { requestBody: parsedReqBody } : {}),
        ...(item.requestBody !== undefined
          ? { requestBodyRaw: item.requestBody.slice(0, 4000) }
          : {}),
        responseStatus: item.statusCode ?? 200,
        responseHeaders,
        ...(parsedResBody !== undefined ? { responseBody: parsedResBody } : {}),
        ...(item.responseBody !== undefined
          ? { responseBodyRaw: item.responseBody.slice(0, 8000) }
          : {}),
      });
    }

    console.error(
      `[layer1:boxlite] Captured ${exchanges.length} live API exchange(s) on ${parsedTarget.origin}.`
    );

    return {
      exchanges,
      extractedCredentials,
      skippedEntriesCount,
    };
  } finally {
    console.error(`[layer1:boxlite] Destroying ephemeral microVM ${boxId}...`);
    await fetch(`${boxUrl}?force=true`, {
      method: 'DELETE',
      headers: {
        Authorization: `Bearer ${apiKey}`,
      },
      signal: AbortSignal.timeout(10000),
    }).catch((err: unknown) => {
      console.error(
        `[layer1:boxlite] Cleanup warning for ${boxId}:`,
        err
      );
    });
  }
}