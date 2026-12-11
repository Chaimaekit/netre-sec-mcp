import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import type {
  CapturedExchange,
  HarParseResult,
  HttpMethod,
} from '../types/contracts.js';

interface HarHeader {
  name?: string;
  value?: string;
}

interface HarQueryParam {
  name?: string;
  value?: string;
}

interface HarPostData {
  mimeType?: string;
  text?: string;
}

interface HarRequest {
  method?: string;
  url?: string;
  headers?: HarHeader[];
  queryString?: HarQueryParam[];
  postData?: HarPostData;
}

interface HarResponseContent {
  mimeType?: string;
  text?: string;
}

interface HarResponse {
  status?: number;
  headers?: HarHeader[];
  content?: HarResponseContent;
}

interface HarEntry {
  startedDateTime?: string;
  request?: HarRequest;
  response?: HarResponse;
}

interface HarFile {
  log?: {
    version?: string;
    entries?: HarEntry[];
  };
}

const VALID_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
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
  '.otf',
  '.mp4',
  '.webm',
  '.mp3',
  '.pdf',
  '.zip',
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

function normalizeMethod(rawMethod: string | undefined): HttpMethod | null {
  const upper = (rawMethod ?? 'GET').toUpperCase();
  if (VALID_METHODS.has(upper)) {
    return upper as HttpMethod;
  }
  return null;
}

function isStaticAssetOrNonApi(
  pathname: string,
  responseMimeType: string | undefined
): boolean {
  const lowerPath = pathname.toLowerCase();
  for (const ext of STATIC_EXTENSIONS) {
    if (lowerPath.endsWith(ext)) {
      return true;
    }
  }

  if (!responseMimeType) {
    return false;
  }

  const lowerMime = responseMimeType.toLowerCase();
  const isApiPath =
    lowerPath.startsWith('/api/') || lowerPath.includes('graphql');
  if (isApiPath) {
    return false;
  }

  return (
    lowerMime.startsWith('text/html') ||
    lowerMime.startsWith('text/css') ||
    lowerMime.startsWith('application/javascript') ||
    lowerMime.startsWith('text/javascript') ||
    lowerMime.startsWith('image/') ||
    lowerMime.startsWith('font/')
  );
}

function isSensitiveQueryParam(key: string, value: string): boolean {
  if (SENSITIVE_QUERY_KEY_PATTERN.test(key)) {
    return true;
  }
  if (SECRET_VALUE_PATTERN.test(value)) {
    return true;
  }
  return false;
}

function redactUrlQueryParams(rawUrlOrPath: string): string {
  const trimmed = rawUrlOrPath.trim();
  if (!trimmed.includes('?')) {
    return rawUrlOrPath;
  }

  try {
    const isRelative = trimmed.startsWith('/');
    const parsed = new URL(
      isRelative ? `https://placeholder.local${trimmed}` : trimmed
    );
    let mutated = false;

    for (const [key, value] of Array.from(parsed.searchParams.entries())) {
      if (isSensitiveQueryParam(key, value)) {
        parsed.searchParams.set(key, REDACTED_MARKER);
        mutated = true;
      }
    }

    if (!mutated) {
      return rawUrlOrPath;
    }

    return isRelative
      ? `${parsed.pathname}${parsed.search}`
      : parsed.toString();
  } catch {
    return rawUrlOrPath;
  }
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

function normalizeHeaders(
  rawHeaders: HarHeader[] | undefined,
  origin: string,
  extractedCredentials: Record<string, Record<string, string>>,
  captureForVault: boolean
): { headers: Record<string, string>; hasAuthHeader: boolean } {
  const normalized: Record<string, string> = {};
  let hasAuthHeader = false;

  for (const header of rawHeaders ?? []) {
    if (!header.name) {
      continue;
    }
    const lowerName = header.name.trim().toLowerCase();
    const rawValue = header.value ?? '';

    if (
      lowerName === 'authorization' ||
      lowerName === 'cookie' ||
      lowerName === 'x-api-key'
    ) {
      hasAuthHeader = true;
    }

    if (SENSITIVE_HEADER_NAMES.has(lowerName)) {
      normalized[lowerName] = REDACTED_MARKER;
      if (
        captureForVault &&
        VAULTABLE_AUTH_HEADERS.has(lowerName) &&
        rawValue.trim().length > 0
      ) {
        const originVault = extractedCredentials[origin] ?? {};
        originVault[lowerName] = rawValue;
        extractedCredentials[origin] = originVault;
      }
    } else if (lowerName === ':path' || lowerName === 'referer') {
      normalized[lowerName] = redactUrlQueryParams(rawValue);
    } else {
      normalized[lowerName] = rawValue;
    }
  }

  return { headers: normalized, hasAuthHeader };
}

export function parseHarContent(rawJson: string): HarParseResult {
  const parsed: unknown = JSON.parse(rawJson);
  if (typeof parsed !== 'object' || parsed === null) {
    throw new Error('Invalid HAR document: root must be a JSON object.');
  }

  const har = parsed as HarFile;
  const entries = Array.isArray(har.log?.entries) ? har.log.entries : [];

  const exchanges: CapturedExchange[] = [];
  const extractedCredentials: Record<string, Record<string, string>> = {};
  let skippedEntriesCount = 0;

  for (let idx = 0; idx < entries.length; idx += 1) {
    const entry = entries[idx];
    if (!entry?.request?.url) {
      skippedEntriesCount += 1;
      continue;
    }

    const method = normalizeMethod(entry.request.method);
    if (!method || method === 'OPTIONS') {
      skippedEntriesCount += 1;
      continue;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(entry.request.url);
    } catch {
      skippedEntriesCount += 1;
      continue;
    }

    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      skippedEntriesCount += 1;
      continue;
    }

    const responseMime = entry.response?.content?.mimeType;
    if (isStaticAssetOrNonApi(parsedUrl.pathname, responseMime)) {
      skippedEntriesCount += 1;
      continue;
    }

    const origin = parsedUrl.origin;
    const queryParams: Record<string, string> = {};
    const sensitiveQueryKeys: string[] = [];
    const sanitizedQueryParts: string[] = [];

    for (const [key, value] of parsedUrl.searchParams.entries()) {
      if (isSensitiveQueryParam(key, value)) {
        queryParams[key] = REDACTED_MARKER;
        if (!sensitiveQueryKeys.includes(key)) {
          sensitiveQueryKeys.push(key);
        }
        sanitizedQueryParts.push(
          `${encodeURIComponent(key)}=${REDACTED_MARKER}`
        );
      } else {
        queryParams[key] = value;
        sanitizedQueryParts.push(
          `${encodeURIComponent(key)}=${encodeURIComponent(value)}`
        );
      }
    }

    const sanitizedUrl =
      sanitizedQueryParts.length > 0
        ? `${origin}${parsedUrl.pathname}?${sanitizedQueryParts.join('&')}`
        : `${origin}${parsedUrl.pathname}`;

    const reqHeaderResult = normalizeHeaders(
      entry.request.headers,
      origin,
      extractedCredentials,
      true
    );

    const resHeaderResult = normalizeHeaders(
      entry.response?.headers,
      origin,
      extractedCredentials,
      false
    );

    const rawReqBody = entry.request.postData?.text;
    const parsedReqBody = tryParseJson(rawReqBody);

    const rawResBody = entry.response?.content?.text;
    const parsedResBody = tryParseJson(rawResBody);

    const exchange: CapturedExchange = {
      id: `har-${idx + 1}`,
      timestamp: entry.startedDateTime ?? new Date().toISOString(),
      source: 'har',
      method,
      url: sanitizedUrl,
      origin,
      pathname: parsedUrl.pathname,
      queryParams,
      sensitiveQueryKeys,
      requestHeaders: reqHeaderResult.headers,
      hasAuthHeader: reqHeaderResult.hasAuthHeader,
      ...(parsedReqBody !== undefined ? { requestBody: parsedReqBody } : {}),
      ...(rawReqBody !== undefined
        ? { requestBodyRaw: rawReqBody.slice(0, 4000) }
        : {}),
      responseStatus: entry.response?.status ?? 0,
      responseHeaders: resHeaderResult.headers,
      ...(parsedResBody !== undefined ? { responseBody: parsedResBody } : {}),
      ...(rawResBody !== undefined
        ? { responseBodyRaw: rawResBody.slice(0, 8000) }
        : {}),
    };

    exchanges.push(exchange);
  }

  console.error(
    `[layer1:har-parser] Parsed ${exchanges.length} API exchanges (skipped ${skippedEntriesCount} static/preflight entries).`
  );

  return {
    exchanges,
    extractedCredentials,
    skippedEntriesCount,
  };
}

export async function parseHarFile(filePath: string): Promise<HarParseResult> {
  const resolvedPath = resolve(process.cwd(), filePath);
  const content = await readFile(resolvedPath, 'utf8');
  return parseHarContent(content);
}