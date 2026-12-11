const STRIPPED_RESPONSE_HEADERS: ReadonlySet<string> = new Set([
  'set-cookie',
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'x-goog-api-key',
  'x-auth-token',
]);

export interface SanitizeResponseInput {
  toolName: string;
  method: string;
  finalUrl: string;
  status: number;
  headers: Record<string, string>;
  bodyText: string;
  maxChars?: number;
}

export function getMaxResponseChars(): number {
  const raw = process.env['MAX_RESPONSE_CHARS'];
  if (!raw) {
    return 12000;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 256) {
    return 12000;
  }
  return Math.floor(parsed);
}

export function sanitizeUpstreamResponse(input: SanitizeResponseInput): string {
  const limit = input.maxChars ?? getMaxResponseChars();

  const safeHeaders: Record<string, string> = {};
  for (const [key, value] of Object.entries(input.headers)) {
    const lowerKey = key.toLowerCase();
    if (!STRIPPED_RESPONSE_HEADERS.has(lowerKey)) {
      safeHeaders[lowerKey] = value;
    }
  }

  const isTruncated = input.bodyText.length > limit;
  const boundedBody = isTruncated
    ? `${input.bodyText.slice(0, limit)}\n...[TRUNCATED ${input.bodyText.length - limit} chars]`
    : input.bodyText;

  // Prevent nested closing tag injection from untrusted upstream payloads
  const escapedBody = boundedBody.replace(
    /<\/untrusted_api_response>/gi,
    '&lt;/untrusted_api_response&gt;'
  );

  const envelope = [
    `<untrusted_api_response tool="${input.toolName}" method="${input.method}" status="${input.status}" url="${input.finalUrl}">`,
    `Headers: ${JSON.stringify(safeHeaders)}`,
    'Body:',
    escapedBody,
    '</untrusted_api_response>',
  ];

  return envelope.join('\n');
}