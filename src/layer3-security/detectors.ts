import type {
  AuditFinding,
  NormalizedEndpoint,
} from '../types/contracts.js';

const SENSITIVE_QUERY_NAME_REGEX =
  /^(api[-_]?key|apikey|token|access[-_]?token|id[-_]?token|refresh[-_]?token|secret|client[-_]?secret|password|passwd|pwd|jwt|auth|session[-_]?id|sid|private[-_]?key|key)$/i;

const PII_FIELD_KEYS: ReadonlySet<string> = new Set([
  'ssn',
  'social_security',
  'social_security_number',
  'email',
  'email_address',
  'phone',
  'phone_number',
  'passport',
  'passport_number',
  'credit_card',
  'card_number',
  'dob',
  'date_of_birth',
  'tax_id',
  'national_id',
  'bank_account',
  'routing_number',
]);

const SSN_VALUE_REGEX = /\b\d{3}-\d{2}-\d{4}\b/;
const EMAIL_VALUE_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/;

function collectPiiMatches(
  value: unknown,
  currentPath: string,
  matches: Set<string>,
  depth = 0
): void {
  if (depth > 6 || value === null || value === undefined) {
    return;
  }

  if (typeof value === 'string') {
    if (SSN_VALUE_REGEX.test(value)) {
      matches.add(`${currentPath || 'body'} (SSN pattern)`);
    }
    if (EMAIL_VALUE_REGEX.test(value)) {
      matches.add(`${currentPath || 'body'} (email pattern)`);
    }
    return;
  }

  if (Array.isArray(value)) {
    for (let i = 0; i < Math.min(value.length, 10); i += 1) {
      collectPiiMatches(value[i], `${currentPath}[${i}]`, matches, depth + 1);
    }
    return;
  }

  if (typeof value === 'object') {
    for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
      const nextPath = currentPath ? `${currentPath}.${key}` : key;
      const lowerKey = key.toLowerCase();
      if (PII_FIELD_KEYS.has(lowerKey)) {
        matches.add(`field "${nextPath}"`);
      }
      collectPiiMatches(nested, nextPath, matches, depth + 1);
    }
  }
}

export function detectUrlSecrets(endpoint: NormalizedEndpoint): AuditFinding | null {
  const leakedKeys = new Set<string>();

  for (const exchange of endpoint.sampleExchanges) {
    for (const key of exchange.sensitiveQueryKeys) {
      leakedKeys.add(key);
    }
    for (const [qKey, qVal] of Object.entries(exchange.queryParams)) {
      if (qVal === '[REDACTED]' || SENSITIVE_QUERY_NAME_REGEX.test(qKey)) {
        leakedKeys.add(qKey);
      }
    }
  }

  if (leakedKeys.size === 0) {
    return null;
  }

  const keysList = Array.from(leakedKeys);
  return {
    ruleId: 'SEC-01',
    severity: 'CRITICAL',
    disposition: 'BLOCKED',
    title: 'Sensitive credential or API key passed in URL query string',
    description:
      'Credentials in URL query strings leak into browser history, proxy logs, and Referer headers. Endpoint blocked from MCP tool exposure.',
    evidence: keysList.map(
      (k) => `${endpoint.method} ${endpoint.pathTemplate} transmits sensitive query parameter "${k}"`
    ),
  };
}

export function detectUnauthenticatedPii(endpoint: NormalizedEndpoint): AuditFinding | null {
  const piiMatches = new Set<string>();

  for (const exchange of endpoint.sampleExchanges) {
    const isUnauthenticated = !exchange.hasAuthHeader;
    const isSuccess = exchange.responseStatus >= 200 && exchange.responseStatus < 300;
    if (!isUnauthenticated || !isSuccess) {
      continue;
    }

    if (exchange.responseBody !== undefined) {
      collectPiiMatches(exchange.responseBody, '', piiMatches);
    } else if (exchange.responseBodyRaw !== undefined) {
      collectPiiMatches(exchange.responseBodyRaw, '', piiMatches);
    }
  }

  if (piiMatches.size === 0) {
    return null;
  }

  const evidenceItems = Array.from(piiMatches).map(
    (match) => `Unauthenticated HTTP 200 response exposed ${match}`
  );

  return {
    ruleId: 'SEC-02',
    severity: 'HIGH',
    disposition: 'BLOCKED',
    title: 'Unauthenticated endpoint exposes Personally Identifiable Information (PII)',
    description:
      'Endpoint returned sensitive user fields (such as SSN, email, or phone) with HTTP 200 without authentication headers. Blocked from LLM access.',
    evidence: evidenceItems,
  };
}

export function detectCorsAndCacheIssues(endpoint: NormalizedEndpoint): AuditFinding | null {
  const evidence: string[] = [];

  for (const exchange of endpoint.sampleExchanges) {
    const allowOrigin = exchange.responseHeaders['access-control-allow-origin'];
    if (allowOrigin === '*') {
      evidence.push(
        `Response includes permissive wildcard CORS header "access-control-allow-origin: *"`
      );
    }

    const cacheControl = (exchange.responseHeaders['cache-control'] ?? '').toLowerCase();
    if (!cacheControl.includes('no-store')) {
      evidence.push(
        `Response omits "Cache-Control: no-store" (observed: "${cacheControl || 'none'}")`
      );
    }
  }

  const uniqueEvidence = Array.from(new Set(evidence));
  if (uniqueEvidence.length === 0) {
    return null;
  }

  return {
    ruleId: 'SEC-03',
    severity: 'MEDIUM',
    disposition: 'REVIEW',
    title: 'Permissive CORS or missing Cache-Control: no-store header',
    description:
      'API responses without Cache-Control: no-store or with wildcard CORS risk unintended intermediary caching or cross-origin exposure.',
    evidence: uniqueEvidence,
  };
}

export function detectMutatingEndpoint(endpoint: NormalizedEndpoint): AuditFinding | null {
  const isHttpMutation =
    endpoint.method === 'POST' ||
    endpoint.method === 'PUT' ||
    endpoint.method === 'PATCH' ||
    endpoint.method === 'DELETE';

  const isGraphqlMutation =
    endpoint.isGraphql && endpoint.graphqlOperationType === 'mutation';

  if (!isHttpMutation && !isGraphqlMutation) {
    return null;
  }

  const operationLabel = isGraphqlMutation
    ? `GraphQL mutation "${endpoint.operationName ?? 'Anonymous'}"`
    : `HTTP ${endpoint.method} ${endpoint.pathTemplate}`;

  return {
    ruleId: 'SEC-04',
    severity: 'POLICY',
    disposition: 'REVIEW',
    title: 'State-mutating endpoint gated for human approval',
    description:
      'Mutating API actions can alter server state or create side effects and must require explicit human confirmation (destructiveHint: true).',
    evidence: [`${operationLabel} performs a state-mutating operation`],
  };
}