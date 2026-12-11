import type { CapturedExchange, GraphqlOperationType } from '../types/contracts.js';

export interface GraphqlOperationCandidate {
  operationName: string;
  operationType: GraphqlOperationType;
  queryTemplate: string;
  variables: Record<string, unknown>;
  syntheticPathTemplate: string;
}

const OPERATION_HEADER_REGEX = /^\s*(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)?/i;

export function isGraphqlExchange(exchange: CapturedExchange): boolean {
  if (exchange.method !== 'POST') return false;
  const lowerPath = exchange.pathname.toLowerCase().replace(/\/+$/, '');
  return lowerPath === '/graphql' || lowerPath.endsWith('/graphql');
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseSinglePayload(payload: unknown): GraphqlOperationCandidate | null {
  if (!isPlainRecord(payload)) return null;

  const rawQuery = typeof payload['query'] === 'string' ? payload['query'].trim() : '';
  const explicitName =
    typeof payload['operationName'] === 'string' && payload['operationName'].trim().length > 0
      ? payload['operationName'].trim()
      : undefined;

  if (!rawQuery && !explicitName) {
    return null;
  }

  const headerMatch = rawQuery.match(OPERATION_HEADER_REGEX);
  const matchedType = headerMatch?.[1]?.toLowerCase();
  const matchedName = headerMatch?.[2];

  const operationType: GraphqlOperationType =
    matchedType === 'mutation'
      ? 'mutation'
      : matchedType === 'subscription'
        ? 'subscription'
        : 'query';

  const operationName =
    explicitName ??
    matchedName ??
    (operationType === 'mutation' ? 'AnonymousMutation' : 'AnonymousQuery');

  const variables = isPlainRecord(payload['variables']) ? payload['variables'] : {};

  return {
    operationName,
    operationType,
    queryTemplate: rawQuery,
    variables,
    syntheticPathTemplate: `/graphql#${operationName}`,
  };
}

export function extractGraphqlOperations(
  exchange: CapturedExchange
): GraphqlOperationCandidate[] {
  if (!isGraphqlExchange(exchange)) return [];

  const body = exchange.requestBody;
  if (Array.isArray(body)) {
    const ops: GraphqlOperationCandidate[] = [];
    for (const item of body) {
      const parsed = parseSinglePayload(item);
      if (parsed) ops.push(parsed);
    }
    return ops;
  }

  const single = parseSinglePayload(body);
  return single ? [single] : [];
}