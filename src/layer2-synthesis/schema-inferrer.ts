import { z } from 'zod';
import type {
  CapturedExchange,
  GraphqlOperationType,
  HttpMethod,
  InferredPrimitiveType,
  NormalizedEndpoint,
  ParameterLocation,
  ParameterSpec,
} from '../types/contracts.js';
import {
  extractGraphqlOperations,
  isGraphqlExchange,
} from './graphql-splitter.js';
import { normalizeUrlPath } from './url-clusterer.js';

interface ParamAccumulator {
  name: string;
  location: ParameterLocation;
  observedTypes: Set<InferredPrimitiveType>;
  example?: string | number | boolean;
  seenCount: number;
}

interface EndpointCluster {
  endpointId: string;
  origin: string;
  method: HttpMethod;
  pathTemplate: string;
  isGraphql: boolean;
  operationName?: string;
  graphqlOperationType?: GraphqlOperationType;
  requiresAuth: boolean;
  sampleExchanges: CapturedExchange[];
  paramAccumulators: Map<string, ParamAccumulator>;
}

const AUTH_HEADER_KEYS = [
  'authorization',
  'cookie',
  'x-api-key',
  'x-goog-api-key',
  'x-auth-token',
];

function inferValueType(value: unknown): {
  type: InferredPrimitiveType;
  primitiveExample?: string | number | boolean;
} {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return { type: 'number', primitiveExample: value };
  }
  if (typeof value === 'boolean') {
    return { type: 'boolean', primitiveExample: value };
  }
  if (Array.isArray(value)) {
    return { type: 'array' };
  }
  if (typeof value === 'object' && value !== null) {
    return { type: 'object' };
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (/^-?\d+(\.\d+)?$/.test(trimmed)) {
      return { type: 'number', primitiveExample: Number(trimmed) };
    }
    if (trimmed === 'true' || trimmed === 'false') {
      return { type: 'boolean', primitiveExample: trimmed === 'true' };
    }
    return { type: 'string', primitiveExample: value };
  }
  return { type: 'unknown' };
}

function recordObservation(
  map: Map<string, ParamAccumulator>,
  name: string,
  location: ParameterLocation,
  rawValue: unknown
): void {
  const key = `${location}:${name}`;
  const { type, primitiveExample } = inferValueType(rawValue);
  let acc = map.get(key);
  if (!acc) {
    acc = {
      name,
      location,
      observedTypes: new Set<InferredPrimitiveType>(),
      seenCount: 0,
      ...(primitiveExample !== undefined ? { example: primitiveExample } : {}),
    };
    map.set(key, acc);
  }

  acc.observedTypes.add(type);
  acc.seenCount += 1;
  if (acc.example === undefined && primitiveExample !== undefined) {
    acc.example = primitiveExample;
  }
}

function resolveMergedType(observedTypes: Set<InferredPrimitiveType>): InferredPrimitiveType {
  const meaningful = Array.from(observedTypes).filter((t) => t !== 'unknown');
  if (meaningful.length === 0) return 'unknown';
  if (meaningful.length === 1) {
    return meaningful[0] ?? 'unknown';
  }
  if (meaningful.includes('string')) return 'string';
  return meaningful[0] ?? 'unknown';
}

function finalizeParameterSpecs(
  map: Map<string, ParamAccumulator>,
  totalExchanges: number,
  isGraphql: boolean
): ParameterSpec[] {
  const specs: ParameterSpec[] = [];
  for (const acc of map.values()) {
    const inferredType = resolveMergedType(acc.observedTypes);
    const locationLabel = isGraphql ? 'GraphQL variable' : `${acc.location} parameter`;
    const exampleSuffix =
      acc.example !== undefined && acc.example !== '[REDACTED]'
        ? ` (e.g. ${JSON.stringify(acc.example)})`
        : '';

    specs.push({
      name: acc.name,
      location: acc.location,
      type: inferredType,
      required: acc.location === 'path' || acc.seenCount >= totalExchanges,
      description: `${locationLabel}${exampleSuffix}`,
      ...(acc.example !== undefined && acc.example !== '[REDACTED]'
        ? { example: acc.example }
        : {}),
    });
  }
  return specs;
}

function hasAuthHeaders(exchange: CapturedExchange): boolean {
  if (exchange.hasAuthHeader) return true;
  return AUTH_HEADER_KEYS.some((headerKey) => {
    const val = exchange.requestHeaders[headerKey];
    return typeof val === 'string' && val.trim().length > 0;
  });
}

export function clusterAndInferEndpoints(
  exchanges: CapturedExchange[]
): NormalizedEndpoint[] {
  const clusters = new Map<string, EndpointCluster>();

  for (const exchange of exchanges) {
    const authenticated = hasAuthHeaders(exchange);

    if (isGraphqlExchange(exchange)) {
      const operations = extractGraphqlOperations(exchange);
      for (const op of operations) {
        const key = `${exchange.origin}::POST::${op.syntheticPathTemplate}`;
        let cluster = clusters.get(key);
        if (!cluster) {
          cluster = {
            endpointId: `ep-${clusters.size + 1}`,
            origin: exchange.origin,
            method: 'POST',
            pathTemplate: op.syntheticPathTemplate,
            isGraphql: true,
            operationName: op.operationName,
            graphqlOperationType: op.operationType,
            requiresAuth: authenticated,
            sampleExchanges: [],
            paramAccumulators: new Map(),
          };
          clusters.set(key, cluster);
        }

        if (authenticated) cluster.requiresAuth = true;
        cluster.sampleExchanges.push(exchange);

        for (const [varName, varValue] of Object.entries(op.variables)) {
          recordObservation(cluster.paramAccumulators, varName, 'body', varValue);
        }
      }
      continue;
    }

    const normalizedPath = normalizeUrlPath(exchange.pathname);
    const key = `${exchange.origin}::${exchange.method}::${normalizedPath.pathTemplate}`;

    let cluster = clusters.get(key);
    if (!cluster) {
      cluster = {
        endpointId: `ep-${clusters.size + 1}`,
        origin: exchange.origin,
        method: exchange.method,
        pathTemplate: normalizedPath.pathTemplate,
        isGraphql: false,
        requiresAuth: authenticated,
        sampleExchanges: [],
        paramAccumulators: new Map(),
      };
      clusters.set(key, cluster);
    }

    if (authenticated) cluster.requiresAuth = true;
    cluster.sampleExchanges.push(exchange);

    for (const p of normalizedPath.params) {
      recordObservation(cluster.paramAccumulators, p.name, 'path', p.value);
    }

    for (const [qName, qVal] of Object.entries(exchange.queryParams)) {
      recordObservation(cluster.paramAccumulators, qName, 'query', qVal);
    }

    if (
      typeof exchange.requestBody === 'object' &&
      exchange.requestBody !== null &&
      !Array.isArray(exchange.requestBody)
    ) {
      for (const [bName, bVal] of Object.entries(
        exchange.requestBody as Record<string, unknown>
      )) {
        recordObservation(cluster.paramAccumulators, bName, 'body', bVal);
      }
    }
  }

  const endpoints: NormalizedEndpoint[] = [];
  for (const cluster of clusters.values()) {
    const total = cluster.sampleExchanges.length;
    endpoints.push({
      endpointId: cluster.endpointId,
      method: cluster.method,
      origin: cluster.origin,
      pathTemplate: cluster.pathTemplate,
      isGraphql: cluster.isGraphql,
      ...(cluster.operationName !== undefined
        ? { operationName: cluster.operationName }
        : {}),
      ...(cluster.graphqlOperationType !== undefined
        ? { graphqlOperationType: cluster.graphqlOperationType }
        : {}),
      parameters: finalizeParameterSpecs(cluster.paramAccumulators, total, cluster.isGraphql),
      requiresAuth: cluster.requiresAuth,
      sampleExchanges: cluster.sampleExchanges,
    });
  }

  return endpoints;
}

function buildFieldSchema(param: ParameterSpec): z.ZodTypeAny {
  let base: z.ZodTypeAny;

  switch (param.type) {
    case 'number':
      base = z.number();
      break;
    case 'boolean':
      base = z.boolean();
      break;
    case 'array':
      base = z.array(z.unknown());
      break;
    case 'object':
      base = z.record(z.string(), z.unknown());
      break;
    case 'string':
      base = z.string();
      break;
    default:
      base = z.unknown();
      break;
  }

  const described = base.describe(param.description);
  return param.required ? described : described.optional();
}

export function synthesizeZodInputSchema(
  endpoint: NormalizedEndpoint
): z.ZodObject<z.ZodRawShape> {
  const mutableShape: Record<string, z.ZodTypeAny> = {};

  for (const param of endpoint.parameters) {
    mutableShape[param.name] = buildFieldSchema(param);
  }

  const inputShape: z.ZodRawShape = mutableShape;
  return z.object(inputShape);
}