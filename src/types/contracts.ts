import type { z } from 'zod';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS';

export type CaptureSource = 'har' | 'sandcovery' | 'boxlite';

export interface CapturedExchange {
  id: string;
  timestamp: string;
  source: CaptureSource;
  method: HttpMethod;
  url: string;
  origin: string;
  pathname: string;
  queryParams: Record<string, string>;
  sensitiveQueryKeys: string[];
  requestHeaders: Record<string, string>;
  hasAuthHeader: boolean;
  requestBody?: unknown;
  requestBodyRaw?: string;
  responseStatus: number;
  responseHeaders: Record<string, string>;
  responseBody?: unknown;
  responseBodyRaw?: string;
}

export interface HarParseResult {
  exchanges: CapturedExchange[];
  extractedCredentials: Record<string, Record<string, string>>;
  skippedEntriesCount: number;
}

export type InferredPrimitiveType =
  | 'string'
  | 'number'
  | 'boolean'
  | 'object'
  | 'array'
  | 'unknown';

export type ParameterLocation = 'path' | 'query' | 'body';

export interface ParameterSpec {
  name: string;
  location: ParameterLocation;
  type: InferredPrimitiveType;
  required: boolean;
  description: string;
  example?: string | number | boolean;
}

export type GraphqlOperationType = 'query' | 'mutation' | 'subscription';

export interface NormalizedEndpoint {
  endpointId: string;
  method: HttpMethod;
  origin: string;
  pathTemplate: string;
  isGraphql: boolean;
  operationName?: string;
  graphqlOperationType?: GraphqlOperationType;
  parameters: ParameterSpec[];
  requiresAuth: boolean;
  sampleExchanges: CapturedExchange[];
}

export type SecurityRuleId = 'SEC-01' | 'SEC-02' | 'SEC-03' | 'SEC-04';

export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'POLICY';

export type GateDisposition = 'ALLOWED' | 'REVIEW' | 'BLOCKED';

export interface AuditFinding {
  ruleId: SecurityRuleId;
  severity: FindingSeverity;
  disposition: GateDisposition;
  title: string;
  description: string;
  evidence: string[];
}

export interface EndpointSecurityEvaluation {
  endpoint: NormalizedEndpoint;
  disposition: GateDisposition;
  riskScore: number;
  riskReason: string;
  findings: AuditFinding[];
  destructiveHint: boolean;
}

export interface AuditSummaryCounts {
  allowed: number;
  review: number;
  blocked: number;
}

export interface AuditReport {
  generatedAt: string;
  sourceLabel: string;
  auditedOrigins: string[];
  totalExchangesParsed: number;
  skippedStaticOrPreflight: number;
  evaluations: EndpointSecurityEvaluation[];
  summaryCounts: AuditSummaryCounts;
}

export interface VerifiedToolSpec {
  toolName: string;
  description: string;
  evaluation: EndpointSecurityEvaluation;
  inputSchema: z.ZodObject<z.ZodRawShape>;
}

export interface ApprovalLogEntry {
  timestamp: string;
  toolName: string;
  method: HttpMethod;
  pathTemplate: string;
  redactedArgs: Record<string, unknown>;
  status: number;
  disposition: GateDisposition;
}

export interface ProxyExecutionInput {
  toolName: string;
  args: Record<string, unknown>;
}


export interface WellknownMcpManifest {
  mcp_version: string;
  name: string;
  description: string;
  transport: {
    type: 'streamable-http' | 'stdio';
    endpoint?: string;
  };
  capabilities: {
    tools: boolean;
    resources: boolean;
  };
  security_policy?: {
    passive_gate_rules: SecurityRuleId[];
    credential_isolation: boolean;
  };
}

export interface WellknownLookupResult {
  origin: string;
  hasExistingMcp: boolean;
  manifestUrl: string;
  manifest?: WellknownMcpManifest;
  checkedAt: string;
}