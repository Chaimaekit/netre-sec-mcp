import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  captureViaBoxlite,
  hasBoxliteCredentials,
} from './layer1-capture/boxlite-capture.js';
import { parseHarFile } from './layer1-capture/har-parser.js';
import { LIMIT_MESSAGE, takeLiveCaptureSlot } from './live-limit.js';
import { captureViaSandcovery } from './layer1-capture/sandcovery-capture.js';
import { lookupWellknownMcp } from './layer1-capture/wellknown-lookup.js';
import { clusterAndInferEndpoints } from './layer2-synthesis/schema-inferrer.js';
import { DynamicToolRegistry } from './layer2-synthesis/tool-registry.js';
import { registerAuditSummaryResource } from './layer3-security/findings-resource.js';
import { runPassiveSecurityGate } from './layer3-security/rule-engine.js';
import {
  ApprovalTrail,
  registerApprovalLogResource,
} from './layer4-hardening/approval-log.js';
import { CredentialVault } from './layer4-hardening/credential-vault.js';
import { sanitizeUpstreamResponse } from './layer4-hardening/response-sanitizer.js';
import { executeGuardedProxyRequest } from './layer4-hardening/ssrf-guard.js';
import type {
  AuditReport,
  NormalizedEndpoint,
  VerifiedToolSpec,
} from './types/contracts.js';

export interface NetreSecRuntime {
  server: McpServer;
  credentialVault: CredentialVault;
  approvalTrail: ApprovalTrail;
  verifiedTools: Map<string, VerifiedToolSpec>;
  getLatestAuditReport: () => AuditReport | null;
}

function isLocalhostTargetAllowed(): boolean {
  return process.env['ALLOW_LOCALHOST_TARGET']?.toLowerCase() === 'true';
}

function buildTargetRequest(
  endpoint: NormalizedEndpoint,
  validatedArgs: Record<string, unknown>,
  vaultedAuthHeaders: Record<string, string>
): {
  url: string;
  headers: Record<string, string>;
  body?: string;
} {
  if (endpoint.isGraphql) {
    const graphqlUrl = new URL('/graphql', endpoint.origin);
    const sampleBody = endpoint.sampleExchanges[0]?.requestBody;
    const sampleQuery =
      typeof sampleBody === 'object' &&
      sampleBody !== null &&
      !Array.isArray(sampleBody) &&
      typeof (sampleBody as Record<string, unknown>)['query'] === 'string'
        ? ((sampleBody as Record<string, unknown>)['query'] as string)
        : '';

    const payload = {
      ...(endpoint.operationName !== undefined
        ? { operationName: endpoint.operationName }
        : {}),
      query: sampleQuery,
      variables: validatedArgs,
    };

    return {
      url: graphqlUrl.toString(),
      headers: {
        accept: 'application/json',
        'content-type': 'application/json',
        ...vaultedAuthHeaders,
      },
      body: JSON.stringify(payload),
    };
  }

  let resolvedPath = endpoint.pathTemplate;
  const queryParams = new URLSearchParams();
  const bodyPayload: Record<string, unknown> = {};

  for (const param of endpoint.parameters) {
    const rawValue = validatedArgs[param.name];
    if (rawValue === undefined) {
      continue;
    }

    if (param.location === 'path') {
      resolvedPath = resolvedPath.replace(
        `{${param.name}}`,
        encodeURIComponent(String(rawValue))
      );
    } else if (param.location === 'query') {
      queryParams.set(param.name, String(rawValue));
    } else {
      bodyPayload[param.name] = rawValue;
    }
  }

  if (/\{[^}]+\}/.test(resolvedPath)) {
    throw new Error(
      `Missing required path parameter(s) for template "${resolvedPath}".`
    );
  }

  const targetUrl = new URL(resolvedPath, endpoint.origin);
  for (const [key, value] of queryParams.entries()) {
    targetUrl.searchParams.set(key, value);
  }

  const headers: Record<string, string> = {
    accept: 'application/json',
    ...vaultedAuthHeaders,
  };

  const hasBody =
    endpoint.method !== 'GET' &&
    endpoint.method !== 'HEAD' &&
    Object.keys(bodyPayload).length > 0;

  if (hasBody) {
    headers['content-type'] = 'application/json';
  }

  return {
    url: targetUrl.toString(),
    headers,
    ...(hasBody ? { body: JSON.stringify(bodyPayload) } : {}),
  };
}

export function createNetreSecRuntime(): NetreSecRuntime {
  const server = new McpServer({
    name: 'netre-sec-mcp',
    version: '0.1.0',
  });

  const credentialVault = new CredentialVault();
  const approvalTrail = new ApprovalTrail();
  const verifiedTools = new Map<string, VerifiedToolSpec>();
  const auditedOrigins = new Set<string>();
  let latestAuditReport: AuditReport | null = null;

  const executeVerifiedTool = async (
    spec: VerifiedToolSpec,
    rawArgs: Record<string, unknown>
  ): Promise<string> => {
    const parsedArgs = spec.inputSchema.safeParse(rawArgs);
    if (!parsedArgs.success) {
      throw new Error(
        `Invalid arguments for "${spec.toolName}": ${parsedArgs.error.message}`
      );
    }

    const validatedArgs = parsedArgs.data as Record<string, unknown>;
    const { endpoint } = spec.evaluation;

    const vaultedAuthHeaders = endpoint.requiresAuth
      ? credentialVault.getAuthHeadersForOrigin(endpoint.origin)
      : {};

    const outbound = buildTargetRequest(
      endpoint,
      validatedArgs,
      vaultedAuthHeaders
    );

    const proxyResponse = await executeGuardedProxyRequest(
      {
        method: endpoint.method,
        url: outbound.url,
        headers: outbound.headers,
        ...(outbound.body !== undefined ? { body: outbound.body } : {}),
      },
      {
        auditedOrigins,
        allowLocalhostTarget: isLocalhostTargetAllowed(),
      }
    );

    if (spec.evaluation.destructiveHint) {
      approvalTrail.record({
        timestamp: new Date().toISOString(),
        toolName: spec.toolName,
        method: endpoint.method,
        pathTemplate: endpoint.pathTemplate,
        args: validatedArgs,
        status: proxyResponse.status,
        disposition: spec.evaluation.disposition,
      });
    }

    return sanitizeUpstreamResponse({
      toolName: spec.toolName,
      method: endpoint.method,
      finalUrl: proxyResponse.finalUrl,
      status: proxyResponse.status,
      headers: proxyResponse.headers,
      bodyText: proxyResponse.bodyText,
    });
  };

  const toolRegistry = new DynamicToolRegistry(
    server,
    verifiedTools,
    executeVerifiedTool
  );

  // Tool 1: server_status
  server.registerTool(
    'server_status',
    {
      title: 'NetRE-Sec Server Status',
      description:
        'Returns active runtime status, audited origin allowlist, vaulted credential count, and registered verified tools.',
      inputSchema: {},
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
      },
    },
    async () => {
      const statusPayload = {
        server: 'netre-sec-mcp',
        version: '0.1.0',
        allowLocalhostTarget: isLocalhostTargetAllowed(),
        auditedOrigins: Array.from(auditedOrigins),
        vaultedOriginCount: credentialVault.getVaultedOrigins().length,
        activeVerifiedTools: Array.from(verifiedTools.values()).map((spec) => ({
          toolName: spec.toolName,
          method: spec.evaluation.endpoint.method,
          pathTemplate: spec.evaluation.endpoint.pathTemplate,
          disposition: spec.evaluation.disposition,
          riskScore: spec.evaluation.riskScore,
          destructiveHint: spec.evaluation.destructiveHint,
        })),
        approvedMutationsCount: approvalTrail.getEntries().length,
      };

      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify(statusPayload, null, 2),
          },
        ],
      };
    }
  );

  // Tool 2: audit_har_file
  const auditHarShape: Record<string, z.ZodTypeAny> = {
    harPath: z
      .string()
      .min(1)
      .default('fixtures/sample-traffic.har')
      .describe(
        'Path to a HAR 1.2 file (default: fixtures/sample-traffic.har).'
      ),
  };
  const auditHarInputSchema: z.ZodRawShape = auditHarShape;

  server.registerTool(
    'audit_har_file',
    {
      title: 'Audit HAR 1.2 Capture & Synthesize Verified Tools',
      description:
        'Parses a HAR 1.2 recording, vaults session credentials off-LLM, runs SEC-01..SEC-04 security gating, and dynamically registers safe/review MCP tools.',
      inputSchema: auditHarInputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
      },
    },
    async (args) => {
      const harPath =
        typeof args['harPath'] === 'string' && args['harPath'].trim().length > 0
          ? args['harPath'].trim()
          : 'fixtures/sample-traffic.har';

      const parseResult = await parseHarFile(harPath);

      credentialVault.clear();
      credentialVault.loadExtractedCredentials(parseResult.extractedCredentials);

      const endpoints = clusterAndInferEndpoints(parseResult.exchanges);
      const report = runPassiveSecurityGate({
        sourceLabel: harPath,
        totalExchangesParsed: parseResult.exchanges.length,
        skippedStaticOrPreflight: parseResult.skippedEntriesCount,
        endpoints,
      });

      auditedOrigins.clear();
      for (const origin of report.auditedOrigins) {
        auditedOrigins.add(origin);
      }
      latestAuditReport = report;

      const registeredSpecs = toolRegistry.syncEvaluatedEndpoints(
        report.evaluations
      );

      const responseSummary = {
        sourceLabel: report.sourceLabel,
        auditedOrigins: report.auditedOrigins,
        summaryCounts: report.summaryCounts,
        registeredTools: registeredSpecs.map((spec) => ({
          toolName: spec.toolName,
          method: spec.evaluation.endpoint.method,
          pathTemplate: spec.evaluation.endpoint.pathTemplate,
          disposition: spec.evaluation.disposition,
          riskScore: spec.evaluation.riskScore,
          destructiveHint: spec.evaluation.destructiveHint,
        })),
        blockedEndpoints: report.evaluations
          .filter((e) => e.disposition === 'BLOCKED')
          .map((e) => ({
            method: e.endpoint.method,
            pathTemplate: e.endpoint.pathTemplate,
            riskScore: e.riskScore,
            reason: e.riskReason,
          })),
      };

      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify(responseSummary, null, 2),
          },
        ],
      };
    }
  );

  // Tool 3: execute_verified_endpoint (static fallback dispatcher)
  const executeEndpointShape: Record<string, z.ZodTypeAny> = {
    toolName: z
      .string()
      .min(1)
      .describe('Exact name of a verified tool registered by NetRE-Sec.'),
    args: z
      .record(z.string(), z.unknown())
      .optional()
      .describe('Arguments matching the verified endpoint input schema.'),
  };
  const executeEndpointInputSchema: z.ZodRawShape = executeEndpointShape;

  server.registerTool(
    'execute_verified_endpoint',
    {
      title: 'Execute Verified Endpoint (Fallback Dispatcher)',
      description:
        'Executes a verified, non-blocked endpoint tool through the SSRF-guarded and credential-vaulted proxy.',
      inputSchema: executeEndpointInputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
      },
    },
    async (args) => {
      const toolName =
        typeof args['toolName'] === 'string' ? args['toolName'].trim() : '';
      const spec = verifiedTools.get(toolName);
      if (!spec) {
        const available = Array.from(verifiedTools.keys()).join(', ') || 'none';
        throw new Error(
          `Unknown or blocked tool "${toolName}". Available verified tools: ${available}`
        );
      }

      const rawToolArgs =
        typeof args['args'] === 'object' &&
        args['args'] !== null &&
        !Array.isArray(args['args'])
          ? (args['args'] as Record<string, unknown>)
          : {};

      const sanitizedText = await executeVerifiedTool(spec, rawToolArgs);
      return {
        content: [
          {
            type: 'text' as const,
            text: sanitizedText,
          },
        ],
      };
    }
  );

  // Tool 4: discover_wellknown_mcp (Inbound Wellknown Discovery)
  const wellknownShape: Record<string, z.ZodTypeAny> = {
    targetUrl: z
      .string()
      .url()
      .describe(
        'Target origin or URL to check for an existing /.well-known/mcp manifest.'
      ),
  };
  const wellknownInputSchema: z.ZodRawShape = wellknownShape;

  server.registerTool(
    'discover_wellknown_mcp',
    {
      title: 'Discover Existing /.well-known/mcp Server',
      description:
        'Checks whether a target domain already publishes a verified /.well-known/mcp manifest before running passive API capture.',
      inputSchema: wellknownInputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
      },
    },
    async (args) => {
      const targetUrl =
        typeof args['targetUrl'] === 'string' ? args['targetUrl'].trim() : '';
      const result = await lookupWellknownMcp(targetUrl);

      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify(result, null, 2),
          },
        ],
      };
    }
  );

  // Tool 5: capture_target_traffic (Wellknown Lookup + Ephemeral Sandbox Capture)
  const captureTrafficShape: Record<string, z.ZodTypeAny> = {
    targetUrl: z
      .string()
      .url()
      .describe(
        'Public web app URL to inspect via /.well-known/mcp and ephemeral sandbox capture.'
      ),
    ttlSeconds: z
      .number()
      .int()
      .min(30)
      .max(300)
      .default(120)
      .describe(
        'Short-TTL lifetime in seconds before automatic sandbox destruction.'
      ),
  };
  const captureTrafficInputSchema: z.ZodRawShape = captureTrafficShape;

  server.registerTool(
    'capture_target_traffic',
    {
      title: 'Capture & Audit Live URL via Wellknown + Sandbox',
      description:
        'Checks /.well-known/mcp first; if none exists, provisions an ephemeral sandbox (BoxLite BrowserBox or Sandcovery) to capture traffic, runs SEC-01..SEC-04 security gating, and registers verified tools.',
      inputSchema: captureTrafficInputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
      },
    },
    async (args) => {
      const targetUrl =
        typeof args['targetUrl'] === 'string' ? args['targetUrl'].trim() : '';
      const ttlSeconds =
        typeof args['ttlSeconds'] === 'number' ? args['ttlSeconds'] : 120;

      // 1. Inbound Wellknown discovery check before launching sandbox
      const wellknown = await lookupWellknownMcp(targetUrl);
      if (wellknown.hasExistingMcp && wellknown.manifest) {
        return {
          content: [
            {
              type: 'text' as const,
              text: JSON.stringify(
                {
                  status: 'existing_wellknown_mcp_found',
                  message:
                    'Target domain already publishes an official /.well-known/mcp server; skipped redundant traffic scraping.',
                  wellknown,
                },
                null,
                2
              ),
            },
          ],
        };
      }

      if (!(await takeLiveCaptureSlot())) {
        return {
          content: [
            {
              type: 'text' as const,
              text: JSON.stringify(
                { status: 'limit_reached', message: LIMIT_MESSAGE },
                null,
                2
              ),
            },
          ],
        };
      }

      // 2. Ephemeral sandbox capture (BoxLite BrowserBox if BLK_API_KEY is set, else Sandcovery)
      const useBoxlite = hasBoxliteCredentials();
      const captureProvider = useBoxlite ? 'boxlite' : 'sandcovery';

      const captureResult = useBoxlite
        ? await captureViaBoxlite({ targetUrl })
        : await captureViaSandcovery({
            targetUrl,
            ttlSeconds,
          });

      credentialVault.clear();
      credentialVault.loadExtractedCredentials(
        captureResult.extractedCredentials
      );

      const endpoints = clusterAndInferEndpoints(captureResult.exchanges);
      const report = runPassiveSecurityGate({
        sourceLabel: `${captureProvider}:${targetUrl}`,
        totalExchangesParsed: captureResult.exchanges.length,
        skippedStaticOrPreflight: captureResult.skippedEntriesCount,
        endpoints,
      });

      auditedOrigins.clear();
      for (const origin of report.auditedOrigins) {
        auditedOrigins.add(origin);
      }
      latestAuditReport = report;

      const registeredSpecs = toolRegistry.syncEvaluatedEndpoints(
        report.evaluations
      );

      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify(
              {
                status: `${captureProvider}_audit_complete`,
                wellknownChecked: wellknown.manifestUrl,
                auditedOrigins: report.auditedOrigins,
                summaryCounts: report.summaryCounts,
                registeredTools: registeredSpecs.map((spec) => ({
                  toolName: spec.toolName,
                  method: spec.evaluation.endpoint.method,
                  pathTemplate: spec.evaluation.endpoint.pathTemplate,
                  disposition: spec.evaluation.disposition,
                  riskScore: spec.evaluation.riskScore,
                  destructiveHint: spec.evaluation.destructiveHint,
                })),
                blockedEndpoints: report.evaluations
                  .filter((e) => e.disposition === 'BLOCKED')
                  .map((e) => ({
                    method: e.endpoint.method,
                    pathTemplate: e.endpoint.pathTemplate,
                    riskScore: e.riskScore,
                    reason: e.riskReason,
                  })),
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  // Resource 1: audit://findings (JSON)
  server.registerResource(
    'audit-findings',
    'audit://findings',
    {
      title: 'NetRE-Sec Passive Security Findings (JSON)',
      description:
        'Structured JSON report of all evaluated endpoints, risk scores, and SEC-01..SEC-04 security findings.',
      mimeType: 'application/json',
    },
    async (uri) => {
      const payload = latestAuditReport
        ? {
            ...latestAuditReport,
            evaluations: latestAuditReport.evaluations.map((item) => ({
              endpointId: item.endpoint.endpointId,
              method: item.endpoint.method,
              origin: item.endpoint.origin,
              pathTemplate: item.endpoint.pathTemplate,
              requiresAuth: item.endpoint.requiresAuth,
              parameters: item.endpoint.parameters,
              disposition: item.disposition,
              riskScore: item.riskScore,
              riskReason: item.riskReason,
              destructiveHint: item.destructiveHint,
              findings: item.findings,
              redactedTrafficPreview: item.endpoint.sampleExchanges.map((ex) => ({
                id: ex.id,
                url: ex.url,
                queryParams: ex.queryParams,
                requestHeaders: ex.requestHeaders,
                responseStatus: ex.responseStatus,
              })),
            })),
          }
        : {
            status: 'pending',
            message: 'No traffic audit executed yet. Call audit_har_file first.',
          };

      return {
        contents: [
          {
            uri: uri.href,
            mimeType: 'application/json',
            text: JSON.stringify(payload, null, 2),
          },
        ],
      };
    }
  );

  // Resource 2: audit://summary (Markdown)
  registerAuditSummaryResource(server, () => latestAuditReport);

  // Resource 3: audit://approvals (JSON)
  registerApprovalLogResource(server, approvalTrail);

  return {
    server,
    credentialVault,
    approvalTrail,
    verifiedTools,
    getLatestAuditReport: () => latestAuditReport,
  };
}