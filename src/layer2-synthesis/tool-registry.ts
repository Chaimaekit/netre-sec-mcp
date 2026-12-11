import type { McpServer, RegisteredTool } from '@modelcontextprotocol/sdk/server/mcp.js';
import type {
  EndpointSecurityEvaluation,
  NormalizedEndpoint,
  VerifiedToolSpec,
} from '../types/contracts.js';
import { synthesizeZodInputSchema } from './schema-inferrer.js';

export type VerifiedToolExecutor = (
  spec: VerifiedToolSpec,
  args: Record<string, unknown>
) => Promise<string>;

function toSnakeSegment(raw: string): string {
  return raw
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
}

export function generateToolName(
  endpoint: NormalizedEndpoint,
  usedNames: Set<string>
): string {
  let baseName: string;

  if (endpoint.isGraphql && endpoint.operationName) {
    baseName = `graphql_${toSnakeSegment(endpoint.operationName)}`;
  } else {
    const segments = endpoint.pathTemplate
      .split('/')
      .filter((s) => s.length > 0)
      .map((s) => {
        if (s.startsWith('{') && s.endsWith('}')) {
          return `by_${toSnakeSegment(s.slice(1, -1))}`;
        }
        return toSnakeSegment(s);
      })
      .filter((s) => s.length > 0);

    const pathPart = segments.length > 0 ? segments.join('_') : 'root';
    baseName = `${endpoint.method.toLowerCase()}_${pathPart}`;
  }

  const truncated = baseName.slice(0, 58);
  let candidate = truncated;
  let counter = 2;

  while (usedNames.has(candidate)) {
    candidate = `${truncated}_${counter}`;
    counter += 1;
  }

  usedNames.add(candidate);
  return candidate;
}

function buildToolDescription(
  endpoint: NormalizedEndpoint,
  evaluation: EndpointSecurityEvaluation
): string {
  const targetLabel = endpoint.isGraphql
    ? `GraphQL ${endpoint.graphqlOperationType ?? 'query'} "${endpoint.operationName ?? 'Anonymous'}" at /graphql`
    : `${endpoint.method} ${endpoint.pathTemplate}`;

  const authLabel = endpoint.requiresAuth
    ? 'Uses isolated server-side session credentials.'
    : 'Unauthenticated endpoint.';

  const mutationWarning = evaluation.destructiveHint
    ? ' [SEC-04: State-mutating endpoint requiring human approval]'
    : '';

  const reviewRules = evaluation.findings
    .filter((f) => f.disposition === 'REVIEW')
    .map((f) => f.ruleId);

  const reviewNote =
    reviewRules.length > 0 ? ` Security review flags: ${reviewRules.join(', ')}.` : '';

  return `Verified API tool for ${targetLabel} (${endpoint.origin}) [Risk: ${evaluation.riskScore}/100]. ${authLabel}${mutationWarning}${reviewNote}`;
}

export class DynamicToolRegistry {
  private readonly activeHandles = new Map<string, RegisteredTool>();

  constructor(
    private readonly server: McpServer,
    private readonly verifiedTools: Map<string, VerifiedToolSpec>,
    private readonly executor: VerifiedToolExecutor
  ) {}

  public syncEvaluatedEndpoints(
    evaluations: EndpointSecurityEvaluation[]
  ): VerifiedToolSpec[] {
    for (const [toolName, handle] of this.activeHandles.entries()) {
      handle.remove();
      this.activeHandles.delete(toolName);
    }
    this.verifiedTools.clear();

    const usedNames = new Set<string>([
      'server_status',
      'audit_har_file',
      'execute_verified_endpoint',
    ]);
    const registeredSpecs: VerifiedToolSpec[] = [];

    for (const evaluation of evaluations) {
      if (evaluation.disposition === 'BLOCKED') {
        continue;
      }

      const { endpoint } = evaluation;
      const toolName = generateToolName(endpoint, usedNames);
      const inputSchema = synthesizeZodInputSchema(endpoint);
      const description = buildToolDescription(endpoint, evaluation);

      const spec: VerifiedToolSpec = {
        toolName,
        description,
        evaluation,
        inputSchema,
      };

      this.verifiedTools.set(toolName, spec);
      registeredSpecs.push(spec);

      const handle = this.server.registerTool(
        toolName,
        {
          title: `${endpoint.method} ${endpoint.pathTemplate}`,
          description,
          inputSchema: inputSchema.shape,
          annotations: {
            readOnlyHint: !evaluation.destructiveHint,
            destructiveHint: evaluation.destructiveHint,
          },
        },
        async (args) => {
          const sanitizedText = await this.executor(
            spec,
            args as Record<string, unknown>
          );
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

      this.activeHandles.set(toolName, handle);
    }

    try {
      if (this.server.isConnected()) {
        this.server.sendToolListChanged();
      }
    } catch (error: unknown) {
      console.error('[layer2:tool-registry] sendToolListChanged skipped:', error);
    }

    return registeredSpecs;
  }
}