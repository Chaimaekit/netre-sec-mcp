import { z } from 'zod';
import type {
  WellknownLookupResult,
  WellknownMcpManifest,
} from '../types/contracts.js';

const WellknownManifestSchema = z.object({
  mcp_version: z.string(),
  name: z.string(),
  description: z.string(),
  transport: z.object({
    type: z.enum(['streamable-http', 'stdio']),
    endpoint: z.string().optional(),
  }),
  capabilities: z.object({
    tools: z.boolean(),
    resources: z.boolean(),
  }),
  security_policy: z
    .object({
      passive_gate_rules: z.array(
        z.enum(['SEC-01', 'SEC-02', 'SEC-03', 'SEC-04'])
      ),
      credential_isolation: z.boolean(),
    })
    .optional(),
});

export async function lookupWellknownMcp(
  targetUrlOrOrigin: string
): Promise<WellknownLookupResult> {
  const parsed = new URL(targetUrlOrOrigin);
  const origin = parsed.origin;
  const manifestUrl = `${origin}/.well-known/mcp`;
  const checkedAt = new Date().toISOString();

  try {
    const response = await fetch(manifestUrl, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(4000),
    });

    if (!response.ok) {
      return { origin, hasExistingMcp: false, manifestUrl, checkedAt };
    }

    const rawJson: unknown = await response.json();
    const validated = WellknownManifestSchema.safeParse(rawJson);

    if (!validated.success) {
      console.error(
        `[layer1:wellknown] Invalid /.well-known/mcp schema at ${manifestUrl}: ${validated.error.message}`
      );
      return { origin, hasExistingMcp: false, manifestUrl, checkedAt };
    }

    const manifest: WellknownMcpManifest = {
      mcp_version: validated.data.mcp_version,
      name: validated.data.name,
      description: validated.data.description,
      transport: {
        type: validated.data.transport.type,
        ...(validated.data.transport.endpoint !== undefined
          ? { endpoint: validated.data.transport.endpoint }
          : {}),
      },
      capabilities: {
        tools: validated.data.capabilities.tools,
        resources: validated.data.capabilities.resources,
      },
      ...(validated.data.security_policy !== undefined
        ? { security_policy: validated.data.security_policy }
        : {}),
    };

    return {
      origin,
      hasExistingMcp: true,
      manifestUrl,
      manifest,
      checkedAt,
    };
  } catch {
    return { origin, hasExistingMcp: false, manifestUrl, checkedAt };
  }
}