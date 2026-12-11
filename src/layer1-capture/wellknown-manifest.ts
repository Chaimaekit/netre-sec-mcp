import type { WellknownMcpManifest } from '../types/contracts.js';

export function buildWellknownManifest(
  baseUrl = 'http://localhost:3001'
): WellknownMcpManifest {
  const cleanBase = baseUrl.replace(/\/+$/, '');

  return {
    mcp_version: '2025-03-26',
    name: 'netre-sec-mcp',
    description:
      'Passive API reverse-engineering and pre-execution security gating MCP server (SEC-01..SEC-04).',
    transport: {
      type: 'streamable-http',
      endpoint: `${cleanBase}/mcp`,
    },
    capabilities: {
      tools: true,
      resources: true,
    },
    security_policy: {
      passive_gate_rules: ['SEC-01', 'SEC-02', 'SEC-03', 'SEC-04'],
      credential_isolation: true,
    },
  };
}