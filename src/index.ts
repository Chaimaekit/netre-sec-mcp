import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import dotenv from 'dotenv';
import { createNetreSecRuntime } from './server.js';
dotenv.config({ override: true });

// Protect stdio JSON-RPC framing from accidental stdout writes
console.log = (...args: unknown[]): void => {
  console.error(...args);
};

dotenv.config();

async function main(): Promise<void> {
  const runtime = createNetreSecRuntime();
  const transport = new StdioServerTransport();

  await runtime.server.connect(transport);
  console.error('[netre-sec-mcp] Stdio MCP server running and ready for requests.');
}

main().catch((error: unknown) => {
  console.error('[netre-sec-mcp] Fatal startup error:', error);
  process.exit(1);
});