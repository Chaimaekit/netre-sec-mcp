import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import dotenv from 'dotenv';
import { createNetreSecRuntime } from './server.js';

// Protect stdio JSON-RPC framing from any accidental stdout writes (including dotenv)
console.log = (...args: unknown[]): void => {
  console.error(...args);
};

dotenv.config({ override: true });

async function main(): Promise<void> {
  const runtime = createNetreSecRuntime();
  const transport = new StdioServerTransport();

  await runtime.server.connect(transport);
  console.error('[netre-sec-mcp] Stdio MCP server running and ready for requests.');

  const shutdown = async (signal: string): Promise<void> => {
    console.error(`[netre-sec-mcp] Received ${signal}, shutting down cleanly...`);
    await runtime.server.close();
    process.exit(0);
  };

  process.on('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.on('SIGTERM', () => {
    void shutdown('SIGTERM');
  });
}

main().catch((error: unknown) => {
  console.error('[netre-sec-mcp] Fatal startup error:', error);
  process.exit(1);
});