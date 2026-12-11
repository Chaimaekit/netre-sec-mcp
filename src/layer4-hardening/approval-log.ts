import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { ApprovalLogEntry } from '../types/contracts.js';

const SENSITIVE_ARG_KEY_REGEX =
  /(token|secret|password|passwd|pwd|api[-_]?key|authorization|cookie|ssn|credit[-_]?card)/i;

export function redactSensitiveArgs(
  args: Record<string, unknown>
): Record<string, unknown> {
  const redacted: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(args)) {
    if (SENSITIVE_ARG_KEY_REGEX.test(key)) {
      redacted[key] = '[REDACTED]';
    } else if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      redacted[key] = redactSensitiveArgs(value as Record<string, unknown>);
    } else {
      redacted[key] = value;
    }
  }
  return redacted;
}

export class ApprovalTrail {
  private readonly entries: ApprovalLogEntry[] = [];

  public record(entry: Omit<ApprovalLogEntry, 'redactedArgs'> & { args: Record<string, unknown> }): ApprovalLogEntry {
    const logged: ApprovalLogEntry = {
      timestamp: entry.timestamp,
      toolName: entry.toolName,
      method: entry.method,
      pathTemplate: entry.pathTemplate,
      redactedArgs: redactSensitiveArgs(entry.args),
      status: entry.status,
      disposition: entry.disposition,
    };
    this.entries.push(logged);
    console.error(
      `[layer4:approval-log] Recorded approved execution: ${logged.toolName} (${logged.method} ${logged.pathTemplate}) -> HTTP ${logged.status}`
    );
    return logged;
  }

  public getEntries(): readonly ApprovalLogEntry[] {
    return this.entries;
  }
}

export function registerApprovalLogResource(
  server: McpServer,
  approvalTrail: ApprovalTrail
): void {
  server.registerResource(
    'audit-approvals',
    'audit://approvals',
    {
      title: 'NetRE-Sec Human Approval Audit Trail (JSON)',
      description:
        'Chronological audit log of human-approved SEC-04 state-mutating tool executions.',
      mimeType: 'application/json',
    },
    async (uri) => {
      const entries = approvalTrail.getEntries();
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: 'application/json',
            text: JSON.stringify(
              {
                totalApprovedExecutions: entries.length,
                entries,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );
}