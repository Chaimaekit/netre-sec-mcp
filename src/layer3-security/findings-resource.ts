import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { AuditReport } from '../types/contracts.js';

export function formatAuditReportMarkdown(report: AuditReport): string {
  const lines: string[] = [
    '# NetRE-Sec Passive Security Audit Summary',
    '',
    `- **Source:** \`${report.sourceLabel}\``,
    `- **Generated At:** ${report.generatedAt}`,
    `- **Audited Origins:** ${report.auditedOrigins.join(', ') || 'None'}`,
    `- **API Exchanges Parsed:** ${report.totalExchangesParsed} (Filtered static/preflight: ${report.skippedStaticOrPreflight})`,
    `- **Gate Disposition:** ${report.summaryCounts.allowed} ALLOWED | ${report.summaryCounts.review} REVIEW | ${report.summaryCounts.blocked} BLOCKED`,
    '',
    '| Endpoint | Auth | Risk | Disposition | Rules | Reason |',
    '| :--- | :--- | :--- | :--- | :--- | :--- |',
  ];

  for (const item of report.evaluations) {
    const ep = item.endpoint;
    const ruleIds =
      item.findings.length > 0
        ? item.findings.map((f) => f.ruleId).join(', ')
        : 'None';
    const authLabel = ep.requiresAuth ? 'Vaulted' : 'Public';
    lines.push(
      `| \`${ep.method} ${ep.pathTemplate}\` | ${authLabel} | ${item.riskScore}/100 | **${item.disposition}** | ${ruleIds} | ${item.riskReason} |`
    );
  }

  return lines.join('\n');
}

export function registerAuditSummaryResource(
  server: McpServer,
  getAuditReport: () => AuditReport | null
): void {
  server.registerResource(
    'audit-summary',
    'audit://summary',
    {
      title: 'NetRE-Sec Audit Summary (Markdown)',
      description: 'Human-readable security gate report and risk scorecard for audited endpoints.',
      mimeType: 'text/markdown',
    },
    async (uri) => {
      const report = getAuditReport();
      const markdown = report
        ? formatAuditReportMarkdown(report)
        : '# NetRE-Sec Passive Security Audit Summary\n\nNo traffic audit has been executed yet. Call `audit_har_file` first.';

      return {
        contents: [
          {
            uri: uri.href,
            mimeType: 'text/markdown',
            text: markdown,
          },
        ],
      };
    }
  );
}