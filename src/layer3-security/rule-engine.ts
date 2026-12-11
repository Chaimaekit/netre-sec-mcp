import type {
  AuditFinding,
  AuditReport,
  AuditSummaryCounts,
  EndpointSecurityEvaluation,
  GateDisposition,
  NormalizedEndpoint,
  SecurityRuleId,
} from '../types/contracts.js';
import {
  detectCorsAndCacheIssues,
  detectMutatingEndpoint,
  detectUnauthenticatedPii,
  detectUrlSecrets,
} from './detectors.js';

const RULE_BASE_SCORES: Record<SecurityRuleId, number> = {
  'SEC-01': 95,
  'SEC-02': 85,
  'SEC-04': 50,
  'SEC-03': 35,
};

function resolveDisposition(findings: AuditFinding[]): GateDisposition {
  if (findings.some((f) => f.disposition === 'BLOCKED')) {
    return 'BLOCKED';
  }
  if (findings.some((f) => f.disposition === 'REVIEW')) {
    return 'REVIEW';
  }
  return 'ALLOWED';
}

function computeRiskScore(findings: AuditFinding[]): number {
  if (findings.length === 0) {
    return 5;
  }
  let maxScore = 0;
  for (const finding of findings) {
    const score = RULE_BASE_SCORES[finding.ruleId];
    if (score > maxScore) {
      maxScore = score;
    }
  }
  return maxScore;
}

function buildRiskReason(
  disposition: GateDisposition,
  findings: AuditFinding[]
): string {
  if (findings.length === 0) {
    return 'Read-only endpoint with no credential leaks, PII exposure, or header anomalies.';
  }

  const ordered = [...findings].sort(
    (a, b) => RULE_BASE_SCORES[b.ruleId] - RULE_BASE_SCORES[a.ruleId]
  );
  const primary = ordered[0];
  if (!primary) {
    return 'Evaluated by passive security gate.';
  }

  const extraRules = ordered.slice(1).map((f) => f.ruleId);
  const suffix =
    extraRules.length > 0 ? ` (Additional flags: ${extraRules.join(', ')})` : '';

  return `[${disposition}] ${primary.ruleId}: ${primary.title}${suffix}`;
}

export function evaluateEndpointSecurity(
  endpoint: NormalizedEndpoint
): EndpointSecurityEvaluation {
  const findings: AuditFinding[] = [];

  const sec01 = detectUrlSecrets(endpoint);
  if (sec01) findings.push(sec01);

  const sec02 = detectUnauthenticatedPii(endpoint);
  if (sec02) findings.push(sec02);

  const sec03 = detectCorsAndCacheIssues(endpoint);
  if (sec03) findings.push(sec03);

  const sec04 = detectMutatingEndpoint(endpoint);
  if (sec04) findings.push(sec04);

  const disposition = resolveDisposition(findings);
  const riskScore = computeRiskScore(findings);
  const riskReason = buildRiskReason(disposition, findings);
  const destructiveHint = findings.some((f) => f.ruleId === 'SEC-04');

  return {
    endpoint,
    disposition,
    riskScore,
    riskReason,
    findings,
    destructiveHint,
  };
}

export interface SecurityGateInput {
  sourceLabel: string;
  totalExchangesParsed: number;
  skippedStaticOrPreflight: number;
  endpoints: NormalizedEndpoint[];
}

export function runPassiveSecurityGate(input: SecurityGateInput): AuditReport {
  const evaluations = input.endpoints.map((ep) => evaluateEndpointSecurity(ep));

  const summaryCounts: AuditSummaryCounts = {
    allowed: 0,
    review: 0,
    blocked: 0,
  };

  const originSet = new Set<string>();

  for (const evaluation of evaluations) {
    originSet.add(evaluation.endpoint.origin);
    if (evaluation.disposition === 'ALLOWED') {
      summaryCounts.allowed += 1;
    } else if (evaluation.disposition === 'REVIEW') {
      summaryCounts.review += 1;
    } else {
      summaryCounts.blocked += 1;
    }
  }

  console.error(
    `[layer3:rule-engine] Evaluated ${evaluations.length} endpoints -> ALLOWED: ${summaryCounts.allowed}, REVIEW: ${summaryCounts.review}, BLOCKED: ${summaryCounts.blocked}`
  );

  return {
    generatedAt: new Date().toISOString(),
    sourceLabel: input.sourceLabel,
    auditedOrigins: Array.from(originSet),
    totalExchangesParsed: input.totalExchangesParsed,
    skippedStaticOrPreflight: input.skippedStaticOrPreflight,
    evaluations,
    summaryCounts,
  };
}