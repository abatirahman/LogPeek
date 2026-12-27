import type { Finding, FindingRule } from '../types/log';
import { RULE_LABELS } from './format';
import { isPrivateOrLoopbackIp, isValidIp } from './ip';

export type RuleCandidate = {
  ip: string;
  rules: FindingRule[];
};

/**
 * Extracts unique, validated public IPv4/IPv6 candidates from findings.
 * Excludes private, loopback, link-local, and invalid IPs while keeping documentation ranges.
 */
export function getRuleCandidates(findings: Finding[]): {
  candidates: RuleCandidate[];
  excludedPrivateCount: number;
} {
  const byIp = new Map<string, Set<FindingRule>>();
  const excludedSet = new Set<string>();

  for (const finding of findings) {
    if (!isValidIp(finding.ip) || isPrivateOrLoopbackIp(finding.ip)) {
      excludedSet.add(finding.ip);
      continue;
    }

    const existing = byIp.get(finding.ip);
    if (existing) {
      existing.add(finding.rule);
    } else {
      byIp.set(finding.ip, new Set([finding.rule]));
    }
  }

  const candidates: RuleCandidate[] = Array.from(byIp.entries()).map(([ip, rules]) => ({
    ip,
    rules: Array.from(rules),
  }));

  return {
    candidates,
    excludedPrivateCount: excludedSet.size,
  };
}

/**
 * Generates one `deny <ip>;` directive per ticked public IP with matched rule comments.
 */
export function generateNginxDenyRules(
  candidates: RuleCandidate[],
  selectedIps: ReadonlySet<string>,
): string {
  const lines: string[] = [];

  for (const candidate of candidates) {
    if (!selectedIps.has(candidate.ip)) continue;
    if (!isValidIp(candidate.ip) || isPrivateOrLoopbackIp(candidate.ip)) continue;
    const ruleNames = candidate.rules.map((r) => RULE_LABELS[r]).join(', ');
    lines.push(`deny ${candidate.ip}; # ${ruleNames}`);
  }

  return lines.join('\n');
}
