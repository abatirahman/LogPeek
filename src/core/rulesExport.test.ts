import { describe, expect, it } from 'vitest';
import type { Finding } from '../types/log';
import { getRuleCandidates, generateNginxDenyRules } from './rulesExport';

function makeFinding(ip: string, rule: Finding['rule'] = 'scanner'): Finding {
  return {
    rule,
    ip,
    severity: 'high',
    firstSeen: Date.UTC(2025, 9, 10, 12, 0, 0),
    lastSeen: Date.UTC(2025, 9, 10, 12, 1, 0),
    count: 5,
    mitre: 'T1595',
    evidence: [],
  };
}

describe('getRuleCandidates', () => {
  it('includes documentation IPs (203.0.113.0/24, 198.51.100.0/24) and public IPv6', () => {
    const findings = [
      makeFinding('203.0.113.45', 'brute-force'),
      makeFinding('198.51.100.22', 'sensitive-path'),
      makeFinding('2001:db8::42', 'scanner'),
    ];

    const { candidates, excludedPrivateCount } = getRuleCandidates(findings);
    expect(excludedPrivateCount).toBe(0);
    expect(candidates.map((c) => c.ip)).toEqual([
      '203.0.113.45',
      '198.51.100.22',
      '2001:db8::42',
    ]);
  });

  it('excludes private, loopback, and link-local IPv4 and IPv6 addresses', () => {
    const findings = [
      makeFinding('127.0.0.1'),
      makeFinding('10.0.0.5'),
      makeFinding('172.16.4.2'),
      makeFinding('192.168.1.10'),
      makeFinding('169.254.1.1'),
      makeFinding('::1'),
      makeFinding('fe80::1'),
      makeFinding('fd00::1'),
      makeFinding('not-an-ip'),
      makeFinding('203.0.113.10'),
    ];

    const { candidates, excludedPrivateCount } = getRuleCandidates(findings);
    expect(candidates.map((c) => c.ip)).toEqual(['203.0.113.10']);
    expect(excludedPrivateCount).toBe(9);
  });

  it('deduplicates IPs across multiple findings and combines matched rules', () => {
    const findings = [
      makeFinding('203.0.113.45', 'brute-force'),
      makeFinding('203.0.113.45', 'scanner'),
    ];

    const { candidates } = getRuleCandidates(findings);
    expect(candidates).toHaveLength(1);
    expect(candidates[0]?.rules).toEqual(['brute-force', 'scanner']);
  });
});

describe('generateNginxDenyRules', () => {
  it('outputs one deny line per ticked IP with matched rule comments', () => {
    const findings = [
      makeFinding('203.0.113.45', 'brute-force'),
      makeFinding('203.0.113.45', 'scanner'),
      makeFinding('198.51.100.22', 'sensitive-path'),
    ];
    const { candidates } = getRuleCandidates(findings);

    expect(generateNginxDenyRules(candidates, new Set())).toBe('');

    const rules = generateNginxDenyRules(candidates, new Set(['203.0.113.45']));
    expect(rules).toBe('deny 203.0.113.45; # Suspected brute-force, Automated scanner');
  });
});
