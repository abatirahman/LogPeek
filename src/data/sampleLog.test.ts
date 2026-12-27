import { describe, expect, it } from 'vitest';
import { SAMPLE_LOG } from './sampleLog';
import { analyzeText } from '../core/analyzer';

describe('SAMPLE_LOG', () => {
  it('uses documentation IPs and triggers all three detection rules', async () => {
    const result = await analyzeText(SAMPLE_LOG, 'sample-access.log');
    const rules = new Set(result.findings.map((f) => f.rule));

    expect(rules.has('brute-force')).toBe(true);
    expect(rules.has('sensitive-path')).toBe(true);
    expect(rules.has('scanner')).toBe(true);

    for (const finding of result.findings) {
      const isDocIp =
        finding.ip.startsWith('203.0.113.') || finding.ip.startsWith('198.51.100.');
      expect(isDocIp).toBe(true);
    }
  });
});
