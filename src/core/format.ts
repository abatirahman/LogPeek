import type { FindingRule } from '../types/log';

export function formatCount(value: number): string {
  return value.toLocaleString('en-US');
}

export const RULE_LABELS: Record<FindingRule, string> = {
  'brute-force': 'Suspected brute-force',
  'sensitive-path': 'Sensitive path probe',
  scanner: 'Automated scanner',
};
