import { describe, expect, it } from 'vitest';
import { FRD_FRAUD_CATEGORIES, getRiskBadgeClass, getRiskLevel } from '@/api/types';
import { maskPii, shortHash } from '@/lib/utils';

describe('Scoring & display helpers', () => {
  it('maps score thresholds accurately to risk levels', () => {
    expect(getRiskLevel(0)).toBe('low');
    expect(getRiskLevel(24.9)).toBe('low');
    expect(getRiskLevel(25)).toBe('medium');
    expect(getRiskLevel(49.9)).toBe('medium');
    expect(getRiskLevel(50)).toBe('high');
    expect(getRiskLevel(74.9)).toBe('high');
    expect(getRiskLevel(75)).toBe('critical');
    expect(getRiskLevel(100)).toBe('critical');
  });

  it('returns distinct badge styles and includes all 21 FRD fraud categories', () => {
    expect(getRiskBadgeClass('critical')).toContain('red');
    expect(getRiskBadgeClass('high')).toContain('orange');
    expect(getRiskBadgeClass('medium')).toContain('amber');
    expect(getRiskBadgeClass('low')).toContain('emerald');
    expect(FRD_FRAUD_CATEGORIES).toHaveLength(21);
  });

  it('masks victim PII and truncates SHA-256 hashes cleanly', () => {
    expect(maskPii('9876543210', false)).toBe('******3210');
    expect(maskPii('victim@example.com', false)).toBe('vi***@example.com');
    expect(maskPii('9876543210', true)).toBe('9876543210');
    expect(shortHash('a'.repeat(64), 12)).toBe(`${'a'.repeat(12)}…`);
  });
});
