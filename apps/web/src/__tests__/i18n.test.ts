import { describe, expect, it } from 'vitest';
import en from '@/i18n/en.json';
import ta from '@/i18n/ta.json';

function collectKeys(obj: Record<string, unknown>, prefix = ''): string[] {
  const keys: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    const full = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      keys.push(...collectKeys(v as Record<string, unknown>, full));
    } else {
      keys.push(full);
    }
  }
  return keys.sort();
}

describe('i18n EN / TA parity', () => {
  it('contains identical translation keys in English and Tamil', () => {
    const enKeys = collectKeys(en as unknown as Record<string, unknown>);
    const taKeys = collectKeys(ta as unknown as Record<string, unknown>);
    expect(taKeys).toEqual(enKeys);
  });

  it('renders genuine Tamil script in Tamil namespace', () => {
    expect(ta.nav.dashboard).toMatch(/[\u0B80-\u0BFF]/);
    expect(ta.notice.title).toMatch(/[\u0B80-\u0BFF]/);
    expect(ta.auditor.verifyChain).toMatch(/[\u0B80-\u0BFF]/);
  });
});
