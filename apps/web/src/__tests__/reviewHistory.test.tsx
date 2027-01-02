import { render } from '@testing-library/react';
import { expect, test } from 'vitest';
import { needsSource, ReviewHistory } from '@/components/ReviewHistory';

test('P08 confirmation requires a source', () => {
  expect(needsSource('P08', '  ')).toBe(true);
  expect(needsSource('P08', 'fixture')).toBe(false);
  expect(needsSource('P01')).toBe(false);
});

test.each([true, false])('review history preserves missing details, Tamil=%s', (tamil) => {
  const row = {
    verification_id: '1', verified_at: '2026-01-01', reviewer: 'fixture',
    decision: 'confirmed', remarks: 'Reviewed', snapshot: null,
  };
  const { container } = render(<ReviewHistory tamil={tamil} entries={[
    row, { ...row, verification_id: '2', snapshot: {
      final_category: 'synthetic', confirmed_flags: ['P01'], rejected_flags: ['P02'],
      prior_triggered_flags: ['P08'], supporting_evidence_ids: ['fixture-ref'],
    } },
  ]} />);
  expect(container.textContent).toContain(tamil ? 'கிடைக்கவில்லை' : 'unavailable');
  for (const value of ['P01', 'P02', 'P08', 'fixture-ref']) {
    expect(container.textContent).toContain(value);
  }
});
