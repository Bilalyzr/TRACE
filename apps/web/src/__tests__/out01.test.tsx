import { expectedCells } from './out01Expected';
import { render } from '@testing-library/react';
import { expect, test } from 'vitest';
import type { IndicatorConsolidated } from '@/api/types';
import { SectionC } from '@/components/SectionC';
import fixtures from '../../../api/tests/out01.json';

for (const [state, record] of Object.entries(fixtures)) {
  for (const tamil of [false, true]) {
    test('OUT-01 ' + state + (tamil ? ' ta' : ' en'), () => {
      const { container } = render(
        <SectionC tamil={tamil} record={record as unknown as IndicatorConsolidated} />,
      );
      const expected = expectedCells(state, tamil);
      expect(container.querySelectorAll('dt')).toHaveLength(24);
      expect(Array.from(container.querySelectorAll('dd'), (x) => x.textContent)).toEqual(expected);
      expect(container.querySelector('[role=status]') !== null).toBe(state === 'stale');
      expect(container.querySelector('a')).toBeNull();
    });
  }
}
