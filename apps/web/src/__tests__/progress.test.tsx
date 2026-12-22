import { act, cleanup, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, it, expect, vi } from 'vitest';
import { WorkflowProgress } from '@/components/WorkflowProgress';
import { request } from '@/api/client';

vi.mock('@/auth/auth', () => ({ useAuth: () => ({ user: { id: 'officer', accessToken: 'token' } }) }));
vi.mock('@/api/client', () => ({ request: vi.fn() }));
vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.clearAllMocks();
});

describe('persisted workflow polling', () => {
  it.each(['completed', 'failed', 'blocked'])(
    'polls through review and stops at %s',
    async (terminal) => {
      vi.useFakeTimers();
      const cache = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      for (const state of ['queued', 'running', 'review', terminal]) {
        vi.mocked(request).mockResolvedValueOnce(
          Response.json({
            job_id: 'j1',
            indicator_id: 'i1',
            state,
            terminal: state === terminal,
            created_at: '2026-01-01T00:00:00Z',
            events:
              state === 'running'
                ? [
                    {
                      seq: 1,
                      stage: 'collect',
                      status: 'retry',
                      attempt: 2,
                      recorded_at: '2026-01-01T00:00:01Z',
                    },
                  ]
                : [],
          }),
        );
      }
      render(
        <QueryClientProvider client={cache}>
          <MemoryRouter>
            <WorkflowProgress job="j1" />
          </MemoryRouter>
        </QueryClientProvider>,
      );
      for (const state of ['queued', 'running', 'review', terminal]) {
        await act(async () => {
          await vi.advanceTimersByTimeAsync(state === 'queued' ? 20 : 3010);
        });
        expect(screen.getByRole('status')).toHaveTextContent('operation.' + state);
        if (state === 'running') expect(screen.getByText(/#2/)).toHaveTextContent('operation.retry');
      }
      await act(async () => {
        await vi.advanceTimersByTimeAsync(12000);
      });
      expect(request).toHaveBeenCalledTimes(4);
      expect(request).toHaveBeenCalledWith('/v1/operations/j1', 'token');
      cache.clear();
    },
  );
});
