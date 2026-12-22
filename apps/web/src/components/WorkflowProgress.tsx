import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { request } from '@/api/client';
import { useAuth } from '@/auth/auth';

type Operation = {
  job_id: string;
  indicator_id: string;
  state: string;
  created_at: string;
  terminal: boolean;
  error_code: string | null;
  retry_at: string | null;
  events: {
    seq: number;
    stage: string;
    status: string;
    attempt: number;
    recorded_at: string;
    error_code: string | null;
  }[];
};

export function WorkflowProgress({ job }: { job: string }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const cache = useQueryClient();
  const { data, isError } = useQuery<Operation>({
    queryKey: ['operation', user?.id, job],
    queryFn: async () =>
      (await request('/v1/operations/' + encodeURIComponent(job), user!.accessToken)).json(),
    refetchInterval: (q) => (q.state.data?.terminal ? false : 3000),
    staleTime: 0,
  });
  useEffect(() => {
    if (data?.terminal || data?.state === 'review') {
      void cache.invalidateQueries({ queryKey: ['indicator', data.indicator_id] });
      void cache.invalidateQueries({ queryKey: ['indicators'] });
      void cache.invalidateQueries({ queryKey: ['alerts'] });
    }
  }, [cache, data?.terminal, data?.state, data?.indicator_id]);
  const label = (key: string) => t('operation.' + key, { defaultValue: key.replaceAll('_', ' ') });
  return (
    <section className="panel pad stack" data-testid="workflow-progress">
      <h2>{t('lookup.workflowProgress')}</h2>
      <code>{job}</code>
      {isError ? (
        <p role="alert">{t('desk.requestError')}</p>
      ) : !data ? (
        <p>{t('desk.loading')}</p>
      ) : (
        <>
          <div role="status">
            <strong>{label(data.state)}</strong> · {new Date(data.created_at).toLocaleString()}
          </div>
          {data.error_code && <p role="alert">{label(data.error_code)}</p>}
          {data.retry_at && (
            <p>
              {t('operation.retry')} · {new Date(data.retry_at).toLocaleString()}
            </p>
          )}
          <ol>
            {data.events.map((e) => (
              <li key={e.seq}>
                <time dateTime={e.recorded_at}>{new Date(e.recorded_at).toLocaleString()}</time> ·{' '}
                {label(e.stage)}
                {e.status !== e.stage && ' · ' + label(e.status)}
                {e.attempt > 1 && ' #' + e.attempt}
                {e.error_code && ' · ' + label(e.error_code)}
              </li>
            ))}
          </ol>
          <Link className="textlink" to={'/indicators/' + data.indicator_id}>
            {t('desk.full')}
          </Link>
        </>
      )}
    </section>
  );
}
