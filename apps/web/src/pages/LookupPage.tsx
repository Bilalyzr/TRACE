import { ComplaintSearch } from '@/components/ComplaintSearch';
import { WorkflowProgress } from '@/components/WorkflowProgress';
import { usePermissions } from '@/auth/access';
import { useState } from 'react';
import { useSearchParams, Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useMutation } from '@tanstack/react-query';
import { ArrowRight, Search } from 'lucide-react';
import { request, traceApi } from '@/api/client';
import { useAuth } from '@/auth/auth';
import { demo } from '@/lib/mode';
import { lookupSchema } from '@/lib/validation';
import { Button, Card, Input } from '@/components/ui';
import { State } from '@/components/Shared';

const PIPELINE_STEPS = [
  'lookup.stageResolve',
  'lookup.stageCollect',
  'lookup.stageAnalyze',
  'lookup.stageScore',
  'lookup.stageReview',
] as const;

export function LookupPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const token = user!.accessToken;
  const [params, setParams] = useSearchParams();
  const job = params.get('job');
  const { can } = usePermissions();
  const [query, setQuery] = useState<string>('');
  const parsed = lookupSchema.safeParse(query);
  const valid = parsed.success && (demo || ['url', 'domain'].includes(parsed.data.indicator_type));

  const lookup = useMutation({
    onSuccess: (data) => {
      if (!demo && data.job_id) setParams({ job: data.job_id }, { replace: true });
    },
    mutationFn: async () => {
      const data = lookupSchema.parse(query);
      if (demo) {
        const item = (await traceApi.listIndicators({}, token)).find(
          (r) => r.canonical_value.toLowerCase() === data.value.toLowerCase(),
        );
        return { indicator_id: item?.id, job_id: '' };
      }
      return (await (await request('/v1/indicators/lookup', token, 'POST', data)).json()) as {
        indicator_id: string;
        job_id: string;
      };
    },
  });

  const id = lookup.data?.indicator_id;
  const activeStep = lookup.isPending ? 1 : id ? 4 : job ? 2 : -1;

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div className="border-b border-[var(--line)] pb-3">
        <h1>{t('lookup.title')}</h1>
        <p className="meta mt-0.5">{t('lookup.subtitle')}</p>
      </div>

      {/* Centered Forensic Lookup Card */}
      <Card className="pad space-y-4">
        <form
          className="flex flex-wrap items-center gap-2.5"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) {
              setParams({}, { replace: true });
              lookup.mutate();
            }
          }}
        >
          <div className="relative min-w-[240px] flex-1">
            <Search
              size={15}
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[var(--muted)]"
            />
            <Input
              className="font-forensic pl-9"
              maxLength={2048}
              placeholder={t('lookup.placeholder')}
              aria-label={t('lookup.title')}
              value={query}
              disabled={lookup.isPending}
              onChange={(e) => {
                lookup.reset();
                setQuery(e.target.value);
              }}
            />
          </div>
          {parsed.success && (
            <span className="pill info font-forensic">{parsed.data.indicator_type}</span>
          )}
          <Button disabled={!valid || lookup.isPending}>{t('lookup.submit')}</Button>
        </form>

        {query && !valid && <p className="text-xs text-[var(--critical)]">{t('desk.invalid')}</p>}

        {/* Horizontal Temporal Pipeline Stepper */}
        <div className="border-t border-[var(--line)] pt-3">
          <div className="micro-label mb-2">{t('lookup.workflowProgress')}</div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-5">
            {PIPELINE_STEPS.map((key, idx) => {
              const reached = activeStep >= idx;
              return (
                <div
                  key={key}
                  className={`rounded border px-2.5 py-2 text-[11px] font-medium ${
                    reached
                      ? 'border-[var(--navy)] bg-[var(--tint)] text-[var(--navy)]'
                      : 'border-[var(--line)] bg-[var(--canvas)] text-[var(--muted)]'
                  }`}
                >
                  <div className="font-forensic text-[10px]">0{idx + 1}</div>
                  <div className="mt-0.5 leading-snug">{t(key)}</div>
                </div>
              );
            })}
          </div>
        </div>

        <State error={lookup.error} loading={lookup.isPending} empty={lookup.isSuccess && !id} />
        {!demo && job && <WorkflowProgress job={job} />}
        {demo && id && (
          <div className="flex items-center justify-between rounded border border-[var(--low-edge)] bg-[var(--low-bg)] px-3 py-2 text-xs">
            <span className="font-forensic text-[var(--low)]">{id}</span>
            <Link className="textlink" to={'/indicators/' + id}>
              {t('desk.full')} <ArrowRight size={13} />
            </Link>
          </div>
        )}
      </Card>

      {!demo && can('case:read') && (
        <Card className="pad space-y-3">
          <h2>{t('lookup.complaint')}</h2>
          <ComplaintSearch />
        </Card>
      )}
    </div>
  );
}
