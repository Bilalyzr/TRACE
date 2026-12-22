import { ComplaintSearch } from '@/components/ComplaintSearch';
import { WorkflowProgress } from '@/components/WorkflowProgress';
import { usePermissions } from '@/auth/access';
import { useState } from 'react';
import { useSearchParams, Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useMutation } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { request, traceApi } from '@/api/client';
import { useAuth } from '@/auth/auth';
import { demo } from '@/lib/mode';
import { lookupSchema } from '@/lib/validation';
import { Button, Card, Input } from '@/components/ui';
import { State } from '@/components/Shared';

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
  return (
    <div className="stack">
      <div>
        <h1>{t('lookup.title')}</h1>
        <p>{t('lookup.subtitle')}</p>
      </div>
      {!demo && can('case:read') && (
        <Card className="pad stack">
          <h2>{t('lookup.complaint')}</h2>
          <ComplaintSearch />
        </Card>
      )}
      <Card className="pad stack">
        <form
          className="actions"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) {
              setParams({}, { replace: true });
              lookup.mutate();
            }
          }}
        >
          <Search size={18} />
          <Input
            className="trace-mono flex-1 min-w-[180px]"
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
          {parsed.success && <span className="pill info">{parsed.data.indicator_type}</span>}
          <Button disabled={!valid || lookup.isPending}>{t('lookup.submit')}</Button>
        </form>
        {query && !valid && <p>{t('desk.invalid')}</p>}
        <State error={lookup.error} loading={lookup.isPending} empty={lookup.isSuccess && !id} />
        {!demo && job && <WorkflowProgress job={job} />}
        {demo && id && (
          <Link className="textlink" to={'/indicators/' + id}>
            {t('desk.full')}
          </Link>
        )}
      </Card>
    </div>
  );
}
