import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { request } from '@/api/client';
import { useAuth } from '@/auth/auth';
import { Button, Input } from '@/components/ui';

type Match = { id: string; category: string; reported_at: string; indicator_ids: string[] };
type Results = { items: Match[]; truncated: boolean };

function ComplaintResult({ item, close }: { item: Match; close?: () => void }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [value, setValue] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  useEffect(() => {
    if (value === undefined) return;
    const timer = setTimeout(() => setValue(undefined), 30000);
    return () => clearTimeout(timer);
  }, [value]);
  async function reveal() {
    if (value !== undefined) {
      setValue(undefined);
      return;
    }
    setBusy(true);
    setError(false);
    try {
      const data = await (
        await request('/v1/complaints/' + item.id + '/victim-pii', user!.accessToken)
      ).json();
      setValue(data.victim_pii ?? t('desk.unavailable'));
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <article className="panel pad stack" data-testid="complaint-result">
      <strong>{item.category}</strong>
      <time dateTime={item.reported_at}>{new Date(item.reported_at).toLocaleString()}</time>
      {item.indicator_ids.map((id, i) => (
        <Link className="textlink" key={id} onClick={close} to={'/indicators/' + id}>
          {t('desk.full')} {i + 1}
        </Link>
      ))}
      <div>
        {t('lookup.victim')} · {value ?? '••••'}
      </div>
      {user?.roles.includes('supervisor') && (
        <Button disabled={busy} onClick={() => void reveal()}>
          {t(value === undefined ? 'lookup.reveal' : 'lookup.mask')}
        </Button>
      )}
      {error && <p role="alert">{t('desk.requestError')}</p>}
    </article>
  );
}

// Keep the reference and temporary reveal out of router history and query caches.
export function ComplaintSearch({ term, close }: { term?: string; close?: () => void }) {
  const { user } = useAuth();
  const { t } = useTranslation();
  const [input, setInput] = useState('');
  const [result, setResult] = useState<Results>();
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  const reference = (term ?? input).trim();
  async function search() {
    if (!reference || reference.length > 128 || busy) return;
    setResult(undefined);
    setBusy(true);
    setError(false);
    try {
      const response = await request('/v1/complaints/search', user!.accessToken, 'POST', { reference });
      setResult(await response.json());
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="stack">
      <form
        autoComplete="off"
        className="actions"
        onSubmit={(e) => {
          e.preventDefault();
          void search();
        }}
      >
        {term === undefined && (
          <Input
            aria-label={t('lookup.complaint')}
            placeholder={t('lookup.complaint')}
            maxLength={128}
            disabled={busy}
            value={input}
            onChange={(e) => {
              setInput(e.target.value);
              setResult(undefined);
              setError(false);
            }}
          />
        )}
        <Button disabled={busy || !reference || reference.length > 128}>{t('lookup.search')}</Button>
      </form>
      {busy && <p role="status">{t('desk.loading')}</p>}
      {error && <p role="alert">{t('desk.requestError')}</p>}
      {result?.items.length === 0 && <p role="status">{t('lookup.absent')}</p>}
      {result?.truncated && <p>{t('lookup.limited')}</p>}
      {result?.items.map((item) => (
        <ComplaintResult key={item.id} item={item} close={close} />
      ))}
    </section>
  );
}
