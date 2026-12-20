import { useState } from 'react';
import { CheckCircle2, Loader2, Search } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Button, Card, Input } from '@/components/ui';

const STAGES = [
  'lookup.stageResolve',
  'lookup.stageCollect',
  'lookup.stageAnalyze',
  'lookup.stageScore',
  'lookup.stageReview',
];

export function LookupPage() {
  const { t } = useTranslation();
  const [query, setQuery] = useState('');
  const [activeStage, setActiveStage] = useState<number>(-1);
  const [workflowId, setWorkflowId] = useState<string | null>(null);

  const runLookup = () => {
    if (!query.trim()) return;
    setWorkflowId(`manual-lookup-${Date.now()}`);
    setActiveStage(0);
    STAGES.forEach((_, idx) => {
      window.setTimeout(() => setActiveStage(idx + 1), (idx + 1) * 350);
    });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">{t('lookup.title')}</h1>
        <p className="text-sm text-slate-400">{t('lookup.subtitle')}</p>
      </div>

      <Card className="p-6">
        <div className="flex flex-col gap-3 sm:flex-row">
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('lookup.placeholder')}
            onKeyDown={(e) => e.key === 'Enter' && runLookup()}
          />
          <Button onClick={runLookup}>
            <Search className="h-4 w-4" />
            {t('lookup.submit')}
          </Button>
        </div>
      </Card>

      {workflowId && (
        <Card className="p-6">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">{t('lookup.workflowProgress')}</h2>
            <span className="trace-mono text-xs text-sky-300">{workflowId}</span>
          </div>
          <div className="space-y-3">
            {STAGES.map((stageKey, idx) => {
              const done = activeStage > idx;
              const current = activeStage === idx;
              return (
                <div
                  key={stageKey}
                  className="flex items-center gap-3 rounded border border-trace-border bg-trace-bg px-4 py-3 text-sm"
                >
                  {done ? (
                    <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  ) : current ? (
                    <Loader2 className="h-4 w-4 animate-spin text-sky-400" />
                  ) : (
                    <div className="h-4 w-4 rounded-full border border-slate-600" />
                  )}
                  <span className={done ? 'text-emerald-300' : 'text-slate-200'}>
                    {t(stageKey)}
                  </span>
                </div>
              );
            })}
          </div>
        </Card>
      )}
    </div>
  );
}
