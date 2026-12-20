import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, FileCheck2, ShieldAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router-dom';
import { traceApi } from '@/api/client';
import type { NoticeDocumentItem } from '@/api/types';
import { useAuth } from '@/auth/auth';
import { canApproveNotice } from '@/auth/rbac';
import { Badge, Button, Card, Input, Textarea } from '@/components/ui';

export function NoticeDrafterPage() {
  const { t } = useTranslation();
  const { user, requireStepUpAuth } = useAuth();
  const [searchParams] = useSearchParams();
  const indicatorId = searchParams.get('indicator') ?? 'ind-sbi-fake';

  const [language, setLanguage] = useState<'en' | 'ta' | 'both'>('both');
  const [addressee, setAddressee] = useState('NIXI .IN Registry Abuse Desk <abuse@nixi.in>');
  const [justification, setJustification] = useState(
    'Based on human-verified findings, the target domain impersonates an Indian regulated entity and solicits UPI deposits via personal mule VPAs.',
  );
  const [draft, setDraft] = useState<{
    action_id: string;
    status: 'draft' | 'final';
    approved_by?: string;
    documents: NoticeDocumentItem[];
  } | null>(null);

  const { data: rec } = useQuery({
    queryKey: ['indicator', indicatorId],
    queryFn: () => traceApi.getIndicator(indicatorId, user?.accessToken),
  });

  const approvalCheck = canApproveNotice(
    user,
    rec?.verified_by ?? null,
    Boolean(rec?.is_whitelisted),
    false,
  );

  const handleGenerateDraft = async () => {
    const res = await traceApi.draftNotice(
      indicatorId,
      { language, justification_facts: justification, actor: user?.id ?? 'usr-analyst-01' },
      user?.accessToken,
    );
    setDraft(res);
  };

  const handleApprove = () => {
    if (!draft) return;
    requireStepUpAuth(() => {
      void traceApi
        .approveNotice(draft.action_id, user?.id ?? 'usr-legal-02', user?.accessToken)
        .then((res) => setDraft(res));
    });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">{t('notice.title')}</h1>
        <p className="text-sm text-slate-400">{t('notice.subtitle')}</p>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Card className="space-y-4 p-5">
          <div>
            <label className="mb-1 block text-xs text-slate-400">{t('notice.templateLang')}</label>
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value as 'en' | 'ta' | 'both')}
              className="h-9 w-full rounded-md border border-trace-border bg-trace-bg px-3 text-xs text-slate-100"
            >
              <option value="en">{t('notice.langEn')}</option>
              <option value="ta">{t('notice.langTa')}</option>
              <option value="both">{t('notice.langBoth')}</option>
            </select>
          </div>

          <div>
            <label className="mb-1 block text-xs text-slate-400">{t('notice.addressee')}</label>
            <Input value={addressee} onChange={(e) => setAddressee(e.target.value)} />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-amber-300">
              {t('notice.justificationLabel')}
            </label>
            <Textarea
              className="border-amber-500/40 bg-amber-500/5"
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
            />
            <p className="mt-1 text-[11px] text-slate-400">{t('notice.justificationHint')}</p>
          </div>

          {!approvalCheck.allowed && approvalCheck.reasonKey && (
            <div
              data-testid="notice-blocked-reason"
              className="flex items-center gap-2 rounded border border-amber-500/40 bg-amber-500/15 px-3 py-2 text-xs text-amber-200"
            >
              <ShieldAlert className="h-4 w-4 shrink-0" />
              {t(approvalCheck.reasonKey)}
            </div>
          )}

          <div className="flex flex-wrap gap-2">
            <Button data-testid="generate-notice-btn" onClick={() => void handleGenerateDraft()}>
              <FileCheck2 className="h-4 w-4" />
              {t('notice.generateDraft')}
            </Button>
            <Button
              variant="success"
              data-testid="approve-notice-btn"
              disabled={!draft || !approvalCheck.allowed || draft.status === 'final'}
              onClick={handleApprove}
            >
              {t('notice.approveFinal')}
            </Button>
          </div>
        </Card>

        <Card className="space-y-4 p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">{t('notice.preview')}</h2>
            {draft && (
              <Badge
                data-testid="notice-status-badge"
                className={
                  draft.status === 'final'
                    ? 'border-emerald-500/40 bg-emerald-500/20 text-emerald-300'
                    : 'border-amber-500/40 bg-amber-500/20 text-amber-300'
                }
              >
                {draft.status === 'final' ? t('notice.statusFinal') : t('notice.statusDraft')}
              </Badge>
            )}
          </div>

          <div className="rounded border border-trace-border bg-trace-bg p-4 text-xs leading-relaxed text-slate-200">
            <div className="font-bold text-slate-100">
              TAMIL NADU POLICE — CYBER CRIME WING (SEC 79(3)(b) IT ACT, 2000)
            </div>
            <div className="mt-1 text-slate-300">தமிழ்நாடு காவல்துறை — சைபர் குற்றப் பிரிவு</div>
            <div className="mt-3">
              <strong>To:</strong> {addressee}
            </div>
            <div>
              <strong>Target URL:</strong> <span className="trace-mono">{rec?.url}</span>
            </div>
            <div>
              <strong>Verified By:</strong> {rec?.verified_by || 'Pending'}
            </div>
            <p className="mt-3 rounded border border-trace-border bg-trace-surface p-2.5">
              {justification}
            </p>
          </div>

          {draft && (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-300">
                {t('notice.evidenceAnnex')}
              </div>
              {draft.documents.map((doc) => (
                <div
                  key={doc.document_id}
                  className="flex items-center justify-between rounded border border-trace-border bg-trace-bg px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-medium text-slate-100">{doc.format.toUpperCase()}</span>
                    <span className="ml-2 trace-mono text-[11px] text-slate-400">
                      {doc.sha256.slice(0, 12)}… ({doc.version})
                    </span>
                  </div>
                  <Button variant="outline" size="sm">
                    <Download className="h-3 w-3" />
                    {doc.format.includes('pdf') ? t('notice.downloadPdf') : t('notice.downloadDocx')}
                  </Button>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
