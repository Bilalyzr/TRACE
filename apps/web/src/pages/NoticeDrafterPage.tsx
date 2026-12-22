import { checkedBlob } from '@/lib/evidence';
import { usePermissions } from '@/auth/access';
import { request } from '@/api/client';
import { noteSchema } from '@/lib/validation';
import { demo } from '@/lib/mode';
import { defang } from '@/lib/utils';
import { save, jsonFile } from '@/lib/download';
import { useLocation } from 'react-router-dom';
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileCheck2, ShieldAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router-dom';
import { traceApi } from '@/api/client';
import type { NoticeDocumentItem } from '@/api/types';
import { useAuth } from '@/auth/auth';
import { canApproveNotice } from '@/auth/rbac';
import { Badge, Button, Card, Textarea } from '@/components/ui';

export function NoticeDrafterPage() {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const { user, requireStepUpAuth } = useAuth();
  const [searchParams, setSearch] = useSearchParams();
  const location = useLocation();
  const [chosen, setChosen] = useState('');
  const registry = useQuery({
    queryKey: ['indicators', 'risk'],
    queryFn: () => traceApi.listIndicators({ sort_by: 'risk' }, user?.accessToken),
  });
  const selected =
    chosen ||
    searchParams.get('indicator') ||
    location.state?.indicator ||
    (demo ? (searchParams.get('indicator') ?? 'ind-sbi-fake') : '');

  const [language, setLanguage] = useState<'en' | 'ta' | 'both'>('both');
  const [addressee, setAddressee] = useState('registrar');
  const [justification, setJustification] = useState(
    demo
      ? 'Based on human-verified findings, the target domain impersonates an Indian regulated entity and solicits UPI deposits via personal mule VPAs.'
      : '',
  );
  type Saved = {
    version?: string;
    indicator_id?: string;
    verification_id?: string;
    override_id?: number | null;
    action_id: string;
    status: 'draft' | 'final';
    approved_by?: string;
    documents: NoticeDocumentItem[];
  };
  const [local, setDraft] = useState<Saved | null>(null);
  const [offset, setOffset] = useState(0);
  const [reason, setReason] = useState('');
  const cache = useQueryClient();
  const action = searchParams.get('action');
  const inbox = useQuery({
    queryKey: ['pending-notices', user?.id, offset],
    enabled: !demo && can('notice:approve'),
    queryFn: () => traceApi.pending(user!.accessToken, offset),
  });
  const saved = useQuery<Saved>({
    queryKey: ['saved-notice', action, user?.id],
    enabled: !demo && !!action,
    queryFn: async () =>
      (await request('/v1/notices/' + encodeURIComponent(action!), user!.accessToken)).json(),
  });
  const draft = demo ? local : saved.data;
  const annexDoc = draft?.documents.find((doc) => doc.format === 'annex_json');
  const annex = useQuery<{
    capture: { manifest_sha256: string; artifacts: { id: string; kind: string; sha256: string }[] };
  }>({
    queryKey: ['notice-annex', user?.id, draft?.version, annexDoc?.document_id],
    enabled: !demo && !!annexDoc && !!draft?.version,
    queryFn: async () => {
      const blob = await checkedBlob(
        await request('/v1/documents/' + annexDoc!.document_id, user!.accessToken),
        annexDoc!.sha256,
        'application/json',
      );
      const data = JSON.parse(await blob.text());
      if (data.action_id !== draft?.action_id || data.version !== draft?.version)
        throw Error('Annex version mismatch');
      return data;
    },
  });
  const indicatorId = draft?.indicator_id || selected;
  function open(id: string) {
    setReason('');
    setSearch(id ? { action: id } : {});
  }

  const { data: rec, isError } = useQuery({
    queryKey: ['indicator', indicatorId],
    enabled: !!indicatorId,
    queryFn: () => traceApi.getIndicator(indicatorId, user?.accessToken),
  });

  const approved = !!rec?.override_id;
  const approvalCheck = canApproveNotice(
    user,
    rec?.verified_by ?? null,
    Boolean(rec?.is_whitelisted),
    approved,
  );

  const [bsa, setBsa] = useState(true),
    [busy, setBusy] = useState(false),
    [failed, setFailed] = useState(false);
  const check = useQuery<{ ready: boolean; fields: { field: string; ok: boolean }[] }>({
    queryKey: [
      'preflight',
      indicatorId,
      rec?.verification_id,
      rec?.override_id,
      language,
      addressee,
      justification,
      bsa,
    ],
    enabled: !demo && !!rec && !action && can('action:draft'),
    queryFn: async () =>
      (
        await request('/v1/actions/' + indicatorId + '/preflight', user!.accessToken, 'POST', {
          language,
          addressee_kind: addressee,
          justification_facts: justification,
          include_bsa_certificate: bsa,
        })
      ).json(),
    refetchInterval: 30000,
  });
  const reasonMissing = !demo && reason.trim().length < 5;
  const facts = noteSchema.safeParse(justification);
  const known: Record<string, unknown> = {
    verified_category: rec?.website_type_verified,
    evidence_hashes: rec?.evidence_artefact_count,
    url: rec?.url,
    final_url: rec?.final_url,
    domain: rec?.domain,
    addressee_role: addressee,
    justification_facts: facts.success && facts.data,
    complaint_refs: rec?.complaint_ids?.length,
    capture_timestamps: rec?.captured_at,
    legal_provision: true,
  };
  const blocked =
    busy ||
    !rec ||
    rec.human_verification_status !== 'confirmed' ||
    (rec.is_whitelisted && !approved) ||
    (demo
      ? Object.values(known).some((v) => !v)
      : !check.data?.ready || check.isFetching || check.isError || !!action);
  if (!demo) for (const item of check.data?.fields ?? []) known[item.field] = item.ok;
  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setFailed(false);
    try {
      await fn();
    } catch {
      setFailed(true);
    } finally {
      if (!demo)
        await Promise.all(
          ['indicator', 'pending-notices', 'saved-notice', 'preflight'].map((key) =>
            cache.invalidateQueries({ queryKey: [key] }),
          ),
        );
      setBusy(false);
    }
  }
  const handleGenerateDraft = async () => {
    const res = await traceApi.draftNotice(
      indicatorId,
      {
        language,
        addressee_kind: addressee,
        include_bsa_certificate: bsa,
        justification_facts: justification,
        actor: user?.id ?? 'usr-analyst-01',
      },
      user?.accessToken,
    );
    if (demo) setDraft(res);
    else open(res.action_id);
  };

  const handleApprove = () => {
    if (!draft) return;
    requireStepUpAuth(
      (token) =>
        void run(async () =>
          setDraft(
            await traceApi.approveNotice(draft.action_id, user!.id, draft.version, reason.trim(), token),
          ),
        ),
    );
  };

  return (
    <div className="stack">
      <div>
        <h1 className=" text-inherit">{t('notice.title')}</h1>
        <p className="text-sm text-[var(--slate)]">{t('notice.subtitle')}</p>
      </div>
      <div className="actions">
        {inbox.data && (
          <section aria-label={t('notice.pendingApprovals')}>
            <h2>
              {t('notice.pendingApprovals')} ({inbox.data.count})
            </h2>
            {inbox.data.items.map((item) => (
              <Button key={item.action_id} disabled={busy} onClick={() => open(item.action_id)}>
                {t('notice.reviewAction')} {item.action_id}
              </Button>
            ))}
            {offset > 0 && (
              <Button onClick={() => setOffset(offset - 20)}>{t('notice.previousPage')}</Button>
            )}
            {offset + 20 < inbox.data.count && (
              <Button onClick={() => setOffset(offset + 20)}>{t('notice.nextPage')}</Button>
            )}
          </section>
        )}
        {(saved.isError || inbox.isError || check.isError) && (
          <p role="alert">{t('desk.requestError')}</p>
        )}
        {action && <Button onClick={() => open('')}>{t('notice.newDraft')}</Button>}
        <select
          disabled={busy}
          aria-label={t('desk.choose')}
          value={indicatorId}
          onChange={(e) => {
            open('');
            setChosen(e.target.value);
            setDraft(null);
            setJustification('');
          }}
        >
          <option value="">{t('desk.choose')}</option>
          {registry.data?.map((i) => (
            <option value={i.id} key={i.id}>
              {defang(i.canonical_value)}
            </option>
          ))}
        </select>
        {(registry.isError || isError) && <p role="alert">{t('desk.requestError')}</p>}
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Card className="space-y-4 p-5" onChange={() => setDraft(null)}>
          <fieldset disabled={!!action && !demo} hidden={!!action && !demo} className="space-y-4">
            <div>
              <label className="mb-1 block text-xs text-[var(--slate)]">
                {t('notice.templateLang')}
              </label>
              <select
                disabled={busy}
                value={language}
                onChange={(e) => setLanguage(e.target.value as 'en' | 'ta' | 'both')}
                className="h-9 w-full rounded-md border border-trace-border bg-trace-bg px-3 text-xs text-inherit"
              >
                <option value="en">{t('notice.langEn')}</option>
                <option value="ta">{t('notice.langTa')}</option>
                <option value="both">{t('notice.langBoth')}</option>
              </select>
            </div>

            <div>
              <label className="mb-1 block text-xs text-[var(--slate)]">{t('notice.addressee')}</label>
              <select disabled={busy} value={addressee} onChange={(e) => setAddressee(e.target.value)}>
                {['registrar', 'intermediary', 'hosting'].map((a) => (
                  <option key={a}>{a}</option>
                ))}
              </select>
              <label>
                <input
                  type="checkbox"
                  disabled={busy}
                  checked={bsa}
                  onChange={(e) => setBsa(e.target.checked)}
                />{' '}
                BSA 2023
              </label>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-[var(--fg)] high">
                {t('notice.justificationLabel')}
              </label>
              <Textarea
                className=" "
                disabled={busy}
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
              />
              <p className="mt-1 text-[11px] text-[var(--slate)]">{t('notice.justificationHint')}</p>
            </div>
          </fieldset>
          {!demo && (draft?.status === 'draft' || rec?.is_whitelisted) && (
            <label>
              {t('notice.decisionReason')}
              <Textarea maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
            </label>
          )}
          {rec?.is_whitelisted && (
            <div className="message hold">
              {approved ? t('desk.saved') : t('notice.blocked.whitelist')}
              {!approved &&
                !demo &&
                user?.roles.includes('supervisor') &&
                rec.assessment_id &&
                rec.human_verification_status === 'confirmed' && (
                  <Button
                    disabled={busy || reasonMissing || rec.verified_by === user.id}
                    onClick={() => {
                      const id = rec.assessment_id!;
                      requireStepUpAuth(
                        (token) =>
                          void run(async () => {
                            const result = await (
                              await request(
                                '/v1/assessments/' + id + '/whitelist-override',
                                token,
                                'POST',
                                { reason: reason.trim(), verification_id: rec.verification_id },
                              )
                            ).json();
                            if (result.approved === true) setReason('');
                            else throw Error();
                          }),
                      );
                    }}
                  >
                    {t('desk.authorize')}
                  </Button>
                )}
            </div>
          )}
          <details>
            <summary>{t('desk.checklist')} · 20</summary>
            <p className="meta">{t('desk.server')}</p>
            <div className="grid2">
              {[
                'notice_no',
                'date',
                'issuing_officer',
                'unit',
                'addressee_name',
                'addressee_role',
                'url',
                'final_url',
                'domain',
                'handle',
                'verified_category',
                'justification_template',
                'justification_facts',
                'complaint_refs',
                'capture_timestamps',
                'evidence_hashes',
                'evidence_annex_ref',
                'legal_provision',
                'compliance_deadline',
                'contact',
              ].map((k) => (
                <code
                  key={k}
                  className={'pill ' + (known[k] ? 'low' : k in known ? 'critical' : 'info')}
                >
                  {known[k] ? '✓' : k in known ? '×' : '…'} {k}
                </code>
              ))}
            </div>
          </details>
          {failed && <p role="alert">{t('desk.requestError')}</p>}
          {!approvalCheck.allowed && approvalCheck.reasonKey && (
            <div
              data-testid="notice-blocked-reason"
              className="flex items-center gap-2 rounded border   px-3 py-2 text-xs text-[var(--fg)] high"
            >
              <ShieldAlert className="h-4 w-4 shrink-0" />
              {t(approvalCheck.reasonKey)}
            </div>
          )}

          <div className="flex flex-wrap gap-2">
            <Button
              data-testid="generate-notice-btn"
              disabled={blocked}
              onClick={() => void run(handleGenerateDraft)}
            >
              <FileCheck2 className="h-4 w-4" />
              {t('notice.generateDraft')}
            </Button>
            <Button
              variant="success"
              data-testid="approve-notice-btn"
              disabled={
                (demo
                  ? blocked
                  : busy ||
                    reasonMissing ||
                    saved.isError ||
                    !annex.data ||
                    !!rec?.blockers?.length ||
                    draft?.verification_id !== rec?.verification_id ||
                    draft?.override_id !== rec?.override_id) ||
                !rec?.verified_by ||
                !draft ||
                !approvalCheck.allowed ||
                draft.status === 'final'
              }
              onClick={handleApprove}
            >
              {t('notice.approveFinal')}
            </Button>
          </div>
        </Card>

        <Card className="space-y-4 p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-inherit">{t('notice.preview')}</h2>
            {draft && (
              <Badge
                data-testid="notice-status-badge"
                className={
                  draft.status === 'final' ? '  text-[var(--fg)] low' : '  text-[var(--fg)] high'
                }
              >
                {draft.status === 'final' ? t('notice.statusFinal') : t('notice.statusDraft')}
              </Badge>
            )}
          </div>

          {!demo && draft && (
            <p>
              {t('notice.savedVersion')} {draft.version} · {t('notice.reviewFiles')}
            </p>
          )}
          {(demo || !draft) && (
            <div className="paper">
              <div className="font-bold text-inherit">
                TAMIL NADU POLICE — CYBER CRIME WING (SEC 79(3)(b) IT ACT, 2000)
              </div>
              <div className="mt-1 text-inherit">தமிழ்நாடு காவல்துறை — சைபர் குற்றப் பிரிவு</div>
              <div className="mt-3">
                <strong>To:</strong> {addressee}
              </div>
              <div>
                <strong>Target URL:</strong> <span className="trace-mono">{defang(rec?.url ?? '')}</span>
              </div>
              <div>
                <strong>Verified By:</strong> {rec?.verified_by || 'Pending'}
              </div>
              <p className="mt-3 rounded border border-trace-border bg-trace-surface p-2.5">
                {justification}
              </p>
            </div>
          )}
          {draft && (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-inherit">
                <Button variant="outline" onClick={() => jsonFile(draft.documents, 'document-hashes')}>
                  {t('notice.documentHashes')} · SHA-256
                </Button>
              </div>
              {!demo && annexDoc && (
                <section className="panel pad stack">
                  <strong>{t('notice.artifactHashes')} · SHA-256</strong>
                  {annex.isError && <p role="alert">{t('desk.requestError')}</p>}
                  {annex.data?.capture.artifacts.map((a) => (
                    <div className="text-xs" key={a.id}>
                      {a.kind}
                      <code className="block break-all trace-mono">{a.sha256}</code>
                    </div>
                  ))}
                </section>
              )}
              {draft.documents.map((doc) => (
                <div
                  key={doc.document_id}
                  className="flex items-center justify-between rounded border border-trace-border bg-trace-bg px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-medium text-inherit">{doc.format.toUpperCase()}</span>
                    <span className="ml-2 trace-mono text-[11px] text-[var(--slate)]">
                      {doc.sha256.slice(0, 12)}… ({doc.version})
                    </span>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={demo || busy}
                    onClick={() =>
                      void run(async () =>
                        save(
                          await checkedBlob(
                            await request('/v1/documents/' + doc.document_id, user!.accessToken),
                            doc.sha256,
                          ),
                          'notice-' +
                            doc.document_id +
                            (doc.format.includes('json')
                              ? '.json'
                              : doc.format.includes('pdf')
                                ? '.pdf'
                                : '.docx'),
                        ),
                      )
                    }
                  >
                    <Download className="h-3 w-3" />
                    {doc.format.includes('json')
                      ? t('notice.evidenceAnnex')
                      : doc.format.includes('pdf')
                        ? t('notice.downloadPdf')
                        : t('notice.downloadDocx')}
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
