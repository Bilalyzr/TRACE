import { checkedBlob } from '@/lib/evidence';
import { usePermissions } from '@/auth/access';
import { request, traceApi } from '@/api/client';
import { noteSchema } from '@/lib/validation';
import { demo } from '@/lib/mode';
import { defang } from '@/lib/utils';
import { save, jsonFile } from '@/lib/download';
import { useLocation, useSearchParams } from 'react-router-dom';
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, CheckCircle2, Download, FileCheck2, Lock, Minus, ShieldAlert, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { NoticeDocumentItem } from '@/api/types';
import { useAuth } from '@/auth/auth';
import { canApproveNotice } from '@/auth/rbac';
import { Badge, Button, Card, Textarea } from '@/components/ui';

const APPENDIX_B_FIELDS = [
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
] as const;

export function NoticeDrafterPage() {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const { user, requireStepUpAuth } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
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
    generated_by_me?: boolean;
    documents: NoticeDocumentItem[];
  };

  const [local, setDraft] = useState<Saved | null>(() =>
    demo && user ? traceApi.demoDraft(selected, user.id) : null,
  );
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
    setSearchParams(id ? { action: id } : {});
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
    draft?.generated_by_me,
  );

  const [bsa, setBsa] = useState(true);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);

  const check = useQuery<{
    ready: boolean;
    blockers?: string[];
    fields: { field: string; ok: boolean }[];
  }>({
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
    verified_category: rec?.fraud_type_verified,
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
    Boolean(rec.pending_reassessment && rec.review_freshness && rec.review_freshness !== 'current') ||
    (rec.is_whitelisted && !approved) ||
    (demo
      ? Object.values(known).some((v) => !v)
      : !check.data?.ready || check.isFetching || check.isError || !!action);

  if (!demo) for (const item of check.data?.fields ?? []) known[item.field] = item.ok;
  const checklistMissing = Object.entries(known).some(([, v]) => !v);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setFailed(null);
    try {
      await fn();
    } catch (err) {
      setFailed(err instanceof Error && err.message ? err.message : t('desk.requestError'));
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
    if (demo) setDraft({ ...res, generated_by_me: true });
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
    <div className="space-y-4">
      <div className="spread border-b border-[var(--line)] pb-3">
        <div>
          <h1>{t('notice.title')}</h1>
          <p className="meta mt-0.5">{t('notice.subtitle')}</p>
        </div>
        <div className="actions">
          {action && (
            <Button variant="outline" size="sm" onClick={() => open('')}>
              {t('notice.newDraft')}
            </Button>
          )}
          <select
            disabled={busy}
            aria-label={t('desk.choose')}
            value={indicatorId}
            className="min-w-[260px]"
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
        </div>
      </div>

      {inbox.data && !!inbox.data.items.length && (
        <Card className="pad actions justify-between">
          <div className="actions">
            <span className="micro-label">
              {t('notice.pendingApprovals')} ({inbox.data.count})
            </span>
            {inbox.data.items.map((item) => (
              <Button
                key={item.action_id}
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() => open(item.action_id)}
              >
                {t('notice.reviewAction')} {item.action_id}
              </Button>
            ))}
          </div>
          <div className="actions">
            {offset > 0 && (
              <Button size="sm" variant="outline" onClick={() => setOffset(offset - 20)}>
                {t('notice.previousPage')}
              </Button>
            )}
            {offset + 20 < inbox.data.count && (
              <Button size="sm" variant="outline" onClick={() => setOffset(offset + 20)}>
                {t('notice.nextPage')}
              </Button>
            )}
          </div>
        </Card>
      )}

      {(saved.isError || inbox.isError || check.isError || registry.isError || isError) && (
        <p role="alert" className="message danger">
          {t('desk.requestError')}
        </p>
      )}

      {rec && (
        <div
          className={`status-block ${rec.human_verification_status === 'confirmed' ? 'low' : 'high'}`}
        >
          {rec.human_verification_status === 'confirmed' ? (
            <CheckCircle2 size={18} className="sb-icon" />
          ) : (
            <ShieldAlert size={18} className="sb-icon" />
          )}
          <div className="sb-body">
            <span className="sb-title">
              {t('notice.verificationStatus')}:{' '}
              {t('desk.' + rec.human_verification_status, {
                defaultValue: rec.human_verification_status,
              })}
            </span>
            <span className="sb-text">
              {rec.human_verification_status === 'confirmed'
                ? t('notice.confirmedReady')
                : t('notice.notConfirmed')}
            </span>
            {rec.verified_by && (
              <span className="sb-ref">{t('notice.verifiedByLabel', { name: rec.verified_by })}</span>
            )}
          </div>
        </div>
      )}

      {rec?.is_whitelisted && (
        <div className="message hold">
          <ShieldAlert size={16} />
          <span className="flex-1">
            {approved ? t('desk.saved') : t('notice.blocked.whitelist')}
          </span>
          {!approved &&
            !demo &&
            user?.roles.includes('supervisor') &&
            rec.assessment_id &&
            rec.human_verification_status === 'confirmed' && (
              <Button
                size="sm"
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

      <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
        {/* Left: Statutory Parameters, Justification & 20-Placeholder Completeness Checklist */}
        <Card className="pad space-y-4 xl:col-span-6" onChange={() => setDraft(null)}>
          <fieldset disabled={!!action && !demo} hidden={!!action && !demo} className="space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label>
                {t('notice.templateLang')}
                <select
                  disabled={busy}
                  value={language}
                  onChange={(e) => setLanguage(e.target.value as 'en' | 'ta' | 'both')}
                >
                  <option value="en">{t('notice.langEn')}</option>
                  <option value="ta">{t('notice.langTa')}</option>
                  <option value="both">{t('notice.langBoth')}</option>
                </select>
              </label>

              <label>
                {t('notice.addressee')}
                <select
                  id="notice-addressee"
                  disabled={busy}
                  value={addressee}
                  onChange={(e) => setAddressee(e.target.value)}
                >
                  {['registrar', 'intermediary', 'hosting'].map((a) => (
                    <option key={a}>{a}</option>
                  ))}
                </select>
              </label>
            </div>

            <label className="row text-xs font-medium">
              <input
                type="checkbox"
                disabled={busy}
                checked={bsa}
                onChange={(e) => setBsa(e.target.checked)}
              />
              BSA 2023 Electronic-Evidence Certificate
            </label>

            <div className="rounded-md border border-[var(--info-edge)] bg-[var(--info-bg)] p-3">
              <label className="font-semibold text-[var(--navy)]">
                {t('notice.justificationLabel')}
                <Textarea
                  id="notice-justification"
                  className="mt-1.5"
                  disabled={busy}
                  value={justification}
                  onChange={(e) => setJustification(e.target.value)}
                />
              </label>
              <p className="mt-1.5 text-[11px] text-[var(--slate)]">{t('notice.justificationHint')}</p>
            </div>
          </fieldset>

          {!demo && (draft?.status === 'draft' || rec?.is_whitelisted) && (
            <label>
              {t('notice.decisionReason')}
              <Textarea maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
            </label>
          )}

          {/* 20-Placeholder Appendix B Completeness Checklist — plain labels,
              editable missing fields link to their input */}
          <div className="space-y-2.5 rounded-md border border-[var(--line)] bg-[var(--canvas)] p-3">
            <div className="spread">
              <span className="micro-label text-[var(--ink)]">{t('desk.checklist')} · 20</span>
              <span className={`pill ${checklistMissing ? 'high' : 'low'}`}>
                {checklistMissing ? t('notice.checklistIncomplete') : t('notice.checklistComplete')}
              </span>
            </div>
            <div className="checklist-grid">
              {APPENDIX_B_FIELDS.map((k) => {
                const present = !!known[k];
                const tracked = k in known;
                const tone = present ? 'low' : tracked ? 'critical' : 'info';
                const Icon = present ? Check : tracked ? X : Minus;
                const focusId =
                  k === 'justification_facts'
                    ? 'notice-justification'
                    : k === 'addressee_role'
                      ? 'notice-addressee'
                      : '';
                const body = (
                  <>
                    <span className="check-ic">
                      <Icon size={13} />
                    </span>
                    <span className="check-text">
                      <span className="check-label">{t('appendixB.' + k)}</span>
                      <span className="check-code">{k}</span>
                    </span>
                  </>
                );
                return focusId && !present ? (
                  <button
                    key={k}
                    type="button"
                    className={`check-item ${tone}`}
                    title={t('notice.checklistFocusHint')}
                    onClick={() => {
                      const el = document.getElementById(focusId);
                      el?.focus();
                      el?.scrollIntoView({ block: 'center', behavior: 'smooth' });
                    }}
                  >
                    {body}
                  </button>
                ) : (
                  <div key={k} className={`check-item ${tone}`} title={t('appendixB.' + k)}>
                    {body}
                  </div>
                );
              })}
            </div>
            <p className="meta">{t('notice.checklistDerivedHint')}</p>
          </div>

          {failed && (
            <p role="alert" className="message danger">
              {failed}
            </p>
          )}
          {!demo && !!check.data?.blockers?.length && (
            <p role="alert" className="message high">
              {t('notice.blocked')}: {check.data.blockers.join(', ')}
            </p>
          )}

          {!approvalCheck.allowed && approvalCheck.reasonKey && (
            <div data-testid="notice-blocked-reason" className="message high">
              <Lock className="h-4 w-4 shrink-0" />
              <span>{t(approvalCheck.reasonKey)}</span>
            </div>
          )}

          <div className="flex flex-wrap gap-2 pt-1">
            <Button
              data-testid="generate-notice-btn"
              disabled={blocked}
              onClick={() => void run(handleGenerateDraft)}
            >
              <FileCheck2 size={14} />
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

        {/* Right: A4 Paper Document Preview & Evidence Annex */}
        <Card className="pad space-y-4 xl:col-span-6">
          <div className="spread">
            <h2>{t('notice.preview')}</h2>
            {draft && (
              <Badge
                data-testid="notice-status-badge"
                className={draft.status === 'final' ? 'low' : 'high'}
              >
                {draft.status === 'final' && <CheckCircle2 size={11} />}
                {draft.status === 'final' ? t('notice.statusFinal') : t('notice.statusDraft')}
              </Badge>
            )}
          </div>

          {!demo && draft && (
            <p className="font-forensic text-xs text-[var(--slate)]">
              {t('notice.savedVersion')} {draft.version} · {t('notice.reviewFiles')}
            </p>
          )}

          {(demo || !draft) && (
            <div className="paper">
              <div className="border-b border-[var(--line)] pb-3">
                <div className="text-xs font-semibold tracking-wider text-[var(--navy)]">
                  TAMIL NADU POLICE — CYBER CRIME WING (SEC 79(3)(b) IT ACT, 2000)
                </div>
                <div className="mt-0.5 text-xs text-[var(--slate)]">
                  தமிழ்நாடு காவல்துறை — சைபர் குற்றப் பிரிவு
                </div>
              </div>
              <div className="mt-3 space-y-1.5 text-xs">
                <div>
                  <strong>To:</strong> <span className="font-forensic">{addressee}</span>
                </div>
                <div>
                  <strong>Target URL:</strong>{' '}
                  <span className="font-forensic">{defang(rec?.url ?? '')}</span>
                </div>
                <div>
                  <strong>Verified By:</strong>{' '}
                  <span className="font-forensic">{rec?.verified_by || 'Pending'}</span>
                </div>
              </div>
              <p className="mt-4 rounded border border-[var(--line)] bg-[var(--canvas)] p-3 text-xs leading-relaxed">
                {justification}
              </p>
            </div>
          )}

          {draft && (
            <div className="space-y-2.5">
              <div className="spread">
                <span className="micro-label">{t('notice.evidenceAnnex')}</span>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => jsonFile(draft.documents, 'document-hashes')}
                >
                  {t('notice.documentHashes')} · SHA-256
                </Button>
              </div>

              {!demo && annexDoc && (
                <section className="space-y-2 rounded-md border border-[var(--line)] bg-[var(--stone)] p-3">
                  <strong className="text-xs">{t('notice.artifactHashes')} · SHA-256</strong>
                  {annex.isError && <p role="alert">{t('desk.requestError')}</p>}
                  {annex.data?.capture.artifacts.map((a) => (
                    <div className="text-xs" key={a.id}>
                      <span className="font-medium">{a.kind}</span>
                      <code className="font-forensic block break-all text-[11px] text-[var(--slate)]">
                        {a.sha256}
                      </code>
                    </div>
                  ))}
                </section>
              )}

              {draft.documents.map((doc) => (
                <div
                  key={doc.document_id}
                  className="spread rounded-md border border-[var(--line)] bg-[var(--canvas)] px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-semibold text-[var(--ink)]">{doc.format.toUpperCase()}</span>
                    <span className="font-forensic ml-2 text-[11px] text-[var(--slate)]">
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
                    <Download size={12} />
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
