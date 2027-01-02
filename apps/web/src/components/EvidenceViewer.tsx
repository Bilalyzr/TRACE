import { checkedBlob } from '@/lib/evidence';
import { useEffect, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Maximize2, QrCode } from 'lucide-react';
import { request, traceApi } from '@/api/client';
import { useAuth } from '@/auth/auth';
import { Button } from '@/components/ui';
import { Modal, State } from '@/components/Shared';
import { save } from '@/lib/download';

type Artifact = {
  id: string;
  kind: string;
  sha256: string;
  media_type: string;
  size_bytes: number;
  profile: string | null;
  downloadable: boolean;
  captured_at: string;
};

type Index = {
  capture_id: string;
  manifest_sha256: string;
  profiles: string[];
  artifacts: Artifact[];
  flag_ids: string[];
  qr_ocr_references: { id: string; kind: string; sha256: string }[];
};

type Capture = { capture_id: string; ts: string; profiles: string[]; artifact_refs: string[] };

function CaptureDetails({
  capture,
  citation,
  onSelectEvidenceId,
}: {
  capture: string;
  citation?: string;
  onSelectEvidenceId?: (sha: string) => void;
}) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const token = user!.accessToken;
  const [profile, setProfile] = useState('desktop');
  const [chosen, setChosen] = useState<string>();
  const [textArtifactId, setTextArtifactId] = useState<string>();
  const [followCitation, setFollowCitation] = useState(true);
  const [image, setImage] = useState<{ url: string; blob: Blob }>();
  const [zoomed, setZoomed] = useState(false);

  const index = useQuery<Index>({
    queryKey: ['capture-index', user?.id, capture],
    queryFn: async () => (await request('/v1/evidence/' + capture + '/manifest', token)).json(),
    staleTime: 0,
  });

  const check = useMutation({ mutationFn: () => traceApi.verifyEvidenceCapture(capture, token) });
  const blocked = check.data?.valid === false || index.isError || check.isError;

  const selected =
    index.data?.artifacts.find(
      (a) => a.id === chosen && a.downloadable && a.media_type === 'image/png',
    ) ??
    index.data?.artifacts.find(
      (a) =>
        followCitation &&
        (a.id === citation || a.sha256 === citation) &&
        a.downloadable &&
        a.media_type === 'image/png',
    ) ??
    index.data?.artifacts.find(
      (a) => a.profile === profile && a.downloadable && a.kind.endsWith('_full'),
    ) ??
    index.data?.artifacts.find((a) => a.profile === profile && a.downloadable);

  const preview = useQuery({
    queryKey: ['capture-preview', user?.id, capture, selected?.id],
    enabled: !!selected && !blocked,
    queryFn: async () =>
      checkedBlob(
        await request('/v1/evidence/' + capture + '/artefacts/' + selected!.sha256, token),
        selected!.sha256,
        'image/png',
      ),
    gcTime: 0,
    staleTime: 0,
  });

  const textArtifact =
    index.data?.artifacts.find((a) => a.id === textArtifactId && a.downloadable) ??
    index.data?.artifacts.find(
      (a) =>
        a.downloadable &&
        a.media_type.startsWith('text/') &&
        (a.profile === profile || !a.profile),
    );

  const textPreview = useQuery({
    queryKey: ['capture-text-preview', user?.id, capture, textArtifact?.id],
    enabled: !!textArtifact && !blocked,
    queryFn: async () => {
      const blob = await checkedBlob(
        await request('/v1/evidence/' + capture + '/artefacts/' + textArtifact!.sha256, token),
        textArtifact!.sha256,
        textArtifact!.media_type,
      );
      return (await blob.text()).slice(0, 6000);
    },
    gcTime: 0,
    staleTime: 0,
  });

  const download = useMutation({
    mutationFn: async (a: Artifact) => {
      const blob = await checkedBlob(
        await request('/v1/evidence/' + capture + '/artefacts/' + a.sha256, token),
        a.sha256,
        a.media_type,
      );
      save(blob, a.sha256 + (a.media_type === 'image/png' ? '.png' : '.bin'));
    },
  });

  // Never keep a cached preview visible after a failed access or integrity check.
  const integrityFailed = blocked || preview.isError || textPreview.isError || download.isError;
  useEffect(() => {
    if (!preview.data || integrityFailed) {
      setImage(undefined);
      setZoomed(false);
      return;
    }
    const url = URL.createObjectURL(preview.data);
    setImage({ url, blob: preview.data });
    return () => URL.revokeObjectURL(url);
  }, [preview.data, integrityFailed]);

  return (
    <div className="space-y-3">
      <div className="spread">
        <div className="segment">
          {['desktop', 'mobile'].map((k) => (
            <button
              type="button"
              key={k}
              aria-pressed={profile === k}
              onClick={() => {
                setProfile(k);
                setChosen(undefined);
                setFollowCitation(false);
              }}
            >
              {t('workbench.' + k + 'View')}
            </button>
          ))}
        </div>
        <div className="actions">
          {!integrityFailed && preview.data && image?.blob === preview.data && (
            <Button variant="outline" size="sm" onClick={() => setZoomed(true)}>
              <Maximize2 size={13} />
              {t('workbench.zoomImage')}
            </Button>
          )}
          <Button variant="outline" size="sm" disabled={check.isPending} onClick={() => check.mutate()}>
            {t('auditor.verifyEvidence')}
          </Button>
        </div>
      </div>

      {check.data && (!check.data.valid || !integrityFailed) && (
        <div
          role="status"
          data-testid="capture-verified"
          className={`message ${check.data.valid ? 'low' : 'critical'}`}
        >
          {check.data.valid ? t('common.verified') : t('common.error')} ·{' '}
          <span className="font-forensic">{check.data.artefacts_checked}</span>
        </div>
      )}

      <State
        error={index.error || preview.error || check.error || download.error}
        loading={index.isPending || preview.isFetching}
      />

      {!integrityFailed && preview.data && image?.blob === preview.data && (
        <div className="rounded-md border border-[var(--line)] bg-[var(--canvas)] p-2">
          <img
            src={image.url}
            alt={selected?.kind ?? profile}
            data-testid="capture-preview"
            className="mx-auto max-h-[400px] rounded border border-[var(--line)] object-contain"
            onError={() => setImage(undefined)}
          />
        </div>
      )}

      {zoomed && !integrityFailed && image && image.blob === preview.data && (
        <Modal title={selected?.kind ?? profile} close={() => setZoomed(false)}>
          <img
            src={image.url}
            alt={selected?.kind ?? profile}
            className="max-h-[75vh] w-full rounded border border-[var(--line)] object-contain"
          />
        </Modal>
      )}

      {textArtifact && textPreview.data && !integrityFailed && (
        <details className="rounded-md border border-[var(--line)] bg-[var(--canvas)] p-3">
          <summary className="cursor-pointer text-xs font-medium text-[var(--ink)]">
            {t('workbench.capturedText')} · <code className="font-forensic">{textArtifact.kind}</code>
          </summary>
          <pre
            data-testid="capture-visible-text"
            className="font-forensic mt-2 max-h-60 overflow-auto whitespace-pre-wrap rounded border border-[var(--line)] bg-[var(--surface)] p-2.5 text-[11px] text-[var(--ink)]"
          >
            {textPreview.data}
          </pre>
        </details>
      )}

      {index.data && !selected && (
        <p className="empty">
          {t('desk.unavailable')} · {t('workbench.' + profile + 'View')}
        </p>
      )}

      {index.data && (
        <>
          <div className="rounded border border-[var(--line)] bg-[var(--stone)] px-3 py-2 text-xs">
            <span className="micro-label mr-2">Manifest SHA-256</span>
            <code className="font-forensic break-all text-[var(--ink)]">
              {index.data.manifest_sha256}
            </code>
          </div>
          <div className="actions">
            {index.data.flag_ids.map((id) => (
              <code key={id} className="pill font-forensic">
                {id}
              </code>
            ))}
            {index.data.qr_ocr_references.map((ref) => {
              const art = index.data!.artifacts.find(
                (a) =>
                  (a.sha256 === ref.sha256 || a.id === ref.id) &&
                  a.downloadable &&
                  a.media_type === 'image/png',
              );
              if (!art) {
                return (
                  <code key={ref.kind + ref.id} className="pill info font-forensic">
                    {ref.kind.toUpperCase()} · {ref.sha256.slice(0, 12)}
                  </code>
                );
              }
              return (
                <button
                  type="button"
                  key={ref.kind + ref.id}
                  data-testid="qr-view"
                  title={t('workbench.viewQr')}
                  className="pill info font-forensic hover:border-[var(--navy)] hover:bg-[var(--tint)]"
                  onClick={() => {
                    setFollowCitation(false);
                    if (art.profile) setProfile(art.profile);
                    setChosen(art.id);
                  }}
                >
                  <QrCode size={11} />
                  {ref.kind.toUpperCase()} · {ref.sha256.slice(0, 12)}
                </button>
              );
            })}
          </div>
          <div className="scroll rounded-md border border-[var(--line)]">
            <table>
              <tbody>
                {index.data.artifacts.map((a) => (
                  <tr key={a.id}>
                    <td className="font-medium">
                      {a.kind} · <span className="meta">{a.media_type}</span>
                    </td>
                    <td className="font-forensic">{a.size_bytes} B</td>
                    <td className="font-forensic break-all text-[11px]">{a.sha256}</td>
                    <td className="text-right">
                      {a.downloadable ? (
                        <div className="actions justify-end">
                          {onSelectEvidenceId && (
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => onSelectEvidenceId(a.sha256)}
                            >
                              {t('workbench.citeEvidence')}
                            </Button>
                          )}
                          {a.downloadable &&
                            (a.media_type.startsWith('text/') ||
                              a.media_type === 'application/json') && (
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() => setTextArtifactId(a.id)}
                              >
                                {t('workbench.viewText')}
                              </Button>
                            )}
                          {a.media_type === 'image/png' && (
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => {
                                setProfile(a.profile ?? profile);
                                setChosen(a.id);
                              }}
                            >
                              {t('desk.full')}
                            </Button>
                          )}
                          <Button
                            variant="outline"
                            size="sm"
                            data-testid={'artifact-download-' + a.sha256}
                            disabled={download.isPending || integrityFailed}
                            onClick={() => download.mutate(a)}
                          >
                            {t('desk.export')}
                          </Button>
                        </div>
                      ) : (
                        <span className="meta">{t('desk.unavailable')}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

export function EvidenceViewer({
  timeline,
  citation,
  evidenceStatus,
  evidenceStatusLabel,
  onSelectEvidenceId,
}: {
  timeline: Record<string, unknown>[];
  citation?: string;
  evidenceStatus?: string;
  evidenceStatusLabel?: string;
  onSelectEvidenceId?: (sha: string) => void;
}) {
  const { t } = useTranslation();
  const captures = timeline.filter(
    (e) => e.kind === 'capture' && typeof e.capture_id === 'string',
  ) as unknown as Capture[];
  const [chosen, setChosen] = useState('');
  const cited = captures.find(
    (c) => c.capture_id === citation || c.artifact_refs?.includes(citation ?? ''),
  );
  const capture = captures.find((c) => c.capture_id === chosen) ?? cited ?? captures[0];
  if (evidenceStatus === 'unauthorized') {
    return (
      <div data-testid="evidence-viewer-unauthorized" role="alert" className="message critical">
        {evidenceStatusLabel ?? 'Unauthorized Role'}
      </div>
    );
  }
  if (!capture) {
    return (
      <p className="empty" data-testid="evidence-viewer-empty">
        {evidenceStatusLabel ?? t('desk.unavailable')}
      </p>
    );
  }
  const blockedStatus =
    evidenceStatus && evidenceStatus !== 'available_verified' ? evidenceStatusLabel ?? evidenceStatus : null;
  return (
    <section className="space-y-3" data-testid="evidence-viewer">
      {blockedStatus && (
        <div
          data-testid="evidence-viewer-status-banner"
          role="status"
          className={`message ${evidenceStatus === 'failed_integrity' || evidenceStatus === 'quarantined' ? 'critical' : 'high'}`}
        >
          {blockedStatus}
        </div>
      )}
      <select
        className="w-full"
        aria-label={t('workbench.captureSelect')}
        value={capture.capture_id}
        onChange={(e) => setChosen(e.target.value)}
      >
        {captures.map((c) => (
          <option key={c.capture_id} value={c.capture_id}>
            {c.ts} · {c.profiles?.join(' / ') || t('desk.unavailable')}
          </option>
        ))}
      </select>
      {citation && !cited && <p role="status">{t('workbench.citationUnavailable')}</p>}
      <CaptureDetails
        key={capture.capture_id}
        capture={capture.capture_id}
        citation={citation}
        onSelectEvidenceId={onSelectEvidenceId}
      />
    </section>
  );
}
