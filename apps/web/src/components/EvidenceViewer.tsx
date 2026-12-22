import { checkedBlob } from '@/lib/evidence';
import { useEffect, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { request, traceApi } from '@/api/client';
import { useAuth } from '@/auth/auth';
import { Button } from '@/components/ui';
import { State } from '@/components/Shared';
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

function CaptureDetails({ capture, citation }: { capture: string; citation?: string }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const token = user!.accessToken;
  const [profile, setProfile] = useState('desktop');
  const [chosen, setChosen] = useState<string>();
  const [followCitation, setFollowCitation] = useState(true);
  const [image, setImage] = useState<{ url: string; blob: Blob }>();
  const index = useQuery<Index>({
    queryKey: ['capture-index', user?.id, capture],
    queryFn: async () => (await request('/v1/evidence/' + capture + '/manifest', token)).json(),
    staleTime: 0,
  });
  const check = useMutation({ mutationFn: () => traceApi.verifyEvidenceCapture(capture, token) });
  const integrityFailed = check.data?.valid === false;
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
    enabled: !!selected && !integrityFailed,
    queryFn: async () =>
      checkedBlob(
        await request('/v1/evidence/' + capture + '/artefacts/' + selected!.sha256, token),
        selected!.sha256,
        'image/png',
      ),
    gcTime: 0,
    staleTime: 0,
  });
  useEffect(() => {
    if (!preview.data || integrityFailed) {
      setImage(undefined);
      return;
    }
    const url = URL.createObjectURL(preview.data);
    setImage({ url, blob: preview.data });
    return () => URL.revokeObjectURL(url);
  }, [preview.data, integrityFailed]);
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
  return (
    <div className="stack">
      <div className="actions">
        {['desktop', 'mobile'].map((k) => (
          <Button
            key={k}
            variant="outline"
            aria-pressed={profile === k}
            onClick={() => {
              setProfile(k);
              setChosen(undefined);
              setFollowCitation(false);
            }}
          >
            {t('workbench.' + k + 'View')}
          </Button>
        ))}
        <Button variant="outline" disabled={check.isPending} onClick={() => check.mutate()}>
          {t('auditor.verifyEvidence')}
        </Button>
      </div>
      {check.data && (
        <div role="status" data-testid="capture-verified">
          {check.data.valid ? t('common.verified') : t('common.error')} · {check.data.artefacts_checked}
        </div>
      )}
      <State
        error={index.error || preview.error || check.error || download.error}
        loading={index.isPending || preview.isFetching}
      />
      {!integrityFailed && preview.data && image?.blob === preview.data && (
        <img
          src={image.url}
          alt={selected?.kind ?? profile}
          data-testid="capture-preview"
          className="max-h-[400px] mx-auto"
          onError={() => setImage(undefined)}
        />
      )}
      {index.data && !selected && (
        <p>
          {t('desk.unavailable')} · {t('workbench.' + profile + 'View')}
        </p>
      )}
      {index.data && (
        <>
          <p className="trace-mono break-all">Manifest SHA-256 {index.data.manifest_sha256}</p>
          <div className="actions">
            {index.data.flag_ids.map((id) => (
              <code key={id}>{id}</code>
            ))}
            {index.data.qr_ocr_references.map((ref) => (
              <code key={ref.kind + ref.id}>
                {ref.kind.toUpperCase()} · {ref.sha256.slice(0, 12)}
              </code>
            ))}
          </div>
          <div className="scroll">
            <table>
              <tbody>
                {index.data.artifacts.map((a) => (
                  <tr key={a.id}>
                    <td>
                      {a.kind} · {a.media_type}
                    </td>
                    <td>{a.size_bytes} B</td>
                    <td className="trace-mono break-all">{a.sha256}</td>
                    <td>
                      {a.downloadable ? (
                        <div className="actions">
                          {a.media_type === 'image/png' && (
                            <Button
                              variant="outline"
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
                            disabled={download.isPending || integrityFailed}
                            onClick={() => download.mutate(a)}
                          >
                            {t('desk.export')}
                          </Button>
                        </div>
                      ) : (
                        t('desk.unavailable')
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
}: {
  timeline: Record<string, unknown>[];
  citation?: string;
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
  if (!capture) return <p>{t('desk.unavailable')}</p>;
  return (
    <section className="stack" data-testid="evidence-viewer">
      <select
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
      <CaptureDetails key={capture.capture_id} capture={capture.capture_id} citation={citation} />
    </section>
  );
}
