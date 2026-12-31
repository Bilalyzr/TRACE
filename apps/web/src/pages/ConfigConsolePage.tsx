import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { demo } from '@/lib/mode';
import { request, traceApi } from '@/api/client';
import { useAuth } from '@/auth/auth';
import { usePermissions } from '@/auth/access';
import { Button, Card, Textarea } from '@/components/ui';
import { Modal, State } from '@/components/Shared';
import { useTranslation } from 'react-i18next';
import { parse, stringify } from 'yaml';
import { z } from 'zod';

const DEFAULT_YAML = `version: tn-ccw-default-v1
rules:
  - id: P01
    weight: 15
    description: Personal UPI VPA on corporate site
  - id: C02
    weight: 12
    description: Official emblem / govt impersonation
`;

type Version = { version_tag: string; published_at: string; payload: Record<string, unknown> };

const fields = [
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
];

const examples: Record<string, string> = {
  rulesets: DEFAULT_YAML,
  notice_templates: fields.map((k) => '{{ ' + k + ' }}').join('\n'),
  connectors: stringify({
    connectors: [
      { name: 'internal_ccw', label: 'Internal CCW Intelligence DB', feed_tier: 'operational', enabled: true, grade: 'A2' },
      { name: 'abusech_urlhaus', label: 'abuse.ch URLhaus', feed_tier: 'operational', enabled: false, grade: 'B2' },
      { name: 'abusech_threatfox', label: 'ThreatFox', feed_tier: 'operational', enabled: false, grade: 'B2' },
      { name: 'openphish_community', label: 'OpenPhish Community', feed_tier: 'operational', enabled: false, grade: 'C3' },
      { name: 'mock_domain_intel', label: 'Mock Domain Intel (offline only)', feed_tier: 'mock', enabled: false, grade: 'B2' },
      { name: 'mock_blacklist', label: 'Mock Blacklist Feed (offline only)', feed_tier: 'mock', enabled: false, grade: 'B2' },
    ],
  }),
};

export function ConfigConsolePage() {
  const { t } = useTranslation();
  const [kind, select] = useState('rulesets');
  return (
    <div className="space-y-4">
      <div className="border-b border-[var(--line)] pb-3">
        <h1>{t('config.title')}</h1>
        <p className="meta mt-0.5">{t('config.subtitle')}</p>
      </div>
      <div className="actions">
        {Object.entries({
          rulesets: t('config.tabRuleset'),
          notice_templates: t('config.tabTemplates'),
          connectors: t('config.tabConnectors'),
          whitelists: t('queue.filterWhitelist'),
          psp_handles: t('config.tabPsp'),
          categories: t('config.tabCategories'),
          weights: t('config.tabWeights'),
          brand_watchlist: t('config.tabBrands'),
          monitoring_tiers: t('config.tabMonitoringTiers'),
        }).map(([k, label]) => (
          <Button
            key={k}
            size="sm"
            aria-pressed={kind === k}
            variant={kind === k ? 'default' : 'outline'}
            onClick={() => select(k)}
          >
            {label}
          </Button>
        ))}
      </div>
      <Editor key={kind} kind={kind} />
    </div>
  );
}

function Editor({ kind }: { kind: string }) {
  const { t } = useTranslation();
  const { user, requireStepUpAuth } = useAuth();
  const { can } = usePermissions();
  const queryClient = useQueryClient();
  const url = '/v1/config/' + kind;
  const token = user!.accessToken;

  const versions = useQuery<Version[]>({
    queryKey: ['versions', kind],
    enabled: !demo,
    queryFn: async () => {
      const data = await (await request(url, token)).json();
      if (data.published_versions) {
        return [
          ...data.published_versions,
          {
            version_tag: data.packaged_ruleset.version,
            published_at: '',
            payload: { yaml_content: data.packaged_ruleset.yaml_content },
          },
        ];
      }
      return data.versions;
    },
  });

  const [edit, setEdit] = useState<string>();
  const [tag, setTag] = useState('');
  const [target, setTarget] = useState<string>();
  const template = kind === 'notice_templates';
  const rules = kind === 'rulesets';
  const source = versions.data?.[0]?.payload;
  const value =
    edit ??
    (source
      ? String(source.yaml_content ?? source.template_text ?? stringify(source))
      : demo
        ? (examples[kind] ?? '')
        : '');

  function payload() {
    const text = z.string().trim().min(1).max(500000).parse(value);
    if (template) {
      if (fields.some((f) => !text.includes('{{ ' + f + ' }}') && !text.includes('{{' + f + '}}')))
        throw Error();
      return { template_text: text };
    }
    const data = z.record(z.string(), z.unknown()).parse(parse(text, { maxAliasCount: 20 }));
    if (!Object.keys(data).length) throw Error();
    return rules ? { yaml_content: text } : data;
  }

  const dry = useMutation({
    mutationFn: async () => {
      const body = payload();
      if (rules) return traceApi.dryRunRuleset(value, token);
      if (demo) return null;
      await request(url + '/dry-run', token, 'POST', { payload: body, limit: 100 });
      return null;
    },
  });

  const write = useMutation({
    mutationFn: async ({ version, token }: { version: string; token: string }) => {
      if (version) await request(url + '/rollback', token, 'POST', { target_version_tag: version });
      else if (rules) await request(url + '/publish', token, 'POST', payload());
      else
        await request(url, token, 'PUT', {
          payload: payload(),
          version_tag: z.string().trim().min(1).max(64).parse(tag),
        });
    },
    onSuccess: async () => {
      dry.reset();
      setTarget(undefined);
      setTag('');
      await versions.refetch();
      if (kind === 'categories') {
        await queryClient.invalidateQueries({ queryKey: ['indicator'] });
      }
      setEdit(undefined);
    },
  });

  const busy = dry.isPending || write.isPending || versions.isFetching;
  const update = (v: string) => {
    setEdit(v);
    dry.reset();
    write.reset();
  };

  return (
    <div className="split">
      <Card className="pad space-y-3">
        <div className="spread">
          <h2 className="font-forensic">{kind}</h2>
          <code className="pill font-forensic">
            {versions.data?.[0]?.version_tag ??
              (demo
                ? 'v1'
                : versions.isLoading
                  ? '…'
                  : versions.isError
                    ? '—'
                    : t('config.draftTag'))}
          </code>
        </div>
        {/* Distinguish loading vs error vs genuinely-empty so a blank editor is never ambiguous */}
        {!demo && versions.isLoading && <p className="empty">{t('common.loading')}</p>}
        {!demo && versions.isError && (
          <p role="alert" className="message danger">
            {t('desk.requestError')}
          </p>
        )}
        {!demo && !versions.isLoading && !versions.isError && !(versions.data?.length ?? 0) && (
          <p className="message info">{t('config.noVersion')}</p>
        )}
        <Textarea
          disabled={busy}
          aria-label={kind}
          rows={21}
          className="font-forensic"
          spellCheck={false}
          value={value}
          onChange={(e) => update(e.target.value)}
        />
        {kind === 'connectors' &&
          (() => {
            try {
              const data = z
                .object({
                  connectors: z.array(
                    z.object({ name: z.string(), enabled: z.boolean() }).passthrough(),
                  ),
                })
                .passthrough()
                .parse(parse(value));
              return (
                <div className="grid2 pt-1">
                  {data.connectors.map((c) => (
                    <label
                      key={c.name}
                      className="rounded border border-[var(--line)] bg-[var(--canvas)] px-3 py-2 text-xs"
                    >
                      <input
                        disabled={busy}
                        type="checkbox"
                        checked={c.enabled}
                        onChange={() => {
                          c.enabled = !c.enabled;
                          update(stringify(data));
                        }}
                      />
                      <span>{c.name}</span>
                    </label>
                  ))}
                </div>
              );
            } catch {
              return null;
            }
          })()}

        <div className="actions pt-1">
          <Button data-testid="config-preview" disabled={busy || !value.trim()} onClick={() => dry.mutate()}>
            {template ? t('config.validateTemplate') : t('config.dryRun')}
          </Button>
          {!demo && can('config:write') && (
            <>
              {!rules && (
                <input
                  aria-label="Version"
                  placeholder="v1.0"
                  maxLength={64}
                  value={tag}
                  onChange={(e) => setTag(e.target.value)}
                />
              )}
              <Button
                variant="outline"
                disabled={!dry.isSuccess || (!rules && !tag.trim()) || busy}
                data-testid="config-publish" onClick={() => setTarget('')}
              >
                {t('config.publish')}
              </Button>
            </>
          )}
        </div>
        {dry.isError && (
          <p role="alert" className="message danger">
            {t('desk.invalid')}
          </p>
        )}
        {write.isError && (
          <p role="alert" className="message danger">
            {t('desk.requestError')}
          </p>
        )}
        {rules && !demo && <p className="meta">{t('config.rulesetActivation')}</p>}
        {write.isSuccess && (
          <p role="status" className="message low">
            {t('desk.saved')}
          </p>
        )}
      </Card>

      <aside className="space-y-4">
        <Card className="pad space-y-3">
          <div className="spread">
            <h2>{t('desk.preview')}</h2>
            {dry.isSuccess && <span className="pill low">✓ {t('desk.check')}</span>}
          </div>
          {dry.data && (
            <div className="scroll rounded-md border border-[var(--line)]">
              <table>
                <tbody>
                  {[dry.data.total_replayed, dry.data.upgraded_count, dry.data.downgraded_count].map(
                    (n, i) => (
                      <tr key={i}>
                        <td>{t('config.' + ['replayed', 'upgraded', 'downgraded'][i])}</td>
                        <td className="font-forensic text-right font-semibold">{n}</td>
                      </tr>
                    ),
                  )}
                </tbody>
              </table>
            </div>
          )}
          {dry.data?.deltas && (
            <div className="scroll rounded-md border border-[var(--line)]">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>{t('monitoring.before')}</th>
                    <th>{t('monitoring.after')}</th>
                    <th>{t('desk.notice')}</th>
                  </tr>
                </thead>
                <tbody>
                  {dry.data.deltas.map((d) => (
                    <tr key={d.assessment_id}>
                      <td className="font-forensic" title={d.assessment_id}>
                        {d.assessment_id.slice(0, 8)}
                      </td>
                      <td className="font-forensic">
                        {d.old_percentage}% {d.old_level}
                      </td>
                      <td className="font-forensic">
                        {d.new_percentage}% {d.new_level}
                      </td>
                      <td>{d.notice_blocked_changed ? t('desk.attention') : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <State loading={busy} error={versions.isError} empty={dry.isIdle} />
        </Card>

        {!demo && (
          <Card className="pad space-y-2.5">
            <h2>{t('desk.versions')}</h2>
            <div className="divide-y divide-[var(--line)]">
              {versions.data?.map((v, i) => (
                <div key={v.version_tag} className="spread py-2 text-xs">
                  <code className="font-forensic">
                    {v.version_tag} · {v.published_at}
                  </code>
                  {i > 0 && can('config:write') && (
                    <Button size="sm" variant="outline" disabled={busy} data-testid="config-restore" onClick={() => setTarget(v.version_tag)}>
                      {t('desk.restore')}
                    </Button>
                  )}
                </div>
              ))}
            </div>
          </Card>
        )}
      </aside>

      {target !== undefined && (
        <Modal
          title={t('desk.confirm')}
          close={() => {
            if (!busy) setTarget(undefined);
          }}
        >
          <p className="font-forensic text-xs">
            {kind} · {target || dry.data?.candidate_ruleset_version || tag}
          </p>
          {write.isError && (
            <p role="alert">{(write.error as Error)?.message || t('desk.requestError')}</p>
          )}
          <Button data-testid="config-confirm"
            disabled={busy}
            onClick={() =>
              demo
                ? write.mutate({ version: target, token })
                : requireStepUpAuth((token) => write.mutate({ version: target, token }))
            }
          >
            {target ? t('desk.restore') : t('config.publish')}
          </Button>
        </Modal>
      )}
    </div>
  );
}
