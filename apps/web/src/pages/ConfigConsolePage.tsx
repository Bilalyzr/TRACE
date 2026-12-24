import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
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
      { name: 'Internal CCW Intelligence DB', enabled: true, grade: 'A1' },
      { name: 'abuse.ch URLhaus', enabled: false, grade: 'B2' },
      { name: 'ThreatFox', enabled: false, grade: 'B2' },
      { name: 'OpenPhish Community', enabled: false, grade: 'C3' },
    ],
  }),
};
export function ConfigConsolePage() {
  const { t } = useTranslation();
  const [kind, select] = useState('rulesets');
  return (
    <div className="stack">
      <div>
        <h1>{t('config.title')}</h1>
        <p>{t('config.subtitle')}</p>
      </div>
      <div className="actions">
        {Object.entries({
          rulesets: t('config.tabRuleset'),
          notice_templates: t('config.tabTemplates'),
          connectors: t('config.tabConnectors'),
          whitelists: t('queue.filterWhitelist'),
          psp_handles: 'PSP',
        }).map(([k, label]) => (
          <Button
            key={k}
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
  const { t } = useTranslation(),
    { user } = useAuth(),
    { can } = usePermissions();
  const url = '/v1/config/' + kind,
    token = user!.accessToken;
  const versions = useQuery<Version[]>({
    queryKey: ['versions', kind],
    enabled: !demo,
    queryFn: async () => {
      const data = await (await request(url, token)).json();
      if (data.published_versions) {
        return [
          ...data.published_versions,
          {
            version_tag: data.default_ruleset.version,
            published_at: '',
            payload: { yaml_content: data.default_ruleset.yaml_content },
          },
        ];
      }
      return data.versions;
    },
  });
  const [edit, setEdit] = useState<string>(),
    [tag, setTag] = useState(''),
    [target, setTarget] = useState<string>();
  const template = kind === 'notice_templates',
    rules = kind === 'rulesets';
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
    mutationFn: async (version: string) => {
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
      <Card className="stack pad">
        <div className="spread">
          <h2>{kind}</h2>
          <code>{versions.data?.[0]?.version_tag}</code>
        </div>
        <Textarea
          disabled={busy}
          aria-label={kind}
          rows={21}
          className="trace-mono"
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
              return data.connectors.map((c) => (
                <label key={c.name}>
                  <input
                    disabled={busy}
                    type="checkbox"
                    checked={c.enabled}
                    onChange={() => {
                      c.enabled = !c.enabled;
                      update(stringify(data));
                    }}
                  />{' '}
                  {c.name}
                </label>
              ));
            } catch {
              return null;
            }
          })()}
        <div className="actions">
          <Button disabled={busy || !value.trim()} onClick={() => dry.mutate()}>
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
                disabled={!dry.isSuccess || (!rules && !tag.trim()) || busy}
                onClick={() => setTarget('')}
              >
                {t('config.publish')}
              </Button>
            </>
          )}
        </div>
        {dry.isError && <p role="alert">{t('desk.invalid')}</p>}
        {write.isError && <p role="alert">{t('desk.requestError')}</p>}
        {rules && !demo && <p>{t('config.rulesetActivation')}</p>}
        {write.isSuccess && <p role="status">{t('desk.saved')}</p>}
      </Card>
      <aside className="stack">
        <Card className="pad stack">
          <h2>{t('desk.preview')}</h2>
          {dry.isSuccess && <span className="pill low">✓ {t('desk.check')}</span>}
          {dry.data && (
            <table>
              <tbody>
                {[dry.data.total_replayed, dry.data.upgraded_count, dry.data.downgraded_count].map(
                  (n, i) => (
                    <tr key={i}>
                      <td>{t('config.' + ['replayed', 'upgraded', 'downgraded'][i])}</td>
                      <td>
                        <code>{n}</code>
                      </td>
                    </tr>
                  ),
                )}
              </tbody>
            </table>
          )}
          {dry.data?.deltas && (
            <div className="scroll">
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
                      <td>
                        <code title={d.assessment_id}>{d.assessment_id.slice(0, 8)}</code>
                      </td>
                      <td>
                        <code>{d.old_percentage}%</code> {d.old_level}
                      </td>
                      <td>
                        <code>{d.new_percentage}%</code> {d.new_level}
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
          <Card className="pad stack">
            <h2>{t('desk.versions')}</h2>
            {versions.data?.map((v, i) => (
              <div key={v.version_tag} className="spread">
                <code>
                  {v.version_tag} · {v.published_at}
                </code>
                {!rules && i > 0 && can('config:write') && (
                  <Button variant="outline" disabled={busy} onClick={() => setTarget(v.version_tag)}>
                    {t('desk.restore')}
                  </Button>
                )}
              </div>
            ))}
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
          <p>
            {kind} · {target || dry.data?.candidate_ruleset_version || tag}
          </p>
          {write.isError && <p role="alert">{t('desk.requestError')}</p>}
          <Button disabled={busy} onClick={() => write.mutate(target)}>
            {target ? t('desk.restore') : t('config.publish')}
          </Button>
        </Modal>
      )}
    </div>
  );
}
