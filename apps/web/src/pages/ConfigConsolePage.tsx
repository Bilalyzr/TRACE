import { useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import { Play, ShieldAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { traceApi } from '@/api/client';
import { useAuth } from '@/auth/auth';
import { hasPermission } from '@/auth/rbac';
import { Badge, Button, Card, Textarea } from '@/components/ui';

const DEFAULT_YAML = `version: tn-ccw-default-v1
rules:
  - id: P01
    weight: 15
    description: Personal UPI VPA on corporate site
  - id: C02
    weight: 12
    description: Official emblem / govt impersonation
`;

export function ConfigConsolePage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const canWrite = hasPermission(user, 'config:write');

  const [yamlText, setYamlText] = useState(DEFAULT_YAML);
  const [dryRunResult, setDryRunResult] = useState<{
    total_replayed: number;
    upgraded_count: number;
    downgraded_count: number;
  } | null>(null);
  const [templateText, setTemplateText] = useState(
    'Notice {{ notice_no }} {{ date }} {{ issuing_officer }} {{ unit }} {{ addressee_name }} {{ addressee_role }} {{ url }} {{ final_url }} {{ domain }} {{ handle }} {{ verified_category }} {{ justification_template }} {{ justification_facts }} {{ complaint_refs }} {{ capture_timestamps }} {{ evidence_hashes }} {{ evidence_annex_ref }} {{ legal_provision }} {{ compliance_deadline }} {{ contact }}',
  );
  const [tplStatus, setTplStatus] = useState<string | null>(null);
  const [connectors, setConnectors] = useState([
    { name: 'Internal CCW Intelligence DB', enabled: true, grade: 'A1' },
    { name: 'abuse.ch URLhaus', enabled: false, grade: 'B2' },
    { name: 'ThreatFox', enabled: false, grade: 'B2' },
    { name: 'OpenPhish Community', enabled: false, grade: 'C3' },
  ]);

  const runDryRun = async () => {
    const res = await traceApi.dryRunRuleset(yamlText, user?.accessToken);
    setDryRunResult(res);
  };

  const validateTemplate = () => {
    const required = ['notice_no', 'evidence_hashes', 'legal_provision', 'compliance_deadline'];
    const missing = required.filter((f) => !templateText.includes(`{{ ${f} }}`));
    setTplStatus(missing.length === 0 ? 'All Appendix B placeholders valid.' : `Missing: ${missing.join(', ')}`);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">{t('config.title')}</h1>
        <p className="text-sm text-slate-400">{t('config.subtitle')}</p>
      </div>

      {!canWrite && (
        <div className="flex items-center gap-2 rounded border border-amber-500/40 bg-amber-500/15 px-4 py-2 text-xs text-amber-200">
          <ShieldAlert className="h-4 w-4" />
          {t('config.accessDenied')}
        </div>
      )}

      <Tabs.Root defaultValue="ruleset">
        <Tabs.List className="mb-4 flex flex-wrap gap-1 rounded-lg border border-trace-border bg-trace-surface p-1">
          <Tabs.Trigger
            value="ruleset"
            className="rounded-md px-3 py-1.5 text-xs font-medium text-slate-300 data-[state=active]:bg-sky-600 data-[state=active]:text-white"
          >
            {t('config.tabRuleset')}
          </Tabs.Trigger>
          <Tabs.Trigger
            value="templates"
            className="rounded-md px-3 py-1.5 text-xs font-medium text-slate-300 data-[state=active]:bg-sky-600 data-[state=active]:text-white"
          >
            {t('config.tabTemplates')}
          </Tabs.Trigger>
          <Tabs.Trigger
            value="connectors"
            className="rounded-md px-3 py-1.5 text-xs font-medium text-slate-300 data-[state=active]:bg-sky-600 data-[state=active]:text-white"
          >
            {t('config.tabConnectors')}
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="ruleset" className="space-y-4">
          <Card className="p-5">
            <Textarea
              className="min-h-[180px] trace-mono text-xs"
              value={yamlText}
              disabled={!canWrite}
              onChange={(e) => setYamlText(e.target.value)}
            />
            <div className="mt-3 flex gap-2">
              <Button variant="secondary" disabled={!canWrite} onClick={() => void runDryRun()}>
                <Play className="h-3.5 w-3.5" />
                {t('config.dryRun')}
              </Button>
              <Button disabled={!canWrite}>{t('config.publish')}</Button>
            </div>
            {dryRunResult && (
              <div className="mt-4 grid grid-cols-3 gap-3 text-xs">
                <div className="rounded border border-trace-border bg-trace-bg p-3">
                  <div className="text-slate-400">{t('config.replayed')}</div>
                  <div className="text-xl font-bold text-slate-100">
                    {dryRunResult.total_replayed}
                  </div>
                </div>
                <div className="rounded border border-trace-border bg-trace-bg p-3">
                  <div className="text-slate-400">{t('config.upgraded')}</div>
                  <div className="text-xl font-bold text-amber-300">
                    +{dryRunResult.upgraded_count}
                  </div>
                </div>
                <div className="rounded border border-trace-border bg-trace-bg p-3">
                  <div className="text-slate-400">{t('config.downgraded')}</div>
                  <div className="text-xl font-bold text-emerald-300">
                    -{dryRunResult.downgraded_count}
                  </div>
                </div>
              </div>
            )}
          </Card>
        </Tabs.Content>

        <Tabs.Content value="templates">
          <Card className="space-y-3 p-5">
            <Textarea
              className="min-h-[150px] trace-mono text-xs"
              value={templateText}
              disabled={!canWrite}
              onChange={(e) => setTemplateText(e.target.value)}
            />
            <Button variant="secondary" onClick={validateTemplate}>
              {t('config.validateTemplate')}
            </Button>
            {tplStatus && <div className="text-xs text-sky-300">{tplStatus}</div>}
          </Card>
        </Tabs.Content>

        <Tabs.Content value="connectors">
          <Card className="space-y-2 p-5">
            {connectors.map((c, idx) => (
              <div
                key={c.name}
                className="flex items-center justify-between rounded border border-trace-border bg-trace-bg px-4 py-3 text-xs"
              >
                <div>
                  <span className="font-medium text-slate-100">{c.name}</span>
                  <Badge className="ml-2">Admiralty {c.grade}</Badge>
                </div>
                <Button
                  size="sm"
                  variant={c.enabled ? 'success' : 'outline'}
                  disabled={!canWrite}
                  onClick={() =>
                    setConnectors((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, enabled: !item.enabled } : item)),
                    )
                  }
                >
                  {c.enabled ? 'Enabled' : 'Disabled'}
                </Button>
              </div>
            ))}
          </Card>
        </Tabs.Content>
      </Tabs.Root>
    </div>
  );
}
