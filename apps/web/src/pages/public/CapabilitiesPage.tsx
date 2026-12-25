import { motion } from 'motion/react';
import { useTranslation } from 'react-i18next';
import { PageHero } from '@/components/PageHero';
import { Card } from '@/components/ui';

const EASE = [0.16, 1, 0.3, 1] as const;

export function CapabilitiesPage() {
  const { t } = useTranslation();

  const modules = [
    { title: t('public.capPage.indTypesTitle'), desc: t('public.capPage.indTypesDesc'), chips: ['url', 'domain', 'upi_vpa', 'ifsc', 'crypto'] },
    { title: t('public.capPage.catTitle'), desc: t('public.capPage.catDesc'), chips: ['FRD-01..21', 'EN / TA / Tanglish'] },
    { title: t('public.capPage.flagsTitle'), desc: t('public.capPage.flagsDesc'), chips: ['P01–P16', 'D01–D09', 'C01–C11', 'I01–I07'] },
    { title: t('public.capPage.agentsTitle'), desc: t('public.capPage.agentsDesc'), chips: ['Pydantic', 'OPA Gate', 'Kill Switch'] },
    { title: t('public.capPage.graphTitle'), desc: t('public.capPage.graphDesc'), chips: ['Exact Edges', 'Weak Similarity', 'CDN Filter'] },
    { title: t('public.capPage.exportsTitle'), desc: t('public.capPage.exportsDesc'), chips: ['STIX 2.1', 'MISP', 'CSV', 'XLSX'] },
  ];

  const roles = ['r1', 'r2', 'r3', 'r4', 'r5', 'r6'] as const;

  return (
    <div className="home">
      <PageHero
        eyebrow="Module Directory & RBAC"
        title={t('public.capPage.title')}
        subtitle={t('public.capPage.sub')}
      />

      <section className="public-container section-pad">
        <motion.div
          initial={{ opacity: 0, y: 18 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, margin: '-60px' }}
          transition={{ duration: 0.5, ease: EASE }}
          className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3"
        >
          {modules.map((m, i) => (
            <div key={m.title} className="module-card">
              <span className="module-index">{String(i + 1).padStart(2, '0')}</span>
              <h2>{m.title}</h2>
              <p>{m.desc}</p>
              <div className="module-chips">
                {m.chips.map((c) => (
                  <span key={c} className="chip-mono">
                    {c}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </motion.div>

        {/* RBAC matrix */}
        <div className="section-head-v2 mt-12">
          <span className="section-rail" aria-hidden />
          <div>
            <h2 className="section-title-v2 text-[18px]">{t('public.capPage.rolesTitle')}</h2>
            <p className="meta mt-0.5">{t('public.capPage.rolesSub')}</p>
          </div>
        </div>
        <Card className="overflow-hidden">
          <div className="scroll">
            <table className="rbac-table">
              <thead>
                <tr>
                  <th>{t('public.capPage.colRole')}</th>
                  <th>{t('public.capPage.colAccess')}</th>
                  <th>{t('public.capPage.colBoundary')}</th>
                </tr>
              </thead>
              <tbody>
                {roles.map((r) => (
                  <tr key={r}>
                    <td>
                      <span className="rbac-role">{t(`public.capPage.${r}Role`)}</span>
                    </td>
                    <td className="text-xs text-[var(--ink-primary)]">{t(`public.capPage.${r}Access`)}</td>
                    <td className="text-xs text-[var(--ink-secondary)]">{t(`public.capPage.${r}Boundary`)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </section>
    </div>
  );
}
