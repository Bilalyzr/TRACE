import { motion } from 'motion/react';
import { useTranslation } from 'react-i18next';
import { PageHero } from '@/components/PageHero';

const EASE = [0.16, 1, 0.3, 1] as const;

export function ProcessPage() {
  const { t } = useTranslation();
  const stages = ['w1', 'w2', 'w3', 'w4', 'w5', 'w6'] as const;
  const phases = ['phase1', 'phase2', 'phase3'] as const;
  const aux = ['auxW3', 'auxW4'] as const;

  return (
    <div className="home">
      <PageHero
        eyebrow="Workflow Architecture"
        title={t('public.processPage.title')}
        subtitle={t('public.processPage.sub')}
      />

      <section className="public-container section-pad">
        {/* Three operational phases */}
        <div className="phase-band">
          {phases.map((p, i) => (
            <div key={p} className="phase-item">
              <span className="phase-k">{String(i + 1).padStart(2, '0')}</span>
              <span className="phase-label">{t('public.processPage.' + p)}</span>
            </div>
          ))}
        </div>

        {/* Six pipeline stages */}
        <motion.div
          initial={{ opacity: 0, y: 18 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, margin: '-60px' }}
          transition={{ duration: 0.5, ease: EASE }}
          className="mt-10 grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3"
        >
          {stages.map((w, idx) => (
            <div key={w} className="stage-card">
              <div className="stage-top">
                <span className="stage-num">{String(idx + 1).padStart(2, '0')}</span>
                <h3 className="stage-title">{t(`public.processPage.${w}Title`)}</h3>
              </div>
              <dl className="stage-defs">
                {(
                  [
                    ['inputs', `${w}In`],
                    ['intel', `${w}Ai`],
                    ['outputs', `${w}Out`],
                  ] as const
                ).map(([lbl, key]) => (
                  <div key={lbl}>
                    <dt>{t('public.processPage.' + lbl)}</dt>
                    <dd>{t('public.processPage.' + key)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          ))}
        </motion.div>

        {/* Auxiliary flows */}
        <div className="mt-6 grid grid-cols-1 gap-4 md:grid-cols-2">
          {aux.map((a) => (
            <div key={a} className="aux-card">
              <span className="aux-tag">{a === 'auxW3' ? 'W3' : 'W4'}</span>
              <div>
                <h3>{t(`public.processPage.${a}Title`)}</h3>
                <p>{t(`public.processPage.${a}Desc`)}</p>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
