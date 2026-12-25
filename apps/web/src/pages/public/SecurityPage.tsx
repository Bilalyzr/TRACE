import { FileCheck2, Lock, Shield, ShieldCheck } from 'lucide-react';
import { motion } from 'motion/react';
import { useTranslation } from 'react-i18next';
import { PageHero } from '@/components/PageHero';

const EASE = [0.16, 1, 0.3, 1] as const;

export function SecurityPage() {
  const { t } = useTranslation();

  const zones = [
    { tone: 'core', pill: 'CORE LAN', title: t('public.secPage.archCore'), desc: t('public.secPage.archCoreDesc'), conn: 'NATS JetStream' },
    { tone: 'bridge', pill: 'BRIDGE', title: t('public.secPage.archBridge'), desc: t('public.secPage.archBridgeDesc'), conn: 'mTLS · signed' },
    { tone: 'dmz', pill: 'DMZ', title: t('public.secPage.archEnclave'), desc: t('public.secPage.archEnclaveDesc'), conn: '' },
  ] as const;

  const guarantees = [
    { title: t('public.secPage.g1Title'), desc: t('public.secPage.g1Desc'), Icon: Shield },
    { title: t('public.secPage.g2Title'), desc: t('public.secPage.g2Desc'), Icon: Lock },
    { title: t('public.secPage.g3Title'), desc: t('public.secPage.g3Desc'), Icon: ShieldCheck },
    { title: t('public.secPage.g4Title'), desc: t('public.secPage.g4Desc'), Icon: FileCheck2 },
  ];

  return (
    <div className="home">
      <PageHero
        eyebrow="Trust-Zone & Statutory Compliance"
        title={t('public.secPage.title')}
        subtitle={t('public.secPage.sub')}
      />

      <section className="public-container section-pad">
        {/* Zone isolation diagram */}
        <div className="section-head-v2">
          <span className="section-rail" aria-hidden />
          <h2 className="section-title-v2 text-[18px]">{t('public.secPage.archTitle')}</h2>
        </div>
        <div className="zone-flow">
          {zones.map((z) => (
            <div key={z.pill} className={`zone zone-${z.tone}`}>
              <span className={`zone-pill zone-pill-${z.tone}`}>{z.pill}</span>
              <h3>{z.title}</h3>
              <p>{z.desc}</p>
              {z.conn && <span className="zone-conn">{z.conn}</span>}
            </div>
          ))}
        </div>

        {/* Legal & safety guarantees */}
        <motion.div
          initial={{ opacity: 0, y: 18 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, margin: '-60px' }}
          transition={{ duration: 0.5, ease: EASE }}
          className="mt-10 grid grid-cols-1 gap-4 md:grid-cols-2"
        >
          {guarantees.map(({ title, desc, Icon }) => (
            <div key={title} className="guarantee-card">
              <span className="guarantee-icon">
                <Icon size={17} />
              </span>
              <div>
                <h3>{title}</h3>
                <p>{desc}</p>
              </div>
            </div>
          ))}
        </motion.div>
      </section>
    </div>
  );
}
