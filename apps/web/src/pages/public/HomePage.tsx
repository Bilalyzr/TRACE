import {
  ArrowRight,
  CheckCircle2,
  FileCheck2,
  Lock,
  Network,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { motion } from 'motion/react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useAuth } from '@/auth/auth';
import { HeroGraph } from '@/components/HeroGraph';
import { Card } from '@/components/ui';

const EASE = [0.16, 1, 0.3, 1] as const;
const container = { hidden: {}, show: { transition: { staggerChildren: 0.07, delayChildren: 0.05 } } };
const rise = {
  hidden: { opacity: 0, y: 14 },
  show: { opacity: 1, y: 0, transition: { duration: 0.55, ease: EASE } },
};

export function HomePage() {
  const { t } = useTranslation();
  const { user } = useAuth();

  const goals = (['g1', 'g2', 'g3', 'g4', 'g5', 'g6'] as const).map((k) => ({
    key: k,
    title: t('public.goals.' + k + 'Title'),
    value: t('public.goals.' + k + 'Val'),
  }));

  const pipeline = (
    ['stageIngested', 'stageExtracted', 'stageCaptured', 'stageScored', 'stageVerified', 'stageNoticed'] as const
  ).map((k) => t('dashboard.' + k));

  const pillars = [
    { title: t('public.pillars.p1Title'), desc: t('public.pillars.p1Desc'), to: '/capabilities', Icon: ShieldCheck },
    { title: t('public.pillars.p2Title'), desc: t('public.pillars.p2Desc'), to: '/security', Icon: Lock },
    { title: t('public.pillars.p3Title'), desc: t('public.pillars.p3Desc'), to: '/capabilities', Icon: Network },
    { title: t('public.pillars.p4Title'), desc: t('public.pillars.p4Desc'), to: '/security', Icon: FileCheck2 },
  ];

  const authLink = user ? '/dashboard' : '/login';
  const authLabel = user ? t('public.nav.openWorkbench') : t('public.hero.ctaLogin');

  return (
    <div className="home">
      {/* ═══════════════ HERO ═══════════════ */}
      <section className="hero-v2">
        <div className="hero-v2-bg" aria-hidden />
        <div className="public-container hero-v2-inner">
          <div className="grid grid-cols-1 items-center gap-10 lg:grid-cols-12">
            <motion.div
              variants={container}
              initial="hidden"
              animate="show"
              className="relative z-[2] lg:col-span-6"
            >
              <motion.span variants={rise} className="eyebrow-chip">
                <span className="dot" aria-hidden />
                {t('public.hero.badge')}
              </motion.span>

              <motion.h1
                variants={rise}
                className="font-display mt-5 text-[36px] font-bold leading-[1.05] tracking-[-0.03em] text-white sm:text-[52px]"
              >
                {t('public.hero.title')}
              </motion.h1>

              <motion.p
                variants={rise}
                className="mt-5 max-w-xl text-[15px] leading-relaxed text-[var(--nav-text-muted)]"
              >
                {t('public.hero.desc')}
              </motion.p>

              <motion.div variants={rise} className="mt-7 flex flex-wrap items-center gap-3">
                <Link to={authLink} className="btn cyan h-11 px-6 text-[13.5px]">
                  <span>{authLabel}</span>
                  <ArrowRight size={16} />
                </Link>
                <Link to="/process" className="btn-ghost-light h-11 px-5 text-[13.5px]">
                  {t('public.hero.ctaProcess')}
                </Link>
              </motion.div>

              {/* inline stat row — three pilot goals */}
              <motion.div variants={rise} className="mt-9 grid max-w-lg grid-cols-3 gap-5">
                {goals.slice(0, 3).map((g) => (
                  <div key={g.key} className="hero-stat">
                    <div className="hero-stat-value">{g.value}</div>
                    <div className="hero-stat-label">{g.title}</div>
                  </div>
                ))}
              </motion.div>
            </motion.div>

            {/* bespoke live network constellation */}
            <motion.div
              initial={{ opacity: 0, scale: 0.96 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ duration: 0.9, ease: EASE, delay: 0.1 }}
              className="relative z-[1] lg:col-span-6"
            >
              <div className="hero-graph-wrap">
                <HeroGraph />
                <span className="hero-graph-badge">
                  <span className="hero-graph-pulse" aria-hidden />
                  {t('public.hero.previewUrl')}
                </span>
                <span className="hero-graph-corner tl">NODE MAP</span>
                <span className="hero-graph-corner br">{t('public.hero.previewOverall')} · 84%</span>
              </div>
            </motion.div>
          </div>

          {/* ─── numbered pipeline band ─── */}
          <motion.div
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6, ease: EASE, delay: 0.35 }}
            className="pipeline-band"
          >
            {pipeline.map((label, i) => (
              <div key={label} className="pipe-step">
                <span className="pipe-num">{String(i + 1).padStart(2, '0')}</span>
                <span className="pipe-label">{label}</span>
                {i < pipeline.length - 1 && <span className="pipe-arrow" aria-hidden />}
              </div>
            ))}
          </motion.div>
        </div>
      </section>

      {/* ═══════════════ PILOT GOALS ═══════════════ */}
      <section className="public-container section-pad">
        <div className="section-head-v2">
          <span className="section-rail" aria-hidden />
          <h2 className="section-title-v2">{t('dashboard.investigationMetrics')}</h2>
        </div>
        <motion.div
          initial={{ opacity: 0, y: 18 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, margin: '-60px' }}
          transition={{ duration: 0.5, ease: EASE }}
          className="goals-grid"
        >
          {goals.map((g, i) => (
            <div key={g.key} className="goal-card">
              <span className="goal-index">G{i + 1}</span>
              <div className="goal-value">{g.value}</div>
              <div className="goal-title">{g.title}</div>
            </div>
          ))}
        </motion.div>
      </section>

      {/* ═══════════════ PROBLEM / SOLUTION + PILLARS ═══════════════ */}
      <section className="public-container section-pad-t grid grid-cols-1 gap-5 lg:grid-cols-12">
        <Card className="pad-lg space-y-4 lg:col-span-5">
          <h2 className="section-title-v2 text-[18px]">{t('public.compare.heading')}</h2>
          <div className="compare-block problem">
            <div className="compare-head">
              <XCircle size={15} />
              {t('public.compare.problemTitle')}
            </div>
            <ul>
              {(['p1', 'p2', 'p3'] as const).map((k) => (
                <li key={k}>{t('public.compare.' + k)}</li>
              ))}
            </ul>
          </div>
          <div className="compare-block solution">
            <div className="compare-head">
              <CheckCircle2 size={15} />
              {t('public.compare.solutionTitle')}
            </div>
            <ul>
              {(['s1', 's2', 's3'] as const).map((k) => (
                <li key={k}>{t('public.compare.' + k)}</li>
              ))}
            </ul>
          </div>
        </Card>

        <div className="flex flex-col gap-4 lg:col-span-7">
          <div className="spread">
            <h2 className="section-title-v2 text-[18px]">{t('public.pillars.heading')}</h2>
            <Link to="/capabilities" className="textlink text-xs">
              {t('public.pillars.ctaCapabilities')} <ArrowRight size={12} />
            </Link>
          </div>
          <div className="grid flex-1 grid-cols-1 gap-4 sm:grid-cols-2">
            {pillars.map(({ title, desc, to, Icon }) => (
              <Link key={title} to={to} className="pillar-card group">
                <span className="pillar-icon">
                  <Icon size={17} />
                </span>
                <h3>{title}</h3>
                <p>{desc}</p>
                <span className="pillar-go">
                  <ArrowRight size={14} />
                </span>
              </Link>
            ))}
          </div>
        </div>
      </section>

      {/* ═══════════════ CTA ═══════════════ */}
      <section className="public-container section-pad">
        <div className="cta-deck">
          <div className="cta-deck-glow" aria-hidden />
          <div className="relative z-[1]">
            <h2 className="font-display text-[22px] font-bold text-white sm:text-[26px]">
              {t('public.cta.title')}
            </h2>
            <p className="mt-2 text-[13.5px] text-[var(--nav-text-muted)]">{t('public.cta.desc')}</p>
          </div>
          <Link to={authLink} className="btn cyan relative z-[1] h-11 shrink-0 px-6">
            <span>{user ? t('public.nav.openWorkbench') : t('public.cta.button')}</span>
            <ArrowRight size={16} />
          </Link>
        </div>
      </section>
    </div>
  );
}
