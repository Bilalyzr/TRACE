import { ArrowRight } from 'lucide-react';
import { motion } from 'motion/react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useAuth } from '@/auth/auth';

const EASE = [0.16, 1, 0.3, 1] as const;

/** Shared dark editorial hero band for the inner public pages. */
export function PageHero({
  eyebrow,
  title,
  subtitle,
}: {
  eyebrow: string;
  title: string;
  subtitle: string;
}) {
  const { t } = useTranslation();
  const { user } = useAuth();
  return (
    <section className="page-hero">
      <div className="hero-v2-bg" aria-hidden />
      <div className="public-container page-hero-inner">
        <motion.div
          initial={{ opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, ease: EASE }}
          className="max-w-3xl"
        >
          <span className="eyebrow-chip">
            <span className="dot" aria-hidden />
            {eyebrow}
          </span>
          <h1 className="font-display mt-4 text-[30px] font-bold leading-[1.08] tracking-[-0.025em] text-white sm:text-[40px]">
            {title}
          </h1>
          <p className="mt-4 max-w-2xl text-[14px] leading-relaxed text-[var(--nav-text-muted)]">
            {subtitle}
          </p>
          <div className="mt-6">
            <Link to={user ? '/dashboard' : '/login'} className="btn cyan h-10 px-5">
              <span>{user ? t('public.nav.openWorkbench') : t('public.nav.officerLogin')}</span>
              <ArrowRight size={15} />
            </Link>
          </div>
        </motion.div>
      </div>
    </section>
  );
}
