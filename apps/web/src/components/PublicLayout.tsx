import { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import { ArrowRight, Menu, X } from 'lucide-react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useAuth } from '@/auth/auth';
import { setAppLanguage } from '@/i18n';
import { Modal } from './Shared';

const NAV_LINKS = [
  { to: '/', key: 'home', end: true },
  { to: '/process', key: 'process', end: false },
  { to: '/capabilities', key: 'capabilities', end: false },
  { to: '/security', key: 'security', end: false },
] as const;

const COMPLIANCE = ['IT Act 79(3)(b)', 'BSA 2023', 'SHA-256 WORM', 'Four-Eyes OPA', 'STIX 2.1'];

/** TRACE monogram — a scan/shield glyph in a cyan-lit tile. */
function Mark({ size = 36 }: { size?: number }) {
  return (
    <span className="trace-mark" style={{ width: size, height: size }} aria-hidden>
      <svg width={size * 0.5} height={size * 0.56} viewBox="0 0 36 40" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
        <path d="M3 8L18 2L33 8V20Q33 30 18 38Q3 30 3 20Z" />
        <path d="M10 15H26M18 15V30M11 23L15 27M25 23L21 27" />
      </svg>
    </span>
  );
}

export function PublicLayout() {
  const { t, i18n } = useTranslation();
  const { user, clearLoggedOut } = useAuth();
  const { pathname } = useLocation();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    clearLoggedOut();
  }, [clearLoggedOut]);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12);
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const authLink = user ? '/dashboard' : '/login';
  const authLabel = user ? t('public.nav.openWorkbench') : t('public.nav.officerLogin');

  return (
    <div className="public-shell">
      <div className="public-topline" aria-hidden />
      <header className={`public-nav ${scrolled ? 'is-scrolled' : ''}`}>
        <div className="public-nav-inner">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="icon mobile"
              aria-label={t('desk.menu')}
              onClick={() => setDrawerOpen(true)}
            >
              <Menu size={18} />
            </button>

            <Link to="/" className="group flex items-center gap-3 no-underline">
              <Mark />
              <span className="flex items-center gap-3">
                <span className="leading-none">
                  <span className="font-display block text-[16px] font-bold tracking-[0.22em] text-white">
                    TRACE
                  </span>
                  <span className="font-forensic mt-1 block text-[9.5px] uppercase tracking-[0.18em] text-[var(--nav-text-muted)]">
                    {t('public.nav.subtitle')}
                  </span>
                </span>
              </span>
            </Link>
          </div>

          <nav aria-label={t('desk.menu')} className="hidden items-center gap-1 lg:flex">
            {NAV_LINKS.map((item) => (
              <NavLink key={item.to} to={item.to} end={item.end} className="public-nav-link">
                {t('public.nav.' + item.key)}
              </NavLink>
            ))}
          </nav>

          <div className="flex items-center gap-2.5">
            <div className="segment">
              {(['en', 'ta'] as const).map((l) => (
                <button
                  key={l}
                  type="button"
                  lang={l}
                  aria-pressed={i18n.language === l}
                  onClick={() => setAppLanguage(l)}
                >
                  {l === 'en' ? 'EN' : 'தமிழ்'}
                </button>
              ))}
            </div>

            <Link
              to={authLink}
              className="btn cyan h-9 px-4"
              data-testid={user ? 'public-open-workbench' : 'public-officer-login'}
            >
              <span>{authLabel}</span>
              <ArrowRight size={14} />
            </Link>
          </div>
        </div>
      </header>

      <main className="flex-1 p-0 max-w-none m-0">
        <motion.div
          key={pathname}
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
        >
          <Outlet />
        </motion.div>
      </main>

      {/* ─────────────── Institutional footer ─────────────── */}
      <footer className="public-footer">
        <div className="public-container">
          <div className="footer-grid">
            <div className="footer-brand">
              <div className="flex items-center gap-3">
                <Mark size={38} />
                <div className="leading-none">
                  <span className="font-display block text-[16px] font-bold tracking-[0.22em] text-white">
                    TRACE
                  </span>
                  <span className="font-forensic mt-1 block text-[9.5px] uppercase tracking-[0.16em] text-[var(--nav-text-muted)]">
                    {t('public.nav.subtitle')}
                  </span>
                </div>
              </div>
              <p className="mt-4 max-w-sm text-[12.5px] leading-relaxed text-[var(--nav-text-muted)]">
                {t('public.footer.desc')}
              </p>
              <div className="footer-offline">
                <span className="footer-offline-dot" aria-hidden />
                {t('public.footer.offlineNote')}
              </div>
            </div>

            <div className="footer-col">
              <div className="footer-col-head">{t('public.footer.links')}</div>
              <ul>
                {NAV_LINKS.map((item) => (
                  <li key={item.to}>
                    <Link to={item.to}>{t('public.nav.' + item.key)}</Link>
                  </li>
                ))}
                <li>
                  <Link to={authLink}>{authLabel}</Link>
                </li>
              </ul>
            </div>

            <div className="footer-col">
              <div className="footer-col-head">{t('public.pillars.heading')}</div>
              <ul>
                {(['p1', 'p2', 'p3', 'p4'] as const).map((k) => (
                  <li key={k}>
                    <Link to="/capabilities">{t('public.pillars.' + k + 'Title')}</Link>
                  </li>
                ))}
              </ul>
            </div>

            <div className="footer-col footer-col-wide">
              <div className="footer-col-head">{t('public.footer.compliance')}</div>
              <div className="footer-badges">
                {COMPLIANCE.map((tag) => (
                  <span key={tag} className="footer-badge">
                    {tag}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="footer-bottom">
            <span>© 2026 TRACE · Tamil Nadu Cyber Crime Wing</span>
            <span className="font-forensic footer-build">Local-first · Air-gapped build</span>
          </div>
        </div>
      </footer>

      {drawerOpen && (
        <Modal drawer title={t('desk.menu')} close={() => setDrawerOpen(false)}>
          <div className="flex h-full flex-col bg-[var(--nav-bg)] p-4 text-[var(--nav-text)]">
            <div className="mb-4 flex items-center justify-between border-b border-[var(--nav-border)] pb-3">
              <div className="flex items-center gap-2.5">
                <Mark size={32} />
                <span className="font-display text-[15px] font-bold tracking-[0.2em] text-white">
                  TRACE
                </span>
              </div>
              <button
                type="button"
                className="grid size-8 place-content-center rounded-[7px] border border-[var(--nav-border-lit)] bg-[var(--nav-surface-hover)] text-white"
                aria-label={t('common.close')}
                onClick={() => setDrawerOpen(false)}
              >
                <X size={16} />
              </button>
            </div>
            <nav className="space-y-1">
              {NAV_LINKS.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  onClick={() => setDrawerOpen(false)}
                  className={({ isActive }) =>
                    `block rounded-[8px] px-3 py-2.5 text-sm font-medium no-underline ${
                      isActive
                        ? 'bg-[var(--nav-surface-active)] text-white'
                        : 'text-[var(--nav-text-muted)] hover:bg-[var(--nav-surface-hover)] hover:text-white'
                    }`
                  }
                >
                  {t('public.nav.' + item.key)}
                </NavLink>
              ))}
            </nav>
            <div className="mt-auto border-t border-[var(--nav-border)] pt-4">
              <Link
                to={authLink}
                onClick={() => setDrawerOpen(false)}
                className="btn cyan w-full"
              >
                <span>{authLabel}</span>
                <ArrowRight size={14} />
              </Link>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}
