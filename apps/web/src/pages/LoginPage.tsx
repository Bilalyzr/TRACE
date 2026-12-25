import { demo } from '@/lib/mode';
import { useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Eye,
  EyeOff,
  Globe2,
  KeyRound,
  Lock,
  Shield,
} from 'lucide-react';
import { Link, Navigate, useSearchParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { DEMO_PERSONAS, useAuth } from '@/auth/auth';
import type { TraceRole } from '@/auth/rbac';
import { setAppLanguage } from '@/i18n';
import { Button, Input } from '@/components/ui';

const PERSONA_ROLES: TraceRole[] = [
  'supervisor',
  'legal_reviewer',
  'analyst',
  'config_admin',
  'auditor',
  'system_admin',
];

const DEMO_PASSWORD = import.meta.env.VITE_DEMO_PASSWORD || 'TraceDemo@2026!';

const DEMO_USERNAME_TO_ROLE: Record<string, TraceRole> = {
  'demo.supervisor': 'supervisor',
  'm.kavitha': 'supervisor',
  's.anand': 'legal_reviewer',
  'k.rajesh': 'analyst',
  'r.deepa': 'config_admin',
  'n.meera': 'auditor',
  'v.karthik': 'system_admin',
};

function sanitizeNext(raw: string | null): string {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/login')) {
    return '/dashboard';
  }
  return raw;
}

export function LoginPage() {
  const { t, i18n } = useTranslation();
  const { user, sessionExpired, loginWithOidc, loginAsPersona } = useAuth();
  const [searchParams] = useSearchParams();
  const lang = i18n.language === 'ta' ? 'ta' : 'en';
  const [username, setUsername] = useState('demo.supervisor');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const nextTarget = sanitizeNext(searchParams.get('next'));
  const isExpired = sessionExpired || searchParams.get('reason') === 'expired';

  if (user) {
    return <Navigate to={nextTarget} replace />;
  }

  const handleDemoSubmit = (e: FormEvent) => {
    e.preventDefault();
    const role = DEMO_USERNAME_TO_ROLE[username.trim().toLowerCase()];
    if (!role || password !== DEMO_PASSWORD) {
      setError('Invalid demo credentials.');
      return;
    }
    setError(null);
    loginAsPersona(role);
  };

  return (
    <div className="login">
      <div className="login-stage">
        {/* ── Brand brief ── */}
        <aside className="login-brief">
          <div className="login-brief-bg" aria-hidden />
          <div className="login-brief-content">
            <Link to="/" className="flex items-center gap-3 no-underline">
              <span
                className="grid size-11 shrink-0 place-content-center rounded-[10px] border border-[rgba(255,255,255,0.25)] bg-gradient-to-br from-[var(--accent)] to-[#0ea5e9] text-[#04121f] shadow-[0_0_18px_-4px_rgba(56,189,248,0.75)]"
                aria-hidden
              >
                <Shield size={21} />
              </span>
              <span className="leading-none">
                <span className="font-display block text-[18px] font-bold tracking-[0.2em] text-white">
                  TRACE
                </span>
                <span className="font-forensic mt-1 block text-[9.5px] uppercase tracking-[0.16em] text-[var(--nav-text-muted)]">
                  Tamil Nadu Cyber Crime Wing
                </span>
              </span>
            </Link>

            <div className="mt-auto">
              <span className="login-badge">
                <Lock size={11} />
                {t('public.loginPage.authorizedOnly')}
              </span>
              <h1 className="font-display mt-4 text-[26px] font-bold leading-[1.12] tracking-[-0.02em] text-white">
                {t('app.subtitle')}
              </h1>
              <p className="mt-3 max-w-sm text-[13px] leading-relaxed text-[var(--nav-text-muted)]">
                {t('auth.description')}
              </p>
            </div>

            <div className="login-offline">
              <span className="login-offline-dot" aria-hidden />
              {t('public.footer.offlineNote')}
            </div>
          </div>
        </aside>

        {/* ── Officer sign-in ── */}
        <section className="login-auth">
          <div className="flex items-center justify-between gap-3">
            <Link to="/" className="textlink text-xs">
              <ArrowLeft size={13} />
              {t('public.loginPage.backHome')}
            </Link>
            <Button
              variant="outline"
              size="sm"
              className="shrink-0"
              data-testid="login-lang-toggle"
              onClick={() => setAppLanguage(lang === 'en' ? 'ta' : 'en')}
            >
              <Globe2 size={13} />
              {lang === 'en' ? 'தமிழ்' : 'English'}
            </Button>
          </div>

          <div className="mt-7">
            <h2 className="font-display text-[22px] font-bold tracking-[-0.01em] text-[var(--ink-primary)]">
              {t('auth.title')}
            </h2>
            <p className="meta mt-1">{t('app.name')} · Investigator &amp; Governance Portal</p>
          </div>

          {isExpired && (
            <div
              role="status"
              data-testid="session-expired-banner"
              className="message high mt-5"
            >
              <AlertTriangle size={15} className="shrink-0" />
              <span>{t('public.loginPage.expiredMsg')}</span>
            </div>
          )}

          <div className="mt-6">
            <button
              type="button"
              data-testid="oidc-login"
              className="btn cyan h-12 w-full text-[14px]"
              onClick={() => void loginWithOidc()}
            >
              <Lock size={15} />
              {t('app.signIn')}
            </button>
            <p className="mt-3 text-center text-[11.5px] leading-relaxed text-[var(--ink-muted)]">
              {t('public.loginPage.mfaGuidance')}
            </p>
          </div>

          {/* Local dev / demo controls (gated behind lib/mode `demo`) */}
          {demo && (
            <div className="mt-7 space-y-4 border-t border-[var(--border-hairline)] pt-6">
              <form onSubmit={handleDemoSubmit} className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="micro-label flex items-center gap-1.5 text-[var(--accent-ink)]">
                    <KeyRound size={12} />
                    {t('app.demoMode')}
                  </span>
                  <button
                    type="button"
                    className="textlink text-xs"
                    onClick={() => {
                      setUsername('demo.supervisor');
                      setPassword(DEMO_PASSWORD);
                      setError(null);
                    }}
                  >
                    Auto-fill demo
                  </button>
                </div>

                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <Input
                    className="font-forensic"
                    aria-label="Login ID"
                    placeholder="Login ID (e.g. demo.supervisor)"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                  />
                  <div className="relative">
                    <Input
                      aria-label="Password"
                      type={showPassword ? 'text' : 'password'}
                      placeholder="Password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="pr-9"
                    />
                    <button
                      type="button"
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      onClick={() => setShowPassword((prev) => !prev)}
                      className="absolute right-2 top-1/2 grid size-6 -translate-y-1/2 place-content-center rounded text-[var(--ink-muted)] transition-colors hover:text-[var(--ink-primary)]"
                    >
                      {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                  </div>
                </div>

                {error && (
                  <p className="message danger" role="alert">
                    {error}
                  </p>
                )}

                <Button type="submit" variant="outline" className="w-full">
                  {t('desk.signIn')}
                </Button>
              </form>

              <div>
                <p className="micro-label mb-2">{t('auth.choosePersona')}</p>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {PERSONA_ROLES.map((role) => {
                    const persona = DEMO_PERSONAS[role];
                    return (
                      <button
                        type="button"
                        key={role}
                        data-testid={`login-persona-${role}`}
                        onClick={() => loginAsPersona(role)}
                        className="group flex items-center justify-between gap-2 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2 text-left transition-colors hover:border-[var(--accent-ink)] hover:bg-[var(--accent-soft)]"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 overflow-hidden">
                            <span className="micro-label shrink-0 whitespace-nowrap text-[var(--accent-ink)]">
                              {role.replace('_', ' ')}
                            </span>
                            <span className="font-forensic truncate text-[10px] text-[var(--ink-muted)]">
                              · {persona.unit}
                            </span>
                          </div>
                          <div className="truncate text-xs font-semibold text-[var(--ink-primary)]">
                            {persona.displayName}
                          </div>
                        </div>
                        <ArrowRight
                          size={13}
                          className="shrink-0 text-[var(--ink-muted)] transition-transform group-hover:translate-x-0.5 group-hover:text-[var(--accent-ink)]"
                        />
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
