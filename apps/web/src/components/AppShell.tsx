import {
  Activity,
  Bell,
  FileCheck2,
  GitBranch,
  Globe2,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Search,
  Settings2,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import { NavLink, Outlet } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useAuth } from '@/auth/auth';
import { setAppLanguage } from '@/i18n';
import { cn } from '@/lib/utils';
import { StepUpAuthModal } from './StepUpAuthModal';
import { Badge, Button } from './ui';

const NAV_ITEMS = [
  { to: '/', labelKey: 'nav.dashboard', icon: LayoutDashboard },
  { to: '/ingest', labelKey: 'nav.ingest', icon: Upload },
  { to: '/lookup', labelKey: 'nav.lookup', icon: Search },
  { to: '/queue', labelKey: 'nav.queue', icon: ListChecks },
  { to: '/graph', labelKey: 'nav.graph', icon: GitBranch },
  { to: '/notices', labelKey: 'nav.notices', icon: FileCheck2 },
  { to: '/monitoring', labelKey: 'nav.monitoring', icon: Bell },
  { to: '/config', labelKey: 'nav.config', icon: Settings2 },
  { to: '/auditor', labelKey: 'nav.auditor', icon: ShieldAlert },
];

export function AppShell() {
  const { t, i18n } = useTranslation();
  const { user, logout, showIdleWarning, idleSecondsRemaining, resetIdleTimer } = useAuth();
  const lang = i18n.language === 'ta' ? 'ta' : 'en';

  return (
    <div className="flex min-h-screen bg-trace-bg text-slate-100">
      <aside className="flex w-64 shrink-0 flex-col border-r border-trace-border bg-trace-surface">
        <div className="border-b border-trace-border p-4">
          <div className="flex items-center gap-2">
            <Activity className="h-6 w-6 text-sky-400" />
            <div>
              <div className="text-base font-bold tracking-wide text-slate-100">
                {t('app.name')}
              </div>
              <div className="text-[11px] leading-tight text-slate-400">{t('app.subtitle')}</div>
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map(({ to, labelKey, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                cn(
                  'flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors',
                  isActive
                    ? 'bg-sky-600/20 text-sky-300 border border-sky-500/30'
                    : 'text-slate-300 hover:bg-slate-800/70 hover:text-slate-100 border border-transparent',
                )
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span className="truncate">{t(labelKey)}</span>
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-trace-border p-3 text-xs text-slate-400">
          {t('app.shortcutsHint')}
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 items-center justify-between border-b border-trace-border bg-trace-surface/90 px-5">
          <div className="flex items-center gap-2 text-xs text-slate-300">
            <Badge className="border-sky-500/40 bg-sky-500/15 text-sky-300">
              {t('app.role')}: {user?.roles.join(', ')}
            </Badge>
            <Badge>
              {t('app.unit')}: {user?.unit} ({user?.district})
            </Badge>
          </div>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              data-testid="lang-toggle"
              onClick={() => setAppLanguage(lang === 'en' ? 'ta' : 'en')}
            >
              <Globe2 className="h-3.5 w-3.5" />
              {lang === 'en' ? 'தமிழ்' : 'English'}
            </Button>
            <span className="text-xs font-medium text-slate-200">{user?.displayName}</span>
            <Button variant="ghost" size="sm" onClick={logout}>
              <LogOut className="h-3.5 w-3.5" />
              {t('app.signOut')}
            </Button>
          </div>
        </header>

        {showIdleWarning && (
          <div className="flex items-center justify-between border-b border-amber-500/40 bg-amber-500/15 px-5 py-2 text-xs text-amber-200">
            <span>{t('app.idleWarning', { seconds: idleSecondsRemaining })}</span>
            <Button size="sm" variant="secondary" onClick={resetIdleTimer}>
              {t('app.staySignedIn')}
            </Button>
          </div>
        )}

        <main className="flex-1 overflow-auto p-6">
          <Outlet />
        </main>
      </div>

      <StepUpAuthModal />
    </div>
  );
}
