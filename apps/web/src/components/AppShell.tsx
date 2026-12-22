import { ComplaintSearch } from './ComplaintSearch';
import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import {
  LayoutDashboard,
  FileUp,
  Search,
  ListChecks,
  Database,
  Network,
  Files,
  Bell,
  SlidersHorizontal,
  ShieldCheck,
  PanelLeftClose,
  PanelLeftOpen,
  Menu,
  MapPin,
  ChevronRight,
  Clock3,
  LogOut,
  Keyboard,
  X,
  type LucideIcon,
} from 'lucide-react';
import { traceApi } from '@/api/client';
import { useAuth } from '@/auth/auth';
import { paths, sections, usePermissions } from '@/auth/access';
import { demo } from '@/lib/mode';
import { defang } from '@/lib/utils';
import { setAppLanguage } from '@/i18n';
import { Modal } from './Shared';
import { Button, Input } from './ui';
import { StepUpAuthModal } from './StepUpAuthModal';
const icons: Record<string, LucideIcon> = {
  dashboard: LayoutDashboard,
  ingest: FileUp,
  lookup: Search,
  queue: ListChecks,
  registry: Database,
  graph: Network,
  notices: Files,
  monitoring: Bell,
  config: SlidersHorizontal,
  auditor: ShieldCheck,
};
export function AppShell() {
  const { user, logout, showIdleWarning, idleSecondsRemaining: seconds, resetIdleTimer } = useAuth();
  const { visible, can } = usePermissions();
  const { t, i18n } = useTranslation();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const [compact, setCompact] = useState(false);
  const [popup, setPopup] = useState('');
  const [term, setTerm] = useState('');
  const [error, setError] = useState('');
  const key = pathname.startsWith('/indicators/')
    ? 'queue'
    : (Object.keys(paths).find((k) => paths[k] === pathname) ?? 'dashboard');
  const group = sections.find((s) => s.some((k) => k === key))?.[0] ?? 'operations';
  const { data: records = [] } = useQuery({
    queryKey: ['indicators', 'risk'],
    queryFn: () => traceApi.listIndicators({ sort_by: 'risk' }, user?.accessToken),
    enabled: can('indicator:read'),
    refetchInterval: 60000,
  });
  const { data: alerts = [] } = useQuery({
    queryKey: ['alerts'],
    queryFn: () => traceApi.listAlerts(user?.accessToken),
    enabled: can('alert:read'),
    refetchInterval: 60000,
  });
  const inbox = useQuery({
    queryKey: ['pending-notices', user?.id, 0],
    enabled: !demo && can('notice:approve'),
    queryFn: () => traceApi.pending(user!.accessToken),
    refetchInterval: 30000,
  });
  const counts: Record<string, number> = {
    notices: inbox.data?.count ?? 0,
    queue: records.filter((i) => i.verification_status === 'pending').length,
    monitoring: alerts.filter((i) => !i.acknowledged).length,
  };
  const close = () => {
    setPopup('');
    setTerm('');
  };
  useEffect(() => {
    close();
    setError('');
  }, [pathname]);
  useEffect(() => {
    function keys(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPopup('command');
      }
      if (e.key === '?' && !(e.target as Element).closest('input,textarea,select,[contenteditable]'))
        setPopup('help');
    }
    const failed = () => setError('requestError');
    window.addEventListener('keydown', keys);
    window.addEventListener('trace-error', failed);
    return () => {
      window.removeEventListener('keydown', keys);
      window.removeEventListener('trace-error', failed);
    };
  }, []);
  const clock =
    String(Math.floor(seconds / 60)).padStart(2, '0') + ':' + String(seconds % 60).padStart(2, '0');
  const rail = (
    <aside className="rail">
      <div className="brand">
        <svg
          width="33"
          height="36"
          viewBox="0 0 36 40"
          fill="none"
          stroke="currentColor"
          strokeWidth="2.3"
          aria-hidden
        >
          <path d="M3 8L18 2L33 8V20Q33 30 18 38Q3 30 3 20Z" />
          <path d="M9 14H27M12 19H24M18 14V31M9 23L14 28M27 23L22 28" />
        </svg>
        <strong>TRACE</strong>
        <button className="icon mobile ml-auto" onClick={close} aria-label={t('common.close')}>
          <X size={17} />
        </button>
      </div>
      <nav aria-label={t('desk.menu')}>
        {sections.map(
          ([label, ...keys]) =>
            keys.some(visible) && (
              <section key={label}>
                <h3>{t('desk.' + label)}</h3>
                {keys.filter(visible).map((k) => {
                  const Icon = icons[k];
                  const name = t('nav.' + k);
                  return (
                    <NavLink
                      key={k}
                      onClick={close}
                      end={k === 'dashboard'}
                      to={paths[k]}
                      title={name}
                      aria-label={name}
                    >
                      <Icon size={17} strokeWidth={1.7} />
                      <span>{name}</span>
                      {counts[k] > 0 && <span className="count">{counts[k]}</span>}
                    </NavLink>
                  );
                })}
              </section>
            ),
        )}
      </nav>
      <button
        className="railfoot desktop"
        onClick={() => setCompact(!compact)}
        aria-label={t(compact ? 'desk.expand' : 'desk.collapse')}
      >
        {compact ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}
        <span>{t('desk.collapse')}</span>
      </button>
    </aside>
  );
  const matches = (s: string) => s.toLowerCase().includes(term.trim().toLowerCase());
  const jump = (url: string) => {
    close();
    navigate(url);
  };
  return (
    <div className={'shell ' + (compact ? 'compact' : '')}>
      <div className="desktop" style={{ background: 'var(--stone)' }}>
        {rail}
      </div>
      <div>
        <header className="top">
          <button
            className="icon mobile"
            aria-label={t('desk.menu')}
            data-testid="open-drawer"
            onClick={() => setPopup('menu')}
          >
            <Menu size={19} />
          </button>
          <div className="crumbs">
            <span>{t('desk.' + group)}</span>
            <ChevronRight size={14} />
            <b>{t('nav.' + key)}</b>
          </div>
          <button
            className="btn outline quick"
            onClick={() => setPopup('command')}
            aria-label={t('desk.command')}
          >
            <Search size={15} />
            <span className="wide">{t('desk.command')}</span>
            <kbd className="wide">Ctrl K</kbd>
          </button>
          <span className="row wide" title={t('desk.scope')}>
            <MapPin size={15} />
            {user?.unit} / {user?.district}
          </span>
          <div className="segment">
            {(['en', 'ta'] as const).map((l) => (
              <button
                key={l}
                lang={l}
                aria-pressed={i18n.language === l}
                onClick={() => setAppLanguage(l)}
              >
                {l === 'en' ? 'EN' : 'தமிழ்'}
              </button>
            ))}
          </div>
          <span title={t('desk.session')} className="row session">
            <Clock3 size={14} />
            <time>{clock}</time>
          </span>
          <button className="row" aria-label={user?.displayName} onClick={() => setPopup('account')}>
            <span className="pill wide">{user?.roles[0].replace('_', ' ')}</span>
            <span className="avatar">{user?.displayName.slice(0, 2).toUpperCase()}</span>
          </button>
        </header>
        <main>
          <div className="spread mb-3">
            <span className="eyebrow">
              {t('desk.' + group)} / {String(Object.keys(paths).indexOf(key) + 1).padStart(2, '0')}
            </span>
            {demo && <span className="pill">{t('app.demoMode')}</span>}
          </div>
          {error && (
            <button onClick={() => setError('')} role="alert" className="message danger mb-3">
              {t('desk.' + error)} <X size={14} />
            </button>
          )}
          <Outlet />
        </main>
      </div>
      {popup === 'menu' && (
        <Modal drawer title={t('desk.menu')} close={close}>
          {rail}
        </Modal>
      )}
      {popup === 'command' && (
        <Modal title={t('desk.command')} close={close}>
          <Input
            autoFocus
            autoComplete="off"
            maxLength={256}
            value={term}
            onChange={(e) => setTerm(e.target.value)}
            placeholder={t('desk.jump')}
          />
          {Object.keys(paths)
            .filter((k) => visible(k) && matches(t('nav.' + k)))
            .map((k) => (
              <button key={k} className="textlink" onClick={() => jump(paths[k])}>
                {t('nav.' + k)}
              </button>
            ))}
          {records
            .filter((r) => matches(r.id + ' ' + r.canonical_value))
            .slice(0, 10)
            .map((r) => (
              <button
                className="trace-mono text-left"
                key={r.id}
                onClick={() => jump('/indicators/' + r.id)}
              >
                {defang(r.canonical_value)}
              </button>
            ))}
          {!demo && term && can('case:read') && <ComplaintSearch key={term} term={term} close={close} />}
          {term && visible('lookup') && (
            <Button
              onClick={() => {
                navigate('/lookup');
                close();
              }}
            >
              {t('nav.lookup')}
            </Button>
          )}
        </Modal>
      )}
      {popup === 'account' && (
        <Modal title={user?.displayName ?? ''} close={close}>
          <p>
            {user?.roles.join(', ')} · {user?.unit} / {user?.district} · {clock}
          </p>
          <Button variant="outline" onClick={() => setPopup('help')}>
            <Keyboard size={16} />
            {t('desk.help')} (?)
          </Button>
          <Button onClick={logout}>
            <LogOut size={16} />
            {t('app.signOut')}
          </Button>
        </Modal>
      )}
      {popup === 'help' && (
        <Modal title={t('desk.help')} close={close}>
          {[
            ['Ctrl / ⌘ K', 'desk.command'],
            ['J / K', 'desk.move'],
            ['Enter', 'queue.open'],
            ['A', 'queue.quickAccept'],
            ['M', 'queue.quickModify'],
            ['B', 'queue.quickBenign'],
          ].map(([k, l]) => (
            <div key={k} className="spread">
              <kbd>{k}</kbd>
              {t(l)}
            </div>
          ))}
        </Modal>
      )}
      {showIdleWarning && (
        <Modal title={t('app.idleWarning')} close={resetIdleTimer}>
          <time>{clock}</time>
          <Button onClick={resetIdleTimer}>{t('app.staySignedIn')}</Button>
          <Button variant="outline" onClick={logout}>
            {t('app.signOut')}
          </Button>
        </Modal>
      )}
      <StepUpAuthModal />
    </div>
  );
}
