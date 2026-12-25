import { ComplaintSearch } from './ComplaintSearch';
import { RetractingSidebar } from './RetractingSidebar';
import { motion } from 'motion/react';
import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useLocation, useNavigate, Outlet } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import {
  Search,
  Menu,
  MapPin,
  ChevronRight,
  Clock3,
  LogOut,
  Keyboard,
  HelpCircle,
  X,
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

export function AppShell() {
  const { user, logout, showIdleWarning, idleSecondsRemaining: seconds, resetIdleTimer } = useAuth();
  const { visible, can } = usePermissions();
  const { t, i18n } = useTranslation();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(true);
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
    monitoring: alerts.filter(
      (i) => !i.acknowledged && (i.severity === 'critical' || i.severity === 'high'),
    ).length,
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
  const unitLabel = user ? `${user.unit} / ${user.district}` : 'TN Cyber Crime Wing';
  const lowIdle = seconds <= 180;

  return (
    <div className="shell">
      <div className="desktop shell-rail-wrap">
        <RetractingSidebar
          open={sidebarOpen}
          onToggleOpen={() => setSidebarOpen((pv) => !pv)}
          visible={visible}
          counts={counts}
          unitLabel={unitLabel}
          onNavigate={close}
          onOpenAccount={() => setPopup('account')}
        />
      </div>

      <div className="min-w-0 flex-1">
        <header className="top">
          <button
            className="icon mobile"
            aria-label={t('desk.menu')}
            data-testid="open-drawer"
            onClick={() => setPopup('menu')}
          >
            <Menu size={18} />
          </button>

          <div className="crumbs">
            <span>{t('desk.' + group)}</span>
            <ChevronRight size={13} className="text-[var(--muted)]" />
            <b>{t('nav.' + key)}</b>
            {demo && <span className="pill info wide ml-2">{t('app.demoMode')}</span>}
          </div>

          <button
            className="btn outline"
            onClick={() => setPopup('command')}
            aria-label={t('desk.command')}
          >
            <Search size={13} />
            <span className="wide">{t('desk.command')}</span>
            <kbd className="wide">Ctrl K</kbd>
          </button>

          <span className="row wide scope-chip" title={`${t('desk.scope')}: ${unitLabel}`}>
            <MapPin size={12} className="text-[var(--navy)]" />
            <span className="font-forensic">{unitLabel}</span>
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

          <span
            title={t('desk.session')}
            className={`row session ${lowIdle ? 'session-warn' : ''}`}
          >
            <Clock3 size={13} />
            <time className="font-forensic">{clock}</time>
          </span>

          <button
            type="button"
            className="icon wide"
            aria-label={t('desk.help')}
            title={t('desk.help') + ' (?)'}
            onClick={() => setPopup('help')}
          >
            <HelpCircle size={15} />
          </button>

          <button
            type="button"
            className="user-pill-btn"
            aria-label={user?.displayName}
            onClick={() => setPopup('account')}
          >
            <span className="pill wide">{user?.roles[0].replace('_', ' ')}</span>
            <span className="avatar">{user?.displayName.slice(0, 2).toUpperCase()}</span>
          </button>
        </header>

        <main>
          {error && (
            <button onClick={() => setError('')} role="alert" className="message danger mb-4">
              {t('desk.' + error)} <X size={14} />
            </button>
          )}
          <motion.div
            key={pathname}
            initial={{ opacity: 0, y: 5 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
          >
            <Outlet />
          </motion.div>
        </main>
      </div>

      {popup === 'menu' && (
        <Modal drawer title={t('desk.menu')} close={close}>
          <RetractingSidebar
            open
            mobileDrawer
            onToggleOpen={() => undefined}
            visible={visible}
            counts={counts}
            unitLabel={unitLabel}
            onNavigate={close}
            onOpenAccount={() => setPopup('account')}
          />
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
          <div className="divide-y divide-[var(--line)] rounded-md border border-[var(--line)]">
            {Object.keys(paths)
              .filter(
                (k) => visible(k) && t('nav.' + k).toLowerCase().includes(term.trim().toLowerCase()),
              )
              .map((k) => (
                <button
                  key={k}
                  className="flex w-full items-center justify-between px-3 py-2 text-left text-xs font-medium text-[var(--ink)] hover:bg-[var(--hover-fill)]"
                  onClick={() => {
                    close();
                    navigate(paths[k]);
                  }}
                >
                  <span>{t('nav.' + k)}</span>
                  <span className="font-forensic text-[11px] text-[var(--muted)]">{paths[k]}</span>
                </button>
              ))}
          </div>
          {records
            .filter((r) => (r.id + ' ' + r.canonical_value).toLowerCase().includes(term.trim().toLowerCase()))
            .slice(0, 8)
            .map((r) => (
              <button
                className="font-forensic flex w-full items-center justify-between rounded border border-[var(--line)] px-3 py-2 text-left text-xs hover:bg-[var(--hover-fill)]"
                key={r.id}
                onClick={() => {
                  close();
                  navigate('/indicators/' + r.id);
                }}
              >
                <span className="truncate">{defang(r.canonical_value)}</span>
                <span className={'pill ' + r.risk_level}>{r.risk_score}%</span>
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
          <div className="rounded-md border border-[var(--line)] bg-[var(--stone)] p-3 text-xs">
            <div className="font-semibold text-[var(--ink)]">{user?.roles.join(', ')}</div>
            <div className="font-forensic mt-1 text-[11px] text-[var(--slate)]">
              {user?.unit} / {user?.district} · {t('desk.session')}: {clock}
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" onClick={() => setPopup('help')}>
              <Keyboard size={15} />
              {t('desk.help')} (?)
            </Button>
            <Button variant="danger" onClick={logout}>
              <LogOut size={15} />
              {t('app.signOut')}
            </Button>
          </div>
        </Modal>
      )}

      {popup === 'help' && (
        <Modal title={t('desk.help')} close={close}>
          <div className="divide-y divide-[var(--line)]">
            {[
              ['Ctrl / ⌘ K', 'desk.command'],
              ['J / K', 'desk.move'],
              ['Enter', 'queue.open'],
              ['A', 'queue.quickAccept'],
              ['M', 'queue.quickModify'],
              ['B', 'queue.quickBenign'],
            ].map(([k, l]) => (
              <div key={k} className="spread py-2 text-xs">
                <span className="text-[var(--slate)]">{t(l)}</span>
                <kbd>{k}</kbd>
              </div>
            ))}
          </div>
        </Modal>
      )}

      {showIdleWarning && (
        <Modal title={t('app.idleWarning', { seconds })} close={resetIdleTimer}>
          <div className="font-forensic text-lg font-semibold text-[var(--high)]">{clock}</div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={logout}>
              {t('app.signOut')}
            </Button>
            <Button onClick={resetIdleTimer}>{t('app.staySignedIn')}</Button>
          </div>
        </Modal>
      )}
      <StepUpAuthModal />
    </div>
  );
}
