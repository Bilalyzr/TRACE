import { useTranslation } from 'react-i18next';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowUpRight,
  Check,
  ClipboardCheck,
  Clock3,
  Fingerprint,
  KeyRound,
  LogOut,
  MapPin,
  Scale,
  Search,
  ServerCog,
  ShieldCheck,
  SlidersHorizontal,
  type LucideIcon,
} from 'lucide-react';
import { useAuth } from '@/auth/auth';
import { paths, usePermissions } from '@/auth/access';
import { ROLE_PERMISSIONS, type Permission, type TraceRole } from '@/auth/rbac';
import { demo } from '@/lib/mode';
import { Button, Card } from '@/components/ui';

const ROLE_ICON: Record<TraceRole, LucideIcon> = {
  analyst: Search,
  supervisor: ShieldCheck,
  legal_reviewer: Scale,
  config_admin: SlidersHorizontal,
  system_admin: ServerCog,
  auditor: ClipboardCheck,
};

const titleCase = (s: string) => s.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());

export function ProfilePage() {
  const { t, i18n } = useTranslation();
  const { user, logout, idleSecondsRemaining } = useAuth();
  const { visible } = usePermissions();
  const navigate = useNavigate();
  if (!user) return null;

  const handleLogout = () => {
    logout();
    navigate('/', { replace: true });
  };

  const initials = user.displayName.slice(0, 2).toUpperCase();
  // Union of permissions across every assigned role, grouped by resource.
  const perms = Array.from(
    new Set(user.roles.flatMap((r) => Array.from(ROLE_PERMISSIONS[r] ?? []))),
  ).sort();
  const groups = perms.reduce<Record<string, Permission[]>>((acc, p) => {
    const res = p.split(':')[0];
    (acc[res] ??= []).push(p);
    return acc;
  }, {});

  const modules = Object.keys(paths);
  const grantedCount = modules.filter((k) => visible(k)).length;

  const clock =
    String(Math.floor(idleSecondsRemaining / 60)).padStart(2, '0') +
    ':' +
    String(idleSecondsRemaining % 60).padStart(2, '0');
  const lastAuth =
    user.authTime > 0
      ? new Date(user.authTime * 1000).toLocaleString(i18n.language === 'ta' ? 'ta-IN' : 'en-IN', {
          dateStyle: 'medium',
          timeStyle: 'short',
        })
      : '—';

  return (
    <div className="space-y-4">
      <div className="spread border-b border-[var(--line)] pb-3">
        <div className="space-y-0.5">
          <div className="micro-label font-forensic">{t('profile.credential')}</div>
          <h1>{t('profile.title')}</h1>
          <p className="meta mt-0.5">{t('profile.subtitle')}</p>
        </div>
        <Button variant="danger" onClick={handleLogout}>
          <LogOut size={15} />
          {t('app.signOut')}
        </Button>
      </div>

      {/* Credential card — command-chrome officer badge */}
      <div className="profile-credential">
        <span className="profile-avatar-xl">{initials}</span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="profile-name">{user.displayName}</span>
            <span className="profile-live">
              <span className="dot" />
              {t('profile.activeSession')}
            </span>
          </div>
          <div className="mt-2.5 flex flex-wrap gap-2">
            {user.roles.map((r) => (
              <span key={r} className="cred-chip">
                {titleCase(r)}
              </span>
            ))}
          </div>
          <div className="profile-id-row">
            <span className="cred-field">
              <span className="k">{t('profile.username')}</span>
              <span className="v">@{user.username}</span>
            </span>
            <span className="cred-field">
              <span className="k">{t('profile.unit')}</span>
              <span className="v">{user.unit}</span>
            </span>
            <span className="cred-field">
              <span className="k">{t('profile.district')}</span>
              <span className="v">{user.district}</span>
            </span>
            <span className="cred-field">
              <span className="k">{t('profile.officerId')}</span>
              <span className="v">{user.id}</span>
            </span>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-3">
        {/* Roles & mandate */}
        <Card className="pad space-y-3 xl:col-span-2">
          <div>
            <h2>{t('profile.rolesTitle')}</h2>
            <p className="meta mt-0.5">{t('profile.rolesSub')}</p>
          </div>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {user.roles.map((r) => {
              const Ic = ROLE_ICON[r] ?? ShieldCheck;
              return (
                <div key={r} className="role-tile">
                  <span className="role-ic">
                    <Ic size={17} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-[var(--ink)]">{titleCase(r)}</div>
                    <p className="meta mt-0.5 leading-snug">{t('profile.roleDesc.' + r)}</p>
                  </div>
                </div>
              );
            })}
          </div>
        </Card>

        {/* Session & security */}
        <Card className="pad space-y-2">
          <h2>{t('profile.sessionTitle')}</h2>
          <div>
            <div className="sec-row">
              <span className="sec-k">
                <KeyRound size={14} className="text-[var(--navy)]" />
                {t('profile.authMethod')}
              </span>
              <span className="max-w-[55%] text-right text-xs font-medium text-[var(--ink)]">
                {demo ? t('profile.authDemo') : t('profile.authOidc')}
              </span>
            </div>
            <div className="sec-row">
              <span className="sec-k">
                <Fingerprint size={14} className="text-[var(--navy)]" />
                {t('profile.lastAuth')}
              </span>
              <span className="font-forensic text-right text-xs text-[var(--ink)]">{lastAuth}</span>
            </div>
            <div className="sec-row">
              <span className="sec-k">
                <Clock3 size={14} className="text-[var(--navy)]" />
                {t('profile.expiresIn')}
              </span>
              <span className="font-forensic text-right text-xs font-semibold text-[var(--ink)]">
                {clock}
              </span>
            </div>
            <div className="sec-row">
              <span className="sec-k">
                <ShieldCheck size={14} className="text-[var(--low)]" />
                {t('profile.idlePolicy')}
              </span>
              <Check size={15} className="text-[var(--low)]" />
            </div>
            <div className="sec-row">
              <span className="sec-k">
                <MapPin size={14} className="text-[var(--navy)]" />
                {t('profile.scopePolicy')}
              </span>
              <span className="font-forensic text-xs text-[var(--ink)]">
                {user.unit} / {user.district}
              </span>
            </div>
          </div>
        </Card>
      </div>

      {/* Granted capabilities */}
      <Card className="pad space-y-3">
        <div className="spread">
          <div>
            <h2>{t('profile.capabilitiesTitle')}</h2>
            <p className="meta mt-0.5">{t('profile.capabilitiesSub', { count: perms.length })}</p>
          </div>
          <span className="font-forensic pill">{perms.length}</span>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {Object.entries(groups).map(([res, list]) => (
            <div key={res} className="cap-group">
              <div className="cap-head">{res}</div>
              <div className="flex flex-wrap gap-1.5">
                {list.map((p) => (
                  <span key={p} className="pill low font-forensic">
                    {p.split(':')[1]}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </Card>

      {/* Workbench access */}
      <Card className="pad space-y-3">
        <div className="spread">
          <div>
            <h2>{t('profile.moduleAccess')}</h2>
            <p className="meta mt-0.5">{t('profile.moduleAccessSub')}</p>
          </div>
          <span className="font-forensic pill">
            {grantedCount} / {modules.length}
          </span>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {modules.map((k) => {
            const ok = visible(k);
            const body = (
              <>
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-[var(--ink)]">{t('nav.' + k)}</div>
                  <div className="font-forensic text-[11px] text-[var(--muted)]">{paths[k]}</div>
                </div>
                {ok ? (
                  <ArrowUpRight size={15} className="shrink-0 text-[var(--navy)]" />
                ) : (
                  <span className="pill shrink-0">{t('profile.restricted')}</span>
                )}
              </>
            );
            return ok ? (
              <Link key={k} to={paths[k]} className="access-tile">
                {body}
              </Link>
            ) : (
              <div key={k} className="access-tile is-denied">
                {body}
              </div>
            );
          })}
        </div>
      </Card>
    </div>
  );
}
