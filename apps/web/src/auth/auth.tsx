import { useQueryClient } from '@tanstack/react-query';
import { demo } from '@/lib/mode';
import { ROLE_PERMISSIONS } from './rbac';
import type { User } from 'oidc-client-ts';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { UserManager, WebStorageStateStore } from 'oidc-client-ts';
import { isRecentAuth, type AuthUser, type TraceRole } from './rbac';

const IDLE_TIMEOUT_SECONDS = 30 * 60; // 30-min session idle timeout (AUTH-2)
const IDLE_WARNING_THRESHOLD_SECONDS = 120;

// eslint-disable-next-line react-refresh/only-export-components
export const DEMO_PERSONAS: Record<TraceRole, AuthUser> = {
  analyst: {
    id: 'usr-analyst-01',
    username: 'k.rajesh',
    displayName: 'K. Rajesh (SI)',
    roles: ['analyst'],
    unit: 'cyber-chennai',
    district: 'chennai',
    authTime: Math.floor(Date.now() / 1000),
    accessToken: 'demo-token-analyst',
  },
  supervisor: {
    id: 'usr-supervisor-01',
    username: 'm.kavitha',
    displayName: 'M. Kavitha (Inspector)',
    roles: ['supervisor'],
    unit: 'cyber-chennai',
    district: 'chennai',
    authTime: Math.floor(Date.now() / 1000),
    accessToken: 'demo-token-supervisor',
  },
  legal_reviewer: {
    id: 'usr-legal-02',
    username: 's.anand',
    displayName: 'S. Anand (Legal Officer)',
    roles: ['legal_reviewer'],
    unit: 'cyber-chennai',
    district: 'chennai',
    authTime: Math.floor(Date.now() / 1000),
    accessToken: 'demo-token-legal',
  },
  config_admin: {
    id: 'usr-config-01',
    username: 'r.deepa',
    displayName: 'R. Deepa (Config Admin)',
    roles: ['config_admin'],
    unit: 'hq',
    district: 'statewide',
    authTime: Math.floor(Date.now() / 1000),
    accessToken: 'demo-token-config',
  },
  system_admin: {
    id: 'usr-sysadmin-01',
    username: 'v.karthik',
    displayName: 'V. Karthik (SysAdmin)',
    roles: ['system_admin'],
    unit: 'hq',
    district: 'statewide',
    authTime: Math.floor(Date.now() / 1000),
    accessToken: 'demo-token-sysadmin',
  },
  auditor: {
    id: 'usr-auditor-01',
    username: 'n.meera',
    displayName: 'N. Meera (Auditor)',
    roles: ['auditor'],
    unit: 'hq',
    district: 'statewide',
    authTime: Math.floor(Date.now() / 1000),
    accessToken: 'demo-token-auditor',
  },
};

function createOidcManager(): UserManager | null {
  if (typeof window === 'undefined') return null;
  const authority =
    (import.meta.env.VITE_OIDC_ISSUER as string | undefined) || 'http://localhost:8080/realms/trace';
  const clientId = (import.meta.env.VITE_OIDC_CLIENT_ID as string | undefined) || 'trace-web';
  return new UserManager({
    authority,
    client_id: clientId,
    redirect_uri: `${window.location.origin}/auth/callback`,
    post_logout_redirect_uri: window.location.origin,
    response_type: 'code',
    scope: 'openid profile email',
    popup_redirect_uri: window.location.origin + '/auth/callback',
    automaticSilentRenew: true,
    userStore: new WebStorageStateStore({ store: window.sessionStorage }),
  });
}

function principal(session: User): AuthUser {
  const raw = session.access_token.split('.')[1].replaceAll('-', '+').replaceAll('_', '/');
  const claims = JSON.parse(
    new TextDecoder().decode(Uint8Array.from(atob(raw), (c) => c.charCodeAt(0))),
  );
  const roles: TraceRole[] = (claims.realm_access?.roles ?? []).filter((k: string) =>
    Object.hasOwn(ROLE_PERMISSIONS, k),
  );
  if (
    !roles.length ||
    !claims.unit?.trim() ||
    !claims.district?.trim() ||
    claims.sub !== session.profile.sub ||
    session.expired
  )
    throw new Error('Invalid scope');
  return {
    id: claims.sub,
    username: claims.preferred_username,
    displayName: claims.name || claims.preferred_username || claims.sub,
    roles,
    unit: claims.unit,
    district: claims.district,
    authTime: Number.isInteger(claims.auth_time) ? claims.auth_time : 0,
    accessToken: session.access_token,
  };
}

interface AuthContextValue {
  user: AuthUser | null;
  sessionExpired: boolean;
  loggedOut: boolean;
  idleSecondsRemaining: number;
  showIdleWarning: boolean;
  stepUpOpen: boolean;
  loginWithOidc: () => Promise<void>;
  loginAsPersona: (role: TraceRole) => void;
  logout: () => void;
  clearLoggedOut: () => void;
  clearSessionExpired: () => void;
  resetIdleTimer: () => void;
  requireStepUpAuth: (onConfirmed: (token: string) => void) => void;
  confirmStepUpAuth: () => void;
  cancelStepUpAuth: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(() => {
    if (typeof window === 'undefined') return null;
    if (!demo) return null;
    const stored = window.sessionStorage.getItem('trace_user');
    if (!stored) return null;
    try {
      const saved = JSON.parse(stored);
      const role = saved.role as TraceRole;
      return Object.hasOwn(DEMO_PERSONAS, role)
        ? { ...DEMO_PERSONAS[role], authTime: saved.authTime }
        : null;
    } catch {
      return null;
    }
  });
  const [idleSecondsRemaining, setIdleSecondsRemaining] = useState<number>(IDLE_TIMEOUT_SECONDS);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [loggedOut, setLoggedOut] = useState(false);
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const pendingActionRef = useRef<((token: string) => void) | null>(null);
  const oidcManagerRef = useRef<UserManager | null>(null);

  const cache = useQueryClient();
  const [failed, setFailed] = useState(false);

  const persistUser = useCallback((next: AuthUser | null) => {
    setUser(next);
    if (typeof window !== 'undefined') {
      if (next && demo) {
        window.sessionStorage.setItem(
          'trace_user',
          JSON.stringify({ role: next.roles[0], authTime: next.authTime }),
        );
      } else {
        window.sessionStorage.removeItem('trace_user');
      }
    }
  }, []);

  const performLogout = useCallback(
    (expired = false, explicit = false) => {
      pendingActionRef.current = null;
      setStepUpOpen(false);
      setSessionExpired(expired);
      setLoggedOut(explicit && !expired);
      cache.clear();
      persistUser(null);
      sessionStorage.removeItem('trace_activity');
      if (!demo) void oidcManagerRef.current?.removeUser();
    },
    [cache, persistUser],
  );

  const clearSession = useCallback(() => performLogout(false, false), [performLogout]);
  const logout = useCallback(() => performLogout(false, true), [performLogout]);
  const expireSession = useCallback(() => performLogout(true, false), [performLogout]);
  const clearLoggedOut = useCallback(() => setLoggedOut(false), []);
  const clearSessionExpired = useCallback(() => setSessionExpired(false), []);

  const last = useRef(Number(sessionStorage.getItem('trace_activity')) || Date.now());
  const resetIdleTimer = useCallback(() => {
    last.current = Date.now();
    sessionStorage.setItem('trace_activity', String(last.current));
    setIdleSecondsRemaining(IDLE_TIMEOUT_SECONDS);
  }, []);
  useEffect(() => {
    if (oidcManagerRef.current) return;
    const manager = createOidcManager();
    oidcManagerRef.current = manager;
    if (!manager || demo) return;
    manager.events.addUserLoaded((u) => {
      try {
        persistUser(principal(u));
      } catch {
        clearSession();
        setFailed(true);
      }
    });
    manager.events.addAccessTokenExpired(clearSession);
    if (location.pathname === '/auth/callback') {
      if (window.opener) {
        void manager.signinPopupCallback();
        return;
      }
      void manager
        .signinRedirectCallback()
        .then((u) => {
          persistUser(principal(u));
          resetIdleTimer();
          window.location.replace('/dashboard');
        })
        .catch(() => {
          clearSession();
          setFailed(true);
        });
    } else
      void manager
        .getUser()
        .then((u) => {
          if (u && !u.expired) persistUser(principal(u));
        })
        .catch(clearSession);
  }, [persistUser, clearSession, resetIdleTimer]);
  useEffect(() => {
    if (!user) return;
    const tick = () => {
      const remaining = IDLE_TIMEOUT_SECONDS - Math.floor((Date.now() - last.current) / 1000);
      if (remaining <= 0) expireSession();
      else setIdleSecondsRemaining(remaining);
    };
    const activity = () => {
      if (Date.now() - last.current >= IDLE_TIMEOUT_SECONDS * 1000) expireSession();
      else if (Date.now() - last.current > 1000) resetIdleTimer();
    };
    const events = ['keydown', 'pointerdown', 'scroll', 'mousemove'];
    events.forEach((e) => window.addEventListener(e, activity, { passive: true }));
    window.addEventListener('trace-expired', expireSession);
    // Background tabs throttle setInterval, so the countdown freezes while away.
    // Recompute immediately whenever the tab regains focus so it's never stale.
    document.addEventListener('visibilitychange', tick);
    window.addEventListener('focus', tick);
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      clearInterval(timer);
      events.forEach((e) => window.removeEventListener(e, activity));
      window.removeEventListener('trace-expired', expireSession);
      document.removeEventListener('visibilitychange', tick);
      window.removeEventListener('focus', tick);
    };
  }, [user, expireSession, resetIdleTimer]);
  const loginWithOidc = useCallback(async () => {
    setSessionExpired(false);
    setLoggedOut(false);
    try {
      await oidcManagerRef.current?.signinRedirect({ prompt: 'login' });
    } catch {
      setFailed(true);
    }
  }, []);

  const loginAsPersona = useCallback(
    (role: TraceRole) => {
      if (!demo) return;
      setSessionExpired(false);
      setLoggedOut(false);
      resetIdleTimer();
      const base = DEMO_PERSONAS[role];
      persistUser({ ...base, authTime: Math.floor(Date.now() / 1000) });
      setIdleSecondsRemaining(IDLE_TIMEOUT_SECONDS);
    },
    [persistUser, resetIdleTimer],
  );

  const requireStepUpAuth = useCallback(
    (onConfirmed: (token: string) => void) => {
      if (demo && user && isRecentAuth(user, 60)) {
        onConfirmed(user.accessToken);
        return;
      }
      pendingActionRef.current = onConfirmed;
      setStepUpOpen(true);
    },
    [user],
  );

  const confirmStepUpAuth = useCallback(async () => {
    const cb = pendingActionRef.current;
    if (!user || !cb) return;
    try {
      const next = demo
        ? { ...user, authTime: Math.floor(Date.now() / 1000) }
        : principal(await oidcManagerRef.current!.signinPopup({ prompt: 'login', max_age: 0 }));
      const age = Date.now() / 1000 - next.authTime;
      if (
        next.id !== user.id ||
        next.unit !== user.unit ||
        next.district !== user.district ||
        age < 0 ||
        age > 60
      )
        throw new Error('Scope changed');
      if (pendingActionRef.current !== cb) return;
      persistUser(next);
      cb(next.accessToken);
    } catch {
      if (!demo) clearSession();
      setFailed(true);
    } finally {
      pendingActionRef.current = null;
      setStepUpOpen(false);
    }
  }, [user, persistUser, clearSession]);

  const cancelStepUpAuth = useCallback(() => {
    setStepUpOpen(false);
    pendingActionRef.current = null;
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      sessionExpired,
      loggedOut,
      idleSecondsRemaining,
      showIdleWarning: user !== null && idleSecondsRemaining <= IDLE_WARNING_THRESHOLD_SECONDS,
      stepUpOpen,
      loginWithOidc,
      loginAsPersona,
      logout,
      clearLoggedOut,
      clearSessionExpired,
      resetIdleTimer,
      requireStepUpAuth,
      confirmStepUpAuth,
      cancelStepUpAuth,
    }),
    [
      user,
      sessionExpired,
      loggedOut,
      idleSecondsRemaining,
      stepUpOpen,
      loginWithOidc,
      loginAsPersona,
      logout,
      clearLoggedOut,
      clearSessionExpired,
      resetIdleTimer,
      requireStepUpAuth,
      confirmStepUpAuth,
      cancelStepUpAuth,
    ],
  );

  return (
    <AuthContext.Provider value={value}>
      {failed && (
        <button className="message danger" onClick={() => setFailed(false)}>
          Authentication failed · உள்நுழைவு தோல்வி ×
        </button>
      )}
      {children}
    </AuthContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
