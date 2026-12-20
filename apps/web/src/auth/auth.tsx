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
    (import.meta.env.VITE_OIDC_ISSUER as string | undefined) ||
    'http://localhost:8080/realms/trace';
  const clientId = (import.meta.env.VITE_OIDC_CLIENT_ID as string | undefined) || 'trace-web';
  return new UserManager({
    authority,
    client_id: clientId,
    redirect_uri: `${window.location.origin}/auth/callback`,
    post_logout_redirect_uri: window.location.origin,
    response_type: 'code',
    scope: 'openid profile email',
    automaticSilentRenew: true,
    userStore: new WebStorageStateStore({ store: window.sessionStorage }),
  });
}

interface AuthContextValue {
  user: AuthUser | null;
  idleSecondsRemaining: number;
  showIdleWarning: boolean;
  stepUpOpen: boolean;
  loginWithOidc: () => Promise<void>;
  loginAsPersona: (role: TraceRole) => void;
  logout: () => void;
  resetIdleTimer: () => void;
  requireStepUpAuth: (onConfirmed: () => void) => void;
  confirmStepUpAuth: () => void;
  cancelStepUpAuth: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(() => {
    if (typeof window === 'undefined') return null;
    const stored = window.sessionStorage.getItem('trace_user');
    if (!stored) return null;
    try {
      return JSON.parse(stored) as AuthUser;
    } catch {
      return null;
    }
  });
  const [idleSecondsRemaining, setIdleSecondsRemaining] = useState<number>(IDLE_TIMEOUT_SECONDS);
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const pendingActionRef = useRef<(() => void) | null>(null);
  const oidcManagerRef = useRef<UserManager | null>(null);

  useEffect(() => {
    oidcManagerRef.current = createOidcManager();
  }, []);

  const persistUser = useCallback((next: AuthUser | null) => {
    setUser(next);
    if (typeof window !== 'undefined') {
      if (next) {
        window.sessionStorage.setItem('trace_user', JSON.stringify(next));
      } else {
        window.sessionStorage.removeItem('trace_user');
      }
    }
  }, []);

  const logout = useCallback(() => {
    persistUser(null);
    setIdleSecondsRemaining(IDLE_TIMEOUT_SECONDS);
  }, [persistUser]);

  const resetIdleTimer = useCallback(() => {
    setIdleSecondsRemaining(IDLE_TIMEOUT_SECONDS);
  }, []);

  useEffect(() => {
    if (!user) return;
    const events = ['mousemove', 'keydown', 'click', 'scroll'];
    const onActivity = () => setIdleSecondsRemaining(IDLE_TIMEOUT_SECONDS);
    events.forEach((ev) => window.addEventListener(ev, onActivity, { passive: true }));
    const timer = window.setInterval(() => {
      setIdleSecondsRemaining((prev) => {
        if (prev <= 1) {
          logout();
          return IDLE_TIMEOUT_SECONDS;
        }
        return prev - 1;
      });
    }, 1000);
    return () => {
      events.forEach((ev) => window.removeEventListener(ev, onActivity));
      window.clearInterval(timer);
    };
  }, [user, logout]);

  const loginWithOidc = useCallback(async () => {
    const mgr = oidcManagerRef.current;
    if (mgr) {
      await mgr.signinRedirect();
    }
  }, []);

  const loginAsPersona = useCallback(
    (role: TraceRole) => {
      const base = DEMO_PERSONAS[role];
      persistUser({ ...base, authTime: Math.floor(Date.now() / 1000) });
      setIdleSecondsRemaining(IDLE_TIMEOUT_SECONDS);
    },
    [persistUser],
  );

  const requireStepUpAuth = useCallback(
    (onConfirmed: () => void) => {
      if (isRecentAuth(user, 60)) {
        onConfirmed();
        return;
      }
      pendingActionRef.current = onConfirmed;
      setStepUpOpen(true);
    },
    [user],
  );

  const confirmStepUpAuth = useCallback(() => {
    if (user) {
      persistUser({ ...user, authTime: Math.floor(Date.now() / 1000) });
    }
    setStepUpOpen(false);
    const cb = pendingActionRef.current;
    pendingActionRef.current = null;
    cb?.();
  }, [user, persistUser]);

  const cancelStepUpAuth = useCallback(() => {
    setStepUpOpen(false);
    pendingActionRef.current = null;
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      idleSecondsRemaining,
      showIdleWarning: user !== null && idleSecondsRemaining <= IDLE_WARNING_THRESHOLD_SECONDS,
      stepUpOpen,
      loginWithOidc,
      loginAsPersona,
      logout,
      resetIdleTimer,
      requireStepUpAuth,
      confirmStepUpAuth,
      cancelStepUpAuth,
    }),
    [
      user,
      idleSecondsRemaining,
      stepUpOpen,
      loginWithOidc,
      loginAsPersona,
      logout,
      resetIdleTimer,
      requireStepUpAuth,
      confirmStepUpAuth,
      cancelStepUpAuth,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
