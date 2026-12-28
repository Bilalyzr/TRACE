import { lazy, Suspense } from 'react';
import { MotionConfig } from 'motion/react';
import { ShieldAlert, ArrowLeft } from 'lucide-react';
import { Link, useLocation, BrowserRouter, Navigate, Outlet, Route, Routes } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { usePermissions } from './auth/access';
import { AuthProvider, useAuth } from './auth/auth';
import { AppShell } from './components/AppShell';
import { PublicLayout } from './components/PublicLayout';
import { AuditorConsolePage } from './pages/AuditorConsolePage';
const ConfigConsolePage = lazy(() =>
  import('./pages/ConfigConsolePage').then((m) => ({ default: m.ConfigConsolePage })),
);
import { DashboardPage } from './pages/DashboardPage';
const GraphExplorerPage = lazy(() =>
  import('./pages/GraphExplorerPage').then((m) => ({ default: m.GraphExplorerPage })),
);
import { IndicatorWorkbenchPage } from './pages/IndicatorWorkbenchPage';
import { IngestPage } from './pages/IngestPage';
import { LoginPage } from './pages/LoginPage';
import { LookupPage } from './pages/LookupPage';
import { MonitoringPage } from './pages/MonitoringPage';
import { NoticeDrafterPage } from './pages/NoticeDrafterPage';
import { ProfilePage } from './pages/ProfilePage';
import { ReviewQueuePage } from './pages/ReviewQueuePage';
import { HomePage } from './pages/public/HomePage';
import { ProcessPage } from './pages/public/ProcessPage';
import { CapabilitiesPage } from './pages/public/CapabilitiesPage';
import { SecurityPage } from './pages/public/SecurityPage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: false,
      staleTime: 10_000,
      refetchOnWindowFocus: false,
    },
  },
});

function RequireAuth() {
  const { user, sessionExpired, loggedOut } = useAuth();
  const { pathname, search } = useLocation();
  if (!user) {
    if (loggedOut) return <Navigate to="/" replace />;
    const next = encodeURIComponent(pathname + search);
    const reason = sessionExpired ? '&reason=expired' : '';
    return <Navigate to={`/login?next=${next}${reason}`} replace />;
  }
  return <Outlet />;
}

function RequireRole() {
  const { visible } = usePermissions();
  const { user } = useAuth();
  const { t } = useTranslation();
  const key = useLocation().pathname.split('/')[1] || 'dashboard';
  return visible(key) ? (
    <Outlet />
  ) : (
    <div role="alert" className="panel pad mx-auto mt-8 max-w-xl border-l-4 border-l-[var(--critical)]">
      <div className="flex items-start gap-3">
        <div className="grid size-9 shrink-0 place-content-center rounded-md border border-[var(--critical-edge)] bg-[var(--critical-bg)] text-[var(--critical)]">
          <ShieldAlert size={18} />
        </div>
        <div className="space-y-2">
          <span className="font-forensic micro-label text-[var(--critical)]">HTTP 403 · OPA</span>
          <h1>{t('desk.policyTitle')}</h1>
          <p>{t('desk.policyDesc')}</p>
          <div className="font-forensic text-xs text-[var(--muted)]">
            {t('app.role')}: {user?.roles.join(', ') || '—'} · {t('app.unit')}:{' '}
            {user ? `${user.unit} / ${user.district}` : '—'}
          </div>
          <div className="pt-2">
            <Link className="btn outline" to="/dashboard">
              <ArrowLeft size={14} />
              {t('desk.backToDashboard')}
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}

function AppRoutes() {
  return (
    <Suspense fallback={<div className="empty" role="status" />}>
      <Routes>
        {/* Public Institutional Portal */}
        <Route element={<PublicLayout />}>
          <Route path="/" element={<HomePage />} />
          <Route path="/process" element={<ProcessPage />} />
          <Route path="/capabilities" element={<CapabilitiesPage />} />
          <Route path="/security" element={<SecurityPage />} />
        </Route>

        {/* Authorized Officer Login & OIDC Callback */}
        <Route path="/login" element={<LoginPage />} />
        <Route path="/auth/callback" element={<div className="empty" role="status" />} />

        {/* Protected Workbench Routes */}
        <Route element={<RequireAuth />}>
          <Route element={<AppShell />}>
            <Route element={<RequireRole />}>
              <Route path="/dashboard" element={<DashboardPage />} />
              <Route path="/profile" element={<ProfilePage />} />
              <Route path="/ingest" element={<IngestPage />} />
              <Route path="/lookup" element={<LookupPage />} />
              <Route path="/queue" element={<ReviewQueuePage />} />
              <Route path="/registry" element={<ReviewQueuePage />} />
              <Route path="/indicators/:indicatorId" element={<IndicatorWorkbenchPage />} />
              <Route path="/graph" element={<GraphExplorerPage />} />
              <Route path="/notices" element={<NoticeDrafterPage />} />
              <Route path="/monitoring" element={<MonitoringPage />} />
              <Route path="/alerts" element={<Navigate to="/monitoring" replace />} />
              <Route path="/config" element={<ConfigConsolePage />} />
              <Route path="/auditor" element={<AuditorConsolePage />} />
              <Route path="/audit" element={<Navigate to="/auditor" replace />} />
            </Route>
          </Route>
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}

export function App() {
  return (
    <MotionConfig reducedMotion="user">
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <BrowserRouter>
            <AppRoutes />
          </BrowserRouter>
        </AuthProvider>
      </QueryClientProvider>
    </MotionConfig>
  );
}
