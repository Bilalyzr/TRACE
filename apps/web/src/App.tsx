import { lazy, Suspense } from 'react';
import { useLocation } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { usePermissions } from './auth/access';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { Outlet, BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth/auth';
import { AppShell } from './components/AppShell';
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
import { ReviewQueuePage } from './pages/ReviewQueuePage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: false,
      staleTime: 10_000,
      refetchOnWindowFocus: false,
    },
  },
});

function RequireRole() {
  const { visible } = usePermissions();
  const { t } = useTranslation();
  const key = useLocation().pathname.split('/')[1] || 'dashboard';
  return visible(key) ? (
    <Outlet />
  ) : (
    <div role="alert" className="panel pad">
      <h1>{t('desk.denied')}</h1>
    </div>
  );
}
function AppRoutes() {
  const { user } = useAuth();
  if (!user) {
    return <LoginPage />;
  }
  return (
    <Suspense fallback={<div className="loading" role="status" />}>
      <Routes>
        <Route element={<AppShell />}>
          <Route element={<RequireRole />}>
            <Route path="/registry" element={<ReviewQueuePage />} />
            <Route path="/" element={<DashboardPage />} />
            <Route path="/ingest" element={<IngestPage />} />
            <Route path="/lookup" element={<LookupPage />} />
            <Route path="/queue" element={<ReviewQueuePage />} />
            <Route path="/indicators/:indicatorId" element={<IndicatorWorkbenchPage />} />
            <Route path="/graph" element={<GraphExplorerPage />} />
            <Route path="/notices" element={<NoticeDrafterPage />} />
            <Route path="/monitoring" element={<MonitoringPage />} />
            <Route path="/config" element={<ConfigConsolePage />} />
            <Route path="/auditor" element={<AuditorConsolePage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Route>
      </Routes>
    </Suspense>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}
