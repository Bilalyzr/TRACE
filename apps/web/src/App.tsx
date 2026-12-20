import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth/auth';
import { AppShell } from './components/AppShell';
import { AuditorConsolePage } from './pages/AuditorConsolePage';
import { ConfigConsolePage } from './pages/ConfigConsolePage';
import { DashboardPage } from './pages/DashboardPage';
import { GraphExplorerPage } from './pages/GraphExplorerPage';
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
      staleTime: 10_000,
      refetchOnWindowFocus: false,
    },
  },
});

function AppRoutes() {
  const { user } = useAuth();
  if (!user) {
    return <LoginPage />;
  }
  return (
    <Routes>
      <Route element={<AppShell />}>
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
    </Routes>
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
