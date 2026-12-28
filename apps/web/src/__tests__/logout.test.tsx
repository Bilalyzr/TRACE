import { useEffect } from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthProvider, useAuth } from '@/auth/auth';
import { ProfilePage } from '@/pages/ProfilePage';
import '@/i18n';

vi.mock('@/lib/mode', () => ({ demo: true }));

function LocationProbe() {
  const { pathname, search } = useLocation();
  return (
    <div data-testid="location">
      {pathname}
      {search}
    </div>
  );
}

function HomeStub() {
  const { clearLoggedOut } = useAuth();
  useEffect(() => {
    clearLoggedOut();
  }, [clearLoggedOut]);
  return <div data-testid="home-page">Home</div>;
}

function Guard() {
  const { user, sessionExpired, loggedOut } = useAuth();
  const { pathname, search } = useLocation();
  if (!user) {
    if (loggedOut) return <Navigate to="/" replace />;
    const next = encodeURIComponent(pathname + search);
    const reason = sessionExpired ? '&reason=expired' : '';
    return <Navigate to={`/login?next=${next}${reason}`} replace />;
  }
  return <ProfilePage />;
}

function renderProfileApp(initialEntry = '/profile') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <MemoryRouter initialEntries={[initialEntry]}>
          <LocationProbe />
          <Routes>
            <Route path="/" element={<HomeStub />} />
            <Route path="/login" element={<div data-testid="login-page">Login</div>} />
            <Route path="/profile" element={<Guard />} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe('logout routing', () => {
  beforeEach(() => {
    window.sessionStorage.setItem(
      'trace_user',
      JSON.stringify({ role: 'supervisor', authTime: Math.floor(Date.now() / 1000) }),
    );
  });

  afterEach(() => {
    window.sessionStorage.clear();
  });

  it('routes directly to the Home page (/) on explicit Sign out', async () => {
    renderProfileApp('/profile');

    const signOutBtn = await screen.findByRole('button', { name: /sign out|வெளியேறு/i });
    fireEvent.click(signOutBtn);

    await waitFor(() => {
      expect(screen.getByTestId('home-page')).toBeInTheDocument();
    });
    expect(screen.getByTestId('location').textContent).toBe('/');
    expect(screen.queryByTestId('login-page')).not.toBeInTheDocument();
    expect(window.sessionStorage.getItem('trace_user')).toBeNull();
  });

  it('still redirects to /login with reason=expired on session expiry', async () => {
    renderProfileApp('/profile');
    await screen.findByRole('button', { name: /sign out|வெளியேறு/i });

    act(() => {
      window.dispatchEvent(new Event('trace-expired'));
    });

    await waitFor(() => {
      expect(screen.getByTestId('login-page')).toBeInTheDocument();
    });
    expect(screen.getByTestId('location').textContent).toBe('/login?next=%2Fprofile&reason=expired');
  });
});
