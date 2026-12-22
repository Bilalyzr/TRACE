import { demo } from '@/lib/mode';
import { useState, type FormEvent } from 'react';
import { Globe2, KeyRound, Shield } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { DEMO_PERSONAS, useAuth } from '@/auth/auth';
import type { TraceRole } from '@/auth/rbac';
import { setAppLanguage } from '@/i18n';
import { Button, Card, Input } from '@/components/ui';

const PERSONA_ROLES: TraceRole[] = [
  'supervisor',
  'legal_reviewer',
  'analyst',
  'config_admin',
  'auditor',
  'system_admin',
];

const DEMO_PASSWORD = import.meta.env.VITE_DEMO_PASSWORD || 'TraceDemo@2026!';

const DEMO_USERNAME_TO_ROLE: Record<string, TraceRole> = {
  'demo.supervisor': 'supervisor',
  'm.kavitha': 'supervisor',
  's.anand': 'legal_reviewer',
  'k.rajesh': 'analyst',
  'r.deepa': 'config_admin',
  'n.meera': 'auditor',
  'v.karthik': 'system_admin',
};

export function LoginPage() {
  const { t, i18n } = useTranslation();
  const { loginWithOidc, loginAsPersona } = useAuth();
  const lang = i18n.language === 'ta' ? 'ta' : 'en';
  const [username, setUsername] = useState('demo.supervisor');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);

  const handleDemoSubmit = (e: FormEvent) => {
    e.preventDefault();
    const role = DEMO_USERNAME_TO_ROLE[username.trim().toLowerCase()];
    if (!role || password !== DEMO_PASSWORD) {
      setError('Invalid demo credentials.');
      return;
    }
    setError(null);
    loginAsPersona(role);
  };

  return (
    <div className="login">
      <Card className="w-full max-w-lg p-7">
        <div className="mb-6 flex items-start justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-lg seal">
              <Shield className="h-6 w-6" />
            </div>
            <div>
              <h1 className="text-xl font-semibold ">{t('auth.title')}</h1>
              <p className="text-sm meta">{t('auth.description')}</p>
            </div>
          </div>
          <Button
            variant="outline"
            size="sm"
            data-testid="login-lang-toggle"
            onClick={() => setAppLanguage(lang === 'en' ? 'ta' : 'en')}
          >
            <Globe2 className="h-3.5 w-3.5" />
            {lang === 'en' ? 'தமிழ்' : 'English'}
          </Button>
        </div>

        {demo && (
          <form
            onSubmit={handleDemoSubmit}
            className="mb-5 space-y-3 rounded-lg border border-trace-border bg-trace-bg p-4"
          >
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider ">
              <KeyRound className="h-3.5 w-3.5" />
              {t('app.demoMode')}
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <Input
                aria-label="Login ID"
                placeholder="Login ID (e.g. demo.supervisor)"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
              <Input
                aria-label="Password"
                type="password"
                placeholder="Password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            {error && <p className="text-xs message danger">{error}</p>}
            <Button type="submit" className="w-full" size="lg">
              Sign In
            </Button>
          </form>
        )}

        <Button data-testid="oidc-login" variant="outline" className="mb-6 w-full" onClick={() => void loginWithOidc()}>
          {t('app.signIn')}
        </Button>

        {demo && (
          <div className="border-t border-trace-border pt-5">
            <p className="mb-3 text-xs font-medium uppercase tracking-wider meta">
              {t('auth.choosePersona')}
            </p>
            <div className="grid grid-cols-2 gap-2.5">
              {PERSONA_ROLES.map((role) => (
                <Button
                  key={role}
                  variant="secondary"
                  className="justify-start"
                  data-testid={`login-persona-${role}`}
                  onClick={() => loginAsPersona(role)}
                >
                  <span className="truncate">{DEMO_PERSONAS[role].displayName}</span>
                </Button>
              ))}
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
