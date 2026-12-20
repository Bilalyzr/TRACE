import { Globe2, Shield } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { DEMO_PERSONAS, useAuth } from '@/auth/auth';
import type { TraceRole } from '@/auth/rbac';
import { setAppLanguage } from '@/i18n';
import { Button, Card } from '@/components/ui';

const PERSONA_ROLES: TraceRole[] = [
  'supervisor',
  'legal_reviewer',
  'analyst',
  'config_admin',
  'auditor',
  'system_admin',
];

export function LoginPage() {
  const { t, i18n } = useTranslation();
  const { loginWithOidc, loginAsPersona } = useAuth();
  const lang = i18n.language === 'ta' ? 'ta' : 'en';

  return (
    <div className="flex min-h-screen items-center justify-center bg-trace-bg p-6">
      <Card className="w-full max-w-xl p-8">
        <div className="mb-6 flex items-start justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-lg bg-sky-600/20 text-sky-400">
              <Shield className="h-6 w-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-100">{t('auth.title')}</h1>
              <p className="text-sm text-slate-400">{t('auth.description')}</p>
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

        <Button className="mb-6 w-full" size="lg" onClick={() => void loginWithOidc()}>
          {t('app.signIn')}
        </Button>

        <div className="border-t border-trace-border pt-5">
          <p className="mb-3 text-xs font-medium uppercase tracking-wider text-slate-400">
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
      </Card>
    </div>
  );
}
