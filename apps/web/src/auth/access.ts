import { useAuth } from './auth';
import { hasPermission, type AuthUser, type Permission } from './rbac';

export const sections = [
  ['operations', 'dashboard', 'ingest', 'lookup'],
  ['intelligence', 'queue', 'registry', 'graph'],
  ['enforcement', 'notices', 'monitoring'],
  ['governance', 'config', 'auditor'],
] as const;

export const paths: Record<string, string> = {
  dashboard: '/dashboard',
  ingest: '/ingest',
  lookup: '/lookup',
  queue: '/queue',
  registry: '/registry',
  graph: '/graph',
  notices: '/notices',
  monitoring: '/monitoring',
  config: '/config',
  auditor: '/auditor',
  profile: '/profile',
};

const routePermissions: Record<string, Permission> = {
  ingest: 'ingest:write',
  lookup: 'indicator:read',
  queue: 'indicator:read',
  registry: 'indicator:read',
  graph: 'indicator:read',
  indicators: 'indicator:read',
  notices: 'action:draft',
  monitoring: 'alert:read',
  alerts: 'alert:read',
  config: 'config:read',
  auditor: 'audit:read',
  audit: 'audit:read',
};

export function permitted(user: AuthUser | null, key: string) {
  if (!user) return false;
  if (key === 'dashboard' || key === 'profile') return true;
  if (key === 'config') return user.roles.includes('config_admin');
  if (key === 'auditor' || key === 'audit') return user.roles.includes('auditor');
  return hasPermission(user, routePermissions[key]);
}

export function usePermissions() {
  const { user } = useAuth();
  return {
    can: (permission: Permission) => hasPermission(user, permission),
    visible: (key: string) => permitted(user, key),
  };
}
