export type TraceRole =
  'analyst' | 'supervisor' | 'legal_reviewer' | 'config_admin' | 'system_admin' | 'auditor';

export type Permission =
  | 'graph:review'
  | 'case:read'
  | 'ingest:write'
  | 'indicator:read'
  | 'assessment:verify'
  | 'action:draft'
  | 'notice:approve'
  | 'document:read'
  | 'export:read'
  | 'kpi:read'
  | 'alert:read'
  | 'alert:ack'
  | 'config:read'
  | 'config:write'
  | 'audit:read'
  | 'audit:verify_chain'
  | 'evidence:read';

export const ROLE_PERMISSIONS: Record<TraceRole, ReadonlySet<Permission>> = {
  analyst: new Set([
    'case:read',
    'ingest:write',
    'indicator:read',
    'action:draft',
    'document:read',
    'export:read',
    'kpi:read',
    'alert:read',
    'alert:ack',
    'evidence:read',
  ]),
  supervisor: new Set([
    'graph:review',
    'case:read',
    'ingest:write',
    'indicator:read',
    'assessment:verify',
    'action:draft',
    'notice:approve',
    'document:read',
    'export:read',
    'kpi:read',
    'alert:read',
    'alert:ack',
    'audit:read',
    'evidence:read',
  ]),
  legal_reviewer: new Set([
    'case:read',
    'indicator:read',
    'action:draft',
    'notice:approve',
    'document:read',
    'export:read',
    'kpi:read',
    'alert:read',
    'evidence:read',
  ]),
  config_admin: new Set(['config:read', 'config:write']),
  system_admin: new Set(['config:read']),
  auditor: new Set([
    'audit:read',
    'audit:verify_chain',
    'case:read',
    'indicator:read',
    'document:read',
    'export:read',
    'kpi:read',
    'alert:read',
    'config:read',
    'evidence:read',
  ]),
};

export interface AuthUser {
  id: string;
  username: string;
  displayName: string;
  roles: TraceRole[];
  unit: string;
  district: string;
  authTime: number;
  accessToken: string;
}

export function hasPermission(user: AuthUser | null, perm: Permission): boolean {
  if (!user) return false;
  return user.roles.some((r) => ROLE_PERMISSIONS[r]?.has(perm));
}

export function canApproveNotice(
  user: AuthUser | null,
  verifiedBy: string | null | undefined,
  whitelistedConflict: boolean,
  whitelistOverrideApproved = false,
  generatedByMe = false,
): { allowed: boolean; reasonKey?: string } {
  if (!user) return { allowed: false, reasonKey: 'notice.blocked.noAuth' };
  if (!hasPermission(user, 'notice:approve')) {
    return { allowed: false, reasonKey: 'notice.blocked.role' };
  }
  if (!verifiedBy) {
    return { allowed: false, reasonKey: 'notice.blocked.unverified' };
  }
  if (user.id === verifiedBy || generatedByMe) {
    return { allowed: false, reasonKey: 'notice.blocked.fourEyes' };
  }
  if (whitelistedConflict && !whitelistOverrideApproved) {
    return { allowed: false, reasonKey: 'notice.blocked.whitelist' };
  }
  return { allowed: true };
}

export function canBulkVerifyBenign(riskScore: number | null | undefined): boolean {
  return riskScore != null && riskScore < 25;
}

export function isRecentAuth(user: AuthUser | null, maxAgeSeconds = 300): boolean {
  if (!user) return false;
  const age = Math.floor(Date.now() / 1000) - user.authTime;
  return Number.isInteger(user.authTime) && user.authTime > 0 && age >= 0 && age <= maxAgeSeconds;
}
