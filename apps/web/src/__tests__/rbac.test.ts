import { describe, expect, it } from 'vitest';
import { DEMO_PERSONAS } from '@/auth/auth';
import { isRecentAuth, canApproveNotice, canBulkVerifyBenign, hasPermission } from '@/auth/rbac';

describe('RBAC & Four-Eyes UI gating', () => {
  it('enforces config_admin cannot verify or read evidence', () => {
    const cfg = DEMO_PERSONAS.config_admin;
    expect(hasPermission(cfg, 'config:write')).toBe(true);
    expect(hasPermission(cfg, 'assessment:verify')).toBe(false);
    expect(hasPermission(cfg, 'evidence:read')).toBe(false);
    expect(hasPermission(cfg, 'notice:approve')).toBe(false);
  });

  it('enforces auditor is strictly read-only', () => {
    const aud = DEMO_PERSONAS.auditor;
    expect(hasPermission(aud, 'audit:verify_chain')).toBe(true);
    expect(hasPermission(aud, 'audit:read')).toBe(true);
    expect(hasPermission(aud, 'ingest:write')).toBe(false);
    expect(hasPermission(aud, 'assessment:verify')).toBe(false);
    expect(hasPermission(aud, 'notice:approve')).toBe(false);
  });

  it('blocks self-approval under four-eyes rule and allows distinct legal_reviewer', () => {
    const sup = DEMO_PERSONAS.supervisor;
    const legal = DEMO_PERSONAS.legal_reviewer;

    expect(canApproveNotice(sup, sup.id, false)).toEqual({
      allowed: false,
      reasonKey: 'notice.blocked.fourEyes',
    });
    expect(canApproveNotice(legal, sup.id, false)).toEqual({ allowed: true });
    expect(canApproveNotice(legal, sup.id, false, false, true)).toEqual({
      allowed: false,
      reasonKey: 'notice.blocked.fourEyes',
    });
    expect(canApproveNotice(legal, sup.id, true, false)).toEqual({
      allowed: false,
      reasonKey: 'notice.blocked.whitelist',
    });
  });

  it('restricts bulk benign clearance strictly to risk_score < 25', () => {
    expect(canBulkVerifyBenign(10)).toBe(true);
    expect(canBulkVerifyBenign(24.9)).toBe(true);
    expect(canBulkVerifyBenign(25)).toBe(false);
    expect(canBulkVerifyBenign(82)).toBe(false);
  });
});

it('rejects stale, absent and future authentication times', () => {
  const now = Math.floor(Date.now() / 1000);
  for (const authTime of [0, now - 301, now + 60, Number.NaN]) {
    expect(isRecentAuth({ ...DEMO_PERSONAS.supervisor, authTime })).toBe(false);
  }
  expect(isRecentAuth({ ...DEMO_PERSONAS.supervisor, authTime: now })).toBe(true);
});
