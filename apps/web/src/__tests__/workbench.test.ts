import { it, expect } from 'vitest';
import { DEMO_PERSONAS } from '@/auth/auth';
import { permitted } from '@/auth/access';
import { canApproveNotice } from '@/auth/rbac';
import { defang } from '@/lib/utils';
import { fileSchema } from '@/lib/validation';
it.each(Object.entries(DEMO_PERSONAS))('limits governance for %s', (role, user) => {
  expect(permitted(user, 'config')).toBe(role === 'config_admin');
  expect(permitted(user, 'auditor')).toBe(role === 'auditor');
});
it('separates verifier and approver', () => {
  const supervisor = DEMO_PERSONAS.supervisor;
  expect(canApproveNotice(supervisor, supervisor.id, false, false)).toMatchObject({
    allowed: false,
    reasonKey: 'notice.blocked.fourEyes',
  });
});
it('defangs untrusted links once', () => {
  const value = defang('https://case.example/a');
  expect(value).toBe('hxxps://case[.]example/a');
  expect(defang(value)).toBe(value);
});
it('rejects executable uploads and files over the limit', () => {
  const file = new File(['a'], 'cases.csv');
  expect(fileSchema.safeParse(file).success).toBe(true);
  Object.defineProperty(file, 'size', { value: 200 * 1024 * 1024 + 1 });
  expect(fileSchema.safeParse(file).success).toBe(false);
  expect(fileSchema.safeParse(new File(['x'], 'cases.exe')).success).toBe(false);
});
