import { z } from 'zod';
export const fileSchema = z
  .instanceof(File)
  .refine((f) => /\.(csv|xlsx)$/i.test(f.name) && f.size > 0 && f.size <= 200 * 1024 * 1024);
export const idSchema = z.string().uuid();
export const textSchema = z.string().trim().min(1).max(256);
export const noteSchema = z.string().trim().max(2000);
export const filters = z
  .object({
    q: z.string().max(256),
    risk: z.enum(['', 'critical', 'high', 'medium', 'low']),
    type: z.string().max(64),
    from: z.string().date().or(z.literal('')),
    to: z.string().date().or(z.literal('')),
    category: z.string().max(64),
  })
  .refine((v) => !v.from || !v.to || v.from <= v.to);
export const lookupSchema = z
  .string()
  .trim()
  .min(2)
  .max(2048)
  .transform((value, ctx) => {
    let indicator_type = '';
    if (/^https?:\/\//i.test(value)) {
      try {
        const u = new URL(value);
        if (!u.username && !u.password && !u.hash && !u.search) indicator_type = 'url';
      } catch {
        indicator_type = '';
      }
    } else if (/^@[\w]{1,15}$/.test(value)) indicator_type = 'x_handle';
    else if (/^[\w.-]{2,128}@[a-z\d.-]{2,64}$/i.test(value)) indicator_type = 'upi_vpa';
    else if (/^\+?\d{7,15}$/.test(value)) indicator_type = 'phone';
    else if (/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(value))
      indicator_type = 'domain';
    if (!indicator_type) {
      ctx.addIssue({ code: 'custom', message: 'Invalid indicator' });
      return z.NEVER;
    }
    return { value, indicator_type };
  });
