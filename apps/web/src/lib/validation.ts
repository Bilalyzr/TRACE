import { z } from 'zod';

export const fileSchema = z
  .instanceof(File)
  .refine((f) => /\.(csv|xlsx|xls)$/i.test(f.name) && f.size > 0 && f.size <= 200 * 1024 * 1024);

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

const PAYMENT_LINK_HOSTS = /(rzp\.io|razorpay\.me|paytm\.me|phon\.pe|gpay\.app\.goo\.gl|cashfree\.com|stripe\.com\/pay)/i;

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
        if (!u.username && !u.password && !u.hash && !u.search) {
          if (PAYMENT_LINK_HOSTS.test(u.hostname + u.pathname)) indicator_type = 'payment_link';
          else if (/^(t\.me|telegram\.me)\//i.test(u.hostname + u.pathname)) indicator_type = 'telegram';
          else if (/^(wa\.me|chat\.whatsapp\.com)\//i.test(u.hostname + u.pathname)) indicator_type = 'whatsapp';
          else if (/^(www\.)?instagram\.com\//i.test(u.hostname + u.pathname)) indicator_type = 'instagram';
          else if (/^(www\.)?facebook\.com\//i.test(u.hostname + u.pathname)) indicator_type = 'facebook';
          else if (/^(www\.)?(youtube\.com|youtu\.be)\//i.test(u.hostname + u.pathname)) indicator_type = 'youtube';
          else indicator_type = 'url';
        }
      } catch {
        indicator_type = '';
      }
    } else if (/^@[\w]{1,15}$/.test(value)) indicator_type = 'x_handle';
    else if (/^[A-Z]{4}0[A-Z0-9]{6}$/i.test(value)) indicator_type = 'ifsc';
    else if (/^(bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|T[A-Za-z1-9]{33})$/.test(value))
      indicator_type = 'crypto_address';
    else if (/^[\w.-]{2,128}@(ok\w+|ybl|ibl|axl|sbi|hdfcbank|icici|paytm|upi|apl|pingpay)$/i.test(value))
      indicator_type = 'upi_vpa';
    else if (/^[^\s@]+@[^\s@]+\.[a-z]{2,63}$/i.test(value)) indicator_type = 'email';
    else if (/^[\w.-]{2,128}@[a-z\d.-]{2,64}$/i.test(value)) indicator_type = 'upi_vpa';
    else if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value)) indicator_type = 'ip';
    else if (/^\+?\d{7,15}$/.test(value)) indicator_type = 'phone';
    else if (/^\d{9,18}$/.test(value)) indicator_type = 'bank_account';
    else if (/^[a-z][a-z0-9_]*(\.[a-z0-9_]+){2,}$/i.test(value) && !/\.(com|in|org|net|co|io|gov|nic)$/i.test(value))
      indicator_type = 'app_package';
    else if (/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(value))
      indicator_type = 'domain';

    if (!indicator_type) {
      ctx.addIssue({ code: 'custom', message: 'Invalid indicator' });
      return z.NEVER;
    }
    return { value, indicator_type };
  });
