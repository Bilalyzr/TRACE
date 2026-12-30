import { expect, type Page } from '@playwright/test';
import { createHmac } from 'node:crypto';
export function required(key: string) {
  const value = process.env[key];
  if (!value) throw Error('Missing isolated acceptance input ' + key);
  return value;
}

const usedPeriod = new Map<string, number>();

export async function login(page: Page, role: string) {
  const issuer = new URL(required('VITE_OIDC_ISSUER'));
  await page.waitForURL(
    (url) => url.origin === issuer.origin && url.pathname.startsWith(issuer.pathname + '/'),
  );
  await page.locator('#username').fill('b7-' + role);
  await page.locator('#password').fill(required('B7_' + role + '_PASSWORD'));
  await page.locator('#kc-login').click();
  await page.locator('#otp').waitFor();
  // Step-up must use a new TOTP even when sign-in and review are within 30 seconds.
  const now = Date.now();
  if (usedPeriod.get(role) === Math.floor(now / 30000) || now % 30000 > 26000) {
    await new Promise((resolve) => setTimeout(resolve, 31000 - (now % 30000)));
  }
  usedPeriod.set(role, Math.floor(Date.now() / 30000));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = createHmac('sha1', required('B7_' + role + '_OTP'))
    .update(counter)
    .digest();
  const code = (h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1000000;
  await page.locator('#otp').fill(String(code).padStart(6, '0'));
  await page.locator('#kc-login').click();
}

export async function signIn(page: Page, role: string, locale: 'en' | 'ta') {
  await page.goto('/login');
  await page.getByTestId('oidc-login').click();
  await login(page, role);
  await page.waitForURL('http://127.0.0.1:4187/dashboard');
  await page.locator('button[lang="' + locale + '"]').click();
  await expect(page.locator('html')).toHaveAttribute('lang', locale);
}

export async function api(page: Page, path: string) {
  return page.evaluate(async (url) => {
    const key = Object.keys(sessionStorage).find((k) => k.startsWith('oidc.user:'));
    const token = JSON.parse(sessionStorage.getItem(key!)!).access_token;
    const response = await fetch(url, {
      headers: { Authorization: 'Bearer ' + token },
    });
    return { status: response.status, body: await response.json() };
  }, path);
}
