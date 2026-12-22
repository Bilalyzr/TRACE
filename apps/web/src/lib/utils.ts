import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export function shortHash(hash: string | null | undefined, length = 12): string {
  if (!hash) return '—';
  return hash.length > length ? `${hash.slice(0, length)}…` : hash;
}

export function maskPii(value: string, canViewFull: boolean): string {
  if (canViewFull) return value;
  if (value.includes('@')) {
    const [local, domain] = value.split('@');
    return `${local.slice(0, 2)}***@${domain}`;
  }
  if (value.length <= 4) return '****';
  return `${'*'.repeat(Math.max(0, value.length - 4))}${value.slice(-4)}`;
}

export function defang(value: string) {
  return value
    .replace(/https?:\/\//gi, (s) => (s.length === 8 ? 'hxxps://' : 'hxxp://'))
    .replace(/(?<!\[)\.(?!\])/g, '[.]');
}
