// @vitest-environment node
import { createHash, webcrypto } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { checkedBlob } from '@/lib/evidence';

vi.stubGlobal('crypto', webcrypto);

describe('verified evidence download', () => {
  const png = Uint8Array.from([137, 80, 78, 71, 13, 10, 26, 10, 1, 2, 3]);
  const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
  const response = (bytes: Uint8Array, media = 'image/png') =>
    new Response(new Uint8Array(bytes).buffer, { headers: { 'Content-Type': media } });
  it('accepts matching digest and PNG signature', async () => {
    expect((await checkedBlob(response(png), digest(png), 'image/png')).size).toBe(png.length);
  });
  it('rejects tampered bytes', async () => {
    await expect(
      checkedBlob(response(Uint8Array.from([...png, 9])), digest(png), 'image/png'),
    ).rejects.toThrow();
  });
  it('rejects mismatched media and spoofed PNG', async () => {
    await expect(checkedBlob(response(png, 'text/html'), digest(png), 'image/png')).rejects.toThrow();
    const fake = new TextEncoder().encode('<html>');
    await expect(checkedBlob(response(fake), digest(fake), 'image/png')).rejects.toThrow();
  });
});
