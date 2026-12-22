export async function checkedBlob(response: Response, digest: string, media?: string) {
  const blob = await response.blob();
  const bytes = await blob.arrayBuffer();
  const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (v) =>
    v.toString(16).padStart(2, '0'),
  ).join('');
  if (hash !== digest || (media && blob.type.split(';')[0] !== media))
    throw Error('Evidence integrity failure');
  if (
    media === 'image/png' &&
    new Uint8Array(bytes).slice(0, 8).join(',') !== '137,80,78,71,13,10,26,10'
  )
    throw Error('Invalid PNG');
  return blob;
}
