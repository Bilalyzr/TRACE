export function save(blob: Blob, filename: string) {
  const href = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = href;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(href), 30000);
}
export function jsonFile(data: unknown, name: string) {
  save(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }), name + '.json');
}
export function csvFile(rows: unknown[][], name: string) {
  const lines = rows.map((row) =>
    row
      .map(
        (v) =>
          '"' +
          String(v ?? '')
            .replace(/^([=+@-])/, "'$1")
            .replaceAll('"', '""') +
          '"',
      )
      .join(','),
  );
  save(new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv' }), name + '.csv');
}
