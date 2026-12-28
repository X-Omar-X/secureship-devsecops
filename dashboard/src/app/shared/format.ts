export function label(value: string): string {
  const special: Record<string, string> = { sast: 'SAST' };
  const text = value.replace(/_/g, ' ');
  return special[value] ?? text.charAt(0).toUpperCase() + text.slice(1);
}

export function openTotal(counts: Record<string, number>): number {
  return Object.values(counts).reduce((sum, count) => sum + count, 0);
}

export function location(finding: { file_path: string | null; line_number: number | null }): string {
  if (!finding.file_path) return '—';
  return finding.line_number ? `${finding.file_path}:${finding.line_number}` : finding.file_path;
}

/** Round an axis maximum up to a clean number. */
export function niceMax(value: number): number {
  if (value <= 4) return 4;
  const unit = 10 ** Math.floor(Math.log10(value));
  const step = [1, 2, 4, 5, 8, 10].find((s) => s * unit >= value) ?? 10;
  return step * unit;
}
