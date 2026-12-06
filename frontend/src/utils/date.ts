/**
 * Parse a backend ISO timestamp, treating naive timestamps (no Z or +/- offset) as UTC,
 * so they convert accurately to the user's local timezone.
 */
export function parseUtcDate(value: string | number | Date): Date {
  if (value instanceof Date) return value;
  if (typeof value === "number") return new Date(value);
  const trimmed = value.trim();
  const hasTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed);
  return new Date(hasTz ? trimmed : `${trimmed}Z`);
}

export function formatLocalTime(
  value: string | number | Date,
  options?: Intl.DateTimeFormatOptions
): string {
  const date = parseUtcDate(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleTimeString([], options);
}

export function formatLocalDateTime(
  value: string | number | Date,
  options?: Intl.DateTimeFormatOptions
): string {
  const date = parseUtcDate(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString([], options);
}
