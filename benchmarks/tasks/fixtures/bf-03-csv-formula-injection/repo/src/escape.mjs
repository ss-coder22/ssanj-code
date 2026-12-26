export function escapeCsvCell(value) {
  const str = value === null || value === undefined ? '' : String(value);
  // BUG: Quotes RFC 4180 delimiters but fails to neutralize spreadsheet formula prefixes.
  if (/[",\r\n]/.test(str)) {
    return `"${str.replaceAll('"', '""')}"`;
  }
  return str;
}
