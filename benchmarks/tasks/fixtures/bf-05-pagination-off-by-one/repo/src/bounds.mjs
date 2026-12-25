export function computePageBounds(total, page, pageSize) {
  if (!Number.isInteger(pageSize) || pageSize <= 0) {
    throw new RangeError('pageSize must be a positive integer');
  }
  if (!Number.isInteger(page) || page < 1) {
    throw new RangeError('page must be a positive integer');
  }
  // BUG: off-by-one treats 1-indexed page as 0-indexed and truncates partial final page.
  const start = page * pageSize;
  const end = start + pageSize;
  const totalPages = Math.floor(total / pageSize);
  return { start, end, totalPages };
}
