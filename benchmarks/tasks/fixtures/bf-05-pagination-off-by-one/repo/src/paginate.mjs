import { computePageBounds } from './bounds.mjs';

export function paginate(items, { page = 1, pageSize = 10 } = {}) {
  const { start, end, totalPages } = computePageBounds(items.length, page, pageSize);
  return {
    items: items.slice(start, end),
    page,
    pageSize,
    total: items.length,
    totalPages,
    hasNext: page < totalPages,
    hasPrev: page > 1,
  };
}
