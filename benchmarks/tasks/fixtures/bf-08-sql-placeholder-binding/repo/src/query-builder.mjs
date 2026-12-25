export function buildSelectQuery(table, filters = {}) {
  const entries = Object.entries(filters);
  if (entries.length === 0) {
    return { sql: `SELECT * FROM ${table}`, params: [] };
  }
  // BUG: interpolates user values directly into SQL instead of binding positional placeholders.
  const clauses = entries.map(([col, val]) => `${col} = '${val}'`);
  return {
    sql: `SELECT * FROM ${table} WHERE ${clauses.join(' AND ')}`,
    params: [],
  };
}
