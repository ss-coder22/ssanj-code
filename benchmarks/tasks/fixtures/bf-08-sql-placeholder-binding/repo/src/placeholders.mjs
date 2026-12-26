const IDENTIFIER_RE = /^[a-z_][a-z0-9_]*$/i;

export function assertValidIdentifier(name) {
  if (typeof name !== 'string' || !IDENTIFIER_RE.test(name)) {
    throw new Error(`Invalid SQL identifier: ${String(name)}`);
  }
  return name;
}

export function assertPlaceholderParity(sql, params) {
  const matches = sql.match(/\$\d+/g) ?? [];
  if (matches.length !== params.length) {
    throw new Error(`Placeholder count (${matches.length}) does not match params length (${params.length})`);
  }
}
