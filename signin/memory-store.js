// A challenge store kept in memory, for development, tests and single-process sites. Expired rows
// are pruned on every save, so abandoned sign-ins can't grow it without bound.
// In production use your database: save() writes a row, take() returns it and deletes it (or marks
// it used) in one atomic step, so a challenge can't be answered twice. Store only what's given:
// the browser cookie arrives already hashed.
export function memoryStore() {
  const rows = new Map();
  return {
    async save(row) {
      // Rows share one lifetime, so insertion order is expiry order: stop at the first live row.
      const now = Date.now();
      for (const [nonce, r] of rows) { if (r.expiresAt > now) break; rows.delete(nonce); }
      rows.set(row.nonce, row);
    },
    async take(nonce, browserHash) {
      const row = rows.get(nonce);
      rows.delete(nonce); // spent on the first attempt, whatever the outcome
      return row && row.browserHash === browserHash ? row : null;
    },
    size: () => rows.size,
  };
}
