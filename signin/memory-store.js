// A challenge store kept in memory, for development, tests and single-process sites. Expired rows
// are pruned on every save, and at most `maxRows` live challenges are kept: past that, new sign-ins
// are refused until older ones expire or finish, so a burst can't exhaust memory.
// In production use your database: save() writes a row, take() returns it and deletes it (or marks
// it used) in one atomic step, so a challenge can't be answered twice. Store only what's given:
// the browser cookie arrives already hashed.
import { SignInError } from "./shared.js";

export function memoryStore({ maxRows = 10000 } = {}) {
  const rows = new Map();
  return {
    async save(row) {
      // Rows share one lifetime, so insertion order is expiry order: stop at the first live row.
      const now = Date.now();
      for (const [nonce, r] of rows) { if (r.expiresAt > now) break; rows.delete(nonce); }
      if (rows.size >= maxRows) throw new SignInError("BUSY", "Too many sign-ins are in progress. Try again in a few minutes.", 503);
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
