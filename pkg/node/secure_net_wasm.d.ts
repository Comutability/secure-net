/* tslint:disable */
/* eslint-disable */

/**
 * Run one request: `{ "op": ..., ... }` in, `{ "ok": ... }` or `{ "error": { code, message } }` out.
 */
export function call(request: string): string;

/**
 * The Secure Net release this build implements.
 */
export function version(): string;
