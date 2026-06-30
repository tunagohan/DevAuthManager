// Trust-boundary helpers for untrusted imported JSON.
//
// Rule (from spec): never spread/Object.assign untrusted data into our objects.
// Parse, reject prototype-pollution keys, then pull only allow-listed fields
// through the typed pick* helpers below.

import { MAX_STRING_LEN } from "./constants.js";

const FORBIDDEN_KEYS = new Set(["__proto__", "prototype", "constructor"]);

/** Thrown for any structural / safety rejection. Never carries credential data. */
export class ImportValidationError extends Error {
  override readonly name = "ImportValidationError";
}

export function fail(message: string): never {
  throw new ImportValidationError(message);
}

/**
 * Recursively reject objects containing prototype-pollution keys. JSON.parse
 * places a literal `"__proto__"` as an *own* enumerable key, so Object.keys
 * (used here) surfaces it.
 */
export function assertNoForbiddenKeys(value: unknown, depth = 0): void {
  if (depth > 64) fail("Data nested too deeply");
  if (Array.isArray(value)) {
    for (const item of value) assertNoForbiddenKeys(item, depth + 1);
    return;
  }
  if (value && typeof value === "object") {
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_KEYS.has(key)) {
        fail(`Disallowed key in import data: ${key}`);
      }
      assertNoForbiddenKeys((value as Record<string, unknown>)[key], depth + 1);
    }
  }
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function pickString(
  obj: Record<string, unknown>,
  key: string,
  opts: { required?: boolean; max?: number } = {},
): string | undefined {
  const v = obj[key];
  if (v === undefined || v === null) {
    if (opts.required) fail(`Missing required field: ${key}`);
    return undefined;
  }
  if (typeof v !== "string") fail(`Field ${key} must be a string`);
  if (v.length > (opts.max ?? MAX_STRING_LEN)) fail(`Field ${key} too long`);
  return v;
}

export function pickBool(
  obj: Record<string, unknown>,
  key: string,
  fallback = false,
): boolean {
  const v = obj[key];
  if (v === undefined || v === null) return fallback;
  if (typeof v !== "boolean") fail(`Field ${key} must be a boolean`);
  return v;
}

export function pickNumber(
  obj: Record<string, unknown>,
  key: string,
  opts: { required?: boolean; min?: number; max?: number; fallback?: number } = {},
): number {
  const v = obj[key];
  if (v === undefined || v === null) {
    if (opts.required) fail(`Missing required field: ${key}`);
    return opts.fallback ?? 0;
  }
  if (typeof v !== "number" || !Number.isFinite(v)) fail(`Field ${key} must be a number`);
  if (opts.min !== undefined && v < opts.min) fail(`Field ${key} out of range`);
  if (opts.max !== undefined && v > opts.max) fail(`Field ${key} out of range`);
  return v;
}
