// Import validation — the trust boundary. Untrusted JSON in, a fully typed and
// re-constructed value out. We never spread the parsed object into ours: every
// field is pulled explicitly through the pick* helpers, so unknown/oversized/
// prototype-pollution keys can never reach storage.

import {
  MAX_ACCOUNTS_PER_ENV,
  MAX_ENVIRONMENTS,
  MAX_IMPORT_BYTES,
  SUPPORTED_FORMAT_VERSIONS,
  SUPPORTED_SCHEMA_VERSIONS,
} from "./constants.js";
import {
  assertNoForbiddenKeys,
  fail,
  isPlainObject,
  pickBool,
  pickNumber,
  pickString,
} from "./sanitize.js";
import type {
  ApplicationLogin,
  BasicAuth,
  EncryptedValue,
  EncryptionMeta,
  EnvironmentConfig,
  ExportedEnvironmentSettings,
  StoredAccount,
} from "./types.js";
import { isHttpUrl } from "./url.js";

const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const MAX_B64_LEN = 1 << 16; // 64KiB of base64 per encrypted field — plenty.

export type ValidatedImport =
  | {
      exportType: "full";
      appVersion: string;
      exportedAt: string;
      formatVersion: number;
      schemaVersion: number;
      encryption: EncryptionMeta;
      environments: EnvironmentConfig[];
    }
  | {
      exportType: "settings-only";
      appVersion: string;
      exportedAt: string;
      formatVersion: number;
      schemaVersion: number;
      environments: ExportedEnvironmentSettings[];
    };

export function assertSize(byteLength: number): void {
  if (byteLength > MAX_IMPORT_BYTES) fail("File exceeds the 5MB size limit");
}

export function parseJson(text: string): unknown {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    fail("File is not valid JSON");
  }
  assertNoForbiddenKeys(parsed);
  return parsed;
}

export function validateImport(parsed: unknown): ValidatedImport {
  if (!isPlainObject(parsed)) fail("Import root must be an object");

  if (pickString(parsed, "format", { required: true }) !== "dev-auth-manager") {
    fail("Not a DevAuthManager export file");
  }
  const formatVersion = pickNumber(parsed, "formatVersion", { required: true });
  if (!SUPPORTED_FORMAT_VERSIONS.includes(formatVersion as 1)) {
    fail(`Unsupported formatVersion: ${formatVersion}`);
  }
  const exportType = pickString(parsed, "exportType", { required: true });
  if (exportType !== "full" && exportType !== "settings-only") {
    fail(`Unsupported exportType: ${exportType}`);
  }
  const appVersion = pickString(parsed, "appVersion", { required: true })!;
  const exportedAt = pickString(parsed, "exportedAt", { required: true })!;

  const payload = parsed["payload"];
  if (!isPlainObject(payload)) fail("Missing payload");

  const schemaVersion = pickNumber(payload, "schemaVersion", { required: true });
  if (!SUPPORTED_SCHEMA_VERSIONS.includes(schemaVersion as 1)) {
    fail(`Unsupported schemaVersion: ${schemaVersion}`);
  }

  const rawEnvs = payload["environments"];
  if (!Array.isArray(rawEnvs)) fail("payload.environments must be an array");
  if (rawEnvs.length > MAX_ENVIRONMENTS) fail("Too many environments");

  if (exportType === "full") {
    const encryption = validateEncryptionMeta(payload["encryption"]);
    const environments = rawEnvs.map((e) => validateEnvFull(e));
    return { exportType, appVersion, exportedAt, formatVersion, schemaVersion, encryption, environments };
  }
  const environments = rawEnvs.map((e) => validateEnvSettings(e));
  return { exportType, appVersion, exportedAt, formatVersion, schemaVersion, environments };
}

function validateEncryptionMeta(value: unknown): EncryptionMeta {
  if (!isPlainObject(value)) fail("Missing encryption metadata");
  const salt = pickString(value, "salt", { required: true, max: MAX_B64_LEN })!;
  if (!B64_RE.test(salt)) fail("encryption.salt is not valid base64");
  const iterations = pickNumber(value, "iterations", { required: true, min: 1, max: 10_000_000 });
  const verifier = validateEncryptedValue(value["verifier"], "encryption.verifier");
  return { salt, iterations, verifier };
}

function validateEncryptedValue(value: unknown, field: string): EncryptedValue {
  if (!isPlainObject(value)) fail(`${field} must be an object`);
  const iv = pickString(value, "iv", { required: true, max: MAX_B64_LEN })!;
  const data = pickString(value, "data", { required: true, max: MAX_B64_LEN })!;
  if (!B64_RE.test(iv) || !B64_RE.test(data)) fail(`${field} is not valid base64`);
  return { iv, data };
}

function optEncrypted(obj: Record<string, unknown>, key: string, field: string): EncryptedValue | undefined {
  const v = obj[key];
  if (v === undefined || v === null) return undefined;
  return validateEncryptedValue(v, field);
}

function validateId(obj: Record<string, unknown>, field = "id"): string {
  const id = pickString(obj, field, { required: true })!;
  if (!ID_RE.test(id)) fail(`Invalid ${field} format`);
  return id;
}

function validateUrl(obj: Record<string, unknown>): string {
  const url = pickString(obj, "url", { required: true })!;
  if (!isHttpUrl(url)) fail("Environment url must be http(s)");
  return url;
}

function validateAppLogin(value: unknown, full: boolean): { login: ApplicationLogin; accountCount: number } {
  if (!isPlainObject(value)) fail("Missing applicationLogin");
  const rawAccounts = value["accounts"];
  if (!Array.isArray(rawAccounts)) fail("applicationLogin.accounts must be an array");
  if (rawAccounts.length > MAX_ACCOUNTS_PER_ENV) fail("Too many accounts");

  const accounts: StoredAccount[] = rawAccounts.map((a) => {
    if (!isPlainObject(a)) fail("account must be an object");
    const acc: StoredAccount = {
      id: validateId(a),
      label: pickString(a, "label", { required: true })!,
    };
    if (full) {
      const username = optEncrypted(a, "username", "account.username");
      const password = optEncrypted(a, "password", "account.password");
      if (username) acc.username = username;
      if (password) acc.password = password;
    }
    return acc;
  });

  const login: ApplicationLogin = {
    loginPath: pickString(value, "loginPath", { required: true })!,
    autoSubmit: pickBool(value, "autoSubmit"),
    accounts,
  };
  const us = pickString(value, "usernameSelector");
  const ps = pickString(value, "passwordSelector");
  const ss = pickString(value, "submitSelector");
  if (us !== undefined) login.usernameSelector = us;
  if (ps !== undefined) login.passwordSelector = ps;
  if (ss !== undefined) login.submitSelector = ss;
  return { login, accountCount: accounts.length };
}

function validateBasicAuthFull(value: unknown): BasicAuth {
  if (!isPlainObject(value)) fail("Missing basicAuth");
  const ba: BasicAuth = { enabled: pickBool(value, "enabled") };
  const username = optEncrypted(value, "username", "basicAuth.username");
  const password = optEncrypted(value, "password", "basicAuth.password");
  if (username) ba.username = username;
  if (password) ba.password = password;
  return ba;
}

function validateEnvFull(value: unknown): EnvironmentConfig {
  if (!isPlainObject(value)) fail("environment must be an object");
  const { login } = validateAppLogin(value["applicationLogin"], true);
  return {
    id: validateId(value),
    name: pickString(value, "name", { required: true })!,
    url: validateUrl(value),
    memo: pickString(value, "memo") ?? "",
    enabled: pickBool(value, "enabled", true),
    order: pickNumber(value, "order", { fallback: 0 }),
    basicAuth: validateBasicAuthFull(value["basicAuth"]),
    applicationLogin: login,
    permissionGranted: pickBool(value, "permissionGranted", false),
    createdAt: pickString(value, "createdAt") ?? new Date(0).toISOString(),
    updatedAt: pickString(value, "updatedAt") ?? new Date(0).toISOString(),
  };
}

function validateEnvSettings(value: unknown): ExportedEnvironmentSettings {
  if (!isPlainObject(value)) fail("environment must be an object");
  const { login } = validateAppLogin(value["applicationLogin"], false);
  return {
    id: validateId(value),
    name: pickString(value, "name", { required: true })!,
    url: validateUrl(value),
    memo: pickString(value, "memo") ?? "",
    enabled: pickBool(value, "enabled", true),
    order: pickNumber(value, "order", { fallback: 0 }),
    basicAuth: { enabled: pickBool(isPlainObject(value["basicAuth"]) ? value["basicAuth"] : {}, "enabled") },
    applicationLogin: {
      loginPath: login.loginPath,
      ...(login.usernameSelector !== undefined && { usernameSelector: login.usernameSelector }),
      ...(login.passwordSelector !== undefined && { passwordSelector: login.passwordSelector }),
      ...(login.submitSelector !== undefined && { submitSelector: login.submitSelector }),
      autoSubmit: login.autoSubmit,
      accounts: login.accounts.map((a) => ({ id: a.id, label: a.label })),
    },
    createdAt: pickString(value, "createdAt") ?? new Date(0).toISOString(),
    updatedAt: pickString(value, "updatedAt") ?? new Date(0).toISOString(),
  };
}
