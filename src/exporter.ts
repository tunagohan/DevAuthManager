// Build export files. Never decrypts: full backups carry the already-encrypted
// EncryptedValues verbatim; settings-only drops all credential fields entirely.

import { APP_VERSION, FORMAT_ID, FORMAT_VERSION } from "./constants.js";
import type {
  AppState,
} from "./storage.js";
import type {
  EnvironmentConfig,
  ExportedEnvironmentSettings,
  ExportFile,
  FullBackupPayload,
  SettingsOnlyPayload,
} from "./types.js";

export function toSettings(env: EnvironmentConfig): ExportedEnvironmentSettings {
  return {
    id: env.id,
    name: env.name,
    url: env.url,
    memo: env.memo,
    enabled: env.enabled,
    order: env.order,
    basicAuth: { enabled: env.basicAuth.enabled },
    applicationLogin: {
      loginPath: env.applicationLogin.loginPath,
      ...(env.applicationLogin.usernameSelector !== undefined && {
        usernameSelector: env.applicationLogin.usernameSelector,
      }),
      ...(env.applicationLogin.passwordSelector !== undefined && {
        passwordSelector: env.applicationLogin.passwordSelector,
      }),
      ...(env.applicationLogin.submitSelector !== undefined && {
        submitSelector: env.applicationLogin.submitSelector,
      }),
      autoSubmit: env.applicationLogin.autoSubmit,
      // Only id + label — usernames/passwords are intentionally excluded.
      accounts: env.applicationLogin.accounts.map((a) => ({ id: a.id, label: a.label })),
    },
    createdAt: env.createdAt,
    updatedAt: env.updatedAt,
  };
}

export function buildFullBackup(state: AppState, now: Date): ExportFile {
  if (!state.encryption) {
    throw new Error("Cannot build a full backup without encryption metadata");
  }
  const payload: FullBackupPayload = {
    schemaVersion: state.schemaVersion,
    encryption: state.encryption, // includes salt/iterations/verifier, no plaintext
    environments: state.environments, // credential fields already encrypted
  };
  return envelope("full", payload, now);
}

export function buildSettingsExport(state: AppState, now: Date): ExportFile {
  const payload: SettingsOnlyPayload = {
    schemaVersion: state.schemaVersion,
    environments: state.environments.map(toSettings),
  };
  return envelope("settings-only", payload, now);
}

function envelope(
  exportType: ExportFile["exportType"],
  payload: FullBackupPayload | SettingsOnlyPayload,
  now: Date,
): ExportFile {
  return {
    format: FORMAT_ID,
    formatVersion: FORMAT_VERSION,
    exportType,
    appVersion: APP_VERSION,
    exportedAt: now.toISOString(),
    payload,
  };
}

function pad(n: number): string {
  return String(n).padStart(2, "0");
}

/** dev-auth-manager-backup-YYYYMMDD-HHmmss.json (local time). */
export function exportFileName(exportType: ExportFile["exportType"], now: Date): string {
  const stamp =
    `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}` +
    `-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  const kind = exportType === "full" ? "backup" : "settings";
  return `${FORMAT_ID}-${kind}-${stamp}.json`;
}
