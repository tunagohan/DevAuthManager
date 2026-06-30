// Import orchestration: preview, conflict detection, and the replace / merge
// apply paths (with re-encryption + rollback). The trust-boundary validation
// already happened in validation.ts; here we only touch validated data.

import { reEncrypt, verifyPassword } from "./crypto.js";
import { requiredOrigins } from "./permissions.js";
import { ImportValidationError } from "./sanitize.js";
import { loadState, saveAndVerify, saveState, type AppState, type StorageBackend } from "./storage.js";
import type {
  EnvironmentConfig,
  ExportedEnvironmentSettings,
  ImportConflict,
  ImportConflictResolution,
  ImportMode,
  ImportPreview,
  ImportResult,
} from "./types.js";
import { normalizeUrl, originOf } from "./url.js";
import type { ValidatedImport } from "./validation.js";

// --- helpers ---------------------------------------------------------------

function envHasCredentials(env: EnvironmentConfig): boolean {
  if (env.basicAuth.username || env.basicAuth.password) return true;
  return env.applicationLogin.accounts.some((a) => a.username || a.password);
}

function importedEnvs(v: ValidatedImport): Array<{ id: string; url: string; loginPath: string }> {
  return v.environments.map((e) => ({ id: e.id, url: e.url, loginPath: e.applicationLogin.loginPath }));
}

function accountTotal(v: ValidatedImport): number {
  return v.environments.reduce((n, e) => n + e.applicationLogin.accounts.length, 0);
}

function importIncludesCredentials(v: ValidatedImport): boolean {
  if (v.exportType !== "full") return false;
  return v.environments.some((e) => envHasCredentials(e));
}

// --- conflict detection ----------------------------------------------------

export function detectConflicts(
  imported: Array<{ id: string; url: string; loginPath: string }>,
  current: EnvironmentConfig[],
): ImportConflict[] {
  const conflicts: ImportConflict[] = [];
  for (const imp of imported) {
    const impNorm = normalizeUrl(imp.url);
    const impOrigin = originOf(imp.url);
    for (const cur of current) {
      let reason: ImportConflict["reason"] | null = null;
      if (imp.id === cur.id) {
        reason = "same-id";
      } else if (impNorm && impNorm === normalizeUrl(cur.url)) {
        reason = "same-url";
      } else if (
        impOrigin &&
        impOrigin === originOf(cur.url) &&
        imp.loginPath === cur.applicationLogin.loginPath
      ) {
        reason = "same-origin-and-login-path";
      }
      if (reason) {
        conflicts.push({
          importedEnvironmentId: imp.id,
          existingEnvironmentId: cur.id,
          reason,
        });
        break; // one conflict record per imported env is enough to flag it
      }
    }
  }
  return conflicts;
}

// --- preview ---------------------------------------------------------------

export function buildPreview(
  validated: ValidatedImport,
  fileName: string,
  current: EnvironmentConfig[],
): ImportPreview {
  const imp = importedEnvs(validated);
  const conflicts = detectConflicts(imp, current);
  const conflictingIds = new Set(conflicts.map((c) => c.importedEnvironmentId));
  const origins = requiredOrigins(validated.environments.map((e) => e.url));

  const warnings: string[] = [];
  if (validated.exportType === "settings-only") {
    warnings.push("設定のみのインポートです。認証情報は復元されません。");
  }
  // Same origin, different Basic auth → must be surfaced, not silently merged.
  for (const c of conflicts) {
    if (c.reason === "same-origin-and-login-path" || c.reason === "same-url") {
      const cur = current.find((e) => e.id === c.existingEnvironmentId);
      const impEnv = validated.exportType === "full"
        ? validated.environments.find((e) => e.id === c.importedEnvironmentId)
        : undefined;
      if (cur?.basicAuth.enabled && impEnv?.basicAuth.enabled) {
        warnings.push(
          `同一オリジンに異なるBasic認証が存在します（${originOf(cur.url) ?? cur.url}）。どちらを使用するか選択してください。`,
        );
      }
    }
  }

  return {
    fileName,
    exportType: validated.exportType,
    exportedAt: validated.exportedAt,
    appVersion: validated.appVersion,
    environmentCount: validated.environments.length,
    accountCount: accountTotal(validated),
    includesCredentials: importIncludesCredentials(validated),
    newEnvironmentCount: validated.environments.length - conflictingIds.size,
    conflicts,
    requiredOrigins: origins,
    warnings,
  };
}

// --- settings env -> stored env (no credentials) ---------------------------

function settingsToStored(s: ExportedEnvironmentSettings): EnvironmentConfig {
  return {
    id: s.id,
    name: s.name,
    url: s.url,
    memo: s.memo,
    enabled: s.enabled,
    order: s.order,
    basicAuth: { enabled: s.basicAuth.enabled }, // no username/password
    applicationLogin: {
      loginPath: s.applicationLogin.loginPath,
      ...(s.applicationLogin.usernameSelector !== undefined && {
        usernameSelector: s.applicationLogin.usernameSelector,
      }),
      ...(s.applicationLogin.passwordSelector !== undefined && {
        passwordSelector: s.applicationLogin.passwordSelector,
      }),
      ...(s.applicationLogin.submitSelector !== undefined && {
        submitSelector: s.applicationLogin.submitSelector,
      }),
      autoSubmit: s.applicationLogin.autoSubmit,
      accounts: s.applicationLogin.accounts.map((a) => ({ id: a.id, label: a.label })),
    },
    permissionGranted: false,
    createdAt: s.createdAt,
    updatedAt: s.updatedAt,
  };
}

// --- apply -----------------------------------------------------------------

export type ApplyOptions = {
  backend: StorageBackend;
  validated: ValidatedImport;
  mode: ImportMode;
  /** keyed by imported environment id (merge mode only) */
  resolutions?: Record<string, ImportConflictResolution>;
  newUuid?: () => string;
  now?: Date;
  /** Current session key (full-backup merge: re-encrypt target). */
  currentKey?: CryptoKey;
  /** Master password of the *backup* (full-backup merge: decrypt source). */
  backupPassword?: string;
};

const emptyResult = (): ImportResult => ({
  addedCount: 0,
  updatedCount: 0,
  skippedCount: 0,
  failedCount: 0,
  grantedOriginCount: 0,
  deniedOriginCount: 0,
  restoredAccountCount: 0,
  incompleteAccountCount: 0,
});

function countAccounts(env: EnvironmentConfig, result: ImportResult): void {
  for (const a of env.applicationLogin.accounts) {
    if (a.username || a.password) result.restoredAccountCount++;
    else result.incompleteAccountCount++;
  }
}

/** Re-encrypt every credential on an env from the backup key to the current key. */
async function reEncryptEnv(
  env: EnvironmentConfig,
  from: CryptoKey,
  to: CryptoKey,
): Promise<EnvironmentConfig> {
  const ba = { ...env.basicAuth };
  if (ba.username) ba.username = await reEncrypt(from, to, ba.username);
  if (ba.password) ba.password = await reEncrypt(from, to, ba.password);
  const accounts = [];
  for (const a of env.applicationLogin.accounts) {
    const na = { ...a };
    if (na.username) na.username = await reEncrypt(from, to, na.username);
    if (na.password) na.password = await reEncrypt(from, to, na.password);
    accounts.push(na);
  }
  return { ...env, basicAuth: ba, applicationLogin: { ...env.applicationLogin, accounts } };
}

function regenIds(env: EnvironmentConfig, newUuid: () => string): EnvironmentConfig {
  return {
    ...env,
    id: newUuid(),
    applicationLogin: {
      ...env.applicationLogin,
      accounts: env.applicationLogin.accounts.map((a) => ({ ...a, id: newUuid() })),
    },
  };
}

/**
 * Apply an import. Returns the data-level ImportResult; the caller is
 * responsible for requesting host permissions afterward and filling in the
 * granted/denied origin counts. On any fatal error the current settings are
 * left unchanged (replace) or restored (post-save failure).
 */
export async function applyImport(opts: ApplyOptions): Promise<ImportResult> {
  const newUuid = opts.newUuid ?? (() => globalThis.crypto.randomUUID());
  const current = await loadState(opts.backend);
  const result = emptyResult();

  // For a full backup we may need to re-encrypt from the backup key.
  let backupKey: CryptoKey | null = null;
  if (opts.validated.exportType === "full" && opts.mode === "merge") {
    if (!opts.currentKey) {
      throw new ImportValidationError("拡張機能がロックされています。先にロックを解除してください。");
    }
    backupKey = await verifyPassword(opts.backupPassword ?? "", opts.validated.encryption);
    if (!backupKey) {
      throw new ImportValidationError("バックアップのマスターパスワードが正しくありません。");
    }
  }

  // Build imported stored envs.
  const next: AppState =
    opts.mode === "replace"
      ? await buildReplaceState(opts, current, result, backupKey, newUuid)
      : await buildMergeState(opts, current, result, backupKey, newUuid);

  // Atomic save with rollback.
  try {
    await saveAndVerify(opts.backend, next);
  } catch (e) {
    await saveState(opts.backend, current); // roll back to the in-memory snapshot
    throw new ImportValidationError(
      `保存に失敗したため元の設定へ戻しました: ${(e as Error).message}`,
    );
  }
  return result;
}

async function buildReplaceState(
  opts: ApplyOptions,
  current: AppState,
  result: ImportResult,
  backupKey: CryptoKey | null,
  _newUuid: () => string,
): Promise<AppState> {
  const v = opts.validated;
  if (v.exportType === "full") {
    // Adopt the backup's encryption meta — unlock later with the backup password.
    // Credentials stay encrypted under the backup key, so no re-encryption.
    const environments = v.environments.map((e) => structuredClone(e));
    for (const e of environments) {
      result.addedCount++;
      countAccounts(e, result);
    }
    return { schemaVersion: v.schemaVersion, encryption: v.encryption, environments };
  }
  // settings-only replace: keep existing encryption meta, empty credentials.
  const environments = v.environments.map(settingsToStored);
  for (const e of environments) {
    result.addedCount++;
    countAccounts(e, result);
  }
  void backupKey;
  return { schemaVersion: current.schemaVersion, encryption: current.encryption, environments };
}

async function buildMergeState(
  opts: ApplyOptions,
  current: AppState,
  result: ImportResult,
  backupKey: CryptoKey | null,
  newUuid: () => string,
): Promise<AppState> {
  const v = opts.validated;
  const resolutions = opts.resolutions ?? {};
  const envs = current.environments.map((e) => structuredClone(e));
  const byId = new Map(envs.map((e) => [e.id, e] as const));

  const imported = importedEnvs(v);
  const conflicts = detectConflicts(imported, current.environments);
  const conflictByImportedId = new Map(conflicts.map((c) => [c.importedEnvironmentId, c]));

  let maxOrder = envs.reduce((m, e) => Math.max(m, e.order), -1);

  for (const raw of v.environments) {
    try {
      // Prepare the stored form (+ re-encrypt for full-backup merge).
      let stored: EnvironmentConfig =
        v.exportType === "full"
          ? backupKey && opts.currentKey
            ? await reEncryptEnv(raw as EnvironmentConfig, backupKey, opts.currentKey)
            : structuredClone(raw as EnvironmentConfig)
          : settingsToStored(raw as ExportedEnvironmentSettings);

      const conflict = conflictByImportedId.get(stored.id);
      const resolution = conflict ? resolutions[stored.id] ?? "skip" : undefined;

      if (conflict && (resolution === "keep-existing" || resolution === "skip")) {
        result.skippedCount++;
        continue;
      }

      if (conflict && resolution === "overwrite") {
        const existing = byId.get(conflict.existingEnvironmentId);
        const keepId = existing?.id ?? stored.id;
        stored = { ...stored, id: keepId, updatedAt: (opts.now ?? new Date()).toISOString() };
        const idx = envs.findIndex((e) => e.id === keepId);
        if (idx >= 0) envs[idx] = stored;
        else envs.push(stored);
        byId.set(keepId, stored);
        result.updatedCount++;
        countAccounts(stored, result);
        continue;
      }

      if (conflict && resolution === "duplicate") {
        stored = regenIds(stored, newUuid);
      }

      // No conflict, or duplicate: append as a new env.
      stored = { ...stored, order: ++maxOrder };
      envs.push(stored);
      byId.set(stored.id, stored);
      result.addedCount++;
      countAccounts(stored, result);
    } catch {
      // Per-env failure (e.g. a corrupt credential): skip this one, keep going.
      result.failedCount++;
    }
  }

  return { schemaVersion: current.schemaVersion, encryption: current.encryption, environments: envs };
}
