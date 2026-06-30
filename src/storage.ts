// Persistence over chrome.storage.local, behind an injectable backend so the
// import/export logic is unit-testable without a browser.

import { SCHEMA_VERSION, STORAGE_KEYS } from "./constants.js";
import type { EncryptionMeta, EnvironmentConfig } from "./types.js";

export type AppState = {
  schemaVersion: number;
  encryption: EncryptionMeta | null;
  environments: EnvironmentConfig[];
};

export interface StorageBackend {
  get(keys: string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  clear(): Promise<void>;
}

/** chrome.storage.local backend (MV3 promise API). */
export const chromeBackend: StorageBackend = {
  get: (keys) => chrome.storage.local.get(keys),
  set: (items) => chrome.storage.local.set(items),
  clear: () => chrome.storage.local.clear(),
};

/** In-memory backend for tests. */
export class MemoryBackend implements StorageBackend {
  private store: Record<string, unknown> = {};
  async get(keys: string[]): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = {};
    for (const k of keys) if (k in this.store) out[k] = this.store[k];
    return structuredClone(out);
  }
  async set(items: Record<string, unknown>): Promise<void> {
    Object.assign(this.store, structuredClone(items));
  }
  async clear(): Promise<void> {
    this.store = {};
  }
}

export async function loadState(backend: StorageBackend): Promise<AppState> {
  const keys = [STORAGE_KEYS.schemaVersion, STORAGE_KEYS.encryption, STORAGE_KEYS.environments];
  const raw = await backend.get(keys);
  return {
    schemaVersion: (raw[STORAGE_KEYS.schemaVersion] as number) ?? SCHEMA_VERSION,
    encryption: (raw[STORAGE_KEYS.encryption] as EncryptionMeta | undefined) ?? null,
    environments: (raw[STORAGE_KEYS.environments] as EnvironmentConfig[] | undefined) ?? [],
  };
}

export async function saveState(backend: StorageBackend, state: AppState): Promise<void> {
  await backend.set({
    [STORAGE_KEYS.schemaVersion]: state.schemaVersion,
    [STORAGE_KEYS.encryption]: state.encryption,
    [STORAGE_KEYS.environments]: state.environments,
  });
}

/**
 * Save, then re-read and verify the persisted environments match what we
 * intended to write (same ids, same order). Used by the importer's
 * post-save integrity check. Throws on mismatch.
 */
export async function saveAndVerify(backend: StorageBackend, state: AppState): Promise<void> {
  await saveState(backend, state);
  const reloaded = await loadState(backend);
  const expected = state.environments.map((e) => e.id).join(",");
  const actual = reloaded.environments.map((e) => e.id).join(",");
  if (expected !== actual || reloaded.environments.length !== state.environments.length) {
    throw new Error("Post-save integrity check failed");
  }
}
