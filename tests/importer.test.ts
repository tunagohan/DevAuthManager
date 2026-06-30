import { describe, expect, it } from "vitest";
import { createEncryptionMeta, decrypt } from "../src/crypto.js";
import { buildFullBackup, buildSettingsExport } from "../src/exporter.js";
import { applyImport, buildPreview, detectConflicts } from "../src/importer.js";
import { ImportValidationError } from "../src/sanitize.js";
import {
  loadState,
  MemoryBackend,
  saveState,
  type AppState,
  type StorageBackend,
} from "../src/storage.js";
import type { EnvironmentConfig } from "../src/types.js";
import { parseJson, validateImport, type ValidatedImport } from "../src/validation.js";
import { baseEnv, encryptedState, fakeUuid } from "./helpers.js";

const NOW = new Date("2026-06-30T13:14:15");

async function validatedFull(password = "master"): Promise<ValidatedImport> {
  const { state } = await encryptedState(password);
  return validateImport(parseJson(JSON.stringify(buildFullBackup(state, NOW))));
}

async function validatedSettings(): Promise<ValidatedImport> {
  const { state } = await encryptedState("master");
  return validateImport(parseJson(JSON.stringify(buildSettingsExport(state, NOW))));
}

describe("conflict detection", () => {
  it("detects same-id and same-url conflicts", () => {
    const current = [baseEnv({ id: "env-1", url: "https://a.example.com/" })];
    const sameId = detectConflicts([{ id: "env-1", url: "https://other/", loginPath: "/x" }], current);
    expect(sameId[0]!.reason).toBe("same-id");

    const sameUrl = detectConflicts(
      [{ id: "different", url: "https://a.example.com", loginPath: "/x" }],
      current,
    );
    expect(sameUrl[0]!.reason).toBe("same-url");
  });
});

describe("preview", () => {
  it("summarises the import and lists required origins", async () => {
    const v = await validatedFull();
    const p = buildPreview(v, "backup.json", []);
    expect(p.environmentCount).toBe(1);
    expect(p.includesCredentials).toBe(true);
    expect(p.requiredOrigins).toContain("https://staging.example.com/*");
    expect(p.newEnvironmentCount).toBe(1);
  });

  it("marks settings-only as not including credentials", async () => {
    const v = await validatedSettings();
    const p = buildPreview(v, "settings.json", []);
    expect(p.includesCredentials).toBe(false);
  });
});

describe("applyImport — replace", () => {
  it("replaces all current settings", async () => {
    const backend = new MemoryBackend();
    await saveState(backend, { schemaVersion: 1, encryption: null, environments: [baseEnv({ id: "old" })] });
    const v = await validatedFull();
    const result = await applyImport({ backend, validated: v, mode: "replace", newUuid: fakeUuid });
    const after = await loadState(backend);
    expect(after.environments.map((e) => e.id)).toEqual(["env-1"]);
    expect(result.addedCount).toBe(1);
    expect(result.restoredAccountCount).toBe(1);
  });

  it("rolls back to the original settings if the save fails", async () => {
    const inner = new MemoryBackend();
    const original: AppState = { schemaVersion: 1, encryption: null, environments: [baseEnv({ id: "keep" })] };
    await saveState(inner, original);

    // Backend that throws on the next write (simulating a quota error), then recovers.
    class FlakyBackend implements StorageBackend {
      failNext = false;
      get = (k: string[]) => inner.get(k);
      clear = () => inner.clear();
      async set(items: Record<string, unknown>): Promise<void> {
        if (this.failNext) {
          this.failNext = false;
          throw new Error("QUOTA_BYTES quota exceeded");
        }
        return inner.set(items);
      }
    }
    const backend = new FlakyBackend();
    backend.failNext = true;

    const v = await validatedSettings();
    await expect(applyImport({ backend, validated: v, mode: "replace", newUuid: fakeUuid })).rejects.toThrow(
      ImportValidationError,
    );
    const after = await loadState(backend);
    expect(after.environments.map((e) => e.id)).toEqual(["keep"]); // unchanged
  });
});

describe("applyImport — merge full backup (re-encryption)", () => {
  it("re-encrypts imported credentials under the current key", async () => {
    // Current store: its own master password + key, no envs.
    const backend = new MemoryBackend();
    const { meta: currentMeta, key: currentKey } = await createEncryptionMeta("current-pw");
    await saveState(backend, { schemaVersion: 1, encryption: currentMeta, environments: [] });

    // Backup made with a DIFFERENT master password.
    const { state: backupState } = await encryptedState("backup-pw", {
      basicUser: "u",
      basicPass: "p",
      accUser: "alice",
      accPass: "RESTORED_PW",
    });
    const v = validateImport(parseJson(JSON.stringify(buildFullBackup(backupState, NOW))));

    const result = await applyImport({
      backend,
      validated: v,
      mode: "merge",
      currentKey,
      backupPassword: "backup-pw",
      newUuid: fakeUuid,
    });
    expect(result.addedCount).toBe(1);

    const after = await loadState(backend);
    const acct = after.environments[0]!.applicationLogin.accounts[0]!;
    // Now decryptable with the CURRENT key (re-encrypted), proving re-encryption.
    expect(await decrypt(currentKey, acct.password!)).toBe("RESTORED_PW");
  });

  it("rejects a wrong backup master password", async () => {
    const backend = new MemoryBackend();
    const { key: currentKey, meta } = await createEncryptionMeta("current-pw");
    await saveState(backend, { schemaVersion: 1, encryption: meta, environments: [] });
    const v = await validatedFull("backup-pw");
    await expect(
      applyImport({ backend, validated: v, mode: "merge", currentKey, backupPassword: "WRONG", newUuid: fakeUuid }),
    ).rejects.toThrow(/マスターパスワード/);
  });

  it("refuses a full-backup merge while locked (no current key)", async () => {
    const backend = new MemoryBackend();
    const v = await validatedFull("backup-pw");
    await expect(
      applyImport({ backend, validated: v, mode: "merge", backupPassword: "backup-pw", newUuid: fakeUuid }),
    ).rejects.toThrow(/ロック/);
  });
});

describe("applyImport — merge conflicts", () => {
  it("generates fresh UUIDs when duplicating a conflicting env", async () => {
    const backend = new MemoryBackend();
    await saveState(backend, {
      schemaVersion: 1,
      encryption: null,
      environments: [baseEnv({ id: "env-1", url: "https://staging.example.com/" })],
    });
    const v = await validatedSettings(); // imported env id is "env-1" -> same-id conflict
    const result = await applyImport({
      backend,
      validated: v,
      mode: "merge",
      resolutions: { "env-1": "duplicate" },
      newUuid: fakeUuid,
    });
    expect(result.addedCount).toBe(1);
    const after = await loadState(backend);
    const ids = after.environments.map((e) => e.id);
    expect(ids).toContain("env-1");
    expect(ids.some((id) => id.startsWith("00000000"))).toBe(true); // new fake uuid
    expect(new Set(ids).size).toBe(ids.length); // all unique
  });
});

describe("applyImport — settings only", () => {
  it("imports settings with empty credentials", async () => {
    const backend = new MemoryBackend();
    await saveState(backend, { schemaVersion: 1, encryption: null, environments: [] });
    const v = await validatedSettings();
    const result = await applyImport({ backend, validated: v, mode: "merge", newUuid: fakeUuid });

    expect(result.restoredAccountCount).toBe(0);
    expect(result.incompleteAccountCount).toBe(1);
    const after = await loadState(backend);
    const env: EnvironmentConfig = after.environments[0]!;
    expect(env.basicAuth.username).toBeUndefined();
    expect(env.applicationLogin.accounts[0]!.password).toBeUndefined();
    expect(env.permissionGranted).toBe(false); // host permission not yet granted
  });
});
