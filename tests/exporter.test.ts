import { describe, expect, it } from "vitest";
import { buildFullBackup, buildSettingsExport, exportFileName } from "../src/exporter.js";
import { encryptedState } from "./helpers.js";

const NOW = new Date("2026-06-30T13:14:15");

describe("exporter", () => {
  it("builds a full backup with encrypted credentials and no plaintext", async () => {
    const { state } = await encryptedState("master", {
      basicUser: "admin",
      basicPass: "PLAINTEXT_BASIC_PW",
      accUser: "alice",
      accPass: "PLAINTEXT_ACC_PW",
    });
    const file = buildFullBackup(state, NOW);
    const json = JSON.stringify(file);

    expect(file.format).toBe("dev-auth-manager");
    expect(file.exportType).toBe("full");
    expect(json).not.toContain("PLAINTEXT_BASIC_PW");
    expect(json).not.toContain("PLAINTEXT_ACC_PW");
    // encryption meta is present
    expect((file.payload as { encryption?: unknown }).encryption).toBeTruthy();
  });

  it("settings-only export excludes all credential fields", async () => {
    const { state } = await encryptedState("master");
    const file = buildSettingsExport(state, NOW);
    const json = JSON.stringify(file);

    expect(file.exportType).toBe("settings-only");
    expect(json).not.toContain('"encryption"');
    expect(json).not.toContain('"username"');
    expect(json).not.toContain('"password"');
    // account shape is id + label only
    const env = (file.payload as { environments: Array<{ applicationLogin: { accounts: object[] } }> })
      .environments[0]!;
    expect(Object.keys(env.applicationLogin.accounts[0]!).sort()).toEqual(["id", "label"]);
  });

  it("produces correctly named files from local time", () => {
    expect(exportFileName("full", NOW)).toBe("dev-auth-manager-backup-20260630-131415.json");
    expect(exportFileName("settings-only", NOW)).toBe("dev-auth-manager-settings-20260630-131415.json");
  });
});
