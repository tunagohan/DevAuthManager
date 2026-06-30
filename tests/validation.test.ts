import { describe, expect, it } from "vitest";
import { buildFullBackup, buildSettingsExport } from "../src/exporter.js";
import { ImportValidationError } from "../src/sanitize.js";
import { assertSize, parseJson, validateImport } from "../src/validation.js";
import { encryptedState } from "./helpers.js";

const NOW = new Date("2026-06-30T13:14:15");

async function fullJson(): Promise<string> {
  const { state } = await encryptedState("master");
  return JSON.stringify(buildFullBackup(state, NOW));
}

describe("validation", () => {
  it("accepts a valid full backup", async () => {
    const v = validateImport(parseJson(await fullJson()));
    expect(v.exportType).toBe("full");
    expect(v.environments).toHaveLength(1);
  });

  it("accepts a valid settings-only file", async () => {
    const { state } = await encryptedState("master");
    const v = validateImport(parseJson(JSON.stringify(buildSettingsExport(state, NOW))));
    expect(v.exportType).toBe("settings-only");
  });

  it("rejects non-DevAuthManager JSON", () => {
    expect(() => validateImport(parseJson('{"format":"something-else"}'))).toThrow(
      ImportValidationError,
    );
  });

  it("rejects malformed JSON", () => {
    expect(() => parseJson("{not json")).toThrow(ImportValidationError);
  });

  it("rejects files over the size limit", () => {
    expect(() => assertSize(5 * 1024 * 1024 + 1)).toThrow(ImportValidationError);
  });

  it("rejects an unsupported formatVersion", async () => {
    const obj = JSON.parse(await fullJson());
    obj.formatVersion = 999;
    expect(() => validateImport(parseJson(JSON.stringify(obj)))).toThrow(/formatVersion/);
  });

  it("rejects an unsupported schemaVersion", async () => {
    const obj = JSON.parse(await fullJson());
    obj.payload.schemaVersion = 999;
    expect(() => validateImport(parseJson(JSON.stringify(obj)))).toThrow(/schemaVersion/);
  });

  it("rejects a non-http(s) URL", async () => {
    const obj = JSON.parse(await fullJson());
    obj.payload.environments[0].url = "ftp://example.com";
    expect(() => validateImport(parseJson(JSON.stringify(obj)))).toThrow(/http/);
  });

  it("rejects prototype-pollution keys", () => {
    const malicious = '{"format":"dev-auth-manager","__proto__":{"polluted":true}}';
    expect(() => parseJson(malicious)).toThrow(/Disallowed key/);
  });
});
