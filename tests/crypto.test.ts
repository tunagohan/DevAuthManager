import { describe, expect, it } from "vitest";
import {
  createEncryptionMeta,
  decrypt,
  encrypt,
  reEncrypt,
  verifyPassword,
} from "../src/crypto.js";

describe("crypto", () => {
  it("round-trips encrypt/decrypt", async () => {
    const { key } = await createEncryptionMeta("pw");
    const enc = await encrypt(key, "hello");
    expect(enc.iv).toBeTruthy();
    expect(enc.data).not.toContain("hello");
    expect(await decrypt(key, enc)).toBe("hello");
  });

  it("verifies the correct master password and rejects a wrong one", async () => {
    const { meta } = await createEncryptionMeta("correct horse");
    expect(await verifyPassword("correct horse", meta)).not.toBeNull();
    expect(await verifyPassword("wrong", meta)).toBeNull();
  });

  it("re-encrypts from one key to another without changing the plaintext", async () => {
    const { key: k1 } = await createEncryptionMeta("p1");
    const { key: k2 } = await createEncryptionMeta("p2");
    const enc1 = await encrypt(k1, "secret");
    const enc2 = await reEncrypt(k1, k2, enc1);
    expect(enc2.data).not.toBe(enc1.data);
    await expect(decrypt(k1, enc2)).rejects.toBeTruthy(); // old key no longer works
    expect(await decrypt(k2, enc2)).toBe("secret");
  });
});
