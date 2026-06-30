// Encryption: PBKDF2(SHA-256) key derivation + AES-GCM, via native Web Crypto.
// No dependencies. Works in service workers, extension pages, and Node 22 (tests).

import {
  AES_KEY_BITS,
  IV_BYTES,
  PBKDF2_HASH,
  PBKDF2_ITERATIONS,
  SALT_BYTES,
  VERIFIER_PLAINTEXT,
} from "./constants.js";
import type { EncryptedValue, EncryptionMeta } from "./types.js";

const subtle = globalThis.crypto.subtle;

// TS 5.7+ types Uint8Array as Uint8Array<ArrayBufferLike>, which doesn't match
// Web Crypto's BufferSource overloads. The bytes are always ArrayBuffer-backed
// at runtime, so narrow them here.
const buf = (b: Uint8Array): BufferSource => b as unknown as BufferSource;

function toB64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function fromB64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomBytes(n: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

export async function deriveKey(
  password: string,
  salt: Uint8Array,
  iterations: number,
): Promise<CryptoKey> {
  const baseKey = await subtle.importKey(
    "raw",
    buf(new TextEncoder().encode(password)),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return subtle.deriveKey(
    { name: "PBKDF2", salt: buf(salt), iterations, hash: PBKDF2_HASH },
    baseKey,
    { name: "AES-GCM", length: AES_KEY_BITS },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encrypt(key: CryptoKey, plaintext: string): Promise<EncryptedValue> {
  const iv = randomBytes(IV_BYTES);
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv: buf(iv) },
    key,
    buf(new TextEncoder().encode(plaintext)),
  );
  return { iv: toB64(iv), data: toB64(new Uint8Array(ct)) };
}

/** Decrypt. Throws on tampering / wrong key (GCM tag mismatch). */
export async function decrypt(key: CryptoKey, value: EncryptedValue): Promise<string> {
  const pt = await subtle.decrypt(
    { name: "AES-GCM", iv: buf(fromB64(value.iv)) },
    key,
    buf(fromB64(value.data)),
  );
  return new TextDecoder().decode(pt);
}

/** Re-encrypt a value from one key to another without persisting the plaintext. */
export async function reEncrypt(
  from: CryptoKey,
  to: CryptoKey,
  value: EncryptedValue,
): Promise<EncryptedValue> {
  let plaintext = await decrypt(from, value);
  try {
    return await encrypt(to, plaintext);
  } finally {
    // Best-effort: drop the local reference promptly (spec requirement).
    plaintext = "";
  }
}

/** Set up encryption for a fresh master password: salt + verifier + key. */
export async function createEncryptionMeta(
  password: string,
  iterations = PBKDF2_ITERATIONS,
): Promise<{ meta: EncryptionMeta; key: CryptoKey }> {
  const salt = randomBytes(SALT_BYTES);
  const key = await deriveKey(password, salt, iterations);
  const verifier = await encrypt(key, VERIFIER_PLAINTEXT);
  return { meta: { salt: toB64(salt), iterations, verifier }, key };
}

/**
 * Derive the key for an existing master password and check it against the
 * verifier. Returns the key on success, null on wrong password.
 */
export async function verifyPassword(
  password: string,
  meta: EncryptionMeta,
): Promise<CryptoKey | null> {
  let key: CryptoKey;
  try {
    key = await deriveKey(password, fromB64(meta.salt), meta.iterations);
  } catch {
    return null;
  }
  try {
    const plain = await decrypt(key, meta.verifier);
    return plain === VERIFIER_PLAINTEXT ? key : null;
  } catch {
    return null; // GCM tag mismatch => wrong password
  }
}

export { toB64, fromB64 };
