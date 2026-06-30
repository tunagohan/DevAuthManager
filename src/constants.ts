// Application identity and versioning constants.
// App name override: this product is "DevAuthManager" (internal id "dev-auth-manager").

export const APP_NAME = "DevAuthManager";
export const APP_VERSION = "0.1.0";

/** Marker written into every export file's `format` field. */
export const FORMAT_ID = "dev-auth-manager";

/**
 * formatVersion = shape of the *export envelope* (ExportFile). Bump when the
 * envelope/payload structure changes. schemaVersion = shape of the stored
 * EnvironmentConfig data model. The two move independently — see docs/architecture.md.
 */
export const FORMAT_VERSION = 1;
export const SUPPORTED_FORMAT_VERSIONS = [1] as const;

export const SCHEMA_VERSION = 1;
export const SUPPORTED_SCHEMA_VERSIONS = [1] as const;

/** Import guards. */
export const MAX_IMPORT_BYTES = 5 * 1024 * 1024; // 5MB
export const MAX_ENVIRONMENTS = 1000;
export const MAX_ACCOUNTS_PER_ENV = 1000;
export const MAX_STRING_LEN = 8192;

/** PBKDF2 / AES-GCM parameters. */
export const PBKDF2_ITERATIONS = 310_000;
export const PBKDF2_HASH = "SHA-256";
export const AES_KEY_BITS = 256;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;

/** Constant plaintext encrypted under the master key so we can verify a password. */
export const VERIFIER_PLAINTEXT = "dev-auth-manager:verifier:v1";

export const STORAGE_KEYS = {
  schemaVersion: "schemaVersion",
  encryption: "encryption",
  environments: "environments",
} as const;
