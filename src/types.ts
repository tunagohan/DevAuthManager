// Data model for DevAuthManager.
//
// Credential fields (Basic auth username/password, login account username/password)
// are NEVER stored or exported in plaintext — they are always EncryptedValue,
// AES-GCM encrypted under a key derived from the master password.

/** AES-GCM ciphertext + IV, both base64. */
export type EncryptedValue = {
  iv: string; // base64, 12 bytes
  data: string; // base64 ciphertext (includes GCM tag)
};

/** Encryption metadata persisted in storage and included in full backups. */
export type EncryptionMeta = {
  salt: string; // base64, PBKDF2 salt
  iterations: number;
  verifier: EncryptedValue; // VERIFIER_PLAINTEXT encrypted under the master key
};

export type StoredAccount = {
  id: string;
  label: string;
  username?: EncryptedValue;
  password?: EncryptedValue;
};

export type ApplicationLogin = {
  loginPath: string;
  usernameSelector?: string;
  passwordSelector?: string;
  submitSelector?: string;
  autoSubmit: boolean;
  accounts: StoredAccount[];
};

export type BasicAuth = {
  enabled: boolean;
  username?: EncryptedValue;
  password?: EncryptedValue;
};

/** The stored, fully-featured environment record. */
export type EnvironmentConfig = {
  id: string; // UUID
  name: string;
  url: string;
  memo: string;
  enabled: boolean;
  order: number;
  basicAuth: BasicAuth;
  applicationLogin: ApplicationLogin;
  /** Whether the host permission for this env's origin has been granted. */
  permissionGranted: boolean;
  createdAt: string; // ISO 8601
  updatedAt: string;
};

// ---------------------------------------------------------------------------
// Export / import envelope
// ---------------------------------------------------------------------------

export type ExportType = "full" | "settings-only";

export type FullBackupPayload = {
  schemaVersion: number;
  encryption: EncryptionMeta;
  environments: EnvironmentConfig[]; // credentials remain encrypted
};

export type ExportedEnvironmentSettings = {
  id: string;
  name: string;
  url: string;
  memo: string;
  enabled: boolean;
  order: number;
  basicAuth: { enabled: boolean };
  applicationLogin: {
    loginPath: string;
    usernameSelector?: string;
    passwordSelector?: string;
    submitSelector?: string;
    autoSubmit: boolean;
    accounts: Array<{ id: string; label: string }>;
  };
  createdAt: string;
  updatedAt: string;
};

export type SettingsOnlyPayload = {
  schemaVersion: number;
  environments: ExportedEnvironmentSettings[];
};

export type ExportFile = {
  format: "dev-auth-manager";
  formatVersion: number;
  exportType: ExportType;
  appVersion: string;
  exportedAt: string;
  payload: FullBackupPayload | SettingsOnlyPayload;
};

// ---------------------------------------------------------------------------
// Import flow
// ---------------------------------------------------------------------------

export type ImportMode = "replace" | "merge";

export type ImportConflictResolution =
  | "keep-existing"
  | "overwrite"
  | "duplicate"
  | "skip";

export type ImportConflictReason =
  | "same-id"
  | "same-url"
  | "same-origin-and-login-path";

export type ImportConflict = {
  importedEnvironmentId: string;
  existingEnvironmentId: string;
  reason: ImportConflictReason;
  resolution?: ImportConflictResolution;
};

export type ImportPreview = {
  fileName: string;
  exportType: ExportType;
  exportedAt: string;
  appVersion: string;
  environmentCount: number;
  accountCount: number;
  includesCredentials: boolean;
  newEnvironmentCount: number;
  conflicts: ImportConflict[];
  requiredOrigins: string[];
  warnings: string[];
};

export type ImportResult = {
  addedCount: number;
  updatedCount: number;
  skippedCount: number;
  failedCount: number;
  grantedOriginCount: number;
  deniedOriginCount: number;
  restoredAccountCount: number;
  incompleteAccountCount: number;
};
