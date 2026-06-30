import { createEncryptionMeta, encrypt } from "../src/crypto.js";
import type { AppState } from "../src/storage.js";
import type { EnvironmentConfig } from "../src/types.js";

let counter = 0;
/** Deterministic id generator for tests. */
export function fakeUuid(): string {
  counter += 1;
  return `00000000-0000-4000-8000-${String(counter).padStart(12, "0")}`;
}

export function baseEnv(overrides: Partial<EnvironmentConfig> = {}): EnvironmentConfig {
  return {
    id: "env-1",
    name: "Staging",
    url: "https://staging.example.com/",
    memo: "memo",
    enabled: true,
    order: 0,
    basicAuth: { enabled: false },
    applicationLogin: {
      loginPath: "/login",
      usernameSelector: "#user",
      passwordSelector: "#pass",
      submitSelector: "#submit",
      autoSubmit: true,
      accounts: [],
    },
    permissionGranted: false,
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
    ...overrides,
  };
}

/** Build an encrypted AppState with one env carrying Basic-auth + 1 account. */
export async function encryptedState(
  password: string,
  secret = { basicUser: "admin", basicPass: "s3cret", accUser: "alice", accPass: "hunter2" },
): Promise<{ state: AppState }> {
  const { meta, key } = await createEncryptionMeta(password);
  const env = baseEnv({
    id: "env-1",
    basicAuth: {
      enabled: true,
      username: await encrypt(key, secret.basicUser),
      password: await encrypt(key, secret.basicPass),
    },
    applicationLogin: {
      loginPath: "/login",
      autoSubmit: true,
      accounts: [
        {
          id: "acc-1",
          label: "Alice",
          username: await encrypt(key, secret.accUser),
          password: await encrypt(key, secret.accPass),
        },
      ],
    },
  });
  return { state: { schemaVersion: 1, encryption: meta, environments: [env] } };
}
