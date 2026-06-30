import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    environment: "node", // Node 22 exposes Web Crypto as globalThis.crypto
  },
});
