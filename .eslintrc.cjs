/* eslint-env node */
module.exports = {
  root: true,
  parser: "@typescript-eslint/parser",
  parserOptions: { ecmaVersion: 2022, sourceType: "module" },
  plugins: ["@typescript-eslint"],
  extends: ["eslint:recommended", "plugin:@typescript-eslint/recommended"],
  env: { browser: true, es2022: true, webextensions: true },
  ignorePatterns: ["dist/", "node_modules/"],
  rules: {
    "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_" }],
    // Security: importing/exporting must never log credentials. We ban console
    // in src so a stray debug line can't leak; tests may use it.
    "no-console": "error",
  },
  overrides: [
    {
      files: ["tests/**/*.ts", "*.cjs", "vitest.config.ts"],
      rules: { "no-console": "off" },
    },
  ],
};
