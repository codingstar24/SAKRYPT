import js from "@eslint/js";
import tseslint from "typescript-eslint";
import reactHooks from "eslint-plugin-react-hooks";

export default tseslint.config(
  {
    ignores: [
      "**/dist/**",
      "**/target/**",
      "**/node_modules/**",
      "apps/desktop/src-tauri/**",
      "apps/desktop/public/**",
      "coverage/**",
      "playwright-report/**",
      "eslint.config.js",
      "**/vite.config.ts",
      "**/vitest.config.ts",
      "tests/e2e/**",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: {
      "react-hooks": reactHooks,
    },
    rules: {
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_", varsIgnorePattern: "^_" },
      ],
      "@typescript-eslint/consistent-type-imports": [
        "error",
        { prefer: "type-imports" },
      ],
      "@typescript-eslint/no-confusing-void-expression": [
        "error",
        { ignoreArrowShorthand: true },
      ],
      "@typescript-eslint/no-floating-promises": "error",
      "@typescript-eslint/no-misused-promises": [
        "error",
        { checksVoidReturn: { attributes: false } },
      ],
      "no-restricted-globals": [
        "error",
        {
          name: "crypto",
          message:
            "WebCrypto is forbidden in the webview (§4.1). All cryptography must live in crates/sakrypt-core.",
        },
        {
          name: "fetch",
          message:
            "Network calls are forbidden in SAKRYPT (§6). Application is strictly offline-only.",
        },
      ],
      "no-restricted-properties": [
        "error",
        {
          object: "window",
          property: "crypto",
          message:
            "WebCrypto is forbidden in the webview (§4.1). All cryptography must live in crates/sakrypt-core.",
        },
        {
          object: "globalThis",
          property: "crypto",
          message:
            "WebCrypto is forbidden in the webview (§4.1). All cryptography must live in crates/sakrypt-core.",
        },
        {
          object: "window",
          property: "fetch",
          message: "Network calls are forbidden in SAKRYPT (§6).",
        },
      ],
      ...reactHooks.configs.recommended.rules,
    },
  },
);
