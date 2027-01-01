import eslint from "@eslint/js";
import tseslint from "@typescript-eslint/eslint-plugin";
import parser from "@typescript-eslint/parser";
import regexp from "eslint-plugin-regexp";
import globals from "globals";
import { readFileSync } from "node:fs";

/** The most lines of code a file may have, blank lines and comments not counted. */
const MAX_LINES = 500;
const lines = (max) => ({
  "max-lines": ["error", { max, skipBlankLines: true, skipComments: true }],
});
// The files that were longer when the limit came in, each at its length then: one may
// shrink and not grow. Split one before you add to it, then take it off the list.
const LONGER = JSON.parse(readFileSync(`${import.meta.dirname}/scripts/LongFiles.json`, "utf8"));

export default [
  {
    ignores: [
      "**/dist/**",
      "**/coverage/**",
      "**/node_modules/**",
      "**/.stryker-tmp/**",
      "packaging/sea/out/**",
      "packaging/sea/cache/**",
      // Maven and Cargo generate test reports and documentation in target.
      "java/testcontainers/target/**",
      "verifiers/spring/target/**",
      "verifiers/rust/target/**",
      "verifiers/dotnet/**/bin/**",
      "verifiers/dotnet/**/obj/**",
    ],
  },
  eslint.configs.recommended,
  regexp.configs["flat/recommended"],
  { rules: { "regexp/no-super-linear-move": ["error", { report: "potential" }] } },
  {
    files: [
      "scripts/**/*.mjs",
      "test/**/*.mjs",
      "packages/*/scripts/**/*.mjs",
      "govern/src/**/*.mjs",
      "govern/test/**/*.mjs",
      "examples/**/*.mjs",
    ],
    languageOptions: { globals: globals.node },
  },
  {
    files: ["**/*.ts"],
    languageOptions: {
      parser,
      parserOptions: { project: "./tsconfig.json", tsconfigRootDir: import.meta.dirname },
      globals: globals.node,
    },
    plugins: { "@typescript-eslint": tseslint },
    rules: {
      ...tseslint.configs.recommended.rules,
      "@typescript-eslint/consistent-type-imports": "error",
      "@typescript-eslint/no-explicit-any": "error",
      "no-console": "error",
    },
  },
  {
    // The trusted executor opens a socket in two places only: its listener and
    // its guarded egress. Every other module reaches the network through the
    // fetch it is handed, so a stray import here is a review finding, not a
    // style choice. A type import names a shape, not a socket.
    files: ["packages/agentsafe/src/**/*.ts"],
    ignores: ["packages/agentsafe/src/http/**/*.ts", "packages/agentsafe/src/egress/**/*.ts"],
    rules: {
      "@typescript-eslint/no-restricted-imports": [
        "error",
        {
          paths: ["node:http", "node:https", "node:net", "node:tls", "node:dgram", "undici"].map(
            (name) => ({
              name,
              message: "Sockets open only under src/http and src/egress; take a fetch instead.",
              allowTypeImports: true,
            }),
          ),
        },
      ],
    },
  },
  {
    // The gateway decides without Decionis, so what only a Decionis workspace
    // or licence uses lives in src/decionis and the rest does not import it.
    // The modules ignored here assemble the process and choose what to connect.
    files: ["packages/agentsafe/src/**/*.ts"],
    ignores: [
      "packages/agentsafe/src/decionis/**/*.ts",
      "packages/agentsafe/src/Cli.ts",
      "packages/agentsafe/src/Index.ts",
      "packages/agentsafe/src/cli/Commands.ts",
      "packages/agentsafe/src/cli/Init.ts",
      "packages/agentsafe/src/cli/TestCommand.ts",
      "packages/agentsafe/src/gateway/assembly/AuthorityAssembly.ts",
      "packages/agentsafe/src/service/EdgeRuntime.ts",
    ],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["**/decionis/**"],
              message:
                "Core code takes an interface; only the modules that assemble it import src/decionis.",
            },
          ],
        },
      ],
    },
  },
  { files: ["**/*.ts", "**/*.mjs", "**/*.js"], rules: lines(MAX_LINES) },
  ...Object.entries(LONGER).map(([file, max]) => ({ files: [file], rules: lines(max) })),
];
