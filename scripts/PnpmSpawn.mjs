/**
 * Spawns pnpm in a way that also works on Windows.
 *
 * Since Node 20.12 and 22 (the fix for CVE-2024-27980) `spawnSync` refuses to
 * start a `.cmd` file without a shell and fails with `EINVAL`. On Windows the
 * binary is `pnpm.cmd`, so it has to go through the shell, and every argument
 * the shell can split (a path with a space) has to be quoted first.
 *
 * On macOS and Linux nothing changes: the binary is `pnpm`, no shell, arguments
 * passed through untouched.
 */

import { spawnSync } from "node:child_process";

export const pnpmBinary = (platform = process.platform) =>
  platform === "win32" ? "pnpm.cmd" : "pnpm";

/** Quotes one argument for cmd.exe. Windows file paths never contain a `"`, so wrapping is enough. */
export const quoteForWindowsShell = (argument) =>
  /[\s&|<>^()]/.test(argument) ? `"${argument}"` : argument;

export const pnpmArguments = (args, platform = process.platform) =>
  platform === "win32" ? args.map(quoteForWindowsShell) : [...args];

export const spawnPnpm = (args, options = {}, platform = process.platform) =>
  spawnSync(pnpmBinary(platform), pnpmArguments(args, platform), {
    ...options,
    shell: platform === "win32",
  });
