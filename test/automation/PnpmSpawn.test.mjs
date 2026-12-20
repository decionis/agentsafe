import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { pnpmArguments, pnpmBinary, quoteForWindowsShell } from "../../scripts/PnpmSpawn.mjs";

describe("PnpmSpawn", () => {
  it("uses pnpm.cmd on Windows and pnpm elsewhere", () => {
    assert.equal(pnpmBinary("win32"), "pnpm.cmd");
    assert.equal(pnpmBinary("darwin"), "pnpm");
    assert.equal(pnpmBinary("linux"), "pnpm");
  });

  it("quotes only the arguments cmd.exe would split", () => {
    assert.equal(quoteForWindowsShell("exec"), "exec");
    assert.equal(quoteForWindowsShell("C:\\repo\\docs\\a.md"), "C:\\repo\\docs\\a.md");
    assert.equal(
      quoteForWindowsShell("C:\\Users\\me\\My Documents\\a.md"),
      '"C:\\Users\\me\\My Documents\\a.md"',
    );
    assert.equal(quoteForWindowsShell("a&b.md"), '"a&b.md"');
  });

  it("leaves arguments untouched on macOS and Linux", () => {
    const args = ["exec", "prettier", "--check", "--ignore-unknown", "docs/a b.md"];
    assert.deepEqual(pnpmArguments(args, "linux"), args);
    assert.deepEqual(pnpmArguments(args, "win32"), [
      "exec",
      "prettier",
      "--check",
      "--ignore-unknown",
      '"docs/a b.md"',
    ]);
  });
});
