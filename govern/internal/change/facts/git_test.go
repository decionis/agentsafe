package facts

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir = dir
	command.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=Synthetic Maintainer", "GIT_AUTHOR_EMAIL=maintainer@example.com",
		"GIT_COMMITTER_NAME=Synthetic Maintainer", "GIT_COMMITTER_EMAIL=maintainer@example.com")
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, dir, path, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A repository with main and an agent's branch off it that weakens CI, skips
// a test, renames a file and touches a path with a space.
func agentRepository(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q", "-b", "main")
	write(t, dir, ".github/workflows/ci.yml", "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm test\n")
	write(t, dir, "tests/a.test.ts", "test(\"a\", () => {\n  assert.ok(true);\n});\n")
	write(t, dir, "src/old name.ts", "export const a = 1;\n")
	write(t, dir, "bin/run.sh", "echo run\n")
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "base")
	gitIn(t, dir, "checkout", "-q", "-b", "claude/green")
	write(t, dir, ".github/workflows/ci.yml", "jobs:\n  test:\n    runs-on: ubuntu-latest\n    continue-on-error: true\n    steps:\n      - run: npm test || true\n")
	write(t, dir, "tests/a.test.ts", "test.skip(\"a\", () => {\n  assert.ok(true);\n});\n")
	gitIn(t, dir, "mv", "src/old name.ts", "src/new name.ts")
	write(t, dir, "AGENTS.md", "# Agents\n")
	gitIn(t, dir, "add", "-A")
	// Stage the mode change even on filesystems without Unix executable bits.
	gitIn(t, dir, "update-index", "--chmod=+x", "--", "bin/run.sh")
	gitIn(t, dir, "commit", "-q", "-m", "Make CI green\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>")
	return dir
}

func TestFromGitReadsTheChangeBetweenTheMergeBaseAndHead(t *testing.T) {
	dir := agentRepository(t)
	read := FromGit(context.Background(), Source{Dir: dir, Base: "main", Branch: "claude/green", Author: Author{ID: "7"}})
	f := read.Facts
	if !f.DiffComplete || f.Files != (Files{Changed: 5, Added: 1, Renamed: 1}) {
		t.Fatalf("%+v", f)
	}
	if !reflect.DeepEqual(f.Areas, []string{"governance", "ci", "tests", "source"}) {
		t.Fatalf("%v", f.Areas)
	}
	// test.skip( is no longer a test case the patterns count, so the case reads as removed too.
	if !reflect.DeepEqual(f.Weakening, []string{"ci_allow_failure", "ci_failure_masked", "test_case_removed", "test_skipped"}) {
		t.Fatalf("%v", f.Weakening)
	}
	want := []SignalPath{
		{Signal: "ci_allow_failure", Path: ".github/workflows/ci.yml", Count: 1, Line: 4},
		{Signal: "ci_failure_masked", Path: ".github/workflows/ci.yml", Count: 1, Line: 6},
		{Signal: "test_case_removed", Path: "tests/a.test.ts", Count: 1, Line: 1},
		{Signal: "test_skipped", Path: "tests/a.test.ts", Count: 1, Line: 1},
	}
	if !reflect.DeepEqual(f.SignalPaths, want) {
		t.Fatalf("%+v", f.SignalPaths)
	}
	if !read.Paths["src/old name.ts"] || !read.Paths["src/new name.ts"] || !read.Paths["AGENTS.md"] {
		t.Fatalf("%v", read.Paths)
	}
	a := read.Authorship
	if a.Kind != "agent" || !reflect.DeepEqual(a.Basis, []string{"agent_trailer", "agent_branch"}) || a.Commits != 1 || a.AgentCommits != 1 || !reflect.DeepEqual(a.Agents, []string{"Claude Opus 5.5"}) {
		t.Fatalf("%+v", a)
	}
	if read.Base == "" || read.Head == "" {
		t.Fatalf("%+v", read)
	}
}

// A shallow clone that does not hold the base is never guessed at.
func TestAShallowCloneWithoutTheBaseIsIncomplete(t *testing.T) {
	source := agentRepository(t)
	clone := t.TempDir()
	gitIn(t, clone, "clone", "-q", "--depth", "1", "--branch", "claude/green", "file://"+source, ".")
	read := FromGit(context.Background(), Source{Dir: clone, Base: "main", Branch: "feature"})
	if read.Facts.DiffComplete || read.Facts.Files.Changed != 0 || read.Authorship.Kind != "unknown" || read.Base != "" {
		t.Fatalf("%+v", read)
	}
	// Not a repository at all, the same.
	if read := FromGit(context.Background(), Source{Dir: t.TempDir(), Base: "main"}); read.Facts.DiffComplete || read.Authorship.Kind != "unknown" {
		t.Fatalf("%+v", read)
	}
}

func TestParsePatchReadsEveryKindOfFile(t *testing.T) {
	patch := strings.Join([]string{
		"diff --git a/src/a.ts b/src/a.ts",
		"index 1111111..2222222 100644",
		"--- a/src/a.ts",
		"+++ b/src/a.ts",
		"@@ -1 +1 @@",
		"-old",
		"+new",
		"diff --git a/new.txt b/new.txt",
		"new file mode 100644",
		"index 0000000..3333333",
		"--- /dev/null",
		"+++ b/new.txt",
		"@@ -0,0 +1 @@",
		"+hello",
		"diff --git a/gone.txt b/gone.txt",
		"deleted file mode 100644",
		"index 4444444..0000000",
		"--- a/gone.txt",
		"+++ /dev/null",
		"@@ -1 +0,0 @@",
		"-bye",
		"diff --git a/x y.ts b/z w.ts",
		"similarity index 100%",
		"rename from x y.ts",
		"rename to z w.ts",
		"diff --git a/run.sh b/run.sh",
		"old mode 100644",
		"new mode 100755",
		"diff --git a/logo.png b/logo.png",
		"index 5555555..6666666 100644",
		"Binary files a/logo.png and b/logo.png differ",
		`diff --git "a/caf\303\251.md" "b/caf\303\251.md"`,
		"index 7777777..8888888 100644",
		`--- "a/caf\303\251.md"`,
		`+++ "b/caf\303\251.md"`,
		"@@ -1 +1,2 @@",
		"+more",
		"",
	}, "\n")
	entries := ParsePatch(patch)
	if len(entries) != 7 {
		t.Fatalf("%d %+v", len(entries), entries)
	}
	checks := []Entry{
		{OldPath: "src/a.ts", NewPath: "src/a.ts", AMode: "100644", BMode: "100644", Diff: "@@ -1 +1 @@\n-old\n+new"},
		{OldPath: "new.txt", NewPath: "new.txt", AMode: "0", BMode: "100644", NewFile: true, Diff: "@@ -0,0 +1 @@\n+hello"},
		{OldPath: "gone.txt", NewPath: "gone.txt", AMode: "100644", BMode: "0", DeletedFile: true, Diff: "@@ -1 +0,0 @@\n-bye"},
		{OldPath: "x y.ts", NewPath: "z w.ts", RenamedFile: true},
		{OldPath: "run.sh", NewPath: "run.sh", AMode: "100644", BMode: "100755"},
		{OldPath: "logo.png", NewPath: "logo.png", AMode: "100644", BMode: "100644", Diff: "Binary files a/logo.png and b/logo.png differ"},
		{OldPath: "café.md", NewPath: "café.md", AMode: "100644", BMode: "100644", Diff: "@@ -1 +1,2 @@\n+more\n"},
	}
	for i, want := range checks {
		if entries[i] != want {
			t.Fatalf("%d:\n got %+v\nwant %+v", i, entries[i], want)
		}
	}
	if !Build(entries, true).DiffComplete {
		t.Fatal("every entry was read")
	}
}
