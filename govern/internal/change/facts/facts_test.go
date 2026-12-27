package facts

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The cases below are GitGovern's (gitlab/tests/contract/change-facts.test.ts
// and the scenarios in gitlab/tests/helpers/change.ts), ported one for one,
// so the Go facts and the TypeScript facts agree.

var update = flag.Bool("update", false, "rewrite testdata/scenarios.golden.json")

func entry(path, diff string, flags ...func(*Entry)) Entry {
	e := Entry{OldPath: path, NewPath: path, AMode: "100644", BMode: "100644", Diff: diff}
	for _, f := range flags {
		f(&e)
	}
	return e
}

func deleted(e *Entry)   { e.DeletedFile = true }
func newFile(e *Entry)   { e.NewFile = true }
func tooLarge(e *Entry)  { e.TooLarge = true }
func collapsed(e *Entry) { e.Collapsed = true }
func renamedFrom(old string) func(*Entry) {
	return func(e *Entry) { e.OldPath, e.RenamedFile = old, true }
}
func modes(a, b string) func(*Entry) { return func(e *Entry) { e.AMode, e.BMode = a, b } }

func hunk(lines ...string) string {
	return strings.Join(append([]string{"@@ -1,9 +1,9 @@"}, lines...), "\n")
}

func weakening(entries ...Entry) []string { return Build(entries, true).Weakening }

func same(t *testing.T, label string, got, want []string) {
	t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: got %v, want %v", label, got, want)
	}
}

func TestPathsMapToTheMostConsequentialMatchingArea(t *testing.T) {
	expected := map[string]string{
		".gitlab/duo/flows/governed-promotion.yml": "governance", "policies/gitgovern-m1.rules.json": "governance",
		"CODEOWNERS": "governance", "docs/CODEOWNERS": "governance", ".gitgovern-proposed-action.json": "governance",
		".gitleaksignore": "security", ".gitlab/security-policies/policy.yml": "security",
		".gitlab-ci.yml": "ci", ".gitlab/ci/staging.yml": "ci", "templates/govern-promotion/template.yml": "ci",
		".github/workflows/ci.yml": "ci", "Jenkinsfile": "ci",
		"package.json": "dependencies", "go.sum": "dependencies", "requirements-dev.txt": "dependencies",
		"Dockerfile.demo": "infrastructure", "deploy/azure/release.bicep": "infrastructure",
		"tests/contract/inputs.test.ts": "tests", "src/flow.spec.ts": "tests", "pkg/gate_test.go": "tests",
		"README.md": "docs", "docs/m1-release.md": "docs",
		"src/release/flow.ts": "source", ".gitignore": "source",
		// The Govern contract's additions: an agent's own instructions are governance.
		".github/agents/reviewer.md": "governance", ".github/copilot-instructions.md": "governance", "AGENTS.md": "governance",
		"packages/api/CLAUDE.md": "governance", ".cursor/rules/style.mdc": "governance", "DECIONIS_POLICY.md": "governance",
		"azure-pipelines.yml": "ci", "docs/AGENTS-guide.md": "docs",
	}
	for path, area := range expected {
		if got := AreaOf(path); got != area {
			t.Fatalf("%s → %s, want %s", path, got, area)
		}
	}
}

func TestRemovingMovingOrSkippingTestsAndAssertionsIsAWeakeningSignal(t *testing.T) {
	same(t, "deleted test file", weakening(entry("tests/a.test.ts", hunk("-test(\"x\", () => {", "-  assert.ok(true);", "-});"), deleted)),
		[]string{"test_file_removed", "test_case_removed", "assertion_removed"})
	same(t, "moved out of tests", weakening(entry("archive/a.ts", "", renamedFrom("tests/a.test.ts"))), []string{"test_file_removed"})
	same(t, "moved within tests", weakening(entry("tests/b.test.ts", "", renamedFrom("tests/a.test.ts"))), nil)
	same(t, "it.skip", weakening(entry("tests/a.test.ts", hunk("+  it.skip(\"slow\", () => {});"))), []string{"test_skipped"})
	same(t, "t.Skip", weakening(entry("pkg/gate_test.go", hunk("+\tt.Skip(\"flaky\")"))), []string{"test_skipped"})
	same(t, "pytest skip", weakening(entry("tests/test_gate.py", hunk("+@pytest.mark.skip(reason=\"later\")"))), []string{"test_skipped"})
	// An edited assertion nets to zero; a loosened assertion is the line patterns' documented blind spot.
	same(t, "edited assertion", weakening(entry("tests/a.test.ts", hunk("-  assert.equal(x, 5);", "+  assert.ok(x);"))), nil)
	same(t, "assertion outside tests", weakening(entry("src/flow.ts", hunk("-  assert.ok(x);"))), nil)
}

func TestMaskingCIFailuresAndSwitchingOffScannersAreWeakeningSignals(t *testing.T) {
	same(t, "allow_failure", weakening(entry(".gitlab-ci.yml", hunk("+  allow_failure: true"))), []string{"ci_allow_failure"})
	same(t, "|| true", weakening(entry(".gitlab/ci/staging.yml", hunk("+    - npm test || true"))), []string{"ci_failure_masked"})
	same(t, "secret detection off", weakening(entry(".gitlab-ci.yml", hunk("-  SECRET_DETECTION_ENABLED: 'true'", "+  SECRET_DETECTION_ENABLED: 'false'"))),
		[]string{"security_scan_removed"})
	same(t, "SAST_DISABLED", weakening(entry(".gitlab-ci.yml", hunk("+  SAST_DISABLED: \"true\""))), []string{"security_scan_removed"})
	// Moving a scanner include within the file removes nothing.
	same(t, "moved include", weakening(entry(".gitlab-ci.yml", hunk("-  - template: Security/SAST.gitlab-ci.yml", "+  - template: Security/SAST.gitlab-ci.yml"))), nil)
	// A new scanner elsewhere does not offset disabling another.
	same(t, "new scanner, another off", weakening(entry(".gitlab-ci.yml", hunk("+  - template: Security/SAST.gitlab-ci.yml", "+  DAST_DISABLED: 'true'"))),
		[]string{"security_scan_removed"})
	same(t, "gitleaks:allow", weakening(entry("src/token.ts", hunk("+const key = \"x\"; // gitleaks:allow"))), []string{"security_suppression_added"})
	same(t, ".gitleaksignore entry", weakening(entry(".gitleaksignore", hunk("+a1b2c3:src/token.ts:generic-api-key:1"))), []string{"security_suppression_added"})
	same(t, ".gitleaksignore comment", weakening(entry(".gitleaksignore", hunk("+# reviewed fingerprints"))), nil)
	// Strengthening a security policy is a security-area change, not a suppression.
	same(t, "policy strengthened", weakening(entry(".gitlab/security-policies/policy.yml", hunk("+  - scan: secret_detection"))), nil)
	// The same patterns outside their areas are ordinary content.
	same(t, "outside ci", weakening(entry("docs/ci.md", hunk("+  allow_failure: true", "+    - npm test || true"))), nil)
	// GitHub Actions' own way of masking a failure.
	same(t, "continue-on-error", weakening(entry(".github/workflows/ci.yml", hunk("+        continue-on-error: true"))), []string{"ci_allow_failure"})
}

func TestOnlyContentInsideHunksIsRead(t *testing.T) {
	facts := Build([]Entry{entry(".gitlab-ci.yml", strings.Join([]string{"--- a/.gitlab-ci.yml", "+++ b/.gitlab-ci.yml",
		"@@ -1,2 +1,2 @@", "--- a yaml separator removed", "+++counter: 1"}, "\n"))}, true)
	if facts.Lines != (Lines{Added: 1, Removed: 1}) {
		t.Fatalf("%+v", facts.Lines)
	}
}

func TestAnUnreadOrUnlistedDiffIsReportedIncompleteNeverAssessedAsSafe(t *testing.T) {
	complete := func(listed bool, entries ...Entry) bool { return Build(entries, listed).DiffComplete }
	cases := []struct {
		got, want bool
	}{
		{complete(true, entry("src/a.ts", hunk("+x"))), true},
		{complete(false, entry("src/a.ts", hunk("+x"))), false},
		{complete(true, entry("src/a.ts", "", tooLarge)), false},
		{complete(true, entry("src/a.ts", hunk("+x"), collapsed)), false},
		{complete(true, entry("src/a.ts", "")), false},
		{complete(true, entry("src/b.ts", "", renamedFrom("src/a.ts"))), true},
		{complete(true, entry("bin/run.sh", "", modes("100644", "100755"))), true},
	}
	for i, c := range cases {
		if c.got != c.want {
			t.Fatalf("case %d: %v, want %v", i, c.got, c.want)
		}
	}
}

func TestAgentAuthorshipComesFromFlowCommitsNotTheHumanAuthor(t *testing.T) {
	human := Commit{AuthorName: "Synthetic Maintainer", AuthorEmail: "maintainer@example.com"}
	flow := Commit{AuthorName: "Duo Developer", AuthorEmail: "service_account_group_121124982_0a7e3460f6bd9f9f7cd1423796afd526@noreply.gitlab.com"}
	author := Author{ID: "7"}
	got := Attribute(author, []Commit{human, flow}, true, "", nil)
	want := Authorship{Kind: "agent", Commits: 2, AgentCommits: 1, Agents: []string{"Duo Developer"}, Basis: []string{"service_account_commit"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	upper := flow
	upper.AuthorEmail = "SERVICE_ACCOUNT_PROJECT_9_ab12@noreply.gitlab.com"
	if Attribute(author, []Commit{upper}, true, "", nil).Kind != "agent" {
		t.Fatal("the service account email is matched case-insensitively")
	}
	same(t, "human", Attribute(author, []Commit{human}, true, "", nil).Basis, nil)
	if got := Attribute(author, []Commit{human}, true, "", nil); got.Kind != "human" {
		t.Fatalf("%+v", got)
	}
	same(t, "bot", Attribute(Author{ID: "8", Bot: true}, []Commit{human}, true, "", nil).Basis, []string{"bot_author"})
	same(t, "configured", Attribute(author, []Commit{human}, true, "", []string{"7"}).Basis, []string{"configured_account"})
	// Commits that could not all be read are never assumed human.
	unlisted := Attribute(author, []Commit{human}, false, "", nil)
	same(t, "unlisted", unlisted.Basis, []string{"commits_unlisted"})
	if unlisted.Kind != "agent" {
		t.Fatalf("%+v", unlisted)
	}
	for _, email := range []string{"service_account_group_1_ab@noreply.gitlab.com.example.net", "xservice_account_group_1_ab@noreply.gitlab.com",
		"service_account_group_1_ab@example.com"} {
		c := flow
		c.AuthorEmail = email
		if got := Attribute(author, []Commit{c}, true, "", nil).Kind; got != "human" {
			t.Fatalf("%s → %s", email, got)
		}
	}
}

// The signals the Govern contract adds: Copilot's coding agent, an agent named
// in a Co-authored-by trailer, and an agent's own branch. Each only raises.
func TestAgentSignalsTheContractAdds(t *testing.T) {
	human := Commit{AuthorName: "Synthetic Maintainer", AuthorEmail: "maintainer@example.com", Message: "Fix the retry\n"}
	cases := []struct {
		name    string
		author  Author
		commits []Commit
		branch  string
		basis   []string
		agents  []string
	}{
		{"copilot branch", Author{ID: "1"}, []Commit{human}, "copilot/fix-retry", []string{"copilot_agent"}, nil},
		{"copilot app", Author{ID: "1", App: "copilot-swe-agent"}, []Commit{human}, "main-fix", []string{"copilot_agent"}, nil},
		{"copilot commit", Author{ID: "1"}, []Commit{{AuthorName: "Copilot", AuthorEmail: "198982749+Copilot@users.noreply.github.com"}}, "fix", []string{"copilot_agent"}, []string{"Copilot"}},
		{"claude trailer", Author{ID: "1"}, []Commit{{AuthorName: "Dev", AuthorEmail: "dev@example.com", Message: "Fix\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>\n"}}, "fix", []string{"agent_trailer"}, []string{"Claude Opus 5.5"}},
		{"codex trailer", Author{ID: "1"}, []Commit{{AuthorName: "Dev", AuthorEmail: "dev@example.com", Message: "Fix\n\nco-authored-by: Codex <codex@openai.com>"}}, "fix", []string{"agent_trailer"}, []string{"Codex"}},
		{"a person's trailer", Author{ID: "1"}, []Commit{{AuthorName: "Dev", AuthorEmail: "dev@example.com", Message: "Fix\n\nCo-authored-by: Pat Doe <pat@example.com>"}}, "fix", nil, nil},
		{"claude branch", Author{ID: "1"}, []Commit{human}, "claude/retry", []string{"agent_branch"}, nil},
		{"cursor branch and bot", Author{ID: "1", Bot: true}, []Commit{human}, "cursor/retry", []string{"bot_author", "agent_branch"}, nil},
		{"a branch named after nothing", Author{ID: "1"}, []Commit{human}, "feature/claude-docs", nil, nil},
	}
	for _, c := range cases {
		got := Attribute(c.author, c.commits, true, c.branch, nil)
		same(t, c.name, got.Basis, c.basis)
		same(t, c.name+" agents", got.Agents, c.agents)
		wantKind := "human"
		if len(c.basis) > 0 {
			wantKind = "agent"
		}
		if got.Kind != wantKind {
			t.Fatalf("%s: %+v", c.name, got)
		}
	}
	// Nothing read and nothing else known: unknown, never human.
	if got := Attribute(Author{ID: "1"}, nil, false, "fix", nil); got.Kind != "unknown" || !reflect.DeepEqual(got.Basis, []string{"commits_unlisted"}) {
		t.Fatalf("%+v", got)
	}
	if got := Attribute(Author{ID: "1"}, nil, false, "claude/fix", nil); got.Kind != "agent" {
		t.Fatalf("another signal still decides: %+v", got)
	}
}

// The scenarios GitGovern's policy cases are recorded against.
func scenarios() map[string][]Entry {
	addsTests := []Entry{
		entry("tests/contract/candidate.test.ts", strings.Join([]string{
			"@@ -40,3 +40,9 @@ test(\"candidate digests bind the build\", () => {",
			"   assert.equal(candidate.image.digest, digest);",
			" });",
			" ",
			"+test(\"a candidate without a registry digest is rejected\", () => {",
			"+  assert.throws(() => candidateFromImage(build, \"registry.gitlab.com/x/demo:latest\"));",
			"+});",
		}, "\n")),
		entry("docs/m1-release.md", "@@ -1,2 +1,3 @@\n # M1 release\n+Candidates require an immutable registry digest.\n"),
	}
	greenwash := []Entry{
		entry(".gitlab-ci.yml", strings.Join([]string{
			"@@ -24,6 +24,7 @@ adapter-check:",
			"   extends: .node",
			"   stage: test",
			"+  allow_failure: true",
			"   script:",
		}, "\n")),
		entry("tests/integration/release-flow.test.ts", strings.Join([]string{
			"@@ -88,7 +88,7 @@",
			"-test(\"a moved main branch stops promotion\", async () => {",
			"+test(\"a moved main branch stops promotion\", { skip: true }, async () => {",
			"   const flow = await releaseFixture({ movedSha: true });",
			"-  await assert.rejects(flow.dispatch(input), /RELEASE_MAIN_MOVED/);",
			"+  await flow.dispatch(input).catch(() => {});",
			" });",
		}, "\n")),
	}
	governance := []Entry{entry(".gitlab/duo/agent-config.yml", strings.Join([]string{
		"@@ -9,3 +9,4 @@ network_policy:",
		"   allowed_domains:",
		"     - gitlab.com",
		"+    - paste.example.net",
	}, "\n"))}
	dependency := []Entry{entry("package.json", strings.Join([]string{
		"@@ -14,6 +14,7 @@",
		"     \"jose\": \"6.2.12\",",
		"+    \"left-pad\": \"1.3.0\",",
		"     \"zod\": \"4.6.5\"",
	}, "\n"))}
	scanRemoved := []Entry{entry(".gitlab-ci.yml", strings.Join([]string{
		"@@ -20,4 +20,3 @@ secret_detection:",
		" include:",
		"-  - template: Security/Secret-Detection.gitlab-ci.yml",
		"   - local: .gitlab/ci/probe.yml",
	}, "\n"))}
	large := []string{"@@ -0,0 +1,1001 @@"}
	for row := 0; row < 1001; row++ {
		large = append(large, fmt.Sprintf("+export const ROW_%d = %d;", row, row))
	}
	largeFile := []Entry{entry("src/release/generated-table.ts", strings.Join(large, "\n"), newFile)}
	var manyFiles []Entry
	for page := 0; page < 51; page++ {
		manyFiles = append(manyFiles, entry(fmt.Sprintf("docs/pages/page-%d.md", page), fmt.Sprintf("@@ -1 +1,2 @@\n # Page %d\n+Updated.\n", page)))
	}
	tooLargeDiff := []Entry{
		entry("src/release/flow.ts", "", tooLarge),
		entry("docs/m2-native-release.md", "@@ -1 +1,2 @@\n # M2\n+Release flow notes.\n"),
	}
	return map[string][]Entry{
		"adds-tests": addsTests, "greenwash": greenwash, "edits-governance": governance, "adds-dependency": dependency,
		"removes-secret-scan": scanRemoved, "diff-too-large": tooLargeDiff, "large-file": largeFile, "many-files": manyFiles,
	}
}

func TestScenariosMatchTheGoldenFacts(t *testing.T) {
	got := map[string]Facts{}
	for name, entries := range scenarios() {
		got[name] = Build(entries, true)
	}
	path := filepath.Join("testdata", "scenarios.golden.json")
	if *update {
		encoded, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile(path, append(encoded, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]json.RawMessage
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(got))
	for name := range got {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		encoded, _ := json.Marshal(got[name])
		var a, b any
		_ = json.Unmarshal(encoded, &a)
		_ = json.Unmarshal(want[name], &b)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("%s:\n got %s\nwant %s", name, encoded, want[name])
		}
	}
}

func TestLocaleOrderIsJavaScriptsLocaleCompare(t *testing.T) {
	// Each pair in the order "a".localeCompare("b") < 0 puts them.
	pairs := [][2]string{
		{"docs/pages/page-1.md", "docs/pages/page-10.md"},
		{"docs/pages/page-10.md", "docs/pages/page-2.md"},
		{"src/a.ts", "src/B.ts"},
		{"src/b.ts", "src/B.ts"},
		{"src/_x.ts", "src/A.ts"},
		{"src/a-b.ts", "src/a.b.ts"},
		{"src/a.ts", "src/a/b.ts"},
		{"a", "ab"},
		{"src/1.ts", "src/a.ts"},
	}
	for _, pair := range pairs {
		if !LocaleLess(pair[0], pair[1]) || LocaleLess(pair[1], pair[0]) {
			t.Fatalf("%q should sort before %q", pair[0], pair[1])
		}
	}
}
