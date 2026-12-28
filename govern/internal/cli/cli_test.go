package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/authority"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/authority/authoritytest"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/command"
)

func environment(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func githubEnvironment(t *testing.T, double *authoritytest.Double, extra map[string]string) (map[string]string, string, string) {
	t.Helper()
	dir := t.TempDir()
	outputs := filepath.Join(dir, "outputs.txt")
	summary := filepath.Join(dir, "summary.md")
	env := map[string]string{
		"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "decionis/example", "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": "0123abc",
		"GITHUB_RUN_ID": "99", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "deploy", "GITHUB_WORKFLOW": "Deploy", "GITHUB_ACTOR": "octocat",
		"GITHUB_OUTPUT": outputs, "GITHUB_STEP_SUMMARY": summary, "GITHUB_WORKSPACE": dir,
		"DECIONIS_API_KEY": authoritytest.APIKey, "DECIONIS_TENANT_ID": authoritytest.TenantID,
		"DECIONIS_API_URL": double.URL(), "DECIONIS_ALLOW_INSECURE_LOOPBACK": "true",
	}
	for k, v := range extra {
		env[k] = v
	}
	return env, outputs, summary
}

func parseOutputs(t *testing.T, path string) map[string]string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	lines := strings.Split(string(content), "\n")
	for i := 0; i < len(lines); i++ {
		name, delimiter, ok := strings.Cut(lines[i], "<<")
		if !ok {
			continue
		}
		var value []string
		for i++; i < len(lines) && lines[i] != delimiter; i++ {
			value = append(value, lines[i])
		}
		out[name] = strings.Join(value, "\n")
	}
	return out
}

func TestRunEnforcesOnGitHub(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	env, outputs, summary := githubEnvironment(t, double, map[string]string{"GOVERN_ACTION": "production-deploy", "GOVERN_PAYLOAD": `{"amountMinor": 100}`, "GOVERN_ENVIRONMENT": "production"})
	var stdout, stderr bytes.Buffer
	code := Main(context.Background(), Process{Args: []string{"run", "--report", filepath.Join(env["GITHUB_WORKSPACE"], "report.json"), "--", "sh", "-c", "echo deployed $DECIONIS_DECISION_ID"}, Env: environment(env), Stdout: &stdout, Stderr: &stderr, Version: "2.0.0-test"})
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, stdout.String(), stderr.String())
	}
	got := parseOutputs(t, outputs)
	if got["decision"] != "ALLOW" || got["executed"] != "true" || got["claimed"] != "true" || got["outcome"] != "COMMITTED" || got["finalization"] != "RECORDED" || got["mode"] != "ENFORCEMENT" || got["decision-id"] == "" {
		t.Fatalf("outputs %+v", got)
	}
	if !strings.Contains(stdout.String(), "deployed synthetic-decision-1") || !strings.Contains(stdout.String(), "::notice::Decionis verdict: ALLOW") {
		t.Fatalf("stdout %q", stdout.String())
	}
	md, _ := os.ReadFile(summary)
	if !strings.Contains(string(md), "Govern · `production-deploy`: Allowed") {
		t.Fatalf("summary %q", md)
	}
	raw, _ := os.ReadFile(filepath.Join(env["GITHUB_WORKSPACE"], "report.json"))
	var rep map[string]any
	if json.Unmarshal(raw, &rep) != nil || rep["runner"] != "github_actions" || rep["exit"] != float64(0) {
		t.Fatalf("report %s", raw)
	}
	request := double.Requests[0]
	// Every request names Govern, its runner and the ledger source.
	for _, seen := range double.Requests {
		if seen.Headers.Get("user-agent") != "decionis-govern/2.0.0-test (github_actions; example=govern@2.0.0-test; surface=github_actions; repo=decionis/example)" || seen.Headers.Get("x-decionis-source") != "govern" {
			t.Fatalf("%s %s: user-agent %q source %q", seen.Method, seen.Path, seen.Headers.Get("user-agent"), seen.Headers.Get("x-decionis-source"))
		}
	}
	target := request.Body["downstream_target"].(map[string]any)
	if target["environment"] != "production" || target["endpoint"] != "https://github.com/decionis/example/actions/runs/99" {
		t.Fatalf("target %+v", target)
	}
	// The job attempt is named as one change, by default.
	change := request.Body["context"].(map[string]any)["change"].(map[string]any)
	if change["change_key"] != "github:decionis/example:99:1:deploy" || change["target"].(map[string]any)["environment"] != "production" {
		t.Fatalf("change %+v", change)
	}
}

func TestChangeRecordSettings(t *testing.T) {
	for _, c := range []struct {
		args  []string
		extra map[string]string
		sent  bool
	}{
		{[]string{"run", "--no-change-record"}, nil, false},
		{[]string{"run"}, map[string]string{"GOVERN_CHANGE_RECORD": "false"}, false},
		{[]string{"run", "--service", "payments", "--risk", "Critical"}, nil, true},
	} {
		double := authoritytest.New()
		env, _, _ := githubEnvironment(t, double, c.extra)
		Main(context.Background(), Process{Args: c.args, Env: environment(env), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Version: "t"})
		change, sent := double.Requests[0].Body["context"].(map[string]any)["change"].(map[string]any)
		double.Close()
		if sent != c.sent {
			t.Fatalf("%v %v: sent %v", c.args, c.extra, sent)
		}
		if sent && (change["risk"] != "critical" || change["target"].(map[string]any)["service"] != "payments") {
			t.Fatalf("%+v", change)
		}
	}
}

func TestRunBlocksOnGitHub(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	env, outputs, _ := githubEnvironment(t, double, map[string]string{"GOVERN_PAYLOAD": `{"amountMinor": 500000}`, "GOVERN_RUN": "echo ran-$((1+1))"})
	var stdout bytes.Buffer
	code := Main(context.Background(), Process{Args: []string{"run"}, Env: environment(env), Stdout: &stdout, Stderr: &stdout, Version: "t"})
	if code != 1 || strings.Contains(stdout.String(), "ran-2") || !strings.Contains(stdout.String(), "::error::Decionis BLOCKED execution") {
		t.Fatalf("exit %d\n%s", code, stdout.String())
	}
	if got := parseOutputs(t, outputs); got["decision"] != "BLOCK" || got["executed"] != "false" {
		t.Fatalf("%+v", got)
	}
}

func TestShadowOnGitLabWritesTheDotenvReport(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	dir := t.TempDir()
	env := map[string]string{
		"GITLAB_CI": "true", "CI_PROJECT_PATH": "decionis/example", "CI_COMMIT_SHA": "abc", "CI_COMMIT_REF_NAME": "main", "CI_PIPELINE_ID": "5", "CI_JOB_NAME": "deploy", "CI_PROJECT_DIR": dir,
		"GOVERN_OUTPUT_FILE": filepath.Join(dir, "govern.env"), "GOVERN_MODE": "shadow", "GOVERN_ACTION": "production-deploy",
		"DECIONIS_API_KEY": authoritytest.APIKey, "DECIONIS_TENANT_ID": authoritytest.TenantID, "DECIONIS_API_URL": double.URL(), "DECIONIS_ALLOW_INSECURE_LOOPBACK": "true",
	}
	var stdout bytes.Buffer
	code := Main(context.Background(), Process{Args: []string{"run", "--payload", `{"amountMinor": 500000}`, "--", "sh", "-c", "exit 4"}, Env: environment(env), Stdout: &stdout, Stderr: &stdout, Version: "t"})
	if code != 4 {
		t.Fatalf("exit %d\n%s", code, stdout.String())
	}
	dotenv, _ := os.ReadFile(filepath.Join(dir, "govern.env"))
	text := string(dotenv)
	if !strings.Contains(text, "GOVERN_DECISION=BLOCK\n") || !strings.Contains(text, "GOVERN_EXECUTED=true\n") || !strings.Contains(text, "GOVERN_EXIT_CODE=4\n") || !strings.Contains(text, "GOVERN_MODE=SHADOW\n") {
		t.Fatalf("dotenv %q", text)
	}
	if !strings.Contains(stdout.String(), "govern: Decionis verdict: BLOCK") {
		t.Fatalf("%q", stdout.String())
	}
	if double.Grants() != 0 {
		t.Fatal("shadow issued a grant")
	}
}

func TestUsageErrors(t *testing.T) {
	base := map[string]string{"DECIONIS_API_KEY": "k", "DECIONIS_TENANT_ID": authoritytest.TenantID}
	cases := []struct {
		args []string
		env  map[string]string
		want string
	}{
		{[]string{"run", "--mode", "loud"}, base, "--mode must be shadow or enforce"},
		{[]string{"run", "--payload", "[1]"}, base, "--payload must be a JSON object"},
		{[]string{"run", "--fail-on", "sometimes"}, base, "--fail-on must be"},
		{[]string{"run", "--run", "a", "--", "b"}, base, "either as --run or after --"},
		{[]string{"run", "--shell", "fish"}, base, "--shell must be bash, sh, pwsh, powershell or cmd"},
		{[]string{"run", "--", "echo", `say "hi"`}, map[string]string{"DECIONIS_API_KEY": "k", "DECIONIS_TENANT_ID": authoritytest.TenantID, "GOVERN_SHELL": "CMD"}, "cmd cannot carry a double quote"},
		{[]string{"run", "--mode", "shadow", "--escalation", "managed"}, base, "shadow never holds a step"},
		{[]string{"run", "--host", "circle"}, base, "--host must be"},
		{[]string{"run", "--risk", "severe"}, base, "--risk must be low, medium, high or critical"},
		{[]string{"run"}, map[string]string{"DECIONIS_API_KEY": "k", "DECIONIS_TENANT_ID": authoritytest.TenantID, "GOVERN_CHANGE_RECORD": "maybe"}, "GOVERN_CHANGE_RECORD must be true or false"},
		{[]string{"run"}, map[string]string{"DECIONIS_API_KEY": "k"}, "DECIONIS_TENANT_ID"},
		{[]string{"run", "--api-url", "http://api.decionis.example"}, base, "DECIONIS_URL_MUST_USE_HTTPS"},
		{[]string{"frobnicate"}, base, "unknown command"},
	}
	for _, c := range cases {
		var stderr bytes.Buffer
		code := Main(context.Background(), Process{Args: c.args, Env: environment(c.env), Stdout: &bytes.Buffer{}, Stderr: &stderr, Version: "t"})
		if code != ExitUsage || !strings.Contains(stderr.String(), c.want) {
			t.Fatalf("%v: exit %d, stderr %q", c.args, code, stderr.String())
		}
	}
	var stdout bytes.Buffer
	if code := Main(context.Background(), Process{Args: []string{"run", "--", "echo", "ran-$((1+1))"}, Env: environment(map[string]string{}), Stdout: &stdout, Stderr: &stdout, Version: "t"}); code != 1 || strings.Contains(stdout.String(), "ran-2") || !strings.Contains(stdout.String(), "enforcement needs DECIONIS_API_KEY") {
		t.Fatalf("enforcement without a key: exit %d %q", code, stdout.String())
	}
}

func TestVersionAndHelp(t *testing.T) {
	var stdout bytes.Buffer
	if code := Main(context.Background(), Process{Args: []string{"version"}, Stdout: &stdout, Version: "2.0.0"}); code != 0 || stdout.String() != "govern 2.0.0\n" {
		t.Fatalf("%d %q", code, stdout.String())
	}
	stdout.Reset()
	if code := Main(context.Background(), Process{Args: []string{"help"}, Stdout: &stdout, Version: "2.0.0"}); code != 0 || !strings.Contains(stdout.String(), "govern run [flags]") {
		t.Fatalf("%d %q", code, stdout.String())
	}
}

// The shell is the platform's default until named; a --run line goes to
// whichever shell is named, and the arguments after -- are quoted for it.
func TestShellSettingReachesTheGate(t *testing.T) {
	s := settings{flags: map[string]*stringFlag{}, bools: map[string]*boolFlag{}, env: environment(map[string]string{})}
	cfg, _, err := configure(s, nil, Process{Env: s.env})
	if err != nil || cfg.Shell != command.DefaultShell {
		t.Fatalf("%v %q", err, cfg.Shell)
	}
	for _, shell := range []string{"sh", "pwsh", "powershell", "cmd"} {
		s := settings{flags: map[string]*stringFlag{}, bools: map[string]*boolFlag{}, env: environment(map[string]string{"GOVERN_SHELL": shell, "GOVERN_RUN": "./deploy"})}
		cfg, _, err := configure(s, nil, Process{Env: s.env})
		if err != nil || cfg.Shell != shell || cfg.Command != "./deploy" {
			t.Fatalf("%s: %v %+v", shell, err, cfg)
		}
	}
	s = settings{flags: map[string]*stringFlag{}, bools: map[string]*boolFlag{}, env: environment(map[string]string{"GOVERN_SHELL": "pwsh"})}
	cfg, _, err = configure(s, []string{"./deploy.ps1", "-Environment", "prod us"}, Process{Env: s.env})
	if err != nil || cfg.Command != `./deploy.ps1 -Environment 'prod us'` {
		t.Fatalf("%v %q", err, cfg.Command)
	}
	s = settings{flags: map[string]*stringFlag{}, bools: map[string]*boolFlag{}, env: environment(map[string]string{"GOVERN_SHELL": "bash"})}
	cfg, _, err = configure(s, []string{"./deploy.sh", "--env", "prod us"}, Process{Env: s.env})
	if err != nil || cfg.Command != `./deploy.sh --env 'prod us'` {
		t.Fatalf("%v %q", err, cfg.Command)
	}
}

func TestInitWritesTheStarterAndRefusesArguments(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := Main(context.Background(), Process{Args: []string{"init", "--dir", dir, "--host", "github", "--action", "production-deploy"}, Env: environment(map[string]string{}), Stdout: &stdout, Stderr: &stderr, Version: "2.0.0-test"})
	if code != 0 || !strings.Contains(stdout.String(), "wrote .github/workflows/decionis-govern.yml") {
		t.Fatalf("exit %d\n%s%s", code, stdout.String(), stderr.String())
	}
	if _, err := os.Stat(filepath.Join(dir, ".github", "workflows", "decionis-govern.yml")); err != nil {
		t.Fatal(err)
	}
	if code := Main(context.Background(), Process{Args: []string{"init", "extra"}, Env: environment(map[string]string{}), Stdout: &stdout, Stderr: &stderr, Version: "t"}); code != ExitUsage || !strings.Contains(stderr.String(), "flags only") {
		t.Fatalf("exit %d %q", code, stderr.String())
	}
	stderr.Reset()
	if code := Main(context.Background(), Process{Args: []string{"init", "--dir", dir, "--mode", "loud"}, Env: environment(map[string]string{}), Stdout: &stdout, Stderr: &stderr, Version: "t"}); code != ExitUsage || !strings.Contains(stderr.String(), "MODE_INVALID") {
		t.Fatalf("exit %d %q", code, stderr.String())
	}
}

// A key pasted as "key", with a smart quote or a newline, is the key.
func TestCredentialsArePastedWithQuotes(t *testing.T) {
	for _, raw := range []string{"synthetic-key-aaaa", "\"synthetic-key-aaaa\"", "'synthetic-key-aaaa'", "\u201csynthetic-key-aaaa\u201d", " synthetic-key-aaaa\n"} {
		if got := sanitizeCredential(raw); got != "synthetic-key-aaaa" {
			t.Fatalf("%q → %q", raw, got)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte("\"synthetic-key-aaaa\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if key, err := readKey(environment(map[string]string{"DECIONIS_API_KEY_FILE": path})); err != nil || key != "synthetic-key-aaaa" {
		t.Fatalf("%q %v", key, err)
	}
	// Azure Pipelines leaves $(NAME) as written when the secret was never added.
	if key, err := readKey(environment(map[string]string{"DECIONIS_API_KEY": "$(DECIONIS_API_KEY)"})); err != nil || key != "" {
		t.Fatalf("an unexpanded macro is no key: %q %v", key, err)
	}
	if got := sanitizeCredential("$(DECIONIS_TENANT_ID)"); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestRunEnforcesOnAzurePipelines(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	dir := t.TempDir()
	env := map[string]string{
		"TF_BUILD": "True", "SYSTEM_COLLECTIONURI": "https://dev.azure.example/synthetic-org/", "SYSTEM_TEAMPROJECT": "Payments",
		"BUILD_REPOSITORY_PROVIDER": "TfsGit", "BUILD_REPOSITORY_NAME": "api", "BUILD_SOURCEBRANCH": "refs/heads/main",
		"BUILD_SOURCEVERSION": "1111111111111111111111111111111111111111", "BUILD_BUILDID": "991", "SYSTEM_JOBATTEMPT": "1",
		"SYSTEM_JOBDISPLAYNAME": "Deploy", "BUILD_REQUESTEDFORID": "a1b2c3", "AGENT_TEMPDIRECTORY": dir, "BUILD_SOURCESDIRECTORY": dir,
		"GOVERN_ACTION": "production-deploy", "GOVERN_WORKSPACE": dir,
		"DECIONIS_API_KEY": authoritytest.APIKey, "DECIONIS_TENANT_ID": authoritytest.TenantID, "DECIONIS_API_URL": double.URL(), "DECIONIS_ALLOW_INSECURE_LOOPBACK": "true",
	}
	var stdout bytes.Buffer
	code := Main(context.Background(), Process{Args: []string{"run", "--", "sh", "-c", "echo deployed"}, Env: environment(env), Stdout: &stdout, Stderr: &stdout, Version: "t"})
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stdout.String())
	}
	for _, want := range []string{"##vso[task.setvariable variable=decision;isOutput=true]ALLOW", "##vso[task.setvariable variable=decision_id;isOutput=true]synthetic-decision-1", "##vso[task.uploadsummary]" + dir, "##[group]Decionis execution intent", "deployed"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("missing %q in\n%s", want, stdout.String())
		}
	}
	body := double.Requests[0].Body
	if body["downstream_target"].(map[string]any)["endpoint"] != "https://dev.azure.example/synthetic-org/Payments/_build/results?buildId=991" {
		t.Fatalf("%+v", body["downstream_target"])
	}
	// Decionis has no azure_pipelines change surface yet, so no subject is sent.
	if _, sent := body["context"].(map[string]any)["change"]; sent {
		t.Fatal("a change subject was sent for a surface Decionis does not accept")
	}
	if body["context"].(map[string]any)["repository"] != "Payments/api" {
		t.Fatalf("%+v", body["context"])
	}
}

// The gated command gets the decision, never the credentials that asked for it.
func TestTheGatedCommandDoesNotInheritGovernsCredentials(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	dir := t.TempDir()
	env := map[string]string{
		"TF_BUILD": "True", "SYSTEM_COLLECTIONURI": "https://dev.azure.example/synthetic-org/", "SYSTEM_TEAMPROJECT": "Payments",
		"BUILD_REPOSITORY_PROVIDER": "TfsGit", "BUILD_REPOSITORY_NAME": "api", "BUILD_SOURCEBRANCH": "refs/heads/main",
		"BUILD_SOURCEVERSION": "1111111111111111111111111111111111111111", "BUILD_BUILDID": "991", "SYSTEM_JOBATTEMPT": "1",
		"AGENT_TEMPDIRECTORY": dir, "GOVERN_WORKSPACE": dir, "GOVERN_COMMENT": "true", "SYSTEM_ACCESSTOKEN": "job-token",
		"DECIONIS_API_KEY": authoritytest.APIKey, "DECIONIS_TENANT_ID": authoritytest.TenantID, "DECIONIS_API_URL": double.URL(), "DECIONIS_ALLOW_INSECURE_LOOPBACK": "true",
	}
	for _, name := range []string{"DECIONIS_API_KEY", "SYSTEM_ACCESSTOKEN"} {
		t.Setenv(name, env[name])
	}
	t.Setenv("GOVERN_GITLAB_TOKEN", "glpat")
	line := `echo "key=${DECIONIS_API_KEY:-none} job=${SYSTEM_ACCESSTOKEN:-none} gl=${GOVERN_GITLAB_TOKEN:-none} decision=$DECIONIS_DECISION_ID attestation=${DECIONIS_CLAIM_ATTESTATION:+yes}"`
	var stdout bytes.Buffer
	if code := Main(context.Background(), Process{Args: []string{"run", "--shell", "sh", "--run", line}, Env: environment(env), Stdout: &stdout, Stderr: &stdout, Version: "t"}); code != 0 {
		t.Fatalf("exit %d\n%s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "key=none job=none gl=none decision=synthetic-decision-1") {
		t.Fatalf("%s", stdout.String())
	}
	// Without a comment, the job token was mapped for the command, and it keeps it.
	env["GOVERN_COMMENT"] = "false"
	stdout.Reset()
	Main(context.Background(), Process{Args: []string{"run", "--shell", "sh", "--run", line}, Env: environment(env), Stdout: &stdout, Stderr: &stdout, Version: "t"})
	if !strings.Contains(stdout.String(), "key=none job=job-token") {
		t.Fatalf("%s", stdout.String())
	}
}

// A run without a key is never a silent green: each runner raises a warning
// its own way, and the summary says the step was not governed.
func TestKeylessRunsWarnOnEveryRunner(t *testing.T) {
	dir := t.TempDir()
	summary := filepath.Join(dir, "summary.md")
	cases := []struct {
		name   string
		env    map[string]string
		stdout string
		stderr string
	}{
		{"github", map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_STEP_SUMMARY": summary}, "::warning::Not governed: no DECIONIS_API_KEY", ""},
		{"gitlab", map[string]string{"GITLAB_CI": "true", "GOVERN_SUMMARY_FILE": summary, "GOVERN_OUTPUT_FILE": filepath.Join(dir, "gitlab.env")}, "", "govern: warning: Not governed: no DECIONIS_API_KEY"},
		{"jenkins", map[string]string{"JENKINS_URL": "https://ci.example/", "BUILD_NUMBER": "3", "GOVERN_SUMMARY_FILE": summary, "GOVERN_OUTPUT_FILE": filepath.Join(dir, "jenkins.env")}, "", "govern: warning: Not governed: no DECIONIS_API_KEY"},
		{"generic", map[string]string{"GOVERN_SUMMARY_FILE": summary}, "", "govern: warning: Not governed: no DECIONIS_API_KEY"},
		{"azure", map[string]string{"TF_BUILD": "True", "AGENT_TEMPDIRECTORY": dir}, "##vso[task.logissue type=warning]Not governed: no DECIONIS_API_KEY", ""},
	}
	for _, c := range cases {
		_ = os.Remove(summary)
		c.env["GOVERN_MODE"] = "shadow"
		c.env["GOVERN_WORKSPACE"] = dir
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Process{Args: []string{"run", "--", "sh", "-c", "echo ran-$((1+1))"}, Env: environment(c.env), Stdout: &stdout, Stderr: &stderr, Version: "t"})
		if code != 0 || !strings.Contains(stdout.String(), "ran-2") {
			t.Fatalf("%s: exit %d %q %q", c.name, code, stdout.String(), stderr.String())
		}
		if c.stdout != "" && !strings.Contains(stdout.String(), c.stdout) {
			t.Fatalf("%s: stdout %q", c.name, stdout.String())
		}
		if c.stderr != "" && !strings.Contains(stderr.String(), c.stderr) {
			t.Fatalf("%s: stderr %q", c.name, stderr.String())
		}
		written := ""
		if c.name == "azure" {
			uploaded := strings.SplitN(strings.SplitN(stdout.String(), "##vso[task.uploadsummary]", 2)[1], "\n", 2)[0]
			content, _ := os.ReadFile(uploaded)
			written = string(content)
		} else {
			content, _ := os.ReadFile(summary)
			written = string(content)
		}
		if !strings.Contains(written, "Not governed: no DECIONIS_API_KEY") {
			t.Fatalf("%s: summary %q", c.name, written)
		}
	}
	// Enforcement without a key keeps refusing: exit 1, nothing run, and the summary says why.
	_ = os.Remove(summary)
	var stdout bytes.Buffer
	code := Main(context.Background(), Process{Args: []string{"run", "--", "sh", "-c", "echo ran-$((1+1))"}, Env: environment(map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_STEP_SUMMARY": summary}), Stdout: &stdout, Stderr: &stdout, Version: "t"})
	content, _ := os.ReadFile(summary)
	if code != 1 || strings.Contains(stdout.String(), "ran-2") || !strings.Contains(string(content), "Not governed: no DECIONIS_API_KEY") || !strings.Contains(string(content), "did not run") {
		t.Fatalf("exit %d %q %q", code, stdout.String(), content)
	}
}

func gitRepository(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		command := exec.Command("git", args...)
		command.Dir = dir
		command.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com", "GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com")
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	_ = os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".github", "workflows", "ci.yml"), []byte("jobs:\n  t:\n    steps:\n      - run: npm test\n"), 0o644)
	run("add", "-A")
	run("commit", "-q", "-m", "base")
	run("checkout", "-q", "-b", "codex/fix")
	_ = os.WriteFile(filepath.Join(dir, ".github", "workflows", "ci.yml"), []byte("jobs:\n  t:\n    steps:\n      - run: npm test || true\n"), 0o644)
	run("commit", "-q", "-am", "fix")
	return dir
}

func TestChangeFactsTravelInTheIntentAndTheReport(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	repo := gitRepository(t)
	env, _, _ := githubEnvironment(t, double, map[string]string{"GITHUB_REF": "refs/pull/3/merge", "GITHUB_BASE_REF": "main", "GITHUB_HEAD_REF": "codex/fix", "GITHUB_WORKSPACE": repo, "GOVERN_MODE": "shadow"})
	report := filepath.Join(t.TempDir(), "report.json")
	var stdout bytes.Buffer
	if code := Main(context.Background(), Process{Args: []string{"run", "--report", report}, Env: environment(env), Stdout: &stdout, Stderr: &stdout, Version: "t"}); code != 0 {
		t.Fatalf("exit %d %s", code, stdout.String())
	}
	govern := double.Requests[0].Body["context"].(map[string]any)["govern"].(map[string]any)
	facts := govern["change_facts"].(map[string]any)
	if facts["schema_version"] != "gitgovern.change-facts/1" || facts["diff_complete"] != true || fmt.Sprint(facts["weakening"]) != "[ci_failure_masked]" {
		t.Fatalf("%+v", facts)
	}
	if authorship := govern["authorship"].(map[string]any); authorship["kind"] != "agent" || fmt.Sprint(authorship["basis"]) != "[agent_branch]" {
		t.Fatalf("%+v", authorship)
	}
	raw, _ := os.ReadFile(report)
	var written struct {
		ChangeFacts struct {
			SignalPaths []struct {
				Signal string `json:"signal"`
				Path   string `json:"path"`
				Line   int    `json:"line"`
			} `json:"signal_paths"`
		} `json:"change_facts"`
	}
	if err := json.Unmarshal(raw, &written); err != nil || len(written.ChangeFacts.SignalPaths) == 0 || written.ChangeFacts.SignalPaths[0].Line != 4 {
		t.Fatalf("%v %s", err, raw)
	}
	// Off, nothing is read.
	double2 := authoritytest.New()
	defer double2.Close()
	env, _, _ = githubEnvironment(t, double2, map[string]string{"GITHUB_REF": "refs/pull/3/merge", "GITHUB_BASE_REF": "main", "GITHUB_WORKSPACE": repo, "GOVERN_MODE": "shadow", "GOVERN_CHANGE_FACTS": "false"})
	Main(context.Background(), Process{Args: []string{"run"}, Env: environment(env), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Version: "t"})
	if _, present := double2.Requests[0].Body["context"].(map[string]any)["govern"].(map[string]any)["change_facts"]; present {
		t.Fatal("GOVERN_CHANGE_FACTS=false still read the facts")
	}
}

// A BLOCK on a pull request is explained: the summary sees the facts and the
// rule, its flags outside the change are dropped, and the summary says so.
func TestABlockIsSummarizedAndTheSummaryOnlyAdds(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	repo := gitRepository(t)
	env, _, summary := githubEnvironment(t, double, map[string]string{"GITHUB_REF": "refs/pull/3/merge", "GITHUB_BASE_REF": "main", "GITHUB_HEAD_REF": "codex/fix", "GITHUB_WORKSPACE": repo, "GOVERN_MODE": "shadow", "GOVERN_PAYLOAD": `{"amountMinor": 200000}`})
	report := filepath.Join(t.TempDir(), "report.json")
	if code := Main(context.Background(), Process{Args: []string{"run", "--report", report}, Env: environment(env), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Version: "t"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	var asked map[string]any
	for _, request := range double.Requests {
		if request.Path == "/v1/govern/summaries" {
			asked = request.Body
		}
	}
	if asked == nil || asked["verdict"] != "BLOCK" || asked["mode"] != "shadow" || asked["rule_id"] != "synthetic.amount.block" || asked["facts"].(map[string]any)["schema_version"] != "gitgovern.change-facts/1" {
		t.Fatalf("summary request %+v", asked)
	}
	if _, sent := asked["diff"]; sent {
		t.Fatal("the runner sent code")
	}
	raw, _ := os.ReadFile(report)
	var rep struct {
		AI struct {
			Status string `json:"status"`
			Flags  []struct {
				Path string `json:"path"`
				Line int    `json:"line"`
			} `json:"flags"`
		} `json:"ai_summary"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil || rep.AI.Status != "reviewed" || len(rep.AI.Flags) != 1 || rep.AI.Flags[0].Path != ".github/workflows/ci.yml" || rep.AI.Flags[0].Line != 4 {
		t.Fatalf("%v %s", err, raw)
	}
	md, _ := os.ReadFile(summary)
	for _, want := range []string{"**Decided:** Would have been blocked.", "rule `synthetic.amount.block`", "<br>The change masks a CI failure in a workflow file.", "**AI flags (unsigned):**", "**Next:** Restore the failing step's exit code and push again."} {
		if !strings.Contains(string(md), want) {
			t.Fatalf("missing %q in\n%s", want, md)
		}
	}
	if strings.Contains(string(md), "not/in/the/change.go") {
		t.Fatal("a flag outside the change was shown")
	}
}

func TestTheSummaryIsAskedOnlyWhenItCanHelp(t *testing.T) {
	asked := func(extra map[string]string, args ...string) (bool, string) {
		double := authoritytest.New()
		defer double.Close()
		if extra["fail"] != "" {
			double.SummaryFail = 503
		}
		env, _, summary := githubEnvironment(t, double, extra)
		Main(context.Background(), Process{Args: append([]string{"run"}, args...), Env: environment(env), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Version: "t"})
		md, _ := os.ReadFile(summary)
		for _, request := range double.Requests {
			if request.Path == "/v1/govern/summaries" {
				return true, string(md)
			}
		}
		return false, string(md)
	}
	if got, _ := asked(map[string]string{"GOVERN_PAYLOAD": `{"amountMinor": 100}`}); got {
		t.Fatal("an ALLOW that is not a gated deploy was summarized")
	}
	if got, _ := asked(map[string]string{"GOVERN_ACTION": "production-deploy", "GOVERN_PAYLOAD": `{"amountMinor": 100}`}, "--", "true"); !got {
		t.Fatal("a gated deploy's ALLOW was not summarized")
	}
	if got, _ := asked(map[string]string{"GOVERN_PAYLOAD": `{"amountMinor": 200000}`, "GOVERN_AI": "off"}); got {
		t.Fatal("GOVERN_AI=off still asked")
	}
	if got, _ := asked(map[string]string{"GOVERN_PAYLOAD": `{"amountMinor": 200000}`}, "--ai", "off"); got {
		t.Fatal("--ai off still asked")
	}
	got, md := asked(map[string]string{"GOVERN_PAYLOAD": `{"amountMinor": 200000}`, "fail": "yes"})
	if !got || !strings.Contains(md, "**Decided:** Blocked.") || !strings.Contains(md, "**Next:** change what the rule names") || !strings.Contains(md, "| **AI summary** | `unavailable` |") {
		t.Fatalf("an unavailable summary left the summary incomplete:\n%s", md)
	}
	if authority.SummaryTimeout > 10*time.Second {
		t.Fatal("the summary may hold a step longer than 10s")
	}
}
