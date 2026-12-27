package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/authority/authoritytest"
)

// fakeTerraform is a terraform that shows the named fixture and says what it
// was asked to apply, and whether it could see Govern's key.
func fakeTerraform(t *testing.T, fixture string) (string, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake terraform is a shell script")
	}
	dir := t.TempDir()
	tool := filepath.Join(dir, "terraform")
	script := "#!/bin/sh\ncase \"$1\" in -chdir=*) shift;; esac\ncase \"$1\" in\n  show) cat \"$FAKE_PLAN_JSON\" ;;\n  apply) shift; echo \"applied $*\"; echo \"key=${DECIONIS_API_KEY:-none}\" ;;\nesac\n"
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(filepath.Join("..", "terraform", "testdata", fixture))
	t.Setenv("FAKE_PLAN_JSON", abs)
	plan := filepath.Join(dir, "tfplan")
	if err := os.WriteFile(plan, []byte("binary plan "+fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	return tool, plan
}

func terraformRun(t *testing.T, double *authoritytest.Double, tool string, args ...string) (int, string, map[string]string, string) {
	t.Helper()
	env, outputs, summary := githubEnvironment(t, double, map[string]string{"GOVERN_TERRAFORM": tool, "GOVERN_RUN": "echo must-not-run"})
	t.Setenv("DECIONIS_API_KEY", authoritytest.APIKey)
	var stdout bytes.Buffer
	code := Main(context.Background(), Process{Args: append([]string{"terraform"}, args...), Env: environment(env), Stdout: &stdout, Stderr: &stdout, Version: "t"})
	md, _ := os.ReadFile(summary)
	got := map[string]string{}
	if _, err := os.Stat(outputs); err == nil {
		got = parseOutputs(t, outputs)
	}
	return code, stdout.String(), got, string(md)
}

func TestTerraformAppliesExactlyThePlanItDecided(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	tool, plan := fakeTerraform(t, "plan.json")
	code, out, got, md := terraformRun(t, double, tool, plan, "--", "-parallelism=2")
	if code != 0 || !strings.Contains(out, "applied -parallelism=2 "+plan) || !strings.Contains(out, "key=none") || strings.Contains(out, "must-not-run") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got["decision"] != "ALLOW" || got["outcome"] != "COMMITTED" || got["finalization"] != "RECORDED" {
		t.Fatalf("%+v", got)
	}
	body := double.Requests[0].Body
	sum := sha256.Sum256([]byte("binary plan plan.json"))
	digest := hex.EncodeToString(sum[:])
	infrastructure := body["context"].(map[string]any)["infrastructure"].(map[string]any)
	if body["expected_effect_digest"] != "sha256:"+digest || infrastructure["plan_sha256"] != digest || body["action"].(map[string]any)["type"] != "infrastructure.change" {
		t.Fatalf("%+v", body)
	}
	if fmt.Sprint(infrastructure["change_counts"]) != "map[create:1 delete:0 no_op:1 other:0 read:1 replace:0 total:3 update:1]" {
		t.Fatalf("%v", infrastructure["change_counts"])
	}
	for _, request := range double.Requests {
		encoded, _ := json.Marshal(request.Body)
		if strings.Contains(string(encoded), "s3cr3t") || strings.Contains(string(encoded), "TLS1_") {
			t.Fatalf("a plan value left the runner: %s %s", request.Path, encoded)
		}
	}
	if !strings.Contains(md, "| Plan | 1 create, 1 update, 0 delete, 0 replace |") || !strings.Contains(md, "`sha256:"+digest+"`") {
		t.Fatalf("%s", md)
	}
}

func TestTerraformRefusesAPlanThatChangedAfterTheDecision(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	tool, plan := fakeTerraform(t, "plan.json")
	double.OnClaim = func() { _ = os.WriteFile(plan, []byte("a different plan"), 0o600) }
	code, out, got, md := terraformRun(t, double, tool, "--plan", plan)
	if code != 1 || strings.Contains(out, "key=") || !strings.Contains(out, "PLAN_CHANGED") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got["executed"] != "false" || got["claimed"] != "true" || got["outcome"] != "FAILED" || !strings.Contains(got["reason-codes"], "PLAN_CHANGED") {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(md, "**Decided:** Allowed, but the command did not run") {
		t.Fatalf("%s", md)
	}
	for _, outcome := range double.Finalizations() {
		if outcome != "FAILED" {
			t.Fatalf("finalized %s", outcome)
		}
	}
}

func TestTerraformDoesNotApplyAPlanDecionisBlocks(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	tool, plan := fakeTerraform(t, "destroy.json")
	code, out, got, md := terraformRun(t, double, tool, plan)
	if code != 1 || strings.Contains(out, "key=") || got["decision"] != "BLOCK" {
		t.Fatalf("exit %d %+v\n%s", code, got, out)
	}
	if !strings.Contains(md, "**Decided:** Blocked: the command did not run.") || !strings.Contains(md, "| Plan | 1 create, 1 update, 1 delete, 1 replace |") {
		t.Fatalf("%s", md)
	}
}

func TestTerraformHelpAndRefusals(t *testing.T) {
	var out bytes.Buffer
	if code := Main(context.Background(), Process{Args: []string{"terraform", "--help"}, Env: environment(nil), Stdout: &out, Stderr: &out}); code != ExitOK || !strings.Contains(out.String(), "--terraform <path>") || !strings.Contains(out.String(), "-- <terraform apply options>") {
		t.Fatalf("%d %s", code, out.String())
	}
	double := authoritytest.New()
	defer double.Close()
	tool, plan := fakeTerraform(t, "plan.json")
	for name, args := range map[string][]string{
		"no plan":         {},
		"both":            {"--plan", plan, plan},
		"stray argument":  {plan, "-parallelism=2"},
		"unreadable plan": {filepath.Join(t.TempDir(), "missing")},
	} {
		code, out, _, _ := terraformRun(t, double, tool, args...)
		if code == 0 || strings.Contains(out, "key=") {
			t.Fatalf("%s: exit %d %s", name, code, out)
		}
	}
	t.Setenv("FAKE_PLAN_JSON", filepath.Join(t.TempDir(), "missing.json"))
	if code, out, _, _ := terraformRun(t, double, tool, plan); code != 1 || !strings.Contains(out, "PLAN_UNREADABLE") || strings.Contains(out, "key=") {
		t.Fatalf("a plan terraform could not show was applied: %d %s", code, out)
	}
}
