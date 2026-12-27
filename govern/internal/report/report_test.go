package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/change/facts"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/host"
)

func sample() Report {
	exit := 0
	return Report{
		Version: Version, At: "2026-09-21T00:00:00.000Z", Runtime: "govern/2.0.0", Runner: "github_actions", Mode: "ENFORCEMENT", Action: "production-deploy",
		Intent:   &Intent{ID: "i", Hash: "sha256:" + strings.Repeat("a", 64), ActionType: "production-deploy", Resource: "./deploy.sh"},
		Decision: Decision{Verdict: "ALLOW", DecisionID: "d", DossierID: "s", ReasonCodes: []string{"PROTOCOL_OUTCOME_APPROVE", "POLICY_MATCHED", "POLICY_ACTION_AUTO_APPROVE"}, PolicyVersion: "p1", DossierURL: "/v1/protocol/dossiers/s", Asked: true},
		Policy:   &Policy{Path: "DECIONIS_POLICY.md", SHA256: strings.Repeat("b", 64), Bytes: 9},
		Command:  &Command{Line: "./deploy.sh", Executed: true, ExitCode: &exit, Outcome: "COMMITTED", Finalization: "RECORDED", Claimed: true},
	}
}

func TestOutputsCoverEveryValue(t *testing.T) {
	outputs := sample().Outputs()
	seen := map[string]string{}
	for _, o := range outputs {
		if !host.ValidOutputName(o.Name) {
			t.Fatalf("output name %q", o.Name)
		}
		seen[o.Name] = o.Value
	}
	for name, want := range map[string]string{"decision": "ALLOW", "decision-id": "d", "dossier-id": "s", "executed": "true", "exit-code": "0", "outcome": "COMMITTED", "finalization": "RECORDED", "policy-sha256": strings.Repeat("b", 64), "claimed": "true", "fail-closed": "false", "mode": "ENFORCEMENT"} {
		if seen[name] != want {
			t.Fatalf("%s = %q, want %q", name, seen[name], want)
		}
	}
	if !strings.HasPrefix(seen["badge-markdown"], "[![Governed by Decionis](") || !strings.Contains(seen["badge-markdown"], ActionURL) {
		t.Fatalf("%q", seen["badge-markdown"])
	}
}

func TestSummaryAndCommentSayTheSameThing(t *testing.T) {
	r := sample()
	summary, comment := r.Summary(), r.Comment(true)
	for _, text := range []string{summary, comment} {
		for _, want := range []string{"Allowed: the command ran on the single-use grant this job claimed and exited 0.", "`ALLOW`", "`production-deploy`", "`p1`", "`d`", "`s`", "ran, exit 0, committed (finalization recorded)", "`npx @decionis/verify s`"} {
			if !strings.Contains(text, want) {
				t.Fatalf("missing %q in %q", want, text)
			}
		}
	}
	if !strings.HasPrefix(comment, host.Marker) || !strings.Contains(comment, "Governed by") {
		t.Fatalf("%q", comment)
	}
	if bare := r.Comment(false); strings.Contains(bare, "Governed by <a") {
		t.Fatal("attribution was not dropped")
	}
	r.Decision.VerificationURL = "https://decionis.example/verify/s?sig=x"
	if !strings.Contains(r.Summary(), "[🔎 Verify this decision →](https://decionis.example/verify/s?sig=x) · `npx @decionis/verify https://decionis.example/verify/s?sig=x`") {
		t.Fatal("the public page must be the proof link when the authority gave one")
	}
	if r.ProofLink() != r.Decision.VerificationURL {
		t.Fatal("badge link")
	}
	refused := Report{Mode: "ENFORCEMENT", Decision: Decision{Verdict: "BLOCK", FailClosed: true, ReasonCodes: []string{"AUTHORITY_UNAVAILABLE"}}}
	if !strings.Contains(refused.Summary(), "Refused") || !strings.Contains(refused.Summary(), "`AUTHORITY_UNAVAILABLE`") {
		t.Fatalf("%q", refused.Summary())
	}
}

func agentChange() (*facts.Facts, *facts.Authorship) {
	f := facts.Facts{
		SchemaVersion: facts.Schema, DiffComplete: true, Files: facts.Files{Changed: 2, Added: 1}, Lines: facts.Lines{Added: 7, Removed: 1},
		Areas: []string{"ci", "source"}, Weakening: []string{"ci_failure_masked"},
		SignalPaths: []facts.SignalPath{{Signal: "ci_failure_masked", Path: ".github/workflows/ci.yml", Count: 1, Line: 4}},
	}
	a := facts.Authorship{Kind: "agent", Basis: []string{"agent_branch"}, Agents: []string{}, Commits: 1}
	return &f, &a
}

// The comment is six sections in order; AI flags only when there are some.
func TestTheCommentIsSixSectionsInOrder(t *testing.T) {
	r := sample()
	r.Decision = Decision{Verdict: "BLOCK", DecisionID: "d", DossierID: "s", RuleID: "ci.no_masked_failures", ReasonCodes: []string{"POLICY_MATCHED"}, Asked: true}
	r.Command = &Command{Line: "./deploy.sh"}
	r.ChangeFacts, r.Authorship = agentChange()
	r.AI = &AISummary{Status: "reviewed", Why: "The change masks a CI failure.", Next: "Restore the exit code.", Flags: []AIFlag{{Kind: "check_or_test_bypass", Path: ".github/workflows/ci.yml", Line: 4}}}
	comment := r.Comment(true)
	order := []string{"**Decided:** Blocked: the command did not run.", "**Because:** rule `ci.no_masked_failures` · `POLICY_MATCHED`<br>The change masks a CI failure.", "**Facts:**", "| Authorship | agent (agent_branch) |", "| Areas | `ci`, `source` |", "| Weakening | `ci_failure_masked` at `.github/workflows/ci.yml:4` |", "| Size | 2 files (1 added, 0 deleted, 0 renamed), +7 −1 lines |", "| Diff complete | yes |", "**AI flags (unsigned):**", "- `check_or_test_bypass` in `.github/workflows/ci.yml:4`", "**Next:** Restore the exit code.", "**Proof:** Decision Dossier `s`"}
	at := 0
	for _, want := range order {
		i := strings.Index(comment[at:], want)
		if i < 0 {
			t.Fatalf("missing or out of order %q in\n%s", want, comment)
		}
		at += i + len(want)
	}
	// Unavailable, the comment is still whole: the fixed remedy, no AI section.
	r.AI = &AISummary{Status: "unavailable"}
	comment = r.Comment(true)
	for _, want := range []string{"**Decided:** Blocked", "**Because:** rule `ci.no_masked_failures`", "| Weakening | `ci_failure_masked` at `.github/workflows/ci.yml:4` |", "**Next:** change what the rule names and push again", "**Proof:**", "| **AI summary** | `unavailable` |"} {
		if !strings.Contains(comment, want) {
			t.Fatalf("missing %q in\n%s", want, comment)
		}
	}
	if strings.Contains(comment, "AI flags") {
		t.Fatal("an AI section without flags")
	}
}

func TestShadowSaysWouldHaveBeen(t *testing.T) {
	for verdict, want := range map[string]string{"ESCALATE": "Would have been held.", "BLOCK": "Would have been blocked.", "ALLOW": "Would have been allowed."} {
		r := Report{Mode: "SHADOW", Decision: Decision{Verdict: verdict, ReasonCodes: []string{}, Asked: true}}
		for _, text := range []string{r.Summary(), r.Comment(true)} {
			if !strings.Contains(text, "**Decided:** "+want) || !strings.Contains(text, "never fails a build in shadow") || strings.Contains(text, "**Decided:** Held") {
				t.Fatalf("%s: %q", verdict, text)
			}
		}
	}
}

func TestAnEscalationSaysWhoCanApproveAndByWhen(t *testing.T) {
	r := Report{Mode: "ENFORCEMENT", Decision: Decision{Verdict: "ESCALATE", DossierID: "s", ReasonCodes: []string{"POLICY_ACTION_ESCALATE"}, Asked: true}, Command: &Command{Line: "x"},
		Approval: &Approval{Role: "RELEASE_MANAGER", By: "2026-12-27T10:05:00.000Z"}}
	comment := r.Comment(false)
	if !strings.Contains(comment, "**Decided:** Held for approval: the command did not run.") || !strings.Contains(comment, "Who can approve: anyone holding `RELEASE_MANAGER`, by 2026-12-27T10:05:00.000Z.") {
		t.Fatalf("%s", comment)
	}
}

func TestJSONRoundTrips(t *testing.T) {
	var back Report
	if err := json.Unmarshal([]byte(sample().JSON()), &back); err != nil || back.Version != Version || back.Command == nil || *back.Command.ExitCode != 0 {
		t.Fatalf("%v %+v", err, back)
	}
}
