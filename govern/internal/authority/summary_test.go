package authority

import (
	"context"
	"testing"

	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/authority/authoritytest"
)

// The summary only ever adds: unreadable answers are unavailable, and a flag of
// an unknown kind or outside the change never reaches the comment.
func TestASummaryOnlyAddsAndNeverFailsTheRun(t *testing.T) {
	double := authoritytest.New()
	defer double.Close()
	c := client(t, double)
	request := SummaryRequest{DecisionID: "d", Verdict: "BLOCK", Mode: "enforce", Action: "production-deploy"}
	double.Summary = map[string]any{
		"schema_version": "govern.summary/1", "status": "reviewed", "why": "line one\nline | two <b>", "next": nil,
		"flags": []any{
			map[string]any{"kind": "check_or_test_bypass", "path": "ci.yml", "line": 4},
			map[string]any{"kind": "approved", "path": "ci.yml", "line": 4},
			map[string]any{"kind": "secret_like_value", "path": "elsewhere.go", "line": 1},
		},
	}
	got := c.Summarize(context.Background(), authoritytest.TenantID, request, []string{"ci.yml"})
	if got.Status != SummaryReviewed || got.Why != "line one line / two ‹b›" || got.Next != "" || len(got.Flags) != 1 || got.Flags[0].Kind != "check_or_test_bypass" {
		t.Fatalf("%+v", got)
	}
	for _, answer := range []map[string]any{
		{"schema_version": "govern.summary/2", "status": "reviewed"},
		{"schema_version": "govern.summary/1", "status": "approved"},
	} {
		double.Summary = answer
		if got := c.Summarize(context.Background(), authoritytest.TenantID, request, nil); got.Status != SummaryUnavailable {
			t.Fatalf("%+v from %+v", got, answer)
		}
	}
	double.Summary = nil
	double.SummaryFail = 500
	if got := c.Summarize(context.Background(), authoritytest.TenantID, request, nil); got.Status != SummaryUnavailable {
		t.Fatalf("%+v", got)
	}
}
