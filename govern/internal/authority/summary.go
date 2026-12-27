package authority

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

// SummaryTimeout bounds the summary call: it explains a verdict already
// decided, so it never holds a step for long.
const SummaryTimeout = 10 * time.Second

// The summary's statuses; anything else reads as unavailable.
const (
	SummaryReviewed     = "reviewed"
	SummaryUnavailable  = "unavailable"
	SummaryNotRequested = "not_requested"
)

// RiskKinds are the fixed kinds an AI flag may carry (GitGovern's RISK_KINDS).
var RiskKinds = []string{
	"assertion_loosened", "auth_or_permission_logic", "secret_like_value", "dependency_source_changed",
	"obfuscated_or_encoded_code", "check_or_test_bypass", "network_or_exfiltration_path", "data_destruction",
}

// SummaryRequest is `govern.summary-request/1`: the decision and the facts it
// was decided on. No diff is sent from the runner.
type SummaryRequest struct {
	SchemaVersion  string   `json:"schema_version"`
	DecisionID     string   `json:"decision_id"`
	HeadSHA        *string  `json:"head_sha"`
	Verdict        string   `json:"verdict"`
	Mode           string   `json:"mode"`
	Action         string   `json:"action"`
	RuleID         *string  `json:"rule_id"`
	ReasonCodes    []string `json:"reason_codes"`
	Facts          any      `json:"facts"`
	Authorship     any      `json:"authorship,omitempty"`
	Infrastructure any      `json:"infrastructure,omitempty"`
}

// Flag is one AI flag: a kind and where, never a value.
type Flag struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
	Line int    `json:"line,omitempty"`
}

// Summary is `govern.summary/1` as Govern keeps it: unsigned, advisory, and
// only ever adding to what the facts say.
type Summary struct {
	Status string `json:"status"`
	Why    string `json:"why,omitempty"`
	Next   string `json:"next,omitempty"`
	Flags  []Flag `json:"flags,omitempty"`
	Cached bool   `json:"cached,omitempty"`
}

// Unavailable is the summary when there is none to show.
func Unavailable() Summary { return Summary{Status: SummaryUnavailable} }

// Summarize asks for the verdict's one-line explanation and AI flags. It never
// fails the run: any error, timeout or unreadable answer is `unavailable`.
// Flags outside paths, or of a kind not in RiskKinds, are dropped here too.
func (c *Client) Summarize(ctx context.Context, tenantID string, request SummaryRequest, paths []string) Summary {
	request.SchemaVersion = "govern.summary-request/1"
	if request.ReasonCodes == nil {
		request.ReasonCodes = []string{}
	}
	if request.Facts == nil {
		request.Facts = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(ctx, SummaryTimeout)
	defer cancel()
	status, text, err := c.post(ctx, "/v1/govern/summaries?org_id="+url.QueryEscape(tenantID), request, nil, maxResponseBytes)
	if err != nil || status != 200 {
		return Unavailable()
	}
	var wire struct {
		SchemaVersion string  `json:"schema_version"`
		Status        string  `json:"status"`
		Why           *string `json:"why"`
		Next          *string `json:"next"`
		Flags         []Flag  `json:"flags"`
		Cached        bool    `json:"cached"`
	}
	if json.Unmarshal(text, &wire) != nil || wire.SchemaVersion != "govern.summary/1" {
		return Unavailable()
	}
	switch wire.Status {
	case SummaryReviewed:
	case SummaryNotRequested:
		return Summary{Status: SummaryNotRequested, Cached: wire.Cached}
	default:
		return Unavailable()
	}
	inside := map[string]bool{}
	for _, path := range paths {
		inside[path] = true
	}
	kinds := map[string]bool{}
	for _, kind := range RiskKinds {
		kinds[kind] = true
	}
	out := Summary{Status: SummaryReviewed, Why: oneLine(wire.Why), Next: oneLine(wire.Next), Cached: wire.Cached}
	for _, flag := range wire.Flags {
		if len(out.Flags) == 20 {
			break
		}
		if kinds[flag.Kind] && inside[flag.Path] && flag.Line >= 0 {
			out.Flags = append(out.Flags, Flag{Kind: flag.Kind, Path: flag.Path, Line: flag.Line})
		}
	}
	return out
}

// oneLine keeps a line the comment can show as written: one line, bounded,
// without characters that would end a Markdown table cell or open markup.
func oneLine(value *string) string {
	if value == nil {
		return ""
	}
	text := strings.Join(strings.Fields(*value), " ")
	text = strings.NewReplacer("|", "/", "<", "‹", ">", "›").Replace(text)
	if runes := []rune(text); len(runes) > 300 {
		text = string(runes[:299]) + "…"
	}
	return text
}
