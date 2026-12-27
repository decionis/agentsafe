// Package report is what one governed run says about itself, once, in every
// form a runner shows: the outputs a later step reads, the run summary, the
// change-request comment, the badge, and the JSON record. The same facts in
// each; nothing here is decision input.
package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/change/facts"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/host"
)

// Version names the record's shape.
const Version = "agent-safe.govern-report/1"

// ActionURL is where the badge and the comment send a reader.
const ActionURL = "https://github.com/decionis/agentsafe/tree/master/govern"

const brandURL = "https://decionis.com"

// Intent is the intent the run captured.
type Intent struct {
	ID         string `json:"id"`
	Hash       string `json:"hash"`
	ActionType string `json:"action_type"`
	Resource   string `json:"resource"`
	CapturedAt string `json:"captured_at"`
	ExpiresAt  string `json:"expires_at"`
}

// Decision is what the authority said, or what the gate refused on its behalf.
type Decision struct {
	Verdict         string   `json:"verdict"`
	DecisionID      string   `json:"decision_id,omitempty"`
	DossierID       string   `json:"dossier_id,omitempty"`
	ReasonCodes     []string `json:"reason_codes"`
	PolicyVersion   string   `json:"policy_version,omitempty"`
	FailClosed      bool     `json:"fail_closed"`
	VerificationURL string   `json:"verification_url,omitempty"`
	// RuleID is the rule that decided, as the dossier names it.
	RuleID     string `json:"rule_id,omitempty"`
	DossierURL string `json:"dossier_url,omitempty"`
	// Asked is false when the authority was never asked (shadow without credentials).
	Asked bool `json:"asked"`
}

// Escalation is the managed escalation the run waited on, when it did.
type Escalation struct {
	EscalationID string `json:"escalation_id"`
	FinalStatus  string `json:"final_status"`
}

// Approval is who may resolve an ESCALATE and by when, as the run knows it.
type Approval struct {
	Approver string `json:"approver,omitempty"`
	Role     string `json:"role,omitempty"`
	By       string `json:"by,omitempty"`
}

// AISummary is the unsigned summary as the comment shows it.
type AISummary struct {
	Status string   `json:"status"`
	Why    string   `json:"why,omitempty"`
	Next   string   `json:"next,omitempty"`
	Flags  []AIFlag `json:"flags,omitempty"`
	Cached bool     `json:"cached,omitempty"`
}

// AIFlag is one flag: a kind and where, never a value.
type AIFlag struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
	Line int    `json:"line,omitempty"`
}

// Infrastructure is what a Terraform plan changes, without one attribute value.
type Infrastructure struct {
	PlanSHA256    string         `json:"plan_sha256"`
	ChangeCounts  map[string]int `json:"change_counts"`
	ResourceTypes []string       `json:"resource_types"`
	Providers     []string       `json:"providers"`
}

func (i *Infrastructure) rows() []string {
	counts := []string{}
	for _, kind := range []string{"create", "update", "delete", "replace"} {
		counts = append(counts, fmt.Sprintf("%d %s", i.ChangeCounts[kind], kind))
	}
	return []string{
		"| Plan | " + strings.Join(counts, ", ") + " |",
		"| Resource types | " + codes(i.ResourceTypes) + " |",
		"| Providers | " + codes(i.Providers) + " |",
		"| Plan digest | " + code("sha256:"+i.PlanSHA256) + " |",
	}
}

// Policy is the repository policy file the intent carried.
type Policy struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	Bytes     int    `json:"bytes"`
	Truncated bool   `json:"truncated"`
}

// Command is what happened to the gated command.
type Command struct {
	Line         string `json:"line"`
	Executed     bool   `json:"executed"`
	ExitCode     *int   `json:"exit_code,omitempty"`
	DurationMs   int64  `json:"duration_ms,omitempty"`
	Signal       string `json:"signal,omitempty"`
	Outcome      string `json:"outcome,omitempty"`
	Finalization string `json:"finalization,omitempty"`
	// Claimed is whether a grant was consumed for the run.
	Claimed bool `json:"claimed"`
}

// Dossier is what the signed record said when it was read back.
type Dossier struct {
	Fetched    bool   `json:"fetched"`
	Error      string `json:"error,omitempty"`
	Algorithm  string `json:"algorithm,omitempty"`
	KeyID      string `json:"key_id,omitempty"`
	IssuerTier string `json:"issuer_tier,omitempty"`
	Artifacts  int    `json:"artifacts"`
}

// Report is the record of one run.
type Report struct {
	Version    string      `json:"version"`
	At         string      `json:"at"`
	Runtime    string      `json:"runtime"`
	Runner     string      `json:"runner"`
	Mode       string      `json:"mode"`
	Action     string      `json:"action"`
	Intent     *Intent     `json:"intent,omitempty"`
	Decision   Decision    `json:"decision"`
	Escalation *Escalation `json:"escalation,omitempty"`
	Policy     *Policy     `json:"policy,omitempty"`
	Command    *Command    `json:"command,omitempty"`
	Dossier    *Dossier    `json:"dossier,omitempty"`
	// ChangeFacts and Authorship are what the change request changes and who
	// wrote it, read from the checkout, when the run is for one.
	ChangeFacts *facts.Facts      `json:"change_facts,omitempty"`
	Authorship  *facts.Authorship `json:"authorship,omitempty"`
	// Infrastructure is the Terraform plan `govern terraform` decided on.
	Infrastructure *Infrastructure `json:"infrastructure,omitempty"`
	// Approval says who may resolve an ESCALATE and by when.
	Approval *Approval `json:"approval,omitempty"`
	// AI is the unsigned summary: a line on why, a line on what next, and
	// flags that only ever add risk. Absent when it was not asked for.
	AI    *AISummary `json:"ai_summary,omitempty"`
	Notes []string   `json:"notes,omitempty"`
	// Keyless is true when no DECIONIS_API_KEY was configured: nothing was
	// decided, and every surface says so rather than passing quietly.
	Keyless bool `json:"keyless,omitempty"`
	Exit    int  `json:"exit"`
}

// NotGoverned is the line every surface carries for a run without a key.
const NotGoverned = "Not governed: no DECIONIS_API_KEY"

// NotGovernedLine is the line itself, with what to do about it.
func NotGovernedLine(mode string) string {
	if mode == "SHADOW" {
		return "> ⚠️ **" + NotGoverned + ".** The step ran without a verdict and nothing was recorded. Add DECIONIS_API_KEY and DECIONIS_TENANT_ID (https://decionis.com/quickstart) to govern it."
	}
	return "> ⚠️ **" + NotGoverned + ".** Enforcement never runs ungoverned, so the gated step did not run. Add DECIONIS_API_KEY and DECIONIS_TENANT_ID (https://decionis.com/quickstart)."
}

// JSON is the record on one line.
func (r Report) JSON() string {
	encoded, err := json.Marshal(r)
	if err != nil {
		return `{"version":"` + Version + `","error":"REPORT_NOT_SERIALIZABLE"}`
	}
	return string(encoded)
}

// Outputs are the values a later step reads; every one is present, empty when unknown.
func (r Report) Outputs() []host.Output {
	executed, exit, outcome, finalization, claimed := "", "", "", "", "false"
	if r.Command != nil {
		executed = fmt.Sprint(r.Command.Executed)
		if r.Command.ExitCode != nil {
			exit = fmt.Sprint(*r.Command.ExitCode)
		}
		outcome, finalization = r.Command.Outcome, r.Command.Finalization
		claimed = fmt.Sprint(r.Command.Claimed)
	}
	intentID, intentHash := "", ""
	if r.Intent != nil {
		intentID, intentHash = r.Intent.ID, r.Intent.Hash
	}
	policySHA, policyPath := "", ""
	if r.Policy != nil {
		policySHA, policyPath = r.Policy.SHA256, r.Policy.Path
	}
	return []host.Output{
		{Name: "decision", Value: r.Decision.Verdict},
		{Name: "decision-id", Value: r.Decision.DecisionID},
		{Name: "dossier-id", Value: r.Decision.DossierID},
		{Name: "dossier-url", Value: r.Decision.DossierURL},
		{Name: "verify-url", Value: r.Decision.VerificationURL},
		{Name: "intent-id", Value: intentID},
		{Name: "intent-hash", Value: intentHash},
		{Name: "reason-codes", Value: strings.Join(r.Decision.ReasonCodes, ",")},
		{Name: "policy-version", Value: r.Decision.PolicyVersion},
		{Name: "policy-sha256", Value: policySHA},
		{Name: "policy-path", Value: policyPath},
		{Name: "mode", Value: r.Mode},
		{Name: "fail-closed", Value: fmt.Sprint(r.Decision.FailClosed)},
		{Name: "executed", Value: executed},
		{Name: "claimed", Value: claimed},
		{Name: "exit-code", Value: exit},
		{Name: "outcome", Value: outcome},
		{Name: "finalization", Value: finalization},
		{Name: "badge-markdown", Value: BadgeMarkdown(r.ProofLink())},
	}
}

// ProofLink is where a reader verifies the decision: the public page when the
// authority attached one, otherwise the gate's own page.
func (r Report) ProofLink() string {
	if r.Decision.VerificationURL != "" {
		return r.Decision.VerificationURL
	}
	return ActionURL
}

// BadgeMarkdown is the "Governed by Decionis" badge, linking where it is told.
func BadgeMarkdown(link string) string {
	image := "https://img.shields.io/badge/Governed%20by-Decionis-6D28D9?logo=shield&logoColor=white"
	return "[![Governed by Decionis](" + image + ")](" + link + ")"
}

type theme struct {
	emoji, label, color string
}

func themeOf(verdict string, failClosed bool) theme {
	switch {
	case failClosed:
		return theme{"🛑", "Refused", "d1242f"}
	case verdict == "ALLOW":
		return theme{"✅", "Allowed", "2ea043"}
	case verdict == "BLOCK":
		return theme{"🛑", "Blocked", "d1242f"}
	case verdict == "ESCALATE":
		return theme{"⚠️", "Escalated", "bf8700"}
	}
	return theme{"🛡️", "Not decided", "6D28D9"}
}

// VerdictBadgeURL is the shield that heads the summary and the comment.
func VerdictBadgeURL(verdict string, failClosed bool) string {
	t := themeOf(verdict, failClosed)
	return "https://img.shields.io/badge/Decionis-" + url.PathEscape(t.label) + "-" + t.color + "?style=for-the-badge&logo=shield&logoColor=white"
}

func code(value string) string {
	if value == "" {
		return "—"
	}
	return "`" + strings.ReplaceAll(value, "`", "'") + "`"
}

func (r Report) rows() []string {
	rows := []string{
		fmt.Sprintf("| **Verdict** | %s |", code(r.Decision.Verdict)),
		fmt.Sprintf("| **Mode** | %s |", code(strings.ToLower(r.Mode))),
	}
	if len(r.Decision.ReasonCodes) > 0 {
		rows = append(rows, fmt.Sprintf("| **Reasons** | %s |", code(strings.Join(r.Decision.ReasonCodes, ", "))))
	}
	if r.Decision.PolicyVersion != "" {
		rows = append(rows, fmt.Sprintf("| **Policy** | %s |", code(r.Decision.PolicyVersion)))
	}
	if r.Policy != nil {
		rows = append(rows, fmt.Sprintf("| **Policy file** | %s at `sha256:%s` |", code(r.Policy.Path), r.Policy.SHA256))
	}
	if r.Intent != nil {
		rows = append(rows, fmt.Sprintf("| **Intent** | %s |", code(r.Intent.Hash)))
	}
	if r.Decision.DecisionID != "" {
		rows = append(rows, fmt.Sprintf("| **Decision** | %s |", code(r.Decision.DecisionID)))
	}
	if r.Decision.DossierID != "" {
		rows = append(rows, fmt.Sprintf("| **Dossier** | %s |", code(r.Decision.DossierID)))
	}
	if r.Command != nil {
		state := "not run"
		if r.Command.Executed {
			state = "ran"
			if r.Command.ExitCode != nil {
				state += fmt.Sprintf(", exit %d", *r.Command.ExitCode)
			}
			if r.Command.Outcome != "" {
				state += fmt.Sprintf(", %s", strings.ToLower(r.Command.Outcome))
				if r.Command.Finalization != "" {
					state += fmt.Sprintf(" (finalization %s)", strings.ToLower(r.Command.Finalization))
				}
			}
		}
		rows = append(rows, fmt.Sprintf("| **Command** | %s |", state))
	}
	return rows
}

// Summary is the run summary in Markdown: the same six sections as the
// comment, under the run's title, with what the run noted.
func (r Report) Summary() string {
	t := themeOf(r.Decision.Verdict, r.Decision.FailClosed)
	title := "## " + t.emoji + " Govern"
	if r.Action != "" {
		title += " · `" + r.Action + "`"
	}
	title += ": " + t.label
	lines := []string{title, ""}
	if r.Keyless {
		lines = append(lines, NotGovernedLine(r.Mode), "")
	}
	lines = append(lines,
		fmt.Sprintf("<img alt=\"Decionis verdict: %s\" src=\"%s\" />", t.label, VerdictBadgeURL(r.Decision.Verdict, r.Decision.FailClosed)),
		"",
	)
	lines = append(lines, r.sections()...)
	for _, note := range r.Notes {
		lines = append(lines, "", "> "+note)
	}
	lines = append(lines, "")
	lines = append(lines, r.details()...)
	lines = append(lines,
		"",
		"<details><summary>📌 Add the “Governed by Decionis” badge to your README</summary>",
		"",
		"```markdown",
		BadgeMarkdown(ActionURL),
		"```",
		"",
		"</details>",
	)
	return strings.Join(lines, "\n")
}

// Comment is the change-request comment, carrying the marker that finds it
// again on the next run so a thread holds one comment, not one per push. It
// is complete without the AI summary.
func (r Report) Comment(attribution bool) string {
	t := themeOf(r.Decision.Verdict, r.Decision.FailClosed)
	heading := "### " + t.emoji + " Governed step — " + t.label
	if r.Action != "" {
		heading = "### " + t.emoji + " Govern · `" + r.Action + "` — " + t.label
	}
	lines := []string{
		host.Marker,
		fmt.Sprintf("<img alt=\"Decionis verdict: %s\" src=\"%s\" />", t.label, VerdictBadgeURL(r.Decision.Verdict, r.Decision.FailClosed)),
		"",
		heading,
		"",
	}
	if r.Keyless {
		lines = append(lines, NotGovernedLine(r.Mode), "")
	}
	lines = append(lines, r.sections()...)
	lines = append(lines, "")
	lines = append(lines, r.details()...)
	if attribution {
		lines = append(lines, "", "---",
			fmt.Sprintf("<sub>🛡️ Governed by <a href=\"%s/?source=govern_comment\">Decionis</a> — one verdict before a deploy, a migration or an infrastructure change runs, with a signed record of it. <a href=\"%s\">govern</a></sub>", brandURL, ActionURL))
	}
	return strings.Join(lines, "\n")
}

// sections are Decided, Because, Facts, AI flags (only when there are some),
// Next and Proof, in that order.
func (r Report) sections() []string {
	lines := []string{"**Decided:** " + r.decided(), "", "**Because:** " + r.because(), ""}
	lines = append(lines, r.factsSection()...)
	if r.AI != nil && len(r.AI.Flags) > 0 {
		lines = append(lines, "", "**AI flags (unsigned):** advisory only, never part of the signed decision.", "")
		for _, flag := range r.AI.Flags {
			where := flag.Path
			if flag.Line > 0 {
				where = fmt.Sprintf("%s:%d", flag.Path, flag.Line)
			}
			lines = append(lines, fmt.Sprintf("- %s in %s", code(flag.Kind), code(where)))
		}
	}
	lines = append(lines, "", "**Next:** "+r.next(), "", "**Proof:** "+r.proof())
	return lines
}

func (r Report) shadow() bool { return r.Mode == "SHADOW" }

func (r Report) decided() string {
	ran := r.Command != nil && r.Command.Executed
	switch {
	case r.Keyless && r.shadow():
		return "Not governed. The step ran without a verdict."
	case r.Keyless:
		return "Not governed. Enforcement never runs ungoverned, so the gated step did not run."
	case r.Decision.Verdict == "" && r.shadow():
		return "No verdict yet: it was still pending when the command finished. Shadow records only; nothing was stopped."
	case r.Decision.FailClosed && r.shadow():
		return "No authoritative decision. Shadow records only; nothing was stopped, and this step never fails a build in shadow."
	case r.Decision.FailClosed && r.Command != nil:
		return "Refused: Decionis gave no authoritative decision, so the command did not run."
	case r.Decision.FailClosed:
		return "Refused: Decionis gave no authoritative decision."
	case r.shadow():
		would := map[string]string{"ALLOW": "Would have been allowed.", "ESCALATE": "Would have been held.", "BLOCK": "Would have been blocked."}[r.Decision.Verdict]
		return would + " Shadow records only; nothing was stopped, and this step never fails a build in shadow."
	case r.Decision.Verdict == "ALLOW" && r.Command != nil && r.Command.Claimed && !ran:
		return "Allowed, but the command did not run: it was refused after the grant was claimed (see the reasons)."
	case r.Decision.Verdict == "ALLOW" && r.Command != nil && r.Command.Claimed:
		state := "Allowed: the command ran on the single-use grant this job claimed"
		if ran && r.Command.ExitCode != nil {
			state += fmt.Sprintf(" and exited %d", *r.Command.ExitCode)
		}
		return state + "."
	case r.Decision.Verdict == "ALLOW":
		return "Allowed."
	case r.Decision.Verdict == "ESCALATE" && r.Command != nil:
		return "Held for approval: the command did not run."
	case r.Decision.Verdict == "ESCALATE":
		return "Held for approval."
	case r.Decision.Verdict == "BLOCK" && r.Command != nil:
		return "Blocked: the command did not run."
	case r.Decision.Verdict == "BLOCK":
		return "Blocked."
	}
	return "Not decided."
}

func (r Report) because() string {
	if r.Keyless {
		return "no DECIONIS_API_KEY, so Decionis was not asked."
	}
	parts := []string{}
	if r.Decision.RuleID != "" {
		parts = append(parts, "rule "+code(r.Decision.RuleID))
	}
	if len(r.Decision.ReasonCodes) > 0 {
		reasons := make([]string, 0, len(r.Decision.ReasonCodes))
		for _, reason := range r.Decision.ReasonCodes {
			reasons = append(reasons, code(reason))
		}
		parts = append(parts, strings.Join(reasons, ", "))
	}
	if r.Decision.PolicyVersion != "" {
		parts = append(parts, "policy "+code(r.Decision.PolicyVersion))
	}
	text := strings.Join(parts, " · ")
	if text == "" {
		text = "no reason was given."
	}
	if r.AI != nil && r.AI.Why != "" {
		text += "<br>" + r.AI.Why
	}
	return text
}

func (r Report) factsSection() []string {
	f, a, infra := r.ChangeFacts, r.Authorship, r.Infrastructure
	if f == nil && infra == nil {
		return []string{"**Facts:** none read; this run is not for a pull or merge request."}
	}
	lines := []string{"**Facts:**", "", "| | |", "| --- | --- |"}
	if a != nil {
		who := a.Kind
		if len(a.Basis) > 0 {
			who += " (" + strings.Join(a.Basis, ", ") + ")"
		}
		if len(a.Agents) > 0 {
			who += ": " + strings.Join(a.Agents, ", ")
		}
		lines = append(lines, "| Authorship | "+cell(who)+" |")
	}
	if f != nil {
		lines = append(lines, "| Areas | "+codes(f.Areas)+" |")
		weakening := "none"
		if len(f.SignalPaths) > 0 {
			shown := []string{}
			for i, signal := range f.SignalPaths {
				if i == 5 {
					shown = append(shown, fmt.Sprintf("and %d more", len(f.SignalPaths)-5))
					break
				}
				where := signal.Path
				if signal.Line > 0 {
					where = fmt.Sprintf("%s:%d", signal.Path, signal.Line)
				}
				shown = append(shown, code(signal.Signal)+" at "+code(where))
			}
			weakening = strings.Join(shown, "<br>")
		}
		lines = append(lines, "| Weakening | "+weakening+" |")
		lines = append(lines, fmt.Sprintf("| Size | %d files (%d added, %d deleted, %d renamed), +%d −%d lines |", f.Files.Changed, f.Files.Added, f.Files.Deleted, f.Files.Renamed, f.Lines.Added, f.Lines.Removed))
		complete := "yes"
		if !f.DiffComplete {
			complete = "no: some of the change could not be read, so the facts may be missing something"
		}
		lines = append(lines, "| Diff complete | "+complete+" |")
	}
	if infra != nil {
		lines = append(lines, infra.rows()...)
	}
	return lines
}

func (r Report) next() string {
	if r.Keyless {
		return "add DECIONIS_API_KEY and DECIONIS_TENANT_ID (https://decionis.com/quickstart)."
	}
	if r.Decision.FailClosed {
		return "run the job again; if it is refused again, check DECIONIS_API_KEY, DECIONIS_TENANT_ID and the reasons above."
	}
	text := ""
	if r.AI != nil && r.AI.Next != "" && r.Decision.Verdict != "ALLOW" {
		text = r.AI.Next
	}
	switch r.Decision.Verdict {
	case "ALLOW":
		return "nothing; the decision is recorded."
	case "ESCALATE":
		if text == "" {
			text = "an approver decides in the Decionis workspace."
		}
		who := "the approvers your policy names"
		if r.Approval != nil && r.Approval.Approver != "" {
			who = code(r.Approval.Approver)
		} else if r.Approval != nil && r.Approval.Role != "" {
			who = "anyone holding " + code(r.Approval.Role)
		}
		by := ""
		if r.Approval != nil && r.Approval.By != "" {
			by = ", by " + r.Approval.By
		}
		return text + "<br>Who can approve: " + who + by + ". Run the job again after the approval."
	case "BLOCK":
		if text == "" {
			text = "change what the rule names and push again; the new head gets its own verdict."
		}
		return text
	}
	return "run the job again."
}

func (r Report) proof() string {
	if r.Decision.DossierID == "" {
		return "no Decision Dossier; nothing was decided."
	}
	text := "Decision Dossier " + code(r.Decision.DossierID)
	target := r.Decision.DossierID
	if r.Decision.VerificationURL != "" {
		text += fmt.Sprintf(" · [🔎 Verify this decision →](%s)", r.Decision.VerificationURL)
		target = r.Decision.VerificationURL
	}
	return text + " · `npx @decionis/verify " + strings.ReplaceAll(target, "`", "'") + "`"
}

// details are the run's identifiers, folded away.
func (r Report) details() []string {
	lines := []string{"<details><summary>Run details</summary>", "", "| | |", "| --- | --- |"}
	lines = append(lines, r.rows()...)
	if r.AI != nil {
		lines = append(lines, "| **AI summary** | "+code(r.AI.Status)+" |")
	}
	return append(lines, "", "</details>")
}

func cell(value string) string {
	return strings.NewReplacer("|", "/", "\n", " ").Replace(value)
}

func codes(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, code(value))
	}
	return strings.Join(out, ", ")
}

// Now is the record's own timestamp.
func Now(at time.Time) string { return at.UTC().Format("2006-01-02T15:04:05.000Z") }
