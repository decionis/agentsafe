// Package gate runs one governed step: capture the intent, ask the authority,
// and let the command run only when the decision says so. In shadow the
// command starts at once and the verdict is recorded beside it; in
// enforcement nothing runs before a grant is claimed, and what happened is
// finalized with the authority afterwards. The gate never authorizes anything
// itself: an authority it cannot reach, or an answer it cannot read, is a
// refusal.
package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/authority"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/change"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/change/facts"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/command"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/host"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/intent"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/policy"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/report"
)

// FailOn says which verdict fails a step that wraps no command; a step that
// wraps one fails whenever the command may not run.
type FailOn string

// The fail-on choices.
const (
	FailOnBlock           FailOn = "block"
	FailOnEscalate        FailOn = "escalate"
	FailOnBlockOrEscalate FailOn = "block_or_escalate"
	FailOnNever           FailOn = "never"
)

// Grace bounds how long a shadow run waits for its verdict after the command exits.
const (
	ShadowGraceCap   = 10 * time.Second
	ShadowGraceExtra = 2500 * time.Millisecond
)

// Config is one run's settings, already validated by the caller.
type Config struct {
	Mode        authority.Mode
	TenantID    string
	ActionType  string
	Resource    string
	Parameters  map[string]any
	Environment string
	// ChangeRecord sends the job attempt's change subject as context.change,
	// so its decisions group into one Decionis change record.
	ChangeRecord bool
	// Service and Risk are what the workflow states about the change.
	Service string
	Risk    string
	// Command is the gated command line; empty means verdict only.
	Command string
	Shell   string
	FailOn  FailOn
	// Managed, when set, asks Decionis to orchestrate an ESCALATE and holds the step for it.
	Managed *authority.ManagedRequest
	// PolicyPath names the repository policy file; "" disables it.
	PolicyPath string
	Workspace  string
	Comment    bool
	// Attribution keeps the footer on the comment.
	Attribution bool
	IntentTTL   time.Duration
	Timeout     time.Duration
	ActorID     string
	ActorType   string
	ReportPath  string
	// Credentials is false when no key was configured: shadow then runs the
	// command and records nothing; enforcement refuses.
	Credentials bool
	// ChangeFacts reads what the change request changes from the checkout
	// (`gitgovern.change-facts/1` and its authorship) when the run is for one.
	ChangeFacts bool
	// BaseRef overrides the branch or commit the change is read against.
	BaseRef string
	// AgentAccounts are change-request author ids the workspace names as agents.
	AgentAccounts []string
	// AI asks Decionis for the unsigned summary of a BLOCK, an ESCALATE or a
	// gated deploy or apply; off, nothing is asked and the facts stand alone.
	AI bool
	// Apply marks the run as a gated deploy or apply, whose ALLOW is summarized too.
	Apply bool
	// Context adds keys to the intent's context, such as context.infrastructure.
	Context map[string]any
	// ExpectedEffectDigest binds the grant to one effect, such as a plan file.
	ExpectedEffectDigest string
	// Infrastructure is the plan the report and the comment show.
	Infrastructure *report.Infrastructure
	// Recheck runs after the claim, immediately before the command; an error
	// refuses the command and records the attempt as failed.
	Recheck func() error
	// Withhold names variables the gated command must not inherit, beyond
	// command.Withheld: a runner token Govern itself authenticates with.
	Withhold []string
}

// Dependencies are the run's collaborators; tests supply doubles.
type Dependencies struct {
	Authority *authority.Client
	Host      host.Host
	Runner    command.Runner
	Version   string
	Stdout    io.Writer
	Stderr    io.Writer
	Now       func() time.Time
}

// Result is the report and the exit code the process ends with.
type Result struct {
	Report report.Report
	Exit   int
}

type run struct {
	cfg    Config
	deps   Dependencies
	rep    report.Report
	change *facts.Read
}

// Run performs the step and returns its report and exit code. It does not exit
// the process and never panics on the authority's answers.
func Run(ctx context.Context, cfg Config, deps Dependencies) Result {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Stdout == nil {
		deps.Stdout = os.Stdout
	}
	if deps.Stderr == nil {
		deps.Stderr = os.Stderr
	}
	if deps.Runner == nil {
		deps.Runner = command.Shell{}
	}
	r := &run{cfg: cfg, deps: deps}
	r.rep = report.Report{
		Version: report.Version,
		At:      report.Now(deps.Now()),
		Runtime: "govern/" + deps.Version,
		Runner:  deps.Host.Name(),
		Mode:    string(cfg.Mode),
		Action:  cfg.ActionType,
		Decision: report.Decision{
			Verdict:     "",
			ReasonCodes: []string{},
		},
	}
	if cfg.Command != "" {
		r.rep.Command = &report.Command{Line: cfg.Command}
	}
	r.rep.Infrastructure = cfg.Infrastructure
	exit := r.execute(ctx)
	r.rep.Exit = exit
	r.publish(ctx)
	return Result{Report: r.rep, Exit: exit}
}

func (r *run) execute(ctx context.Context) int {
	h := r.deps.Host
	source := policy.Load(r.cfg.PolicyPath, r.cfg.Workspace)
	if source != nil {
		r.rep.Policy = &report.Policy{Path: source.Path, SHA256: source.SHA256, Bytes: source.Bytes, Truncated: source.Truncated}
		h.Group("Decionis policy file", fmt.Sprintf("path=%s sha256=%s bytes=%d%s", source.Path, source.SHA256, source.Bytes, map[bool]string{true: " (referenced by hash; over the inline limit)", false: ""}[source.Truncated]))
	}

	// Without a key nothing is governed, and every surface says so: shadow
	// still runs the command and never fails the step, but never quietly.
	if !r.cfg.Credentials {
		r.rep.Keyless = true
		if r.cfg.Mode == authority.Shadow {
			h.Warning(report.NotGoverned + " (and DECIONIS_TENANT_ID): the step runs without a verdict and nothing is recorded. Add them to govern it.")
			r.rep.Notes = append(r.rep.Notes, "Not configured: no key, so the authority was not asked.")
			if r.cfg.Command != "" {
				return r.runCommand(ctx, nil)
			}
			return 0
		}
		h.Error("Decionis enforcement needs DECIONIS_API_KEY and DECIONIS_TENANT_ID; the gated step did not run.")
		r.rep.Decision = report.Decision{Verdict: "BLOCK", ReasonCodes: []string{"CREDENTIALS_MISSING"}, FailClosed: true}
		return 1
	}

	r.readChange(ctx)
	captured, err := r.capture(source)
	if err != nil && r.change != nil && strings.HasPrefix(err.Error(), "INTENT_TOO_LARGE") {
		// The facts stay in the report and the comment; the intent goes without them.
		r.rep.Notes = append(r.rep.Notes, "The change facts were too large for the intent and were left out of it.")
		captured, err = r.captureWithout(source)
	}
	if err != nil {
		h.Error("Decionis could not capture the intent: " + err.Error())
		r.rep.Decision = report.Decision{Verdict: "BLOCK", ReasonCodes: []string{firstToken(err.Error())}, FailClosed: true}
		if r.cfg.Mode == authority.Shadow {
			r.rep.Notes = append(r.rep.Notes, "The intent could not be captured; shadow ran the command without a record.")
			if r.cfg.Command != "" {
				return r.runCommand(ctx, nil)
			}
			return 0
		}
		return 1
	}
	r.rep.Intent = &report.Intent{ID: captured.Binding.IntentID, Hash: captured.Hash, ActionType: captured.Binding.Action.Type, Resource: captured.Binding.Action.Resource, CapturedAt: captured.Binding.CapturedAt, ExpiresAt: captured.Binding.ExpiresAt}
	h.Group("Decionis execution intent", fmt.Sprintf("intent_id=%s\nintent_hash=%s\naction=%s\nresource=%s\nmode=%s\nexpires_at=%s", captured.Binding.IntentID, captured.Hash, captured.Binding.Action.Type, captured.Binding.Action.Resource, r.cfg.Mode, captured.Binding.ExpiresAt))

	if r.cfg.Mode == authority.Shadow {
		return r.shadow(ctx, captured)
	}
	return r.enforce(ctx, captured)
}

// shadow records the verdict; the command, when there is one, starts first
// and the step ends with its exit code, whatever the authority said or did not.
func (r *run) shadow(ctx context.Context, captured intent.Captured) int {
	h := r.deps.Host
	if r.cfg.Command == "" {
		decision := r.deps.Authority.EnforceAndBind(ctx, captured, authority.Shadow, nil)
		r.adopt(captured, decision)
		return 0
	}
	h.Notice("🟣 Decionis shadow — the command starts now; the verdict resolves beside it and never changes the exit code.")
	type answer struct{ decision authority.Decision }
	answers := make(chan answer, 1)
	started := r.deps.Now()
	shadowCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		answers <- answer{r.deps.Authority.EnforceAndBind(shadowCtx, captured, authority.Shadow, nil)}
	}()
	exit := r.runCommand(ctx, nil)
	remaining := r.cfg.Timeout - r.deps.Now().Sub(started)
	if remaining < 0 {
		remaining = 0
	}
	grace := remaining + ShadowGraceExtra
	if grace > ShadowGraceCap {
		grace = ShadowGraceCap
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case a := <-answers:
		r.adopt(captured, a.decision)
	case <-timer.C:
		cancel()
		h.Notice(fmt.Sprintf("Decionis shadow verdict still pending after the %s grace window — completing with the command's exit code.", grace.Round(time.Millisecond)))
		r.rep.Decision = report.Decision{Verdict: "", ReasonCodes: []string{"SHADOW_VERDICT_PENDING"}, Asked: true}
		r.rep.Notes = append(r.rep.Notes, "The shadow verdict was still pending when the command finished.")
	}
	return exit
}

// enforce asks for a decision and lets the command run only on a claimed grant.
func (r *run) enforce(ctx context.Context, captured intent.Captured) int {
	h := r.deps.Host
	decision := r.deps.Authority.EnforceAndBind(ctx, captured, authority.Enforcement, r.cfg.Managed)
	if decision.Verdict == authority.Escalate && decision.Managed != nil && !decision.FailClosed {
		h.Notice(fmt.Sprintf("Decionis ESCALATE — Decionis is orchestrating the approval (escalation %s); the step holds until %s.", decision.Managed.EscalationID, captured.Binding.ExpiresAt))
		r.rep.Escalation = &report.Escalation{EscalationID: decision.Managed.EscalationID, FinalStatus: decision.Managed.Status}
		final := r.deps.Authority.WaitForManaged(ctx, captured, decision.Managed, authority.WaitOptions{OnStatus: func(status string, _ []string) {
			r.rep.Escalation.FinalStatus = status
			h.Notice("Decionis escalation " + strings.ToLower(strings.ReplaceAll(status, "_", " ")))
		}})
		if final.DecisionID == "" {
			final.DecisionID, final.DossierID = decision.DecisionID, decision.DossierID
		}
		decision = final
	}
	r.adopt(captured, decision)

	if r.cfg.Command == "" {
		if r.fails(decision) {
			h.Error(fmt.Sprintf("Decionis %s this step (verdict=%s, reasons=%s, fail-on=%s).", verb(decision), decision.Verdict, strings.Join(decision.ReasonCodes, ","), r.cfg.FailOn))
			return 1
		}
		return 0
	}
	if !decision.Executable() {
		r.rep.Command.Executed = false
		h.Error(fmt.Sprintf("Decionis %s execution (verdict=%s, reasons=%s). The gated command was NOT run.%s", verb(decision), decision.Verdict, strings.Join(decision.ReasonCodes, ","), dossierNote(decision)))
		return 1
	}
	claim, code := r.deps.Authority.ClaimGrant(ctx, captured, decision)
	if claim == nil {
		r.rep.Decision.FailClosed = true
		r.rep.Decision.ReasonCodes = append(r.rep.Decision.ReasonCodes, code)
		r.rep.Command.Executed = false
		h.Error(fmt.Sprintf("Decionis refused the claim (%s). The gated command was NOT run.%s", code, dossierNote(decision)))
		return 1
	}
	r.rep.Command.Claimed = true
	if r.cfg.Recheck != nil {
		if err := r.cfg.Recheck(); err != nil {
			code := firstToken(err.Error())
			r.rep.Decision.ReasonCodes = append(r.rep.Decision.ReasonCodes, code)
			r.rep.Command.Executed = false
			h.Error("Decionis refused to run what changed after the decision: " + err.Error() + " The gated command was NOT run.")
			finalization := r.deps.Authority.Finalize(ctx, claim, authority.Failed, authority.Evidence{"observer": "govern/" + r.deps.Version, "refused": code, "runner": r.deps.Host.Name()})
			r.rep.Command.Outcome, r.rep.Command.Finalization = string(authority.Failed), string(finalization)
			return 1
		}
	}
	h.Notice(fmt.Sprintf("Decionis authorized execution — grant %s claimed for decision %s; running the gated command.", claim.GrantID, claim.DecisionID))
	exit := r.runCommand(ctx, claim)
	outcome := authority.Committed
	switch {
	case !r.rep.Command.Executed:
		outcome = authority.Failed
	case r.rep.Command.Signal != "":
		outcome = authority.Indeterminate
	case exit != 0:
		outcome = authority.Failed
	}
	evidence := authority.Evidence{"observer": "govern/" + r.deps.Version, "exit_code": exit, "duration_ms": r.rep.Command.DurationMs, "runner": r.deps.Host.Name()}
	if r.rep.Command.Signal != "" {
		evidence["signal"] = r.rep.Command.Signal
	}
	finalization := r.deps.Authority.Finalize(ctx, claim, outcome, evidence)
	r.rep.Command.Outcome = string(outcome)
	r.rep.Command.Finalization = string(finalization)
	if finalization == authority.Pending {
		h.Warning("Decionis did not record the finalization (PENDING); the authority's lease recovery owns it. The command's outcome is unchanged.")
	} else {
		h.Notice(fmt.Sprintf("Decionis recorded the outcome %s for decision %s.", outcome, claim.DecisionID))
	}
	return exit
}

func (r *run) fails(decision authority.Decision) bool {
	if decision.FailClosed {
		return r.cfg.FailOn != FailOnNever
	}
	switch r.cfg.FailOn {
	case FailOnNever:
		return false
	case FailOnEscalate:
		return decision.Verdict == authority.Escalate
	case FailOnBlockOrEscalate:
		return decision.Verdict == authority.Block || decision.Verdict == authority.Escalate
	}
	return decision.Verdict == authority.Block
}

// runCommand runs the gated command with the decision's identifiers in its
// environment and records what was observed.
func (r *run) runCommand(ctx context.Context, claim *authority.Claim) int {
	env := map[string]string{"GOVERN_MODE": strings.ToLower(string(r.cfg.Mode))}
	if r.rep.Intent != nil {
		env["DECIONIS_INTENT_ID"] = r.rep.Intent.ID
		env["DECIONIS_INTENT_HASH"] = r.rep.Intent.Hash
	}
	if r.rep.Decision.DecisionID != "" {
		env["DECIONIS_DECISION_ID"] = r.rep.Decision.DecisionID
		env["DECIONIS_DOSSIER_ID"] = r.rep.Decision.DossierID
	}
	if claim != nil {
		env["DECIONIS_DECISION_ID"] = claim.DecisionID
		env["DECIONIS_DOSSIER_ID"] = claim.DossierID
		env["DECIONIS_GRANT_ID"] = claim.GrantID
		if claim.Attestation != "" {
			// The authority's own proof of the claim, for a target that verifies
			// before it acts; the grant itself never leaves the gate.
			env["DECIONIS_CLAIM_ATTESTATION"] = claim.Attestation
		}
	}
	result := r.deps.Runner.Run(ctx, command.Spec{Shell: r.cfg.Shell, Line: r.cfg.Command, Env: env, Withhold: r.cfg.Withhold, Dir: r.cfg.Workspace, Stdout: r.deps.Stdout, Stderr: r.deps.Stderr})
	code := result.ExitCode
	r.rep.Command.Executed = result.Started
	r.rep.Command.ExitCode = &code
	r.rep.Command.DurationMs = result.Duration.Milliseconds()
	r.rep.Command.Signal = result.Signal
	if !result.Started {
		r.deps.Host.Error("Decionis could not start the gated command's shell.")
	}
	return code
}

// adopt records the authority's answer in the report.
func (r *run) adopt(captured intent.Captured, decision authority.Decision) {
	r.rep.Decision = report.Decision{
		Verdict:         string(decision.Verdict),
		DecisionID:      decision.DecisionID,
		DossierID:       decision.DossierID,
		ReasonCodes:     append([]string{}, decision.ReasonCodes...),
		PolicyVersion:   decision.PolicyVersion,
		FailClosed:      decision.FailClosed,
		VerificationURL: decision.VerificationURL,
		DossierURL:      decision.DossierURL,
		Asked:           true,
	}
	if decision.IntentHash != "" && decision.IntentHash != captured.Hash {
		r.rep.Decision.FailClosed = true
	}
	h := r.deps.Host
	if decision.FailClosed {
		status := ""
		if decision.HTTPStatus != 0 {
			status = fmt.Sprintf(" (HTTP %d)", decision.HTTPStatus)
		}
		h.Warning(fmt.Sprintf("Decionis gave no authoritative decision%s: %s.", status, strings.Join(decision.ReasonCodes, ",")))
		return
	}
	h.Notice(fmt.Sprintf("Decionis verdict: %s (decision %s, dossier %s%s)", decision.Verdict, orDash(decision.DecisionID), orDash(decision.DossierID), func() string {
		if decision.PolicyVersion == "" {
			return ""
		}
		return ", policy " + decision.PolicyVersion
	}()))
}

// publish writes every surface once: outputs, summary, comment, the record.
func (r *run) publish(ctx context.Context) {
	h := r.deps.Host
	if r.rep.Decision.DossierID != "" && r.deps.Authority != nil && r.cfg.Credentials {
		summary, err := r.deps.Authority.FetchDossier(ctx, r.cfg.TenantID, r.rep.Decision.DossierID)
		if err != nil {
			r.rep.Dossier = &report.Dossier{Fetched: false, Error: err.Error()}
		} else {
			r.rep.Dossier = &report.Dossier{Fetched: true, Algorithm: summary.Algorithm, KeyID: summary.KeyID, IssuerTier: summary.IssuerTier, Artifacts: summary.Artifacts}
			if r.rep.Decision.PolicyVersion == "" {
				r.rep.Decision.PolicyVersion = summary.PolicyVersion
			}
			r.rep.Decision.RuleID = summary.RuleID
			h.Notice(fmt.Sprintf("Decision Dossier %s read back: %s, key %s, %d artifact(s), issuer tier %s.", summary.DossierID, orDash(summary.Algorithm), orDash(summary.KeyID), summary.Artifacts, orDash(summary.IssuerTier)))
		}
	}
	if r.rep.Decision.Verdict == string(authority.Escalate) && !r.rep.Decision.FailClosed {
		approval := &report.Approval{}
		if r.cfg.Managed != nil {
			approval.Approver, approval.Role = r.cfg.Managed.ApproverPrincipalID, r.cfg.Managed.ApproverRoleID
		}
		if r.rep.Intent != nil {
			approval.By = r.rep.Intent.ExpiresAt
		}
		r.rep.Approval = approval
	}
	r.summarize(ctx)
	if err := h.Outputs(r.rep.Outputs()); err != nil {
		h.Warning("Decionis could not write the step outputs: " + err.Error())
	}
	if err := h.Summary(r.rep.Summary()); err != nil {
		h.Warning("Decionis could not write the run summary: " + err.Error())
	}
	if r.cfg.Comment {
		posted, err := h.Comment(ctx, r.rep.Comment(r.cfg.Attribution))
		switch {
		case err != nil:
			h.Warning("Decionis could not post the comment: " + err.Error())
		case posted:
			h.Notice("Decionis posted the verdict on the change request.")
		}
	}
	if r.cfg.ReportPath != "" {
		if err := writeReport(r.cfg.ReportPath, r.rep, r.deps.Stdout); err != nil {
			h.Warning("Decionis could not write the report: " + err.Error())
		}
	}
}

var fullSHA = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// summarize asks for the unsigned summary of a BLOCK, an ESCALATE or a gated
// deploy or apply. Whatever happens, the comment is complete without it.
func (r *run) summarize(ctx context.Context) {
	d := r.rep.Decision
	if !r.cfg.AI || !r.cfg.Credentials || r.deps.Authority == nil || !d.Asked || d.FailClosed || d.DecisionID == "" {
		return
	}
	gated := r.cfg.Apply || (r.cfg.Command != "" && (deployLike.MatchString(r.cfg.ActionType) || r.cfg.Environment != ""))
	if d.Verdict != string(authority.Escalate) && d.Verdict != string(authority.Block) && !(d.Verdict == string(authority.Allow) && gated) {
		return
	}
	request := authority.SummaryRequest{
		DecisionID: d.DecisionID, Verdict: d.Verdict, Mode: map[bool]string{true: "shadow", false: "enforce"}[r.cfg.Mode == authority.Shadow],
		Action: r.cfg.ActionType, ReasonCodes: d.ReasonCodes,
	}
	if sha := strings.ToLower(r.deps.Host.Facts().SHA); fullSHA.MatchString(sha) {
		request.HeadSHA = &sha
	}
	if d.RuleID != "" {
		rule := d.RuleID
		request.RuleID = &rule
	}
	paths := []string{}
	if r.rep.ChangeFacts != nil {
		request.Facts, request.Authorship = r.rep.ChangeFacts, r.rep.Authorship
	}
	if r.change != nil {
		for path := range r.change.Paths {
			paths = append(paths, path)
		}
	}
	if r.rep.Infrastructure != nil {
		request.Infrastructure = r.rep.Infrastructure
	}
	got := r.deps.Authority.Summarize(ctx, r.cfg.TenantID, request, paths)
	summary := &report.AISummary{Status: got.Status, Why: got.Why, Next: got.Next, Cached: got.Cached}
	for _, flag := range got.Flags {
		summary.Flags = append(summary.Flags, report.AIFlag{Kind: flag.Kind, Path: flag.Path, Line: flag.Line})
	}
	r.rep.AI = summary
	if got.Status == authority.SummaryUnavailable {
		r.deps.Host.Notice("Decionis summary unavailable; the verdict and the facts stand on their own.")
	}
}

var deployLike = regexp.MustCompile(`(?i)deploy|apply`)

func writeReport(path string, rep report.Report, stdout io.Writer) error {
	if path == "-" {
		_, err := fmt.Fprintln(stdout, rep.JSON())
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(encoded, '\n'), 0o644)
}

// readChange reads the change request's facts from the checkout, when the run
// is for one and the base it targets is known.
func (r *run) readChange(ctx context.Context) {
	f := r.deps.Host.Facts()
	base := r.cfg.BaseRef
	if base == "" && f.ChangeRequest != "" {
		base = f.BaseRef
	}
	if !r.cfg.ChangeFacts || base == "" {
		return
	}
	read := facts.FromGit(ctx, facts.Source{
		Dir: r.cfg.Workspace, Base: base, Branch: f.HeadRef,
		Author: facts.Author{ID: f.ChangeAuthor, Bot: f.ChangeAuthorBot, App: f.ChangeVia}, AgentAccounts: r.cfg.AgentAccounts,
	})
	r.change = &read
	r.rep.ChangeFacts = &read.Facts
	r.rep.Authorship = &read.Authorship
	if !read.Facts.DiffComplete && read.Base == "" {
		r.deps.Host.Notice("Decionis could not read what the change changes: the checkout does not hold " + base + ". Fetch the full history (fetch-depth: 0) for the facts.")
	}
}

func (r *run) captureWithout(source *policy.Source) (intent.Captured, error) {
	change := r.change
	r.change = nil
	defer func() { r.change = change }()
	return r.capture(source)
}

// capture builds the intent from the run's facts and the configuration.
func (r *run) capture(source *policy.Source) (intent.Captured, error) {
	facts := r.deps.Host.Facts()
	context := facts.Context()
	governContext := map[string]any{"version": r.deps.Version}
	if r.change != nil {
		// Inside the hashed intent: what the change changes and who wrote it,
		// as the runner's checkout says. Decionis reads them as policy facts
		// under context.govern; the dossier keeps them.
		governContext["change_facts"] = r.change.Facts
		governContext["authorship"] = r.change.Authorship
	}
	context["govern"] = governContext
	for key, value := range r.cfg.Context {
		context[key] = value
	}
	if source != nil {
		context["decionis_policy"] = source.Context()
	}
	if r.cfg.Command != "" {
		context["command"] = r.cfg.Command
	}
	resource := r.cfg.Resource
	if resource == "" {
		resource = r.cfg.Command
	}
	if resource == "" {
		resource = r.cfg.ActionType
	}
	if len(resource) > 500 {
		resource = resource[:500]
	}
	actorID := r.cfg.ActorID
	if actorID == "" {
		actorID = facts.WorkflowRef
	}
	if actorID == "" {
		actorID = facts.Repository
	}
	if actorID == "" {
		actorID = "workflow"
	}
	if len(actorID) > 200 {
		actorID = actorID[:200]
	}
	actorType := r.cfg.ActorType
	if actorType == "" {
		actorType = "WORKFLOW"
	}
	environment := r.cfg.Environment
	if environment == "" {
		environment = facts.Environment
	}
	if r.cfg.ChangeRecord {
		subject := change.Subject(change.Facts{
			System: facts.System, Repository: facts.Repository, Actor: facts.Actor, RunID: facts.RunID,
			RunAttempt: facts.RunAttempt, Workflow: facts.Workflow, Job: facts.Job, RunURL: facts.RunURL,
		}, change.Stated{Environment: environment, Service: r.cfg.Service, Risk: r.cfg.Risk})
		if subject != nil {
			context["change"] = subject
		}
	}
	target := intent.DownstreamTarget{System: facts.System, Operation: r.cfg.ActionType, Environment: environment}
	if facts.RunURL != "" {
		target.Endpoint = facts.RunURL
	} else if facts.ServerURL != "" && facts.Repository != "" {
		target.Endpoint = strings.TrimRight(facts.ServerURL, "/") + "/" + facts.Repository
	}
	key := strings.Join(compact(facts.System, facts.RunID, facts.RunAttempt, facts.Job), ":")
	if key == "" || key == facts.System {
		key = facts.System + ":" + report.Now(r.deps.Now())
	}
	suffix, err := shortID()
	if err != nil {
		return intent.Captured{}, err
	}
	key += ":" + suffix
	if len(key) > 180 {
		key = key[len(key)-180:]
	}
	return intent.Capture(
		intent.Proposal{ActionType: r.cfg.ActionType, Resource: resource, Parameters: r.cfg.Parameters},
		intent.Trusted{
			TenantID:             r.cfg.TenantID,
			Actor:                intent.Actor{ID: actorID, Type: actorType, Runtime: "govern/" + r.deps.Version},
			DownstreamTarget:     target,
			Context:              context,
			IdempotencyKey:       key,
			ExpectedEffectDigest: r.cfg.ExpectedEffectDigest,
			TTL:                  r.cfg.IntentTTL,
			Now:                  r.deps.Now,
		},
	)
}

func shortID() (string, error) {
	var b [6]byte
	if _, err := io.ReadFull(randReader, b[:]); err != nil {
		return "", fmt.Errorf("RANDOMNESS_UNAVAILABLE: %w", err)
	}
	return fmt.Sprintf("%x", b), nil
}

func compact(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

func verb(decision authority.Decision) string {
	if decision.FailClosed {
		return "REFUSED"
	}
	switch decision.Verdict {
	case authority.Escalate:
		return "HELD"
	case authority.Block:
		return "BLOCKED"
	}
	return "did not authorize"
}

func dossierNote(decision authority.Decision) string {
	if decision.DossierID == "" {
		return ""
	}
	return " Dossier: " + decision.DossierID
}

func orDash(value string) string {
	if value == "" {
		return "—"
	}
	return value
}

func firstToken(message string) string {
	if i := strings.Index(message, ":"); i > 0 {
		return message[:i]
	}
	return message
}
