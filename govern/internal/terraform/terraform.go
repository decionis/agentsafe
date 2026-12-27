// Package terraform reads a saved Terraform plan the way Decionis' Sentinel
// library does: what it changes, by kind, type and provider, and which
// addresses, without one attribute value. The plan file's own SHA-256 binds
// the decision to it, so the plan applied is the plan decided.
package terraform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/command"
)

// ActionType is the action a plan is decided as, as Sentinel names it.
const ActionType = "infrastructure.change"

// MaxListedChanges bounds the addresses listed; past it the list is cut and
// marked truncated. maxListedBytes keeps the list inside the intent's bounds.
const (
	MaxListedChanges = 500
	maxListedBytes   = 48 * 1024
	maxShowBytes     = 512 * 1024 * 1024
)

// Change is one planned change: the address and what happens to it.
type Change struct {
	Address string `json:"address"`
	Action  string `json:"action"`
}

// Summary is what Decionis decides on under context.infrastructure.
type Summary struct {
	Tool                   string         `json:"tool"`
	Platform               string         `json:"platform"`
	PlanSHA256             string         `json:"plan_sha256"`
	ChangeCounts           map[string]int `json:"change_counts"`
	ResourceTypes          []string       `json:"resource_types"`
	DestroyedResourceTypes []string       `json:"destroyed_resource_types"`
	Providers              []string       `json:"providers"`
	ResourceChanges        []Change       `json:"resource_changes"`
	Truncated              bool           `json:"resource_changes_truncated"`
}

// Context is the summary as the intent carries it.
func (s Summary) Context() map[string]any {
	encoded, _ := json.Marshal(s)
	var out map[string]any
	_ = json.Unmarshal(encoded, &out)
	return out
}

// Kind is a change's kind from its planned actions, as Sentinel reads it.
func Kind(actions []string) string {
	has := func(want string) bool {
		for _, action := range actions {
			if action == want {
				return true
			}
		}
		return false
	}
	if has("delete") && has("create") {
		return "replace"
	}
	if len(actions) == 1 {
		if actions[0] == "no-op" {
			return "no_op"
		}
		switch actions[0] {
		case "create", "update", "delete", "read":
			return actions[0]
		}
	}
	return "other"
}

// Summarize reads `terraform show -json` output. It refuses anything but a
// successful plan in format 1, and two changes at one address.
func Summarize(planJSON []byte, planSHA256 string) (Summary, error) {
	var plan struct {
		FormatVersion   string          `json:"format_version"`
		PlannedValues   json.RawMessage `json:"planned_values"`
		Errored         bool            `json:"errored"`
		ResourceChanges []struct {
			Address      string `json:"address"`
			Type         string `json:"type"`
			ProviderName string `json:"provider_name"`
			Deposed      string `json:"deposed"`
			Change       struct {
				Actions []string `json:"actions"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(planJSON, &plan); err != nil {
		return Summary{}, errors.New("PLAN_UNREADABLE: terraform show -json gave no plan")
	}
	if !strings.HasPrefix(plan.FormatVersion, "1.") || len(plan.PlannedValues) == 0 || string(plan.PlannedValues) == "null" || plan.Errored {
		return Summary{}, errors.New("PLAN_UNREADABLE: expected a successful Terraform plan in JSON format 1")
	}
	s := Summary{
		Tool: "terraform", Platform: "govern", PlanSHA256: planSHA256,
		ChangeCounts:  map[string]int{"create": 0, "update": 0, "delete": 0, "replace": 0, "read": 0, "no_op": 0, "other": 0, "total": 0},
		ResourceTypes: []string{}, DestroyedResourceTypes: []string{}, Providers: []string{}, ResourceChanges: []Change{},
	}
	seen := map[string]bool{}
	types, destroyed, providers := map[string]bool{}, map[string]bool{}, map[string]bool{}
	listedBytes := 0
	for _, rc := range plan.ResourceChanges {
		address := rc.Address
		if rc.Deposed != "" {
			address += ":" + rc.Deposed
		}
		if address == "" || seen[address] {
			return Summary{}, errors.New("PLAN_UNREADABLE: two changes have the same resource instance address")
		}
		seen[address] = true
		kind := Kind(rc.Change.Actions)
		s.ChangeCounts[kind]++
		if kind == "no_op" {
			continue
		}
		s.ChangeCounts["total"]++
		if !types[rc.Type] {
			types[rc.Type] = true
			s.ResourceTypes = append(s.ResourceTypes, rc.Type)
		}
		if (kind == "delete" || kind == "replace") && !destroyed[rc.Type] {
			destroyed[rc.Type] = true
			s.DestroyedResourceTypes = append(s.DestroyedResourceTypes, rc.Type)
		}
		if !providers[rc.ProviderName] {
			providers[rc.ProviderName] = true
			s.Providers = append(s.Providers, rc.ProviderName)
		}
		if len(s.ResourceChanges) < MaxListedChanges && listedBytes+len(address)+40 <= maxListedBytes {
			listedBytes += len(address) + 40
			s.ResourceChanges = append(s.ResourceChanges, Change{Address: address, Action: kind})
		}
	}
	s.Truncated = s.ChangeCounts["total"] > len(s.ResourceChanges)
	return s, nil
}

// Digest is the SHA-256 of the plan file, in lowercase hex.
func Digest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("PLAN_UNREADABLE: %w", err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("PLAN_UNREADABLE: %w", err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// Tool runs one Terraform binary, optionally with -chdir.
type Tool struct {
	Path  string
	Chdir string
}

// Args are the arguments before the subcommand.
func (t Tool) Args() []string {
	if t.Chdir != "" {
		return []string{"-chdir=" + t.Chdir}
	}
	return nil
}

// Show runs `terraform show -json <plan>`. Its stderr is dropped, never
// echoed: the plan holds values a log should not. The environment is the
// gated command's, without Govern's credentials.
func (t Tool) Show(ctx context.Context, plan string) ([]byte, error) {
	args := append(t.Args(), "show", "-json", plan)
	cmd := exec.CommandContext(ctx, t.Path, args...)
	cmd.Env = command.Environment(os.Environ(), nil, nil)
	var out bytes.Buffer
	cmd.Stdout = &limited{w: &out, left: maxShowBytes}
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("PLAN_UNREADABLE: terraform show -json exited %d", exit.ExitCode())
		}
		return nil, errors.New("PLAN_UNREADABLE: terraform could not be started")
	}
	return out.Bytes(), nil
}

type limited struct {
	w    io.Writer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	if len(p) > l.left {
		return 0, errors.New("plan too large")
	}
	l.left -= len(p)
	return l.w.Write(p)
}
