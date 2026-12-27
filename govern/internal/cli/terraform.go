package cli

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/command"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/report"
	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/terraform"
)

const terraformUsage = `govern terraform: one verdict on a saved Terraform plan, then apply exactly it.

Usage:
  govern terraform [flags] <tfplan> [-- <terraform apply options>]

Govern reads the plan with terraform show -json and sends what it changes
(counts by kind, resource types, providers and up to 500 addresses with their
action; never an attribute value) under context.infrastructure, with the plan
file's SHA-256 as the effect the grant binds. On an ALLOW it claims the grant,
hashes the plan file again and refuses if it changed, then runs
terraform apply <options> <tfplan> and records the outcome. Shadow applies at
once and records the verdict beside it.

Flags (each also reads a variable; flags win):
  --plan <path>                 GOVERN_TERRAFORM_PLAN  the saved plan, instead of the argument
  --terraform <path>            GOVERN_TERRAFORM       the terraform binary; default terraform
  --chdir <dir>                 GOVERN_TERRAFORM_CHDIR run terraform with -chdir=<dir>; a relative
                                                       plan path is read from there
  --action <type>               GOVERN_ACTION          default infrastructure.change
  --resource <text>             GOVERN_RESOURCE        default: terraform apply <tfplan>
  The options after -- go to terraform apply as given, before the plan.

Every other flag of govern run applies, except --run, -- <command> and
--fail-on: --mode, --environment, --service, --risk, --payload, --escalation,
--approver, --approver-role, --policy-file, --workspace, --comment, --ai,
--report, --host, --tenant, --api-url, --timeout, --intent-ttl, --actor-id,
--actor-type, --base, --no-change-facts, --no-change-record, --no-attribution.
`

func terraformCommand(ctx context.Context, p Process, args []string) int {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "-h" || arg == "--help" || arg == "help" {
			p.Stdout.Write([]byte(terraformUsage))
			return ExitOK
		}
	}
	strs := []string{"plan", "terraform", "chdir"}
	for _, name := range runStrings {
		if name != "run" && name != "fail-on" {
			strs = append(strs, name)
		}
	}
	s, rest, err := parse(p, "govern terraform", args, strs, runBools)
	if err != nil {
		return usageError(p, err.Error())
	}
	s.terraform = true
	planPath := s.value("plan", "GOVERN_TERRAFORM_PLAN")
	if len(rest) > 0 && rest[0] != "--" {
		if planPath != "" {
			return usageError(p, "give the plan either as --plan or as the argument, not both")
		}
		planPath, rest = rest[0], rest[1:]
	}
	if len(rest) > 0 && rest[0] != "--" {
		return usageError(p, "the terraform apply options go after --: govern terraform <tfplan> -- -parallelism=5")
	}
	var extra []string
	if len(rest) > 0 {
		extra = rest[1:]
	}
	if strings.TrimSpace(planPath) == "" {
		return usageError(p, "govern terraform needs the saved plan: govern terraform <tfplan>")
	}
	cfg, hostName, err := configure(s, nil, p)
	if err != nil {
		return usageError(p, err.Error())
	}
	h := selectHost(hostName, p)
	tool := terraform.Tool{Path: s.value("terraform", "GOVERN_TERRAFORM"), Chdir: s.value("chdir", "GOVERN_TERRAFORM_CHDIR")}
	if tool.Path == "" {
		tool.Path = "terraform"
	}
	if !filepath.IsAbs(planPath) && tool.Chdir != "" {
		planPath = filepath.Join(tool.Chdir, planPath)
	}
	if abs, err := filepath.Abs(planPath); err == nil {
		planPath = abs
	}
	digest, err := terraform.Digest(planPath)
	if err != nil {
		h.Error("Decionis could not read the plan: " + err.Error() + ". Nothing was applied.")
		return 1
	}
	shown, err := tool.Show(ctx, planPath)
	if err == nil {
		var summary terraform.Summary
		summary, err = terraform.Summarize(shown, digest)
		if err == nil {
			cfg.Context = map[string]any{"infrastructure": summary.Context()}
			cfg.Infrastructure = &report.Infrastructure{PlanSHA256: digest, ChangeCounts: summary.ChangeCounts, ResourceTypes: summary.ResourceTypes, Providers: summary.Providers}
		}
	}
	if err != nil {
		h.Error("Decionis could not read the plan: " + err.Error() + ". Nothing was applied.")
		return 1
	}
	if s.value("action", "GOVERN_ACTION") == "" {
		cfg.ActionType = terraform.ActionType
	}
	if s.value("resource", "GOVERN_RESOURCE") == "" {
		cfg.Resource = "terraform apply " + filepath.Base(planPath)
	}
	cfg.ExpectedEffectDigest = "sha256:" + digest
	cfg.Apply = true
	cfg.FailOn = "block"
	argv := append(append(append([]string{tool.Path}, tool.Args()...), "apply"), extra...)
	cfg.Command, err = command.Join(cfg.Shell, append(argv, planPath))
	if err != nil {
		return usageError(p, err.Error())
	}
	cfg.Recheck = func() error {
		now, err := terraform.Digest(planPath)
		if err != nil {
			return errors.New("PLAN_CHANGED: the plan file can no longer be read")
		}
		if now != digest {
			return errors.New("PLAN_CHANGED: the plan file changed after the decision")
		}
		return nil
	}
	return govern(ctx, p, s, cfg, h)
}
