package facts

import (
	"regexp"
	"strings"
)

// Areas are the fixed repository areas, most consequential first. A path
// belongs to the first area that matches it; unmatched paths are ordinary
// source. Ported from GitGovern's areas.ts, with the agent configuration and
// DECIONIS_POLICY.md the Govern contract adds to governance.
var Areas = []string{"governance", "security", "ci", "dependencies", "infrastructure", "tests", "docs", "source"}

var dependencyFiles = map[string]bool{
	"package.json": true, "package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "bun.lockb": true, "go.mod": true, "go.sum": true, "cargo.toml": true, "cargo.lock": true, "gemfile": true, "gemfile.lock": true,
	"pipfile": true, "pipfile.lock": true, "poetry.lock": true, "pyproject.toml": true, "pom.xml": true, "build.gradle": true, "build.gradle.kts": true,
	"composer.json": true, "composer.lock": true, "packages.config": true, "directory.packages.props": true,
}

var requirementsFile = regexp.MustCompile(`^requirements[^/]*\.txt$`)

type areaRule struct {
	area    string
	matches func(path, base string) bool
}

func matching(patterns ...string) func(path, base string) bool {
	compiled := make([]*regexp.Regexp, len(patterns))
	for i, pattern := range patterns {
		compiled[i] = regexp.MustCompile(pattern)
	}
	return func(path, _ string) bool {
		for _, pattern := range compiled {
			if pattern.MatchString(path) {
				return true
			}
		}
		return false
	}
}

var areaRules = []areaRule{
	// The rules, flows and ownership that govern an agent, and the agent's own
	// instructions: an agent that edits these edits its own guardrails.
	{"governance", matching(`^\.gitlab/duo/`, `^policies/`, `(^|/)CODEOWNERS$`, `^\.gitgovern`, `^govern-release\.json$`,
		`^\.github/agents/`, `^\.github/copilot-instructions\.md$`, `(^|/)AGENTS\.md$`, `(^|/)CLAUDE\.md$`, `^\.cursor/`, `^DECIONIS_POLICY\.md$`)},
	{"security", matching(`^\.gitlab/security-policies/`, `(^|/)\.gitleaks(ignore|\.toml)$`,
		`(^|/)\.(semgrepignore|trivyignore|snyk|secretlintignore)$`, `^\.gitlab/sast-ruleset\.toml$`)},
	// Pipeline definitions across providers, including GitLab CI components.
	{"ci", matching(`(^|/)\.gitlab-ci\.ya?ml$`, `^\.gitlab/ci/`, `^templates/[^/]+/template\.ya?ml$`,
		`^\.github/workflows/`, `(^|/)Jenkinsfile$`, `^azure-pipelines\.ya?ml$`, `^bitbucket-pipelines\.ya?ml$`)},
	{"dependencies", func(_, base string) bool { return dependencyFiles[base] || requirementsFile.MatchString(base) }},
	{"infrastructure", matching(`(^|/)Dockerfile[^/]*$`, `(^|/)\.dockerignore$`, `\.(tf|tfvars|bicep)$`,
		`(^|/)docker-compose[^/]*\.ya?ml$`, `^(deploy|infra|terraform|k8s|kubernetes|helm|charts)/`)},
	{"tests", matching(`(^|/)(tests?|__tests__|spec)/`, `\.(test|spec)\.[cm]?[jt]sx?$`, `_test\.(go|py)$`,
		`(^|/)test_[^/]*\.py$`, `Tests?\.(java|kt|cs)$`)},
	{"docs", matching(`^docs/`, `\.(md|mdx|rst|adoc)$`, `(^|/)(LICENSE|NOTICE|CHANGELOG)[^/]*$`)},
}

// AreaOf is the area a path belongs to.
func AreaOf(path string) string {
	base := strings.ToLower(path[strings.LastIndex(path, "/")+1:])
	for _, rule := range areaRules {
		if rule.matches(path, base) {
			return rule.area
		}
	}
	return "source"
}

func rankOf(order []string, value string) int {
	for i, candidate := range order {
		if candidate == value {
			return i
		}
	}
	return -1
}
