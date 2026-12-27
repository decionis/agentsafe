package facts

import (
	"regexp"
	"sort"
	"strings"
)

// AuthorshipBasis are the signals that make a change an agent's: GitGovern's
// four, then the three the Govern contract adds. Any one is enough, and a
// signal only ever raises.
var AuthorshipBasis = []string{"service_account_commit", "configured_account", "bot_author", "commits_unlisted",
	"copilot_agent", "agent_trailer", "agent_branch"}

// Authorship is who wrote the change.
type Authorship struct {
	// Kind is agent, human, or unknown when no commit could be read and no
	// other signal says anything.
	Kind         string   `json:"kind"`
	Basis        []string `json:"basis"`
	Agents       []string `json:"agents"`
	Commits      int      `json:"commits"`
	AgentCommits int      `json:"agent_commits"`
}

// Commit is one commit's author and message.
type Commit struct {
	AuthorName  string
	AuthorEmail string
	Message     string
}

// Author is the change request's author as the platform states it.
type Author struct {
	ID string
	// Bot is the platform saying the author is an app or bot account.
	Bot bool
	// App is the app that acted for the author, when the platform says so
	// (`performed_via_github_app`).
	App string
}

// MaxCommits is how many commits are read; a change with more is unlisted.
const MaxCommits = 250

var (
	// GitLab Duo flows commit as their service account, while composite
	// identity makes the triggering human the merge request author.
	serviceAccountEmail = regexp.MustCompile(`^service_account_(?:group|project)_\d+_[0-9a-f]+@noreply\.gitlab\.com$`)
	copilotEmail        = regexp.MustCompile(`(?i)^(?:\d+\+)?copilot(?:-swe-agent)?(?:\[bot\])?@users\.noreply\.github\.com$`)
	copilotName         = regexp.MustCompile(`(?i)^copilot(?:-swe-agent)?(?:\[bot\])?$`)
	coAuthor            = regexp.MustCompile(`(?im)^[ \t]*co-authored-by:[ \t]*(.+?)[ \t]*$`)
	agentName           = regexp.MustCompile(`(?i)\b(claude|codex|cursor|devin|jules|copilot)\b`)
	agentBranch         = regexp.MustCompile(`^(?:claude|codex|cursor)/`)
)

// Attribute says who wrote a change. commitsComplete is false when the commit
// list could not be read in full; commits nil with commitsComplete false means
// none could be read at all. branch is the change's source branch;
// agentAccounts are the author ids a workspace names as agents.
func Attribute(author Author, commits []Commit, commitsComplete bool, branch string, agentAccounts []string) Authorship {
	agentCommits := 0
	agents := map[string]bool{}
	var serviceAccount, copilot, trailer bool
	for _, commit := range commits {
		email := strings.ToLower(commit.AuthorEmail)
		isAgent := false
		if serviceAccountEmail.MatchString(email) {
			serviceAccount, isAgent = true, true
			agents[clip(strings.TrimSpace(commit.AuthorName), 255)] = true
		}
		if copilotEmail.MatchString(email) || copilotName.MatchString(strings.TrimSpace(commit.AuthorName)) {
			copilot, isAgent = true, true
			agents[clip(strings.TrimSpace(commit.AuthorName), 255)] = true
		}
		for _, m := range coAuthor.FindAllStringSubmatch(commit.Message, -1) {
			if agentName.MatchString(m[1]) {
				trailer, isAgent = true, true
				name := strings.TrimSpace(m[1])
				if i := strings.Index(name, "<"); i > 0 {
					name = strings.TrimSpace(name[:i])
				}
				agents[clip(name, 255)] = true
			}
		}
		if isAgent {
			agentCommits++
		}
	}
	if author.App == "copilot-swe-agent" || strings.HasPrefix(branch, "copilot/") {
		copilot = true
	}
	configured := false
	for _, id := range agentAccounts {
		if id != "" && id == author.ID {
			configured = true
		}
	}
	present := map[string]bool{
		"service_account_commit": serviceAccount,
		"configured_account":     configured,
		"bot_author":             author.Bot,
		"commits_unlisted":       !commitsComplete,
		"copilot_agent":          copilot,
		"agent_trailer":          trailer,
		"agent_branch":           agentBranch.MatchString(branch),
	}
	basis := ordered(AuthorshipBasis, present)
	names := []string{}
	for name := range agents {
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > 10 {
		names = names[:10]
	}
	kind := "human"
	switch {
	case len(basis) == 1 && basis[0] == "commits_unlisted" && commits == nil:
		// Nothing could be read and nothing else says agent: never assumed human.
		kind = "unknown"
	case len(basis) > 0:
		kind = "agent"
	}
	return Authorship{Kind: kind, Basis: basis, Agents: names, Commits: len(commits), AgentCommits: agentCommits}
}

func clip(value string, max int) string {
	if runes := []rune(value); len(runes) > max {
		return string(runes[:max])
	}
	return value
}
