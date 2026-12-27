// Package azurepipelines is the Azure Pipelines host: facts from the
// pipeline's predefined variables, outputs as output variables through
// `##vso[task.setvariable]`, the run summary as a Markdown file uploaded with
// `##vso[task.uploadsummary]`, log lines as logging commands, and a pull
// request thread through the Azure Repos REST API when the repository is an
// Azure Repos Git repository and a token is given.
package azurepipelines

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/host"
)

// apiVersion is the Azure DevOps REST version the thread calls name.
const apiVersion = "7.1"

// Host is one Azure Pipelines job.
type Host struct {
	env   host.Environment
	out   io.Writer
	http  *http.Client
	facts host.Facts
	now   func() time.Time
}

// New reads the job from its environment.
func New(env host.Environment, out io.Writer, client *http.Client) *Host {
	if out == nil {
		out = os.Stdout
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	h := &Host{env: env, out: out, http: client, now: time.Now}
	h.facts = h.readFacts()
	return h
}

func (h *Host) readFacts() host.Facts {
	collection := h.env("SYSTEM_COLLECTIONURI")
	project := h.env("SYSTEM_TEAMPROJECT")
	repository := h.env("BUILD_REPOSITORY_NAME")
	if strings.EqualFold(h.env("BUILD_REPOSITORY_PROVIDER"), "TfsGit") && project != "" && repository != "" {
		repository = project + "/" + repository
	}
	// An Azure Repos pull request is named by its id; a GitHub one by the
	// number its own API knows.
	changeRequest := firstOf(h.env("SYSTEM_PULLREQUEST_PULLREQUESTID"), h.env("SYSTEM_PULLREQUEST_PULLREQUESTNUMBER"))
	if !strings.EqualFold(h.env("BUILD_REPOSITORY_PROVIDER"), "TfsGit") {
		changeRequest = firstOf(h.env("SYSTEM_PULLREQUEST_PULLREQUESTNUMBER"), h.env("SYSTEM_PULLREQUEST_PULLREQUESTID"))
	}
	sha := h.env("BUILD_SOURCEVERSION")
	if changeRequest != "" {
		sha = firstOf(h.env("SYSTEM_PULLREQUEST_SOURCECOMMITID"), sha)
	}
	facts := host.Facts{
		System:        host.AzurePipelines,
		Repository:    repository,
		Ref:           h.env("BUILD_SOURCEBRANCH"),
		SHA:           sha,
		Event:         h.env("BUILD_REASON"),
		Actor:         firstOf(h.env("BUILD_REQUESTEDFORID"), h.env("BUILD_REQUESTEDFOREMAIL")),
		RunID:         h.env("BUILD_BUILDID"),
		RunAttempt:    h.env("SYSTEM_JOBATTEMPT"),
		Workflow:      h.env("BUILD_DEFINITIONNAME"),
		Job:           h.env("SYSTEM_JOBDISPLAYNAME"),
		ServerURL:     strings.TrimRight(collection, "/"),
		Environment:   h.env("ENVIRONMENT_NAME"),
		ChangeRequest: changeRequest,
	}
	if changeRequest != "" {
		facts.BaseRef = strings.TrimPrefix(h.env("SYSTEM_PULLREQUEST_TARGETBRANCH"), "refs/heads/")
		facts.HeadRef = strings.TrimPrefix(h.env("SYSTEM_PULLREQUEST_SOURCEBRANCH"), "refs/heads/")
	}
	if collection != "" && project != "" && facts.RunID != "" {
		facts.RunURL = strings.TrimRight(collection, "/") + "/" + url.PathEscape(project) + "/_build/results?buildId=" + url.QueryEscape(facts.RunID)
	}
	return facts
}

func firstOf(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// Name is the runner token.
func (h *Host) Name() string { return host.AzurePipelines }

// Facts is what the job says about itself.
func (h *Host) Facts() host.Facts { return h.facts }

// Escape encodes a logging command's value the way the agent decodes it:
// `%` first, then the characters that would end or split the command.
func Escape(value string) string {
	return strings.NewReplacer("%", "%AZP25", ";", "%3B", "\r", "%0D", "\n", "%0A", "]", "%5D").Replace(value)
}

// Outputs sets one output variable per value, `-` becoming `_` in the name
// (`decision_id`), read by a later job as
// `dependencies.<job>.outputs['<step>.decision_id']`.
func (h *Host) Outputs(values []host.Output) error {
	for _, value := range values {
		if !host.ValidOutputName(value.Name) {
			return fmt.Errorf("OUTPUT_NAME_INVALID: %q", value.Name)
		}
		name := strings.ReplaceAll(value.Name, "-", "_")
		if _, err := fmt.Fprintf(h.out, "##vso[task.setvariable variable=%s;isOutput=true]%s\n", name, Escape(value.Value)); err != nil {
			return err
		}
	}
	return nil
}

// Summary writes the Markdown to a file in the agent's temporary directory
// and uploads it as a section of the run's summary tab; outside an agent (no
// AGENT_TEMPDIRECTORY) it writes nothing.
func (h *Host) Summary(markdown string) error {
	directory := h.env("AGENT_TEMPDIRECTORY")
	if directory == "" {
		return nil
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return err
	}
	path := filepath.Join(absolute, fmt.Sprintf("decionis-govern-%d.md", h.now().UnixNano()))
	if err := os.WriteFile(path, []byte(markdown+"\n"), 0o644); err != nil {
		return err
	}
	_, err = fmt.Fprintf(h.out, "##vso[task.uploadsummary]%s\n", Escape(path))
	return err
}

// Comment upserts the gate's thread on the Azure Repos pull request the run
// is for. It needs GOVERN_AZURE_TOKEN (a personal access token) or the job's
// SYSTEM_ACCESSTOKEN mapped through `env:`, with the build service allowed to
// contribute to pull requests. The thread is created closed, so it never holds
// a merge behind a "comments must be resolved" policy. A GitHub repository
// built by Azure Pipelines has no thread here: the GitHub host comments there.
func (h *Host) Comment(ctx context.Context, body string) (bool, error) {
	if !strings.EqualFold(h.env("BUILD_REPOSITORY_PROVIDER"), "TfsGit") {
		return false, nil
	}
	authorization := ""
	if token := strings.TrimSpace(h.env("GOVERN_AZURE_TOKEN")); token != "" {
		authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+token))
	} else if token := strings.TrimSpace(h.env("SYSTEM_ACCESSTOKEN")); token != "" {
		authorization = "Bearer " + token
	}
	collection := strings.TrimRight(h.env("SYSTEM_COLLECTIONURI"), "/")
	projectID := h.env("SYSTEM_TEAMPROJECTID")
	repositoryID := h.env("BUILD_REPOSITORY_ID")
	pullRequest := h.env("SYSTEM_PULLREQUEST_PULLREQUESTID")
	if authorization == "" || collection == "" || projectID == "" || repositoryID == "" || pullRequest == "" {
		return false, nil
	}
	threads := collection + "/" + url.PathEscape(projectID) + "/_apis/git/repositories/" + url.PathEscape(repositoryID) + "/pullRequests/" + url.PathEscape(pullRequest) + "/threads"
	threadID, commentID, err := h.findThread(ctx, authorization, threads)
	if err != nil {
		return false, err
	}
	var method, target string
	var payload []byte
	if threadID != "" {
		method = http.MethodPatch
		target = threads + "/" + url.PathEscape(threadID) + "/comments/" + url.PathEscape(commentID) + "?api-version=" + apiVersion
		payload, _ = json.Marshal(map[string]any{"content": body})
	} else {
		method = http.MethodPost
		target = threads + "?api-version=" + apiVersion
		payload, _ = json.Marshal(map[string]any{
			"comments": []map[string]any{{"parentCommentId": 0, "content": body, "commentType": 1}},
			"status":   "closed",
		})
	}
	request, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	request.Header.Set("authorization", authorization)
	request.Header.Set("content-type", "application/json")
	request.Header.Set("accept", "application/json")
	response, err := h.http.Do(request)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return false, fmt.Errorf("AZURE_THREAD_REFUSED: HTTP %d", response.StatusCode)
	}
	return true, nil
}

// findThread returns the thread and comment that carry the gate's marker.
func (h *Host) findThread(ctx context.Context, authorization, threads string) (string, string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, threads+"?api-version="+apiVersion, nil)
	if err != nil {
		return "", "", err
	}
	request.Header.Set("authorization", authorization)
	request.Header.Set("accept", "application/json")
	response, err := h.http.Do(request)
	if err != nil {
		return "", "", err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return "", "", nil
	}
	var list struct {
		Value []struct {
			ID        json.Number `json:"id"`
			IsDeleted bool        `json:"isDeleted"`
			Comments  []struct {
				ID        json.Number `json:"id"`
				Content   string      `json:"content"`
				IsDeleted bool        `json:"isDeleted"`
			} `json:"comments"`
		} `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&list); err != nil {
		return "", "", nil
	}
	for _, thread := range list.Value {
		if thread.IsDeleted {
			continue
		}
		for _, comment := range thread.Comments {
			if !comment.IsDeleted && strings.Contains(comment.Content, host.Marker) {
				return thread.ID.String(), comment.ID.String(), nil
			}
		}
	}
	return "", "", nil
}

// Notice writes a plain line; Azure Pipelines has no notice annotation.
func (h *Host) Notice(message string) {
	fmt.Fprintf(h.out, "govern: %s\n", oneLine(message))
}

// Warning raises a warning on the run.
func (h *Host) Warning(message string) {
	fmt.Fprintf(h.out, "##vso[task.logissue type=warning]%s\n", Escape(message))
}

// Error raises an error on the run.
func (h *Host) Error(message string) {
	fmt.Fprintf(h.out, "##vso[task.logissue type=error]%s\n", Escape(message))
}

// Group writes a collapsible log group.
func (h *Host) Group(title, body string) {
	fmt.Fprintf(h.out, "##[group]%s\n%s\n##[endgroup]\n", oneLine(title), body)
}

func oneLine(value string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(value))
}
