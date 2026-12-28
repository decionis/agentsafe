package azurepipelines

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/decionis/agent-safe-pipeline/govern/v2/internal/host"
)

func env(values map[string]string) host.Environment {
	return func(key string) string { return values[key] }
}

func azureRepos(extra map[string]string) map[string]string {
	values := map[string]string{
		"TF_BUILD": "True", "SYSTEM_COLLECTIONURI": "https://dev.azure.example/synthetic-org/", "SYSTEM_TEAMPROJECT": "Payments Platform",
		"SYSTEM_TEAMPROJECTID": "c0ffee00-0000-4000-8000-000000000001", "BUILD_REPOSITORY_PROVIDER": "TfsGit",
		"BUILD_REPOSITORY_NAME": "api", "BUILD_REPOSITORY_ID": "re9o0000-0000-4000-8000-000000000002",
		"BUILD_SOURCEBRANCH": "refs/pull/42/merge", "BUILD_SOURCEVERSION": "1111111111111111111111111111111111111111",
		"SYSTEM_PULLREQUEST_SOURCECOMMITID": "2222222222222222222222222222222222222222", "SYSTEM_PULLREQUEST_PULLREQUESTID": "42",
		"BUILD_REASON": "PullRequest", "BUILD_REQUESTEDFORID": "a1b2c3", "BUILD_REQUESTEDFOREMAIL": "dev@example.com",
		"BUILD_BUILDID": "991", "SYSTEM_JOBATTEMPT": "2", "BUILD_DEFINITIONNAME": "api-ci", "SYSTEM_JOBDISPLAYNAME": "Deploy",
		"ENVIRONMENT_NAME": "production", "SYSTEM_PULLREQUEST_TARGETBRANCH": "refs/heads/main", "SYSTEM_PULLREQUEST_SOURCEBRANCH": "refs/heads/claude/retry",
	}
	for k, v := range extra {
		values[k] = v
	}
	return values
}

func TestFactsComeFromThePredefinedVariables(t *testing.T) {
	facts := New(env(azureRepos(nil)), &bytes.Buffer{}, nil).Facts()
	want := host.Facts{
		System: host.AzurePipelines, Repository: "Payments Platform/api", Ref: "refs/pull/42/merge",
		SHA: "2222222222222222222222222222222222222222", Event: "PullRequest", Actor: "a1b2c3", RunID: "991", RunAttempt: "2",
		RunURL: "https://dev.azure.example/synthetic-org/Payments%20Platform/_build/results?buildId=991", Workflow: "api-ci", Job: "Deploy",
		ServerURL: "https://dev.azure.example/synthetic-org", Environment: "production", ChangeRequest: "42", BaseRef: "main", HeadRef: "claude/retry",
	}
	if facts != want {
		t.Fatalf("\n got %+v\nwant %+v", facts, want)
	}
	// A GitHub repository built by Azure Pipelines: owner/name as is, the PR number, the source version off a PR.
	github := New(env(map[string]string{
		"TF_BUILD": "True", "BUILD_REPOSITORY_PROVIDER": "GitHub", "BUILD_REPOSITORY_NAME": "contoso/api", "SYSTEM_TEAMPROJECT": "P",
		"SYSTEM_PULLREQUEST_PULLREQUESTID": "123456789", "SYSTEM_PULLREQUEST_PULLREQUESTNUMBER": "17",
		"BUILD_SOURCEVERSION": "3333333333333333333333333333333333333333", "BUILD_REQUESTEDFOREMAIL": "dev@example.com",
	}), &bytes.Buffer{}, nil).Facts()
	if github.Repository != "contoso/api" || github.ChangeRequest != "17" || github.SHA != "3333333333333333333333333333333333333333" || github.Actor != "dev@example.com" || github.RunURL != "" {
		t.Fatalf("%+v", github)
	}
	push := New(env(azureRepos(map[string]string{"SYSTEM_PULLREQUEST_PULLREQUESTID": "", "BUILD_REASON": "IndividualCI"})), &bytes.Buffer{}, nil).Facts()
	if push.SHA != "1111111111111111111111111111111111111111" || push.ChangeRequest != "" {
		t.Fatalf("%+v", push)
	}
}

func TestEscapeEncodesWhatWouldEndOrSplitACommand(t *testing.T) {
	cases := map[string]string{
		"plain":                 "plain",
		"50% done":              "50%AZP25 done",
		"a;b":                   "a%3Bb",
		"line one\r\nline two":  "line one%0D%0Aline two",
		"[x]":                   "[x%5D",
		"%3B is not a ;":        "%AZP253B is not a %3B",
		"##vso[task.complete]]": "##vso[task.complete%5D%5D",
	}
	for in, want := range cases {
		if got := Escape(in); got != want {
			t.Fatalf("Escape(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOutputsAreOutputVariables(t *testing.T) {
	var out bytes.Buffer
	h := New(env(map[string]string{}), &out, nil)
	if err := h.Outputs([]host.Output{{Name: "decision", Value: "ALLOW"}, {Name: "reason-codes", Value: "A;B\nC]"}}); err != nil {
		t.Fatal(err)
	}
	want := "##vso[task.setvariable variable=decision;isOutput=true]ALLOW\n##vso[task.setvariable variable=reason_codes;isOutput=true]A%3BB%0AC%5D\n"
	if out.String() != want {
		t.Fatalf("%q", out.String())
	}
	if err := h.Outputs([]host.Output{{Name: "Bad Name", Value: "x"}}); err == nil {
		t.Fatal("an output name outside the shape was accepted")
	}
}

func TestSummaryIsUploadedFromTheAgentsTemporaryDirectory(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	h := New(env(map[string]string{"AGENT_TEMPDIRECTORY": dir}), &out, nil)
	if err := h.Summary("## Govern"); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(out.String())
	path := strings.TrimPrefix(line, "##vso[task.uploadsummary]")
	if path == line || !filepath.IsAbs(path) || filepath.Dir(path) != dir {
		t.Fatalf("%q", line)
	}
	if content, _ := os.ReadFile(path); string(content) != "## Govern\n" {
		t.Fatalf("%q", content)
	}
	var quiet bytes.Buffer
	if err := New(env(map[string]string{}), &quiet, nil).Summary("x"); err != nil || quiet.Len() != 0 {
		t.Fatalf("outside an agent nothing is written: %v %q", err, quiet.String())
	}
}

func TestLogLinesAreLoggingCommands(t *testing.T) {
	var out bytes.Buffer
	h := New(env(map[string]string{}), &out, nil)
	h.Notice("hello\nthere")
	h.Warning("Not governed: no DECIONIS_API_KEY; 100%")
	h.Error("held")
	h.Group("Decionis intent", "hash=x")
	want := "govern: hello there\n##vso[task.logissue type=warning]Not governed: no DECIONIS_API_KEY%3B 100%AZP25\n##vso[task.logissue type=error]held\n##[group]Decionis intent\nhash=x\n##[endgroup]\n"
	if out.String() != want {
		t.Fatalf("%q", out.String())
	}
}

type call struct {
	method, path, query, authorization string
	body                               map[string]any
}

func threadsServer(t *testing.T, existing []map[string]any) (*httptest.Server, *[]call) {
	t.Helper()
	var calls []call
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		calls = append(calls, call{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("authorization"), body})
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"value": existing, "count": len(existing)})
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(server.Close)
	return server, &calls
}

func TestThreadIsCreatedClosedThenUpdatedInPlace(t *testing.T) {
	server, calls := threadsServer(t, []map[string]any{{"id": 5, "comments": []map[string]any{{"id": 1, "content": "a reviewer's note"}}}})
	values := azureRepos(map[string]string{"SYSTEM_COLLECTIONURI": server.URL + "/contoso/", "SYSTEM_ACCESSTOKEN": "synthetic-access-token"})
	h := New(env(values), &bytes.Buffer{}, server.Client())
	posted, err := h.Comment(context.Background(), host.Marker+"\nAllowed")
	if err != nil || !posted {
		t.Fatalf("%v %v", posted, err)
	}
	threads := "/contoso/c0ffee00-0000-4000-8000-000000000001/_apis/git/repositories/re9o0000-0000-4000-8000-000000000002/pullRequests/42/threads"
	if len(*calls) != 2 || (*calls)[0].method != "GET" || (*calls)[0].path != threads || (*calls)[0].query != "api-version=7.1" {
		t.Fatalf("%+v", *calls)
	}
	create := (*calls)[1]
	if create.method != "POST" || create.path != threads || create.authorization != "Bearer synthetic-access-token" || create.body["status"] != "closed" {
		t.Fatalf("%+v", create)
	}
	comments := create.body["comments"].([]any)
	if first := comments[0].(map[string]any); first["content"] != host.Marker+"\nAllowed" || first["parentCommentId"] != float64(0) || first["commentType"] != float64(1) {
		t.Fatalf("%+v", first)
	}

	server, calls = threadsServer(t, []map[string]any{
		{"id": 4, "isDeleted": true, "comments": []map[string]any{{"id": 1, "content": host.Marker + " old"}}},
		{"id": 9, "comments": []map[string]any{{"id": 3, "content": host.Marker + "\nHeld"}}},
	})
	values = azureRepos(map[string]string{"SYSTEM_COLLECTIONURI": server.URL + "/contoso/", "GOVERN_AZURE_TOKEN": "synthetic-pat", "SYSTEM_ACCESSTOKEN": "unused"})
	if posted, err := New(env(values), &bytes.Buffer{}, server.Client()).Comment(context.Background(), host.Marker+"\nAllowed"); err != nil || !posted {
		t.Fatalf("%v %v", posted, err)
	}
	update := (*calls)[1]
	if update.method != "PATCH" || update.path != threads+"/9/comments/3" || update.query != "api-version=7.1" || update.body["content"] != host.Marker+"\nAllowed" {
		t.Fatalf("%+v", update)
	}
	if update.authorization != "Basic "+base64.StdEncoding.EncodeToString([]byte(":synthetic-pat")) {
		t.Fatalf("a personal access token is sent as basic auth: %q", update.authorization)
	}
}

func TestNoThreadWithoutAzureReposATokenOrAPullRequest(t *testing.T) {
	server, calls := threadsServer(t, nil)
	for _, values := range []map[string]string{
		azureRepos(map[string]string{"SYSTEM_COLLECTIONURI": server.URL + "/", "SYSTEM_ACCESSTOKEN": "t", "BUILD_REPOSITORY_PROVIDER": "GitHub"}),
		azureRepos(map[string]string{"SYSTEM_COLLECTIONURI": server.URL + "/"}),
		azureRepos(map[string]string{"SYSTEM_COLLECTIONURI": server.URL + "/", "SYSTEM_ACCESSTOKEN": "t", "SYSTEM_PULLREQUEST_PULLREQUESTID": ""}),
	} {
		if posted, err := New(env(values), &bytes.Buffer{}, server.Client()).Comment(context.Background(), "x"); posted || err != nil {
			t.Fatalf("%v %v", posted, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("%+v", *calls)
	}
}

func TestARefusedThreadIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"value":[]}`))
			return
		}
		w.WriteHeader(403)
	}))
	defer server.Close()
	values := azureRepos(map[string]string{"SYSTEM_COLLECTIONURI": server.URL + "/", "SYSTEM_ACCESSTOKEN": "t"})
	posted, err := New(env(values), &bytes.Buffer{}, server.Client()).Comment(context.Background(), "x")
	if posted || err == nil || !strings.Contains(err.Error(), "AZURE_THREAD_REFUSED: HTTP 403") {
		t.Fatalf("%v %v", posted, err)
	}
}
