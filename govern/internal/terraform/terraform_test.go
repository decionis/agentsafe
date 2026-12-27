package terraform

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestKindReadsActionsAsSentinelDoes(t *testing.T) {
	for want, actions := range map[string][]string{
		"create": {"create"}, "update": {"update"}, "delete": {"delete"}, "read": {"read"}, "no_op": {"no-op"},
		"replace": {"delete", "create"}, "other": {"forget"},
	} {
		if got := Kind(actions); got != want {
			t.Fatalf("%v: %s, want %s", actions, got, want)
		}
	}
	if Kind([]string{"create", "delete"}) != "replace" {
		t.Fatal("create-before-destroy is a replace")
	}
}

// The summary names kinds, types, providers and addresses; no value in the
// plan reaches it, not even one that did not change.
func TestTheSummaryCarriesNoAttributeValue(t *testing.T) {
	s, err := Summarize(fixture(t, "destroy.json"), strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	counts := fmt.Sprint(s.ChangeCounts)
	if counts != "map[create:1 delete:1 no_op:1 other:0 read:1 replace:1 total:5 update:1]" {
		t.Fatal(counts)
	}
	if fmt.Sprint(s.ResourceTypes) != "[azurerm_resource_group azurerm_storage_account azurerm_client_config azurerm_key_vault azurerm_dns_zone]" ||
		fmt.Sprint(s.DestroyedResourceTypes) != "[azurerm_key_vault azurerm_dns_zone]" ||
		fmt.Sprint(s.Providers) != "[registry.terraform.io/hashicorp/azurerm]" {
		t.Fatalf("%+v", s)
	}
	if len(s.ResourceChanges) != 5 || s.ResourceChanges[4] != (Change{Address: "azurerm_dns_zone.old:0a1b2c3d", Action: "delete"}) || s.Truncated {
		t.Fatalf("%+v", s.ResourceChanges)
	}
	encoded, _ := json.Marshal(s.Context())
	for _, value := range []string{"s3cr3t", "rg-payments", "TLS1_", "premium", "old.example"} {
		if strings.Contains(string(encoded), value) {
			t.Fatalf("a plan value %q reached the summary: %s", value, encoded)
		}
	}
}

func TestOnlyASuccessfulPlanInFormatOneIsRead(t *testing.T) {
	for name, plan := range map[string]string{
		"format":     `{"format_version":"0.2","planned_values":{}}`,
		"errored":    `{"format_version":"1.2","planned_values":{},"errored":true}`,
		"no values":  `{"format_version":"1.2"}`,
		"duplicate":  `{"format_version":"1.2","planned_values":{},"resource_changes":[{"address":"a.b","change":{"actions":["create"]}},{"address":"a.b","change":{"actions":["delete"]}}]}`,
		"not a plan": `terraform said no`,
	} {
		if _, err := Summarize([]byte(plan), ""); err == nil || !strings.HasPrefix(err.Error(), "PLAN_UNREADABLE") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestAtMost500ChangesAreListed(t *testing.T) {
	changes := []string{}
	for i := 0; i < 600; i++ {
		changes = append(changes, fmt.Sprintf(`{"address":"null_resource.n[%d]","type":"null_resource","provider_name":"p","change":{"actions":["create"]}}`, i))
	}
	s, err := Summarize([]byte(`{"format_version":"1.2","planned_values":{},"resource_changes":[`+strings.Join(changes, ",")+`]}`), "")
	if err != nil || len(s.ResourceChanges) != MaxListedChanges || !s.Truncated || s.ChangeCounts["create"] != 600 {
		t.Fatalf("%v %d %v", err, len(s.ResourceChanges), s.Truncated)
	}
}

func TestDigestIsTheFilesSHA256(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tfplan")
	_ = os.WriteFile(path, []byte("plan"), 0o600)
	if got, _ := Digest(path); got != "64879f7d6b960a01909762d911a32d4582c20010c5641ee90278b644a9e3b525" {
		t.Fatal(got)
	}
	if _, err := Digest(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing plan has a digest")
	}
}
