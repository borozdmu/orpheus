package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
)

func TestTenantRequiresSignedIssuerAndWitness(t *testing.T) {
	profiles := config.Profiles{Services: map[string]config.Service{"s": {
		Provider: &servicecredentials.Config{SecretEnv: "LEGACY"},
		AssignmentProvider: &servicecredentials.Config{SecretEnv: "SIGNED",
			AudienceConnectors: map[string]servicecredentials.AudienceConnector{"mm/x": {SecretEnv: "WITNESS"}}},
	}}}
	keys := map[string]string{}
	for _, name := range []string{"LEGACY", "SIGNED", "WITNESS"} {
		if _, err := tenantIssuerClient(tenantSettings{IssuerKeys: keys}, profiles); err == nil {
			t.Fatalf("missing %s allowed", name)
		}
		keys[name] = strings.Repeat("a", 32)
	}
	if _, err := tenantIssuerClient(tenantSettings{IssuerKeys: keys}, profiles); err != nil {
		t.Fatal(err)
	}
}

func TestSharedRouteUsesOnlyOneAuthenticatedBearer(t *testing.T) {
	routes := tenantRoutes{}
	for _, tenant := range []string{"counsel", "finance"} {
		routes[sha256.Sum256([]byte(tenant))] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Selected", tenant)
			w.WriteHeader(http.StatusNoContent)
		})
	}
	for _, tc := range []struct {
		values   []string
		selected string
	}{
		{[]string{"Bearer counsel"}, "counsel"},
		{[]string{"Bearer finance"}, "finance"},
		{[]string{"Bearer unknown"}, ""},
		{[]string{"Bearer counsel", "Bearer finance"}, ""},
		{[]string{"Bearer counsel, Bearer finance"}, ""},
		{nil, ""},
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/sessions?tenant=finance", nil)
		r.Header.Set("X-Tenant", "finance")
		for _, v := range tc.values {
			r.Header.Add("Authorization", v)
		}
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, r)
		if w.Header().Get("Selected") != tc.selected || (tc.selected == "" && w.Code != http.StatusUnauthorized) {
			t.Errorf("invalid route selection with %d authorization headers", len(tc.values))
		}
	}
}

func TestSchedulePrivateGroupInventoryRequiresExplicitValidDeclaration(t *testing.T) {
	for _, raw := range []string{"", `null`, `["0"]`, `["0042"]`, `[42]`, `["42"] {}`} {
		if _, err := schedulePrivateGroups("17", raw); err == nil {
			t.Error("invalid group inventory accepted")
		}
	}
	if _, err := schedulePrivateGroups("", `[]`); err == nil {
		t.Fatal("missing schedule config group accepted")
	}
	if got, err := schedulePrivateGroups("17", `[]`); err != nil || len(got) != 0 {
		t.Fatal("explicit empty service-private group inventory rejected")
	}
}

func TestTenantScheduleSecretFingerprints(t *testing.T) {
	a := tenantSettings{APIKeys: []string{strings.Repeat("a", 32)}, IssuerKeys: map[string]string{"ISSUER": strings.Repeat("i", 32)}, Schedule: &tenantScheduleSettings{AnchorFile: "/root/a.json", AnchorGID: "42", Profiles: map[string]string{"agent": "default"}, Secrets: map[string]servicecredentials.ScheduleKeyLocation{"a": {Path: "/root/key-a", SignerGID: "43"}}}}
	b := tenantSettings{APIKeys: []string{strings.Repeat("b", 32)}, ReadOnlyAPIKeys: []string{strings.Repeat("r", 32)}, IssuerKeys: map[string]string{"ISSUER": strings.Repeat("j", 32)}, Encryption: strings.Repeat("e", 32), Schedule: &tenantScheduleSettings{AnchorFile: "/root/b.json", AnchorGID: "42", Profiles: map[string]string{"agent": "default"}, Secrets: map[string]servicecredentials.ScheduleKeyLocation{"b": {Path: "/root/key-b", SignerGID: "44"}}}}
	files := map[string]string{"/root/key-a": strings.Repeat("s", 32), "/root/key-b": strings.Repeat("t", 32)}
	read := func(path, gid string) (string, bool) { value, ok := files[path]; return value, ok }
	inspect := func() map[string]*tenantScheduleApproval {
		return inspectTenantSchedulesWithReaders(map[string]tenantSettings{"a": a, "b": b}, "17", []string{"18"}, read, func(string, string) (*servicecredentials.ScheduleAnchorInventory, error) {
			return &servicecredentials.ScheduleAnchorInventory{}, nil
		})
	}
	if got := inspect(); got["a"].problem != "" || got["b"].problem != "" {
		t.Fatal("distinct keys rejected")
	}
	t.Setenv("ENV_ENCRYPTION_KEY", base64.URLEncoding.EncodeToString([]byte(strings.Repeat("q", 32))))
	for _, bad := range []string{a.APIKeys[0], b.ReadOnlyAPIKeys[0], a.IssuerKeys["ISSUER"], b.Encryption, strings.Repeat("q", 32), strings.Repeat("a", 32) + "\x00", "short"} {
		files["/root/key-b"] = bad
		if got := inspect(); got["a"].problem != "" || got["b"].problem == "" {
			t.Fatal("key reuse did not isolate the affected tenant")
		}
	}
	files["/root/key-b"] = files["/root/key-a"]
	if got := inspect(); got["a"].problem == "" || got["b"].problem == "" {
		t.Fatal("both key claimants must be disabled")
	}
	files["/root/key-b"] = strings.Repeat("t", 32)
	b.Schedule.Secrets["b"] = servicecredentials.ScheduleKeyLocation{Path: "/root/key-b", SignerGID: "43"}
	if got := inspect(); got["a"].problem == "" || got["b"].problem == "" {
		t.Fatal("distinct key bytes do not make a shared signer group safe")
	}
	for _, tc := range []struct {
		gid  string
		both bool
	}{
		{"17", true},  // Process-wide protected configuration group.
		{"18", false}, // Other service-private group.
		{"42", true},  // A's anchor group; B's is different.
	} {
		b.Schedule.AnchorGID = "41"
		b.Schedule.Secrets["b"] = servicecredentials.ScheduleKeyLocation{Path: "/root/key-b", SignerGID: tc.gid}
		if got := inspect(); (got["a"].problem != "") != tc.both || got["b"].problem == "" {
			t.Errorf("unexpected quarantine for synthetic group %s", tc.gid)
		}
	}
	b.Schedule = nil
	if got := inspect(); got["a"].problem != "" || got["b"] != nil {
		t.Fatal("unconfigured tenant must remain available")
	}
}
