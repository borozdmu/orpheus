package main

import (
	"strings"
	"testing"
)

func TestWorkerScheduleSchemaCannotReadAuthorityKeys(t *testing.T) {
	valid := `{"tenant_id":"tenant","anchor_file":"/operator/anchor.json","anchor_gid":"6101","api_credential_gid":"6102","schedule_key_files":{"first":{"path":"/operator/signer.key","signer_gid":"6103"}},"agent_profiles":{"agent":"default"}}`
	if settings, err := parseWorkerScheduleSettings([]byte(valid), "tenant", 6100, 6100, []int{6101, 6103}); err != nil || settings.RunAuthority != nil {
		t.Fatalf("verification-only worker configuration rejected: %v", err)
	}
	for _, field := range []string{`"run_authority":null`, `"request_key_hex":"fixture"`, `"tls_key_path":"/operator/api.key"`, `"issuer_secret":"fixture"`, `"secrets":{}`, `"api_credential_gid":"6104"`} {
		raw := strings.TrimSuffix(valid, "}") + "," + field + "}"
		if _, err := parseWorkerScheduleSettings([]byte(raw), "tenant", 6100, 6100, []int{6101, 6103}); err == nil {
			t.Fatalf("worker accepted API authority field: %s", field)
		}
	}
	for _, tc := range []struct {
		file, primary int
		members       []int
	}{
		{6102, 6100, nil}, {6100, 6102, nil}, {6100, 6100, []int{6101, 6102}},
	} {
		if _, err := parseWorkerScheduleSettings([]byte(valid), "tenant", tc.file, tc.primary, tc.members); err == nil {
			t.Fatal("worker can access API credential group")
		}
	}
	for _, gid := range []string{"6101", "6103"} {
		bad := strings.Replace(valid, `"api_credential_gid":"6102"`, `"api_credential_gid":"`+gid+`"`, 1)
		if _, err := parseWorkerScheduleSettings([]byte(bad), "tenant", 6100, 6100, nil); err == nil {
			t.Fatal("worker can read API group as an anchor or signer group")
		}
	}
}
