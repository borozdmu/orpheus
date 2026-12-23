package main

import (
	"crypto/tls"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/runauthoritytls"
)

func TestRunAuthorityInventoryIsolatesTenantCredentials(t *testing.T) {
	t.Setenv(schedulePrivateGroupsEnv, `["5556"]`)
	for _, tc := range []struct {
		name  string
		alter func(*runAuthoritySettings, *runAuthoritySettings, *tenantSettings)
		a, b  bool
	}{
		{"independent", nil, true, true},
		{"missing TLS", func(a, _ *runAuthoritySettings, _ *tenantSettings) { a.TLS = runauthoritytls.ServerFiles{} }, false, true},
		{"wrong TLS name", func(a, _ *runAuthoritySettings, _ *tenantSettings) { a.TLS.ServerName = "*.example.invalid" }, false, true},
		{"shared client identity", func(a, b *runAuthoritySettings, _ *tenantSettings) { a.TLS.ClientName = b.TLS.ClientName }, false, false},
		{"shared key file", func(a, b *runAuthoritySettings, _ *tenantSettings) { b.TLS.KeyPath = a.TLS.KeyPath }, false, false},
		{"shared CA key material", func(a, b *runAuthoritySettings, _ *tenantSettings) { b.TLS.CAPath = "/copy" + a.TLS.CAPath }, false, false},
		{"request key reuse", func(a, b *runAuthoritySettings, _ *tenantSettings) { b.RequestKey = a.RequestKey }, false, false},
		{"opposite key role reuse", func(a, b *runAuthoritySettings, _ *tenantSettings) { b.ResponseKey = a.RequestKey }, false, false},
		{"same key for two roles", func(a, _ *runAuthoritySettings, _ *tenantSettings) { a.ResponseKey = a.RequestKey }, false, true},
		{"socket reuse", func(a, b *runAuthoritySettings, _ *tenantSettings) { b.SocketPath = a.SocketPath }, false, false},
		{"descriptor reuse", func(a, b *runAuthoritySettings, _ *tenantSettings) { b.SocketFDName = a.SocketFDName }, false, false},
		{"socket group reuse", func(a, b *runAuthoritySettings, _ *tenantSettings) { b.SocketGID = a.SocketGID }, false, false},
		{"core configuration group", func(a, _ *runAuthoritySettings, _ *tenantSettings) { a.SocketGID = "5555" }, false, true},
		{"unrelated private group", func(a, _ *runAuthoritySettings, _ *tenantSettings) { a.SocketGID = "5556" }, false, true},
		{"other tenant's API key", func(a, _ *runAuthoritySettings, tenant *tenantSettings) { tenant.APIKeys = []string{a.RequestKey} }, false, true},
		{"other tenant's issuer key", func(a, _ *runAuthoritySettings, tenant *tenantSettings) {
			tenant.IssuerKeys = map[string]string{"other": a.ResponseKey}
		}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := runAuthoritySettings{SocketPath: "/run/orpheus/a.sock", SocketGID: "5501", SocketFDName: "run-authority-a", RequestKey: strings.Repeat("12", 32), ResponseKey: strings.Repeat("22", 32)}
			b := runAuthoritySettings{SocketPath: "/run/orpheus/b.sock", SocketGID: "5502", SocketFDName: "run-authority-b", RequestKey: strings.Repeat("32", 32), ResponseKey: strings.Repeat("42", 32)}
			for tenant, cfg := range map[string]*runAuthoritySettings{"a": &a, "b": &b} {
				base := "/etc/orpheus/" + tenant
				cfg.TLS = runauthoritytls.ServerFiles{CAPath: base + "/ca", CertPath: base + "/cert", KeyPath: base + "/key", ClientCertFile: base + "/client", ServerName: tenant + ".core.test.invalid", ClientName: tenant + ".provider.test.invalid"}
			}
			foreign := tenantSettings{Schedule: &tenantScheduleSettings{RunAuthority: &b}}
			if tc.alter != nil {
				tc.alter(&a, &b, &foreign)
			}
			settings := map[string]tenantSettings{"a": {Schedule: &tenantScheduleSettings{RunAuthority: &a}}, "b": foreign, "unconfigured": {}}
			got := inspectRunAuthorityWithTLS(settings, nil, "5555", func(f runauthoritytls.ServerFiles, gid int) (*tls.Config, [][32]byte, [32]byte, error) {
				if gid != 5555 {
					t.Fatal("TLS keys must be readable by the trusted Core config group")
				}
				// Simulate key material read from differently named files; the
				// mandatory Linux fixture exercises actual root-owned credentials.
				return &tls.Config{}, [][32]byte{{f.CAPath[len(f.CAPath)-4]}, {f.ServerName[0], 1}, {f.ServerName[0], 2}}, [32]byte{}, nil
			})
			if got["a"].valid != tc.a || got["b"].valid != tc.b || got["unconfigured"] != nil {
				t.Fatal("unexpected tenant approval")
			}
		})
	}
}

func TestInvalidRunAuthorityBlockDoesNotPoisonOtherScheduleConfig(t *testing.T) {
	for _, block := range []string{
		`{"tls":{"unknown":true}}`, `{"tls":{"Server_Name":"a.core.test.invalid"}}`,
		`{"tls":{"ca_path":42}}`, `false`,
	} {
		var decoded tenantScheduleSettings
		data := []byte(`{"tenant_id":"first","run_authority":` + block + `}`)
		if err := jsonv2.Unmarshal(data, &decoded, jsonv2.RejectUnknownMembers(true)); err != nil {
			t.Fatal(err)
		}
		if decoded.TenantID != "first" || decoded.RunAuthority == nil || *decoded.RunAuthority != (runAuthoritySettings{}) {
			t.Fatal("incorrect optional authority failure scope")
		}
	}
}
