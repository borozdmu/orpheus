package main

import (
	"strings"
	"testing"
)

func TestRunAuthorityInventoryIsolatesTenantCredentials(t *testing.T) {
	t.Setenv(schedulePrivateGroupsEnv, `["5556"]`)
	for _, tc := range []struct {
		name  string
		alter func(*runAuthoritySettings, *runAuthoritySettings, *tenantSettings)
		a, b  bool
	}{
		{"independent", nil, true, true},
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
			foreign := tenantSettings{Schedule: &tenantScheduleSettings{RunAuthority: &b}}
			if tc.alter != nil {
				tc.alter(&a, &b, &foreign)
			}
			settings := map[string]tenantSettings{"a": {Schedule: &tenantScheduleSettings{RunAuthority: &a}}, "b": foreign, "unconfigured": {}}
			got := inspectRunAuthority(settings, nil, "5555")
			if got["a"].valid != tc.a || got["b"].valid != tc.b || got["unconfigured"] != nil {
				t.Fatal("unexpected tenant approval")
			}
		})
	}
}
