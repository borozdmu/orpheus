package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/httpserver"
	"github.com/orpheus-agents/orpheus/internal/secret"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestLegacyTenantSettingsCannotSelectScheduleAuthority(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"api_keys":["01234567890123456789012345678901"],"database_url":"synthetic-db","schedule":["/untrusted/schedule.json"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := loadTenant(dir)
	if err != nil || settings.Schedule != nil || len(settings.APIKeys) != 1 {
		t.Fatal("draft schedule data changed legacy authority or availability")
	}
}

func TestRealSharedTenantScheduleIsolation(t *testing.T) {
	dir, gid := os.Getenv("ORPHEUS_TEST_SCHEDULE_UNSAFE"), os.Getenv("ORPHEUS_TEST_SCHEDULE_GID")
	if dir == "" {
		t.Skip("requires synthetic root-owned CI files")
	}
	for _, name := range []string{"symlink", "wrong-tenant", "wrong-uid", "../a"} {
		if settings, err := readSharedScheduleSettings(dir, gid, name); err == nil || settings != nil {
			t.Fatalf("unsafe tenant config accepted: %s", name)
		}
	}
	base := map[string]tenantSettings{}
	for _, name := range []string{"a", "b", "c", "d", "e", "unconfigured"} {
		settings, err := readSharedScheduleSettings(dir, gid, name)
		if err != nil || (name == "unconfigured") != (settings == nil) {
			t.Fatalf("protected tenant fixture not available: %s: %v", name, err)
		}
		base[name] = tenantSettings{APIKeys: []string{strings.Repeat(name, 40)}, Schedule: settings}
	}
	pick := func(names ...string) map[string]tenantSettings {
		out := map[string]tenantSettings{"unconfigured": base["unconfigured"]}
		for _, name := range names {
			out[name] = base[name]
		}
		return out
	}
	for name, tc := range map[string]struct {
		input map[string]tenantSettings
		ready map[string]bool
	}{
		"operator ownership collision":          {pick("a", "b", "c"), map[string]bool{"c": true}},
		"distinct instances in same workspace":  {pick("a", "d", "c"), map[string]bool{"a": true, "c": true, "d": true}},
		"same instance different generations":   {pick("a", "e", "d"), map[string]bool{"d": true}},
		"missing key":                           {pick("a", "c"), map[string]bool{"a": true}},
		"signer group reuse within one tenant":  {pick("a", "c"), map[string]bool{"c": true}},
		"signer overlaps another tenant anchor": {pick("b", "c", "d"), map[string]bool{"d": true}},
		"key collision independent anchors":     {pick("a", "c"), map[string]bool{}},
	} {
		if name == "missing key" || name == "key collision independent anchors" {
			c := tc.input["c"]
			settings := *c.Schedule
			keyPath := filepath.Join(dir, "missing.key")
			if name == "key collision independent anchors" {
				keyPath = filepath.Join(dir, "ordinary.key")
			}
			key := settings.Secrets["healthy-key"]
			key.Path = keyPath
			settings.Secrets = map[string]servicecredentials.ScheduleKeyLocation{"healthy-key": key}
			c.Schedule = &settings
			tc.input["c"] = c
		}
		if name == "signer group reuse within one tenant" {
			a := tc.input["a"]
			settings := *a.Schedule
			ordinary, private := settings.Secrets["schedule-test-ordinary"], settings.Secrets["schedule-test-private"]
			private.SignerGID = ordinary.SignerGID
			settings.Secrets = map[string]servicecredentials.ScheduleKeyLocation{"schedule-test-ordinary": ordinary, "schedule-test-private": private}
			a.Schedule = &settings
			tc.input["a"] = a
		}
		if name == "signer overlaps another tenant anchor" {
			c := tc.input["c"]
			settings := *c.Schedule
			key := settings.Secrets["healthy-key"]
			key.SignerGID = tc.input["b"].Schedule.AnchorGID
			settings.Secrets = map[string]servicecredentials.ScheduleKeyLocation{"healthy-key": key}
			c.Schedule = &settings
			tc.input["c"] = c
		}
		t.Run(name, func(t *testing.T) {
			approved := inspectTenantSchedules(tc.input, gid)
			routes := tenantRoutes{}
			for tenant, conf := range tc.input {
				settings := config.DefaultSettings()
				settings.PublicAPIKeys = conf.APIKeys
				cipher, err := secret.New(base64.URLEncoding.EncodeToString(make([]byte, 32)))
				if err != nil {
					t.Fatal(err)
				}
				provider := servicecredentials.Config{Protocol: agentcontract.Version, Endpoint: "https://issuer.invalid/issue", SecretEnv: "ISSUER", AudienceEndpoint: "https://connector.invalid/confirm", AudienceSecretEnv: "OWNER", TokenFile: "~/.kord/run.token"}
				s := &store.Store{Settings: settings, Cipher: cipher, Profiles: config.Profiles{Templates: map[string]config.Template{tenant: {Description: new(tenant)}}, Profiles: map[string]config.Profile{"default": {}}, Services: map[string]config.Service{"kord": {Provider: &provider}}}}
				configureSchedule(s, tenant, conf.Schedule, approved[tenant])
				if s.Schedule.Ready() != tc.ready[tenant] {
					t.Fatalf("incorrect schedule capability for %s", tenant)
				}
				handler, err := httpserver.Handler(s, t.Context())
				if err != nil {
					t.Fatal(err)
				}
				routes[sha256.Sum256([]byte(conf.APIKeys[0]))] = handler
			}
			for tenant, conf := range tc.input {
				req := httptest.NewRequest(http.MethodGet, "/api/v1/templates?tenant=other", nil)
				req.Header.Set("Authorization", "Bearer "+conf.APIKeys[0])
				req.Header.Set("X-Tenant", "other")
				w := httptest.NewRecorder()
				routes.ServeHTTP(w, req)
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"`+tenant+`"`) {
					t.Fatalf("ordinary authenticated route unavailable or wrong for %s: %d %s", tenant, w.Code, w.Body)
				}
			}
		})
	}
}
