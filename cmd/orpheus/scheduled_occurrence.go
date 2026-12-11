package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/orpheus-agents/orpheus/internal/httpserver"
	"github.com/orpheus-agents/orpheus/internal/operatorfile"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store"
)

type occurrenceSocketSettings struct {
	SocketPath   string `json:"socket_path"`
	SocketGID    string `json:"socket_gid"`
	SocketFDName string `json:"socket_fd_name"`
	RequestKey   string `json:"request_key_hex"`
	ResponseKey  string `json:"response_key_hex"`
}

type occurrenceSettings struct {
	Tenant           httpserver.OccurrenceTenant `json:"tenant"`
	Space            occurrenceSocketSettings    `json:"space"`
	Box              *occurrenceSocketSettings   `json:"box"`
	IntentKey        string                      `json:"intent_key_hex"`
	OtherPrivateGIDs []string                    `json:"other_private_gids"`
}

func readOccurrenceSettings(path, gid, tenant string) (*occurrenceSettings, error) {
	group, err := operatorfile.Group(gid)
	if err != nil {
		return nil, err
	}
	raw, err := operatorfile.Read(path, group, 1, 1<<20)
	if err != nil {
		return nil, err
	}
	var cfg occurrenceSettings
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || cfg.Tenant.TenantID != tenant {
		return nil, errors.New("invalid tenant occurrence configuration")
	}
	return &cfg, nil
}

func sharedOccurrenceSettings(root, gid, tenant string) (*occurrenceSettings, error) {
	if root == "" && gid == "" {
		return nil, nil
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" || filepath.Base(tenant) != tenant || tenant == "." || tenant == ".." {
		return nil, errors.New("invalid occurrence configuration location")
	}
	s, err := readOccurrenceSettings(filepath.Join(root, tenant, "occurrences.json"), gid, tenant)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return s, err
}

const occurrencePrivateGIDsEnv = "ORPHEUS_OCCURRENCE_OTHER_PRIVATE_GIDS"

func canonicalOccurrenceGroups(groups []string) ([]string, bool) {
	if groups == nil {
		return nil, false
	}
	ordered := slices.Clone(groups)
	slices.Sort(ordered)
	for i, group := range ordered {
		if _, err := operatorfile.Group(group); err != nil || (i > 0 && group == ordered[i-1]) {
			return nil, false
		}
	}
	return ordered, true
}

// Check every claim even when another field in the same file is invalid. No
// collision may leave another claimant enabled. Known interactive/issuer and
// schedule keys are reserved, not reusable for a new occurrence purpose.
func inspectOccurrences(tenants map[string]tenantSettings, cfgs map[string]*occurrenceSettings, gid string) map[string]bool {
	valid := make(map[string]bool)
	var launchGroups []string
	if json.Unmarshal([]byte(os.Getenv(occurrencePrivateGIDsEnv)), &launchGroups) != nil {
		return valid
	}
	launchGroups, ok := canonicalOccurrenceGroups(launchGroups)
	if !ok {
		return valid
	}
	reserved := make(map[string]bool)
	groupOwners := map[string]string{}
	fingerprint := func(key string) string {
		sum := servicecredentials.ScheduleSecretFingerprint(key)
		return "key:" + string(sum[:])
	}
	reserveKey := func(key string) {
		if key == "" {
			return
		}
		reserved[fingerprint(key)] = true
		if k, ok := authorityKey(key); ok {
			reserved[fingerprint(string(k[:]))] = true
		}
		if raw, err := base64.URLEncoding.DecodeString(key); err == nil && len(raw) == 32 {
			reserved[fingerprint(string(raw))] = true
		}
	}
	reserved["group:"+gid] = true
	for _, group := range launchGroups {
		reserved["group:"+group] = true
	}
	for _, env := range []string{"ORPHEUS_SCHEDULE_CONFIG_GID", "ORPHEUS_SHARED_SCHEDULE_CONFIG_GID"} {
		reserved["group:"+os.Getenv(env)] = true
	}
	for _, entry := range os.Environ() {
		_, v, _ := strings.Cut(entry, "=")
		reserveKey(v)
	}
	for _, name := range []string{"PUBLIC_API_KEYS", "READ_ONLY_API_KEYS"} {
		var entries []string
		if json.Unmarshal([]byte(os.Getenv(name)), &entries) == nil {
			for _, v := range entries {
				reserveKey(v)
			}
		}
	}
	for _, t := range tenants {
		for _, v := range slices.Concat(t.APIKeys, t.ReadOnlyAPIKeys) {
			reserveKey(v)
		}
		for _, v := range t.IssuerKeys {
			reserveKey(v)
		}
		reserveKey(t.Encryption)
		if t.Schedule == nil {
			continue
		}
		reserved["group:"+t.Schedule.AnchorGID] = true
		for _, k := range t.Schedule.Secrets {
			reserved["group:"+k.SignerGID] = true
			if raw, ok := servicecredentials.ReadScheduleKeyFile(k.Path, k.SignerGID); ok {
				reserveKey(raw)
			}
		}
		if a := t.Schedule.RunAuthority; a != nil {
			for _, value := range []string{"socket:" + a.SocketPath, "fd:" + a.SocketFDName, "group:" + a.SocketGID} {
				reserved[value] = true
			}
			reserveKey(a.RequestKey)
			reserveKey(a.ResponseKey)
		}
	}
	claim := func(tenant, value string) {
		if reserved[value] {
			valid[tenant] = false
		}
		if prior, ok := groupOwners[value]; ok {
			valid[tenant], valid[prior] = false, false
		}
		groupOwners[value] = tenant
	}
	identityOwners := map[string]string{}
	claimIdentity := func(name, identity string) {
		if prior, ok := identityOwners[identity]; ok && prior != name {
			valid[name], valid[prior] = false, false
		}
		identityOwners[identity] = name
	}
	for name, cfg := range cfgs {
		if cfg == nil {
			continue
		}
		protectedGroups, verified := canonicalOccurrenceGroups(cfg.OtherPrivateGIDs)
		valid[name] = verified && slices.Equal(protectedGroups, launchGroups)
		for _, binding := range cfg.Tenant.Enrollments {
			// One Space deployment/epoch can serve many independent Core tenants.
			claimIdentity(name, "schedule:"+cfg.Tenant.SpaceDeploymentID+":"+binding.ScheduleID)
			claimIdentity(name, "instance:"+binding.WorkspaceID+":"+binding.InstanceID)
			claimIdentity(name, "generation:"+binding.GenerationID)
			claimIdentity(name, "operator:"+binding.OperatorBindingID)
			claimIdentity(name, "registration:"+binding.RegistrationID)
		}
		keys := []string{cfg.IntentKey}
		for _, s := range []*occurrenceSocketSettings{&cfg.Space, cfg.Box} {
			if s == nil {
				continue
			}
			_, gidErr := operatorfile.Group(s.SocketGID)
			if gidErr != nil || !filepath.IsAbs(s.SocketPath) || filepath.Clean(s.SocketPath) != s.SocketPath || !authorityFDName.MatchString(s.SocketFDName) {
				valid[name] = false
			}
			claim(name, "socket:"+s.SocketPath)
			claim(name, "fd:"+s.SocketFDName)
			claim(name, "group:"+s.SocketGID)
			keys = append(keys, s.RequestKey, s.ResponseKey)
		}
		for _, encoded := range keys {
			k, ok := authorityKey(encoded)
			if !ok || reserved[fingerprint(encoded)] {
				valid[name] = false
				continue
			}
			claim(name, fingerprint(string(k[:])))
		}
	}
	return valid
}

func configureOccurrences(s *store.Store, tenant string, cfg *occurrenceSettings, approved bool) []*privateServer {
	if cfg == nil {
		return nil
	}
	if !approved || !cfg.Tenant.Valid(s) {
		slog.Warn("Scheduled occurrence configuration unavailable", "tenant", tenant)
		return nil
	}
	var endpoints []*privateServer
	build := func(c occurrenceSocketSettings, terminal bool) {
		listener, err := runAuthorityListener(runAuthoritySettings{SocketPath: c.SocketPath, SocketGID: c.SocketGID, SocketFDName: c.SocketFDName})
		if err != nil {
			slog.Warn("Scheduled occurrence socket unavailable", "tenant", tenant, "terminal_verifier", terminal)
			return
		}
		request, _ := authorityKey(c.RequestKey)
		response, _ := authorityKey(c.ResponseKey)
		var handler http.Handler
		if terminal {
			handler = httpserver.ScheduledOccurrenceTerminalHandler(s, cfg.Tenant, request, response)
		} else {
			intent, _ := authorityKey(cfg.IntentKey)
			handler = httpserver.ScheduledOccurrenceHandler(s, cfg.Tenant, intent, request, response)
		}
		endpoints = append(endpoints, &privateServer{tenant: tenant, listener: listener, server: &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096}})
	}
	build(cfg.Space, false)
	if cfg.Box != nil {
		build(*cfg.Box, true)
	}
	return endpoints
}

func configureSingleTenantOccurrences(s *store.Store) []*privateServer {
	path, gid := os.Getenv("ORPHEUS_OCCURRENCE_CONFIG_FILE"), os.Getenv("ORPHEUS_OCCURRENCE_CONFIG_GID")
	if path == "" && gid == "" {
		return nil
	}
	const tenant = "single"
	cfg, err := readOccurrenceSettings(path, gid, tenant)
	if err != nil {
		slog.Warn("Scheduled occurrence configuration unavailable", "tenant", tenant)
		return nil
	}
	t := tenantSettings{APIKeys: s.Settings.PublicAPIKeys, ReadOnlyAPIKeys: s.Settings.ReadOnlyAPIKeys, Encryption: s.Settings.EnvEncryptionKey}
	schedulePath, scheduleGID := os.Getenv("ORPHEUS_SCHEDULE_CONFIG_FILE"), os.Getenv("ORPHEUS_SCHEDULE_CONFIG_GID")
	if schedulePath != "" && scheduleGID != "" {
		t.Schedule, _ = readTenantScheduleSettings(schedulePath, scheduleGID, "")
	}
	approved := inspectOccurrences(map[string]tenantSettings{tenant: t}, map[string]*occurrenceSettings{tenant: cfg}, gid)
	return configureOccurrences(s, tenant, cfg, approved[tenant])
}
