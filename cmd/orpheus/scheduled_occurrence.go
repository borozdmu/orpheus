package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/orpheus-agents/orpheus/internal/httpserver"
	"github.com/orpheus-agents/orpheus/internal/operatorfile"
	"github.com/orpheus-agents/orpheus/internal/runauthoritytls"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store"
)

type occurrenceSocketSettings struct {
	SocketPath   string                      `json:"socket_path"`
	SocketGID    string                      `json:"socket_gid"`
	SocketFDName string                      `json:"socket_fd_name"`
	RequestKey   string                      `json:"request_key_hex"`
	ResponseKey  string                      `json:"response_key_hex"`
	PeerUID      string                      `json:"peer_uid"`
	TLS          runauthoritytls.ServerFiles `json:"tls"`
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
	if jsonv2.Unmarshal(raw, &cfg, jsonv2.RejectUnknownMembers(true)) != nil || cfg.Tenant.TenantID != tenant {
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
type occurrenceApproval struct {
	valid      bool
	space, box *tls.Config
}

func inspectOccurrences(tenants map[string]tenantSettings, cfgs map[string]*occurrenceSettings, gid, scheduleGID string) map[string]occurrenceApproval {
	return inspectOccurrencesWithTLS(tenants, cfgs, gid, scheduleGID, runauthoritytls.ReadServer)
}

func inspectOccurrencesWithTLS(tenants map[string]tenantSettings, cfgs map[string]*occurrenceSettings, gid, scheduleGID string, readTLS func(runauthoritytls.ServerFiles, int) (*tls.Config, [][32]byte, error)) map[string]occurrenceApproval {
	credentialGID, err := operatorfile.Group(gid)
	if err != nil {
		return nil
	}
	providerGID, providerGIDErr := operatorfile.Group(scheduleGID)
	approvals := make(map[string]occurrenceApproval)
	valid := make(map[string]bool)
	var launchGroups []string
	if json.Unmarshal([]byte(os.Getenv(occurrencePrivateGIDsEnv)), &launchGroups) != nil {
		return nil
	}
	launchGroups, ok := canonicalOccurrenceGroups(launchGroups)
	if !ok {
		return nil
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
			for _, path := range a.TLS.Paths() {
				reserved["path:"+path] = true
			}
			for _, name := range []string{a.TLS.ServerName, a.TLS.ClientName} {
				reserved["tls-name:"+name] = true
			}
			if a.TLS.Valid() && providerGIDErr == nil {
				if _, keys, err := readTLS(a.TLS, providerGID); err == nil {
					for _, key := range keys {
						reserved["tls-key:"+string(key[:])] = true
					}
				}
			}
			for _, value := range []string{"path:" + a.SocketPath, "fd:" + a.SocketFDName, "group:" + a.SocketGID} {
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
		approval := occurrenceApproval{}
		for i, s := range []*occurrenceSocketSettings{&cfg.Space, cfg.Box} {
			if s == nil {
				continue
			}
			_, gidErr := operatorfile.Group(s.SocketGID)
			_, uidErr := operatorfile.Group(s.PeerUID) // Same canonical non-root numeric representation.
			if gidErr != nil || uidErr != nil || !filepath.IsAbs(s.SocketPath) || filepath.Clean(s.SocketPath) != s.SocketPath || !authorityFDName.MatchString(s.SocketFDName) {
				valid[name] = false
			}
			claim(name, "path:"+s.SocketPath)
			claim(name, "fd:"+s.SocketFDName)
			claim(name, "group:"+s.SocketGID)
			for _, path := range s.TLS.Paths() {
				if path != "" {
					claim(name, "path:"+path)
				}
			}
			for _, tlsName := range []string{s.TLS.ServerName, s.TLS.ClientName} {
				if tlsName != "" {
					claim(name, "tls-name:"+tlsName)
				}
			}
			if !s.TLS.Valid() {
				valid[name] = false
			} else {
				config, spki, err := readTLS(s.TLS, credentialGID)
				if err != nil || config == nil || len(spki) != 3 {
					valid[name] = false
				} else {
					for _, key := range spki {
						claim(name, "tls-key:"+string(key[:]))
					}
					if i == 0 {
						approval.space = config
					} else {
						approval.box = config
					}
				}
			}
			keys = append(keys, s.RequestKey, s.ResponseKey)
		}
		approvals[name] = approval
		for _, encoded := range keys {
			k, ok := authorityKey(encoded)
			if !ok || reserved[fingerprint(encoded)] {
				valid[name] = false
				continue
			}
			claim(name, fingerprint(string(k[:])))
		}
	}
	for name, approval := range approvals {
		approval.valid = valid[name]
		if !approval.valid {
			approval.space, approval.box = nil, nil
		}
		approvals[name] = approval
	}
	return approvals
}

func configureOccurrences(s *store.Store, tenant string, cfg *occurrenceSettings, approved occurrenceApproval) []*privateServer {
	if cfg == nil {
		return nil
	}
	if !approved.valid || approved.space == nil || (cfg.Box != nil && approved.box == nil) || !cfg.Tenant.Valid(s) {
		slog.Warn("Scheduled occurrence configuration unavailable", "tenant", tenant)
		return nil
	}
	var endpoints []*privateServer
	build := func(c occurrenceSocketSettings, pin *tls.Config, terminal bool) {
		listener, err := runAuthorityListener(runAuthoritySettings{SocketPath: c.SocketPath, SocketGID: c.SocketGID, SocketFDName: c.SocketFDName})
		if err != nil {
			slog.Warn("Scheduled occurrence socket unavailable", "tenant", tenant, "terminal_verifier", terminal)
			return
		}
		uid, err := operatorfile.Group(c.PeerUID)
		if err != nil {
			_ = listener.Close()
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
		endpoints = append(endpoints, newOccurrencePrivateServer(tenant, listener, uint32(uid), pin, handler))
	}
	build(cfg.Space, approved.space, false)
	if cfg.Box != nil {
		build(*cfg.Box, approved.box, true)
	}
	return endpoints
}

func newOccurrencePrivateServer(tenant string, raw net.Listener, uid uint32, policy *tls.Config, handler http.Handler) *privateServer {
	return &privateServer{tenant: tenant, listener: tls.NewListener(occurrencePeerListener{Listener: raw, uid: uid}, policy), server: &http.Server{
		Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
	}}
}

// Check the accepted socket's actual client UID, not the listener creator's
// UID reported to clients by Linux socket activation. This is supplementary
// to the certificate possession check, not a way to bypass TLS.
type occurrencePeerListener struct {
	net.Listener
	uid uint32
}

func (l occurrencePeerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if occurrencePeerUID(c, l.uid) {
			return c, nil
		}
		_ = c.Close()
	}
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
	approved := inspectOccurrences(map[string]tenantSettings{tenant: t}, map[string]*occurrenceSettings{tenant: cfg}, gid, scheduleGID)
	return configureOccurrences(s, tenant, cfg, approved[tenant])
}
