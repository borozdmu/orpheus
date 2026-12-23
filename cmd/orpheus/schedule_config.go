package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/operatorfile"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store"
)

type tenantScheduleSettings struct {
	RunAuthority *runAuthoritySettings                             `json:"run_authority"`
	TenantID     string                                            `json:"tenant_id"`
	AnchorFile   string                                            `json:"anchor_file"`
	AnchorGID    string                                            `json:"anchor_gid"`
	Secrets      map[string]servicecredentials.ScheduleKeyLocation `json:"secrets"`
	Profiles     map[string]string                                 `json:"agent_profiles"`
}

type tenantScheduleApproval struct {
	anchor  *servicecredentials.ScheduleAnchorInventory
	keys    map[string][sha256.Size]byte
	problem string
}

const schedulePrivateGroupsEnv = "ORPHEUS_SCHEDULE_PRIVATE_GIDS"

// The runtime supervisor must declare its other service-private groups, or
// explicitly confirm an empty list. This is launch metadata, not request data.
func schedulePrivateGroups(configGID, raw string) ([]string, error) {
	invalid := errors.New("schedule private group inventory unavailable")
	if _, err := operatorfile.Group(configGID); err != nil {
		return nil, invalid
	}
	var groups []string
	if json.Unmarshal([]byte(raw), &groups) != nil || groups == nil {
		return nil, invalid
	}
	for _, group := range groups {
		if _, err := operatorfile.Group(group); err != nil {
			return nil, invalid
		}
	}
	return groups, nil
}

// The supervisor alone sees the inventory for every tenant. A failure only
// disables schedule admission for its owner; collisions taint all claimants.
func inspectTenantSchedules(tenants map[string]tenantSettings, configGID string) map[string]*tenantScheduleApproval {
	privateGroups, err := schedulePrivateGroups(configGID, os.Getenv(schedulePrivateGroupsEnv))
	if err != nil {
		approvals := make(map[string]*tenantScheduleApproval)
		for name, tenant := range tenants {
			if tenant.Schedule != nil {
				approvals[name] = &tenantScheduleApproval{problem: "schedule private group inventory unavailable"}
			}
		}
		return approvals
	}
	return inspectTenantSchedulesWithReaders(tenants, configGID, privateGroups, servicecredentials.ReadScheduleKeyFile, servicecredentials.ReadScheduleAnchorInventory)
}

func inspectTenantSchedulesWithReaders(tenants map[string]tenantSettings, configGID string, privateGroups []string, readKey func(string, string) (string, bool), readAnchor func(string, string) (*servicecredentials.ScheduleAnchorInventory, error)) map[string]*tenantScheduleApproval {
	reserved := make(map[[sha256.Size]byte]bool)
	reserve := func(value string) {
		if value != "" {
			reserved[servicecredentials.ScheduleSecretFingerprint(value)] = true
		}
	}
	reserveEncryption := func(key string) {
		reserve(key)
		if decoded, err := base64.URLEncoding.DecodeString(key); err == nil {
			reserve(string(decoded))
		}
	}
	// Also screen raw process environment values (including issuer and sandbox
	// allowlisted values). Split known structured API/encryption configuration.
	for _, entry := range os.Environ() {
		_, value, _ := strings.Cut(entry, "=")
		reserve(value)
	}
	for _, name := range []string{"PUBLIC_API_KEYS", "READ_ONLY_API_KEYS"} {
		var keys []string
		if json.Unmarshal([]byte(os.Getenv(name)), &keys) == nil {
			for _, key := range keys {
				reserve(key)
			}
		}
	}
	reserveEncryption(os.Getenv("ENV_ENCRYPTION_KEY"))
	for _, t := range tenants {
		for _, value := range slices.Concat(t.APIKeys, t.ReadOnlyAPIKeys) {
			reserve(value)
		}
		reserveEncryption(t.Encryption)
		for _, value := range t.IssuerKeys {
			reserve(value)
		}
	}
	approved := make(map[string]*tenantScheduleApproval)
	anchorGroupOwners := make(map[string][]*tenantScheduleApproval)
	for name, t := range tenants {
		if t.Schedule == nil {
			continue
		}
		a := &tenantScheduleApproval{keys: make(map[string][sha256.Size]byte)}
		approved[name] = a
		if _, err := operatorfile.Group(t.Schedule.AnchorGID); err == nil {
			anchorGroupOwners[t.Schedule.AnchorGID] = append(anchorGroupOwners[t.Schedule.AnchorGID], a)
		}
	}
	fingerprintOwner := make(map[[sha256.Size]byte]*tenantScheduleApproval)
	pathOwner := make(map[string]*tenantScheduleApproval)
	signerGroupOwner := make(map[string]*tenantScheduleApproval)
	bindingOwner := make(map[string]*tenantScheduleApproval)
	generationOwner := make(map[string]*tenantScheduleApproval)
	instanceOwner := make(map[[2]string]*tenantScheduleApproval)
	for name, t := range tenants {
		sc := t.Schedule
		if sc == nil {
			continue
		}
		a := approved[name]
		if len(sc.Secrets) == 0 || len(sc.Profiles) == 0 {
			a.problem = "invalid schedule configuration"
		}
		// Check each safe readable file even if another setting is already bad:
		// a second claimant must not leave the first one approved.
		if anchor, err := readAnchor(sc.AnchorFile, sc.AnchorGID); err != nil {
			a.problem = "operator anchor unavailable"
		} else {
			a.anchor = anchor
			claim := func(owners map[string]*tenantScheduleApproval, id string) {
				if owner := owners[id]; owner != nil && owner != a {
					a.problem, owner.problem = "operator identity collision", "operator identity collision"
				}
				owners[id] = a
			}
			for _, owner := range anchor.Owners() {
				claim(bindingOwner, owner.OperatorBindingID)
				claim(generationOwner, owner.GenerationID)
				// The same workspace may legitimately have agents in distinct Core
				// tenants; only its exact instance belongs to a single tenant.
				instance := [2]string{owner.WorkspaceID, owner.InstanceID}
				if other := instanceOwner[instance]; other != nil && other != a {
					a.problem, other.problem = "workspace instance ownership collision", "workspace instance ownership collision"
				}
				instanceOwner[instance] = a
			}
		}
		for id, file := range sc.Secrets {
			path := file.Path
			if _, err := operatorfile.Group(file.SignerGID); err != nil {
				a.problem = "invalid dedicated schedule signer group"
				continue
			}
			if owner := signerGroupOwner[file.SignerGID]; owner != nil {
				a.problem, owner.problem = "schedule signer group reused", "schedule signer group reused"
			}
			signerGroupOwner[file.SignerGID] = a
			if !servicecredentials.ValidScheduleKeyID(id) || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == sc.AnchorFile {
				a.problem = "invalid schedule key file configuration"
				continue
			}
			if owner := pathOwner[path]; owner != nil {
				a.problem, owner.problem = "schedule key path collision", "schedule key path collision"
			}
			pathOwner[path] = a
			value, ok := readKey(path, file.SignerGID)
			if !ok || len(value) < 32 {
				a.problem = "schedule key unavailable"
				continue
			}
			hash := servicecredentials.ScheduleSecretFingerprint(value)
			if owner := fingerprintOwner[hash]; owner != nil {
				a.problem, owner.problem = "schedule key reuse", "schedule key reuse"
			}
			if reserved[hash] {
				a.problem = "schedule key reuse"
			}
			fingerprintOwner[hash], a.keys[path] = a, hash
		}
	}
	// Evaluate this after collecting every group: an unrelated branch of
	// validation (e.g. missing key) must not mask a collision with its claim.
	for group, signer := range signerGroupOwner {
		for _, anchor := range anchorGroupOwners[group] {
			signer.problem, anchor.problem = "signer group overlaps a private group", "signer group overlaps a private group"
		}
		if group == configGID {
			// Every configured tenant's metadata is readable by this group.
			for _, owner := range approved {
				owner.problem = "signer group overlaps the schedule configuration group"
			}
		} else if slices.Contains(privateGroups, group) {
			signer.problem = "signer group overlaps a private group"
		}
	}
	return approved
}

func configureSchedule(s *store.Store, name string, settings *tenantScheduleSettings, approved *tenantScheduleApproval) {
	if settings == nil {
		return
	}
	warn := func(reason string) {
		slog.Warn("Tenant schedule admission unavailable", "tenant", name, "reason", reason)
	}
	if approved == nil {
		warn("schedule inventory missing")
		return
	}
	if approved.problem != "" {
		warn(approved.problem)
		return
	}
	for _, name := range settings.Profiles {
		if _, ok := s.Profiles.Profiles[name]; !ok {
			warn("operator configuration did not validate")
			return
		}
	}
	kord := s.Profiles.Services["kord"]
	if s.Cipher == nil || !slices.ContainsFunc([]*servicecredentials.Config{kord.Provider, kord.AssignmentProvider}, func(c *servicecredentials.Config) bool {
		return c != nil && c.Protocol == agentcontract.Version && c.Validate() == nil
	}) {
		warn("operator configuration did not validate")
		return
	}
	v, err := servicecredentials.NewScheduleVerifier(approved.anchor, settings.Secrets, settings.Profiles, approved.keys)
	if err != nil {
		warn("operator configuration did not validate")
		return
	}
	s.Schedule = v
}

// readTenantScheduleSettings is separate from the legacy tenant settings
// decoder. Only bytes from a protected file may grant schedule authority.
func readTenantScheduleSettings(path, gid, tenant string) (*tenantScheduleSettings, error) {
	invalid := errors.New("invalid protected schedule configuration")
	group, err := operatorfile.Group(gid)
	if err != nil {
		return nil, invalid
	}
	raw, err := operatorfile.Read(path, group, 1, 65536)
	if err != nil {
		return nil, err
	}
	var settings tenantScheduleSettings
	if jsonv2.Unmarshal(raw, &settings, jsonv2.RejectUnknownMembers(true)) != nil || settings.TenantID != tenant {
		return nil, invalid
	}
	return &settings, nil
}

func readSharedScheduleSettings(root, gid, tenant string) (*tenantScheduleSettings, error) {
	if root == "" && gid == "" {
		return nil, nil
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" || tenant == "" || tenant == "." || tenant == ".." || filepath.Base(tenant) != tenant {
		return nil, errors.New("invalid shared schedule configuration location")
	}
	settings, err := readTenantScheduleSettings(filepath.Join(root, tenant, "schedule.json"), gid, tenant)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return settings, err
}

// A worker authority file has no fields for API bearer, server/client TLS,
// request/response MAC, issuer credentials or API listener configuration.
type workerScheduleSettings struct {
	TenantID   string                                            `json:"tenant_id"`
	AnchorFile string                                            `json:"anchor_file"`
	AnchorGID  string                                            `json:"anchor_gid"`
	APIGroup   string                                            `json:"api_credential_gid"`
	Keys       map[string]servicecredentials.ScheduleKeyLocation `json:"schedule_key_files"`
	Profiles   map[string]string                                 `json:"agent_profiles"`
}

func parseWorkerScheduleSettings(raw []byte, tenant string, workerGID, primaryGID int, groups []int) (*tenantScheduleSettings, error) {
	unavailable := errors.New("invalid protected worker schedule enrollment")
	var cfg workerScheduleSettings
	if jsonv2.Unmarshal(raw, &cfg, jsonv2.RejectUnknownMembers(true)) != nil || cfg.TenantID != tenant || cfg.AnchorFile == "" || len(cfg.Keys) == 0 || len(cfg.Profiles) == 0 {
		return nil, unavailable
	}
	apiGID, err := operatorfile.Group(cfg.APIGroup)
	if err != nil || apiGID == workerGID || apiGID == primaryGID || slices.Contains(groups, apiGID) {
		return nil, unavailable
	}
	if cfg.AnchorGID == cfg.APIGroup {
		return nil, unavailable
	}
	for _, key := range cfg.Keys {
		if key.SignerGID == cfg.APIGroup {
			return nil, unavailable
		}
	}
	return &tenantScheduleSettings{TenantID: cfg.TenantID, AnchorFile: cfg.AnchorFile, AnchorGID: cfg.AnchorGID, Secrets: cfg.Keys, Profiles: cfg.Profiles}, nil
}

func readWorkerScheduleSettings(path, gid, tenant string) (*tenantScheduleSettings, error) {
	group, err := operatorfile.Group(gid)
	if err != nil {
		return nil, err
	}
	raw, err := operatorfile.Read(path, group, 1, 65536)
	if err != nil {
		return nil, err
	}
	groups, err := os.Getgroups()
	if err != nil {
		return nil, err
	}
	return parseWorkerScheduleSettings(raw, tenant, group, os.Getegid(), groups)
}

// A worker can independently recheck its one enrolled tenant. It does not
// open the Provider authority listener or load any of that client's TLS keys.
func configureWorkerSchedule(s *store.Store) {
	path, gid := os.Getenv("ORPHEUS_WORKER_SCHEDULE_CONFIG_FILE"), os.Getenv("ORPHEUS_WORKER_SCHEDULE_CONFIG_GID")
	if path == "" && gid == "" {
		return
	}
	tenant := os.Getenv("ORPHEUS_WORKER_SCHEDULE_CONFIG_TENANT")
	settings, err := readWorkerScheduleSettings(path, gid, tenant)
	if err != nil {
		slog.Warn("Worker schedule verification unavailable: invalid protected enrollment")
		return
	}
	tenants := map[string]tenantSettings{tenant: {APIKeys: s.Settings.PublicAPIKeys, ReadOnlyAPIKeys: s.Settings.ReadOnlyAPIKeys, Encryption: s.Settings.EnvEncryptionKey, Schedule: settings}}
	configureSchedule(s, tenant, settings, inspectTenantSchedules(tenants, gid)[tenant])
}

// Workers do not call this function. Only config metadata (never a key value)
// may come from the process environment.
func configureSingleTenantSchedule(s *store.Store) *privateServer {
	path, gid := os.Getenv("ORPHEUS_SCHEDULE_CONFIG_FILE"), os.Getenv("ORPHEUS_SCHEDULE_CONFIG_GID")
	if path == "" && gid == "" {
		return nil
	}
	settings, err := readTenantScheduleSettings(path, gid, "")
	if err != nil {
		slog.Warn("Schedule admission unavailable: operator configuration did not validate")
		return nil
	}
	const tenant = "single"
	tenants := map[string]tenantSettings{tenant: {APIKeys: s.Settings.PublicAPIKeys, ReadOnlyAPIKeys: s.Settings.ReadOnlyAPIKeys, Encryption: s.Settings.EnvEncryptionKey, Schedule: settings}}
	approved := inspectTenantSchedules(tenants, gid)
	configureSchedule(s, tenant, settings, approved[tenant])
	return configureRunAuthority(s, tenant, inspectRunAuthority(tenants, approved, gid)[tenant])
}
