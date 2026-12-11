package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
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
	AnchorFile string            `json:"anchor_file"`
	AnchorGID  string            `json:"anchor_gid"`
	Secrets    map[string]string `json:"secrets"`
	Profiles   map[string]string `json:"agent_profiles"`
}

// The supervisor alone sees the inventory for every tenant. The eventual
// Store verifier holds only the fingerprints and paths for its own keys.
func validateTenantScheduleSecrets(tenants []tenantSettings) (map[string][sha256.Size]byte, error) {
	return validateTenantScheduleSecretsWithReader(tenants, servicecredentials.ReadScheduleKeyFile)
}

func validateTenantScheduleSecretsWithReader(tenants []tenantSettings, read func(string, string) (string, bool)) (map[string][sha256.Size]byte, error) {
	if !slices.ContainsFunc(tenants, func(t tenantSettings) bool { return t.Schedule != nil }) {
		return nil, nil
	}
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
	approved := map[string][sha256.Size]byte{}
	for _, t := range tenants {
		sc := t.Schedule
		if sc == nil {
			continue
		}
		if _, err := operatorfile.Group(sc.AnchorGID); err != nil || !filepath.IsAbs(sc.AnchorFile) || filepath.Clean(sc.AnchorFile) != sc.AnchorFile || len(sc.Secrets) == 0 || len(sc.Profiles) == 0 {
			return nil, errors.New("invalid tenant schedule configuration")
		}
		for id, path := range sc.Secrets {
			if !servicecredentials.ValidScheduleKeyID(id) || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == sc.AnchorFile {
				return nil, errors.New("invalid tenant schedule key file")
			}
			value, ok := read(path, sc.AnchorGID)
			if !ok || len(value) < 32 {
				return nil, errors.New("tenant schedule key unavailable")
			}
			hash := servicecredentials.ScheduleSecretFingerprint(value)
			if _, exists := approved[path]; reserved[hash] || exists {
				return nil, errors.New("reused tenant schedule secret")
			}
			reserved[hash], approved[path] = true, hash
		}
	}
	return approved, nil
}

func configureSchedule(s *store.Store, settings *tenantScheduleSettings, approved map[string][sha256.Size]byte) {
	if settings == nil {
		return
	}
	warn := func() { slog.Warn("Schedule admission unavailable: tenant configuration did not validate") }
	for _, name := range settings.Profiles {
		if _, ok := s.Profiles.Profiles[name]; !ok {
			warn()
			return
		}
	}
	kord := s.Profiles.Services["kord"]
	if s.Cipher == nil || !slices.ContainsFunc([]*servicecredentials.Config{kord.Provider, kord.AssignmentProvider}, func(c *servicecredentials.Config) bool {
		return c != nil && c.Protocol == agentcontract.Version && c.Validate() == nil
	}) {
		warn()
		return
	}
	v, err := servicecredentials.NewScheduleVerifier(settings.AnchorFile, settings.AnchorGID, settings.Secrets, settings.Profiles, approved)
	if err != nil {
		warn()
		return
	}
	s.Schedule = v
}

// Single-tenant serve uses the same protected verifier as serve-shared. Only
// the path and numeric group (never a key value) may be read from environment.
// This function is not called by workers.
func configureSingleTenantSchedule(s *store.Store) {
	path, gid := os.Getenv("ORPHEUS_SCHEDULE_CONFIG_FILE"), os.Getenv("ORPHEUS_SCHEDULE_CONFIG_GID")
	if path == "" && gid == "" {
		return
	}
	warn := func() { slog.Warn("Schedule admission unavailable: operator configuration did not validate") }
	group, err := operatorfile.Group(gid)
	if err != nil {
		warn()
		return
	}
	raw, err := operatorfile.Read(path, group, 1, 65536)
	if err != nil {
		warn()
		return
	}
	var settings tenantScheduleSettings
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&settings) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		warn()
		return
	}
	approved, err := validateTenantScheduleSecrets([]tenantSettings{{APIKeys: s.Settings.PublicAPIKeys, ReadOnlyAPIKeys: s.Settings.ReadOnlyAPIKeys, Encryption: s.Settings.EnvEncryptionKey, Schedule: &settings}})
	if err != nil {
		warn()
		return
	}
	configureSchedule(s, &settings, approved)
}
