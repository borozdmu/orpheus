package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/orpheus-agents/orpheus/internal/httpserver"
	"github.com/orpheus-agents/orpheus/internal/operatorfile"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store"
)

type runAuthoritySettings struct {
	SocketPath   string `json:"socket_path"`
	SocketGID    string `json:"socket_gid"`
	SocketFDName string `json:"socket_fd_name"`
	RequestKey   string `json:"request_key_hex"`
	ResponseKey  string `json:"response_key_hex"`
}

type runAuthorityApproval struct {
	settings          runAuthoritySettings
	request, response [32]byte
	valid             bool
}

var authorityFDName = regexp.MustCompile(`^run-authority-[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)

func authorityKey(text string) ([32]byte, bool) {
	var key [32]byte
	if len(text) != hex.EncodedLen(len(key)) || strings.ToLower(text) != text {
		return key, false
	}
	_, err := hex.Decode(key[:], []byte(text))
	return key, err == nil && key != [32]byte{}
}

func inspectRunAuthority(tenants map[string]tenantSettings, schedules map[string]*tenantScheduleApproval, configGID string) map[string]*runAuthorityApproval {
	out := make(map[string]*runAuthorityApproval)
	reserved := make(map[[32]byte]bool)
	reserve := func(value string) {
		if value == "" {
			return
		}
		reserved[servicecredentials.ScheduleSecretFingerprint(value)] = true
		if decoded, ok := authorityKey(value); ok {
			reserved[servicecredentials.ScheduleSecretFingerprint(string(decoded[:]))] = true
		}
		if decoded, err := base64.URLEncoding.DecodeString(value); err == nil && len(decoded) == 32 {
			reserved[servicecredentials.ScheduleSecretFingerprint(string(decoded))] = true
		}
	}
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
	privateGIDs, _ := schedulePrivateGroups(configGID, os.Getenv(schedulePrivateGroupsEnv))
	reservedGIDs := map[string]bool{configGID: true}
	for _, g := range privateGIDs {
		reservedGIDs[g] = true
	}
	for name, t := range tenants {
		for _, value := range slices.Concat(t.APIKeys, t.ReadOnlyAPIKeys) {
			reserve(value)
		}
		reserve(t.Encryption)
		for _, value := range t.IssuerKeys {
			reserve(value)
		}
		if t.Schedule != nil {
			reservedGIDs[t.Schedule.AnchorGID] = true
			for _, location := range t.Schedule.Secrets {
				reservedGIDs[location.SignerGID] = true
				if raw, ok := servicecredentials.ReadScheduleKeyFile(location.Path, location.SignerGID); ok {
					reserve(raw)
				}
			}
		}
		if s := schedules[name]; s != nil {
			for _, hash := range s.keys {
				reserved[hash] = true
			}
		}
	}
	owners := make(map[string]*runAuthorityApproval)
	claim := func(key string, a *runAuthorityApproval) {
		if other := owners[key]; other != nil {
			other.valid, a.valid = false, false
		}
		owners[key] = a
	}
	for tenant, t := range tenants {
		if t.Schedule == nil || t.Schedule.RunAuthority == nil {
			continue
		}
		cfg := *t.Schedule.RunAuthority
		a := &runAuthorityApproval{settings: cfg, valid: true}
		out[tenant] = a
		_, gidErr := operatorfile.Group(cfg.SocketGID)
		if gidErr != nil || reservedGIDs[cfg.SocketGID] || !filepath.IsAbs(cfg.SocketPath) || filepath.Clean(cfg.SocketPath) != cfg.SocketPath || !authorityFDName.MatchString(cfg.SocketFDName) {
			a.valid = false
		}
		claim("socket:"+cfg.SocketPath, a)
		claim("descriptor:"+cfg.SocketFDName, a)
		claim("group:"+cfg.SocketGID, a)
		for i, value := range []string{cfg.RequestKey, cfg.ResponseKey} {
			key, ok := authorityKey(value)
			if !ok {
				a.valid = false
				continue
			}
			hash := servicecredentials.ScheduleSecretFingerprint(string(key[:]))
			if reserved[hash] || reserved[servicecredentials.ScheduleSecretFingerprint(value)] {
				a.valid = false
			}
			claim("key:"+string(hash[:]), a)
			if i == 0 {
				a.request = key
			} else {
				a.response = key
			}
		}
		a.settings.RequestKey, a.settings.ResponseKey = "", ""
	}
	return out
}

func configureRunAuthority(s *store.Store, tenant string, a *runAuthorityApproval) *privateServer {
	if a == nil {
		return nil
	}
	if !a.valid || !s.Schedule.Ready() {
		slog.Warn("Tenant run authority unavailable: invalid operator configuration", "tenant", tenant)
		return nil
	}
	listener, err := runAuthorityListener(a.settings)
	if err != nil {
		slog.Warn("Tenant run authority unavailable: invalid or missing activated private socket", "tenant", tenant)
		return nil
	}
	return newRunAuthorityServer(tenant, listener, s, a.request, a.response)
}

func newRunAuthorityServer(tenant string, listener net.Listener, s *store.Store, request, response [32]byte) *privateServer {
	return &privateServer{tenant: tenant, listener: listener, server: &http.Server{
		Handler:           httpserver.RunAuthorityHandler(s, request, response),
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
	}}
}
