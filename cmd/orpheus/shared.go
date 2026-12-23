package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/httpserver"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store"
)

// Each entry is operator-owned and mounted read-only. The caller cannot select
// a database, provider, or catalog through a URL, header hint, or session ID.
type tenantSettings struct {
	APIKeys          []string                `json:"api_keys"`
	ReadOnlyAPIKeys  []string                `json:"read_only_api_keys"`
	Database         string                  `json:"database_url"`
	Encryption       string                  `json:"encryption_key"`
	IssuerKeys       map[string]string       `json:"issuer_keys"`
	Schedule         *tenantScheduleSettings `json:"-"`
	DraftSchedule    json.RawMessage         `json:"schedule"` // Ignored; never an authority source.
	ProviderCA       string                  `json:"provider_ca_file"`
	MaxSessions      int                     `json:"max_concurrent_sessions"`
	MaxSessionTokens int64                   `json:"default_max_session_tokens"`
	Allowlist        []string                `json:"harness_env_allowlist"`
}

type tenantRoutes map[[sha256.Size]byte]http.Handler

func (routes tenantRoutes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	values := r.Header.Values("Authorization")
	if len(values) == 1 {
		kind, key, ok := strings.Cut(values[0], " ")
		if ok && strings.EqualFold(kind, "Bearer") {
			if handler := routes[sha256.Sum256([]byte(key))]; handler != nil {
				handler.ServeHTTP(w, r)
				return
			}
		}
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func loadTenant(dir string) (tenantSettings, error) {
	return readTenant(dir, false)
}

func readTenant(dir string, strict bool) (tenantSettings, error) {
	var tenant tenantSettings
	f, err := os.Open(filepath.Join(dir, "settings.json"))
	if err != nil {
		return tenant, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 1<<20 {
		return tenant, errors.New("invalid permissions or size for tenant settings")
	}
	if strict {
		raw, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
		if err != nil || int64(len(raw)) != info.Size() || jsonv2.Unmarshal(raw, &tenant, jsonv2.RejectUnknownMembers(true)) != nil {
			return tenant, errors.New("ambiguous tenant settings")
		}
	} else {
		decoder := json.NewDecoder(f)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&tenant); err != nil {
			return tenant, errors.New("invalid tenant settings")
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			return tenant, errors.New("trailing tenant configuration")
		}
	}
	if tenant.Database == "" || len(tenant.APIKeys) == 0 {
		return tenant, errors.New("tenant requires database and API keys")
	}
	for _, key := range slices.Concat(tenant.APIKeys, tenant.ReadOnlyAPIKeys) {
		if len(key) < 32 || strings.ContainsAny(key, " \n\r\t") {
			return tenant, errors.New("invalid tenant API key")
		}
	}
	return tenant, nil
}

func tenantIssuerClient(tenant tenantSettings, profiles config.Profiles) (servicecredentials.Client, error) {
	client := servicecredentials.Client{LookupSecret: func(key string) string { return tenant.IssuerKeys[key] }}
	for _, svc := range profiles.Services {
		for _, provider := range []*servicecredentials.Config{svc.Provider, svc.AssignmentProvider} {
			if provider == nil {
				continue
			}
			names := []string{provider.SecretEnv}
			if provider == svc.AssignmentProvider {
				if provider.AudienceSecretEnv != "" {
					names = append(names, provider.AudienceSecretEnv)
				}
				for _, connector := range provider.AudienceConnectors {
					names = append(names, connector.SecretEnv)
				}
			}
			for _, name := range names {
				value := client.LookupSecret(name)
				if len(value) < 32 || strings.ContainsAny(value, "\r\n") {
					return client, errors.New("tenant issuer binding unavailable")
				}
			}
		}
	}
	if tenant.ProviderCA == "" {
		return client, nil
	}
	pem, err := os.ReadFile(tenant.ProviderCA)
	if err != nil {
		return client, errors.New("tenant provider CA unavailable")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return client, errors.New("invalid tenant provider CA")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	client.HTTP = &http.Client{Transport: transport, Timeout: time.Minute}
	return client, nil
}

func tenantDirectories(root string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(entries, func(entry os.DirEntry) bool { return !entry.IsDir() }), nil
}

func (t tenantSettings) settings(dir string) config.Settings {
	settings := config.DefaultSettings()
	settings.DatabaseURL, settings.EnvEncryptionKey, settings.PublicAPIKeys = t.Database, t.Encryption, t.APIKeys
	settings.ReadOnlyAPIKeys = t.ReadOnlyAPIKeys
	settings.ConfigFile = filepath.Join(dir, "orpheus.toml")
	settings.HarnessEnvAllowlist = t.Allowlist
	if t.MaxSessions > 0 {
		settings.MaxConcurrentSessions = t.MaxSessions
	}
	if t.MaxSessionTokens > 0 {
		settings.DefaultMaxSessionTokens = t.MaxSessionTokens
	}
	return settings
}

func tenantDatabase(database string, used map[string]bool) (*pgxpool.Config, error) {
	pg, err := config.DatabasePoolConfig(database)
	if err != nil {
		return nil, errors.New("invalid tenant database")
	}
	databaseID := fmt.Sprintf("%s:%d/%s", pg.ConnConfig.Host, pg.ConnConfig.Port, pg.ConnConfig.Database)
	if used[databaseID] {
		return nil, errors.New("two agents cannot own the same database")
	}
	used[databaseID] = true
	return pg, nil
}

func serveShared(ctx context.Context, root string) error {
	entries, err := tenantDirectories(root)
	if err != nil {
		return err
	}
	// Read all tenant configurations before checking cross-tenant key reuse.
	tenants := make(map[string]tenantSettings)
	scheduleRoot, scheduleGID := os.Getenv("ORPHEUS_SHARED_SCHEDULE_ROOT"), os.Getenv("ORPHEUS_SHARED_SCHEDULE_CONFIG_GID")
	for _, entry := range entries {
		t, err := loadTenant(filepath.Join(root, entry.Name()))
		if err != nil {
			return fmt.Errorf("%s: %w", entry.Name(), err)
		}
		sc, err := readSharedScheduleSettings(scheduleRoot, scheduleGID, entry.Name())
		if err != nil {
			slog.Warn("Tenant schedule admission unavailable: protected configuration did not validate", "tenant", entry.Name())
		}
		t.Schedule, t.DraftSchedule = sc, nil
		tenants[entry.Name()] = t
	}
	approved := inspectTenantSchedules(tenants, scheduleGID)
	authorities := inspectRunAuthority(tenants, approved, scheduleGID)
	var private []*privateServer
	var ready atomic.Bool
	consumers := inspectScheduleConsumers(tenants, approved, authorities, scheduleGID)
	routes := tenantRoutes{}
	gate := newAdmissionGate(root)
	used := map[string]bool{}
	streams, stop := context.WithCancel(context.Background())
	defer stop()
	for _, entry := range entries {
		dir := filepath.Join(root, entry.Name())
		t := tenants[entry.Name()]
		settings := t.settings(dir)
		profiles, cipher, err := settings.Runtime(true)
		if err != nil {
			return fmt.Errorf("%s: invalid core settings", entry.Name())
		}
		pg, err := tenantDatabase(t.Database, used)
		if err != nil {
			return err
		}
		pool, err := pgxpool.NewWithConfig(ctx, pg)
		if err != nil {
			return errors.New("failed to initialize tenant database")
		}
		defer pool.Close()
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = pool.Ping(probe)
		cancel()
		if err != nil {
			return fmt.Errorf("%s: database unavailable", entry.Name())
		}
		issuer, err := tenantIssuerClient(t, profiles)
		if err != nil {
			return fmt.Errorf("%s: %w", entry.Name(), err)
		}
		storage := &store.Store{Pool: pool, Settings: settings, Profiles: profiles, Cipher: cipher, CredentialClient: issuer}
		configureSchedule(storage, entry.Name(), t.Schedule, approved[entry.Name()])
		authority := configureRunAuthority(storage, entry.Name(), authorities[entry.Name()])
		if endpoint := authority; endpoint != nil {
			defer func() { _ = endpoint.listener.Close() }()
			private = append(private, endpoint)
		}
		handler, err := httpserver.Handler(storage, streams)
		if err != nil {
			return fmt.Errorf("%s: API initialization failed", entry.Name())
		}
		if endpoint := configureScheduleConsumer(storage, entry.Name(), consumers[entry.Name()], authority, handler, func() bool {
			if !ready.Load() {
				return false
			}
			current, err := readSharedScheduleSettings(scheduleRoot, scheduleGID, entry.Name())
			return err == nil && reflect.DeepEqual(current, t.Schedule)
		}); endpoint != nil {
			defer func() { _ = endpoint.listener.Close() }()
			private = append(private, endpoint)
		}
		for _, key := range slices.Concat(t.APIKeys, t.ReadOnlyAPIKeys) {
			hash := sha256.Sum256([]byte(key))
			if routes[hash] != nil {
				return errors.New("ambiguous API key across tenant routes")
			}
			routes[hash] = gate.guard(handler)
		}
	}
	if len(routes) == 0 {
		return errors.New("no tenant routes configured")
	}
	api := &http.Server{Addr: ":8000", Handler: routes, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	api.RegisterOnShutdown(stop)
	system := http.NewServeMux()
	probe := func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}
	system.HandleFunc("GET /admission", gate.probe)
	system.HandleFunc("GET /ready", probe)
	system.HandleFunc("GET /health", probe)
	return serve(ctx, api, &http.Server{Addr: ":9100", Handler: system, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}, &ready, private...)
}
