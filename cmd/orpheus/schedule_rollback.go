package main

import (
	"context"
	"crypto/sha256"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func checkScheduleRollback(ctx context.Context, args []string, out io.Writer) int {
	if rollbackSourcesSafe(ctx, args) && ctx.Err() == nil {
		if n, err := io.WriteString(out, "safe\n"); err == nil && n == len("safe\n") {
			return 0
		}
	} else {
		_, _ = io.WriteString(out, "review\n")
	}
	return 1
}

func rollbackSourcesSafe(ctx context.Context, args []string) bool {
	if len(args) == 0 {
		settings, err := config.Load()
		return err == nil && rollbackDatabaseSafe(ctx, settings, nil, nil)
	}
	if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		return false
	}
	root := args[0]
	tenants, ok := rollbackTenants(root)
	if !ok {
		return false
	}
	used := make(map[string]bool)
	for dir, t := range tenants {
		if !rollbackDatabaseSafe(ctx, t.settings(dir), &t, used) {
			return false
		}
	}
	// A second load must still select the same databases and key material.
	after, ok := rollbackTenants(root)
	return ok && reflect.DeepEqual(tenants, after)
}

func rollbackTenants(root string) (map[string]tenantSettings, bool) {
	entries, err := tenantDirectories(root)
	if err != nil || len(entries) == 0 {
		return nil, false
	}
	tenants := make(map[string]tenantSettings)
	keys := make(map[[sha256.Size]byte]bool)
	for _, entry := range entries {
		dir := filepath.Join(root, entry.Name())
		t, err := readTenant(dir, true)
		if err != nil {
			return nil, false
		}
		for _, key := range slices.Concat(t.APIKeys, t.ReadOnlyAPIKeys) {
			hash := sha256.Sum256([]byte(key))
			if keys[hash] {
				return nil, false
			}
			keys[hash] = true
		}
		tenants[dir] = t
	}
	return tenants, true
}

func rollbackDatabaseSafe(ctx context.Context, settings config.Settings, tenant *tenantSettings, used map[string]bool) bool {
	profiles, cipher, err := settings.Runtime(tenant != nil)
	if err != nil {
		return false
	}
	storage := &store.Store{Cipher: cipher}
	var pg *pgxpool.Config
	if tenant == nil {
		pg, err = config.DatabasePoolConfig(settings.DatabaseURL)
	} else {
		storage.CredentialClient, err = tenantIssuerClient(*tenant, profiles)
		if err != nil {
			return false
		}
		pg, err = tenantDatabase(settings.DatabaseURL, used)
	}
	if err != nil {
		return false
	}
	// Refuse a filtered result instead of treating invisible grants as absent.
	pg.ConnConfig.RuntimeParams["row_security"] = "off"
	storage.Pool, err = pgxpool.NewWithConfig(ctx, pg)
	if err != nil {
		return false
	}
	defer storage.Pool.Close()
	return storage.ScheduleRollbackSafe(ctx)
}
