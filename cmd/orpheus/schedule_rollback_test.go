package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func expectRollback(t *testing.T, safe bool, args ...string) {
	t.Helper()
	var output bytes.Buffer
	status := execute(t.Context(), append([]string{"check-schedule-rollback"}, args...), &output)
	want, code := "review\n", 1
	if safe {
		want, code = "safe\n", 0
	}
	if status != code || output.String() != want {
		t.Fatalf("expected %q and code %d, received %d bytes and code %d", want, code, output.Len(), status)
	}
}

func TestScheduleRollbackRefusesUnknownSourceWithoutDiagnostics(t *testing.T) {
	restoreLogging(t)
	t.Setenv("DATABASE_URL", "")
	root := t.TempDir()
	expectRollback(t, false)
	expectRollback(t, false, root)
	expectRollback(t, false, "private-argument", root)
	expectRollback(t, false, "--help")
	dir := filepath.Join(root, "agent")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "settings.json")
	raw := `{"api_keys":["` + strings.Repeat("x", 40) + `"],"database_url":"private"`
	for _, suffix := range []string{`,"database_url":"other"}`, `,"DATABASE_URL":"other"}`, `} {}`} {
		if err := os.WriteFile(file, []byte(raw+suffix), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok := rollbackTenants(root); ok {
			t.Fatal("ambiguous database source")
		}
		expectRollback(t, false, root)
	}
	if err := os.WriteFile(file, []byte(raw+"}"), 0600); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(root, "other")
	if err := os.Mkdir(second, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(second, "settings.json"), []byte(raw+"}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := rollbackTenants(root); ok {
		t.Fatal("duplicate route key accepted")
	}
}
