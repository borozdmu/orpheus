package operatorfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOperatorGroup(t *testing.T) {
	for _, group := range []string{"", "0", "042", "-1", "+1", "4294967295"} {
		if _, err := Group(group); err == nil {
			t.Errorf("invalid group accepted: %q", group)
		}
	}
	if got, err := Group("42"); err != nil || got != 42 {
		t.Fatal("valid group rejected")
	}
}

func TestOperatorFileFixture(t *testing.T) {
	dir := os.Getenv("ORPHEUS_TEST_SCHEDULE_UNSAFE")
	if dir == "" {
		t.Skip("requires synthetic root-owned CI files")
	}
	group, err := Group(os.Getenv("ORPHEUS_TEST_SCHEDULE_GID"))
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := Read(filepath.Join(dir, "generated"), group, 64, 64); err != nil || len(raw) != 64 {
		t.Fatal("protected generated key unreadable")
	}
	for _, path := range []string{"key-link", "key-public", "writable/key"} {
		if _, err := Read(filepath.Join(dir, path), group, 32, 4096); err == nil {
			t.Errorf("unsafe file accepted: %s", path)
		}
	}
	if _, err := Read(filepath.Join(dir, "generated"), group+1, 32, 4096); err == nil {
		t.Fatal("wrong group accepted")
	}
}
