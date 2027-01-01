package system

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenInvokingUserFileBeneathRejectsAncestorSymlink(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(base, "state")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenInvokingUserFileBeneath(base, "state/logs/app.log", 0o644); err == nil {
		t.Fatal("ancestor symlink should be rejected")
	}
	if _, err := os.Stat(filepath.Join(outside, "logs")); !os.IsNotExist(err) {
		t.Fatalf("outside tree was touched: %v", err)
	}
}

func TestOpenInvokingUserFileBeneathCreatesAndReopens(t *testing.T) {
	base := t.TempDir()
	f, err := OpenInvokingUserFileBeneath(base, "state/logs/app.log", 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("one\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = OpenInvokingUserFileBeneath(base, "state/logs/app.log", 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("two\n"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(base, "state/logs/app.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "one\ntwo\n" {
		t.Fatalf("unexpected contents: %q", data)
	}
}

func TestValidateManagedHomeTargetComponent(t *testing.T) {
	// Test the policy on a single validated directory independently of the
	// test process's UID and the ownership and mode of its temporary ancestors.
	tests := []struct {
		name    string
		stat    unix.Stat_t
		wantErr bool
	}{
		{"root-owned and owner-writable", unix.Stat_t{Uid: 0, Mode: unix.S_IFDIR | 0o755}, false},
		{"root-owned and group-writable", unix.Stat_t{Uid: 0, Mode: unix.S_IFDIR | 0o775}, true},
		{"root-owned and other-writable", unix.Stat_t{Uid: 0, Mode: unix.S_IFDIR | 0o757}, true},
		{"non-root and owner-writable", unix.Stat_t{Uid: 1000, Mode: unix.S_IFDIR | 0o755}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateManagedHomeTargetComponent("/mnt/homes", &tt.stat)
			if (err != nil) != tt.wantErr {
				t.Fatalf("managed home directory check = %v, want error: %v", err, tt.wantErr)
			}
		})
	}
}
