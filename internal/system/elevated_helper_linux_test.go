package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCheckHelperStageBaseRejectsNoexec(t *testing.T) {
	requireHelperTestNoexecMount(t)
	if err := checkHelperStageBase("/proc"); err == nil || !strings.Contains(err.Error(), "mounted noexec") {
		t.Fatalf("checking /proc returned %v, want noexec", err)
	}
}

func TestCreateHelperStageDirFallsBack(t *testing.T) {
	requireHelperTestNoexecMount(t)
	base := "/tmp"
	if err := checkHelperStageBase(base); err != nil {
		t.Skipf("need a usable executable test directory: %v", err)
	}
	dir, err := createHelperStageDir([]string{"/proc", base})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(dir); err != nil {
			t.Errorf("remove staging directory: %v", err)
		}
	})
	if got := filepath.Dir(dir); got != base {
		t.Fatalf("selected staging parent %s, want %s", got, base)
	}
}

func TestCheckHelperStageBaseRejectsWritableDirectoryWithoutStickyBit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root-owned test directory")
	}
	dir, err := os.MkdirTemp("/run", "sys-bootstrap-test-stage-")
	if err != nil {
		t.Skipf("cannot create a root-owned test directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Remove(dir); err != nil {
			t.Errorf("remove test directory: %v", err)
		}
	})
	if err := os.Chmod(dir, 0o771); err != nil {
		t.Fatal(err)
	}
	if err := checkHelperStageBase(dir); err == nil || !strings.Contains(err.Error(), "lacks required staging protections") {
		t.Fatalf("checking writable non-sticky directory returned %v", err)
	}
}

func TestCreateHelperStageDirReportsUnavailableCandidates(t *testing.T) {
	requireHelperTestNoexecMount(t)
	dir, err := createHelperStageDir([]string{"/proc"})
	if dir != "" || err == nil || !strings.Contains(err.Error(), "no safe executable helper staging directory") ||
		!strings.Contains(err.Error(), "/proc: mounted noexec") {
		t.Fatalf("createHelperStageDir() = %q, %v, want a diagnostic naming the unusable candidate", dir, err)
	}
}

func requireHelperTestNoexecMount(t *testing.T) {
	t.Helper()
	var fs unix.Statfs_t
	if err := unix.Statfs("/proc", &fs); err != nil || fs.Flags&unix.ST_NOEXEC == 0 {
		t.Skip("requires a noexec /proc mount")
	}
}
