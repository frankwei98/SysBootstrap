package system

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestWriteFileAtomicallyReplacesContentAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomically(path, []byte("new"), 0o640); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "new" {
		t.Fatalf("content = %q, want new", content)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 640", info.Mode().Perm())
	}
}

func TestWriteReaderAtomicallyCopiesContentAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := WriteReaderAtomically(path, strings.NewReader("streamed"), 0o640); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "streamed" {
		t.Fatalf("content = %q, want streamed", content)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 640", info.Mode().Perm())
	}
}

func TestWriteFileAtomicallyRejectsSymlinkDestination(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	link := filepath.Join(dir, "config")
	if err := os.WriteFile(victim, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomically(link, []byte("overwritten"), 0o600); err == nil {
		t.Fatal("expected symlink destination rejection")
	}
	content, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "safe" {
		t.Fatalf("victim was modified: %q", content)
	}
}

func TestWriteFileAtomicallyWithOwnerAndXattrsRestoresMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := "user.sys-bootstrap-test"
	if runtime.GOOS == "darwin" {
		name = "com.sys-bootstrap.test"
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	value := []byte("preserve-me")
	setErr := unix.Fsetxattr(int(f.Fd()), name, value, 0)
	_ = f.Close()
	if errors.Is(setErr, unix.ENOTSUP) || errors.Is(setErr, unix.EOPNOTSUPP) || errors.Is(setErr, unix.EPERM) {
		t.Skipf("extended attributes unavailable: %v", setErr)
	}
	if setErr != nil {
		t.Fatalf("set extended attribute: %v", setErr)
	}

	if err := WriteFileAtomicallyWithOwnerAndXattrs(path, []byte("new"), 0o640, os.Getuid(), os.Getgid(), map[string][]byte{name: value}); err != nil {
		t.Fatal(err)
	}
	f, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(value))
	n, getErr := unix.Fgetxattr(int(f.Fd()), name, got)
	_ = f.Close()
	if getErr != nil {
		t.Fatalf("read restored extended attribute: %v", getErr)
	}
	if string(got[:n]) != string(value) {
		t.Fatalf("restored xattr = %q, want %q", got[:n], value)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 640", info.Mode().Perm())
	}
}

func TestAtomicOwnershipRequiresAnExplicitGroupFallback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged caller")
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("original"), 0o640); err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	var originalStat unix.Stat_t
	if err := unix.Stat(path, &originalStat); err != nil {
		t.Fatal(err)
	}
	unavailableGID := 1
	for unavailableGID == os.Getegid() || unavailableGID == int(originalStat.Gid) || slices.Contains(groups, unavailableGID) {
		unavailableGID++
	}

	err = WriteFileAtomicallyWithOwner(path, []byte("wrong"), 0o640, os.Geteuid(), unavailableGID)
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("strict replacement returned %v, want EPERM", err)
	}
	unchanged, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(original, unchanged) {
		t.Fatal("strict replacement exchanged the original inode")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "original" {
		t.Fatalf("contents after strict replacement = %q, %v", got, err)
	}
	if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
		t.Fatalf("directory after strict replacement = %v, %v", entries, err)
	}

	reportedGID, err := WriteFileAtomicallyAllowGroupFallback(path, []byte("updated"), 0o640, os.Geteuid(), unavailableGID, nil)
	if err != nil {
		t.Fatal(err)
	}
	var written unix.Stat_t
	if err := unix.Stat(path, &written); err != nil {
		t.Fatal(err)
	}
	if reportedGID != int(written.Gid) || reportedGID == unavailableGID || int(written.Uid) != os.Geteuid() {
		t.Fatalf("reported GID = %d, file owner = %d:%d, unavailable GID = %d", reportedGID, written.Uid, written.Gid, unavailableGID)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "updated" {
		t.Fatalf("contents after fallback = %q, %v", got, err)
	}
}

func TestWriteFileAtomicallyDoesNotReplayLinuxInodeSecurityMetadata(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux extended attribute namespaces")
	}
	path := filepath.Join(t.TempDir(), "config")
	if err := WriteFileAtomicallyWithOwnerAndXattrs(path, []byte("new"), 0o640,
		os.Getuid(), os.Getgid(), map[string][]byte{
			"security.ima":   []byte("old integrity metadata"),
			"trusted.opaque": []byte("old filesystem metadata"),
		}); err != nil {
		t.Fatalf("file replacement failed replaying managed attributes: %v", err)
	}
}
