package system

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func newHelperStageDir() (string, error) {
	// Keep the usual temporary path first. Hardened hosts can mount both
	// temporary directories noexec, so include root-owned runtime and
	// state directories as fallbacks. Never use an inherited TMPDIR.
	return createHelperStageDir([]string{"/tmp", "/var/tmp", "/run", "/var/lib"})
}

func createHelperStageDir(bases []string) (string, error) {
	var failures []error
	for _, base := range bases {
		if err := checkHelperStageBase(base); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", base, err))
			continue
		}
		dir, err := os.MkdirTemp(base, "sys-bootstrap-helper-")
		if err != nil {
			failures = append(failures, err)
			continue
		}
		return dir, nil
	}
	return "", fmt.Errorf("no safe executable helper staging directory: %w", errors.Join(failures...))
}

func checkHelperStageBase(base string) error {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return fmt.Errorf("expected a clean absolute staging path")
	}
	// Validate from the root down so an untrusted ancestor cannot replace
	// a component after it has been inspected. Only the staging parent
	// can be writable by other users, and only with sticky-bit protection.
	current := "/"
	for _, component := range strings.Split(base, "/") {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || !info.IsDir() || info.Mode().Perm()&0o001 == 0 {
			return fmt.Errorf("%s must be a root-owned searchable directory", current)
		}
		if info.Mode().Perm()&0o022 != 0 && (current != base || info.Mode()&os.ModeSticky == 0) {
			return fmt.Errorf("%s is writable by another user and lacks required staging protections", current)
		}
	}

	var fs unix.Statfs_t
	if err := unix.Statfs(base, &fs); err != nil {
		return err
	}
	if fs.Flags&unix.ST_NOEXEC != 0 {
		return fmt.Errorf("mounted noexec")
	}
	return nil
}
