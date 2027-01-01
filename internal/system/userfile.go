package system

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

const secureUserDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW

// OpenInvokingUserFileBeneath creates or opens a file relative to a pinned
// base directory. Every ancestor is opened with O_NOFOLLOW, so a privileged
// caller never follows a user-controlled symlink between validation and use.
// Newly created or updated entries are returned to SUDO_USER when applicable.
func OpenInvokingUserFileBeneath(baseDir, relativeFile string, mode os.FileMode) (*os.File, error) {
	components, err := safeRelativeComponents(relativeFile)
	if err != nil {
		return nil, err
	}
	base, err := openDirectoryFromRoot(baseDir)
	if err != nil {
		return nil, fmt.Errorf("open base directory %s: %w", baseDir, err)
	}
	defer base.Close()

	uid, gid, username, shouldChown, err := invokingUserOwnership()
	if err != nil {
		return nil, err
	}
	parent := base
	var closeParent func()
	closeParent = func() {
		if parent != base {
			_ = parent.Close()
		}
	}
	for _, component := range components[:len(components)-1] {
		child, err := openOrCreateDirectoryAt(parent, component)
		if err != nil {
			closeParent()
			return nil, fmt.Errorf("open directory %s: %w", component, err)
		}
		if shouldChown {
			if err := unix.Fchown(int(child.Fd()), uid, gid); err != nil {
				_ = child.Close()
				closeParent()
				return nil, fmt.Errorf("set ownership of %s to %s: %w", component, username, err)
			}
		}
		closeParent()
		parent = child
	}

	name := components[len(components)-1]
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_WRONLY|unix.O_APPEND|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, uint32(mode.Perm()))
	if err != nil {
		closeParent()
		return nil, fmt.Errorf("open file %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		closeParent()
		if err == nil {
			err = fmt.Errorf("not a regular file")
		}
		return nil, fmt.Errorf("unsafe file %s: %w", name, err)
	}
	if err := f.Chmod(mode.Perm()); err != nil {
		_ = f.Close()
		closeParent()
		return nil, fmt.Errorf("set mode on %s: %w", name, err)
	}
	if shouldChown {
		if err := unix.Fchown(int(f.Fd()), uid, gid); err != nil {
			_ = f.Close()
			closeParent()
			return nil, fmt.Errorf("set ownership of %s to %s: %w", name, username, err)
		}
	}
	closeParent()
	return f, nil
}

// OpenExistingFileNoFollow opens an existing regular file by traversing every
// path component from a pinned root directory. It returns the open file and
// metadata from that same inode, avoiding read-then-stat races.
func OpenExistingFileNoFollow(path string) (*os.File, os.FileInfo, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, err
	}
	base, err := openDirectoryFromRoot(filepath.Dir(abs))
	if err != nil {
		return nil, nil, err
	}
	defer base.Close()
	name := filepath.Base(abs)
	fd, err := unix.Openat(int(base.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		if err == nil {
			err = fmt.Errorf("not a regular file")
		}
		return nil, nil, err
	}
	return f, info, nil
}

func safeRelativeComponents(relative string) ([]string, error) {
	if relative == "" || filepath.IsAbs(relative) {
		return nil, fmt.Errorf("file path must be a non-empty relative path")
	}
	clean := filepath.Clean(relative)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("file path escapes base directory: %s", relative)
	}
	parts := strings.Split(clean, string(filepath.Separator))
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("invalid file path component in %s", relative)
		}
	}
	return parts, nil
}

func openDirectoryFromRoot(path string) (*os.File, error) {
	return openDirectoryPath(path, false)
}

func openDirectoryPath(path string, trustedTarget bool) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(string(filepath.Separator), secureUserDirFlags, 0)
	if err != nil {
		return nil, err
	}
	current := os.NewFile(uintptr(fd), string(filepath.Separator))
	currentPath := string(filepath.Separator)
	for _, component := range splitPathComponents(abs) {
		componentPath := filepath.Join(currentPath, component)
		var child *os.File
		if !trustedTarget && runtime.GOOS == "linux" && componentPath == "/home" {
			child, err = openLinuxHome(current)
		} else {
			flags := secureUserDirFlags
			if !trustedTarget && isPlatformManagedSymlink(componentPath) {
				flags &^= unix.O_NOFOLLOW
			}
			var childFD int
			childFD, err = unix.Openat(int(current.Fd()), component, flags, 0)
			if err == nil {
				child = os.NewFile(uintptr(childFD), component)
			}
		}
		if err != nil {
			_ = current.Close()
			return nil, err
		}
		if trustedTarget {
			var stat unix.Stat_t
			err = unix.Fstat(int(child.Fd()), &stat)
			if err == nil {
				err = validateManagedHomeTargetComponent(componentPath, &stat)
			}
			if err != nil {
				_ = child.Close()
				_ = current.Close()
				return nil, err
			}
		}
		if err := current.Close(); err != nil {
			_ = child.Close()
			return nil, err
		}
		current = child
		currentPath = componentPath
	}
	return current, nil
}

func validateManagedHomeTargetComponent(path string, stat *unix.Stat_t) error {
	if stat.Uid != 0 || stat.Mode&0o022 != 0 {
		return fmt.Errorf("managed /home target component %s must be root-owned and writable only by its owner", path)
	}
	return nil
}

// A Linux /home alias can be provisioned by the administrator. Follow it
// only from the pinned root, and open its target with ownership checks and
// O_NOFOLLOW on every component. User-controlled links beneath it stay denied.
func openLinuxHome(root *os.File) (*os.File, error) {
	rootFD := int(root.Fd())
	fd, err := unix.Openat(rootFD, "home", secureUserDirFlags, 0)
	if err == nil {
		return os.NewFile(uintptr(fd), "home"), nil
	}
	if !errors.Is(err, unix.ELOOP) && !errors.Is(err, unix.ENOTDIR) {
		return nil, err
	}
	var stat unix.Stat_t
	if statErr := unix.Fstatat(rootFD, "home", &stat, unix.AT_SYMLINK_NOFOLLOW); statErr != nil {
		return nil, statErr
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFLNK || stat.Uid != 0 {
		return nil, fmt.Errorf("refusing unsafe /home directory or symlink: %w", err)
	}

	target := make([]byte, 4096)
	n, err := unix.Readlinkat(rootFD, "home", target)
	if err != nil {
		return nil, err
	}
	if n == 0 || n == len(target) {
		return nil, fmt.Errorf("invalid managed /home symlink target")
	}
	targetPath := string(target[:n])
	for _, component := range strings.Split(targetPath, "/") {
		if component == ".." {
			return nil, fmt.Errorf("managed /home symlink target contains a parent component")
		}
	}
	// Opening a relative link from the root makes its target root-relative.
	return openDirectoryPath(filepath.Join("/", targetPath), true)
}

func openOrCreateDirectoryAt(parent *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, secureUserDirFlags, 0)
	if errors.Is(err, unix.ENOENT) {
		if mkdirErr := unix.Mkdirat(int(parent.Fd()), name, 0o755); mkdirErr != nil && !errors.Is(mkdirErr, unix.EEXIST) {
			return nil, mkdirErr
		}
		fd, err = unix.Openat(int(parent.Fd()), name, secureUserDirFlags, 0)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}
