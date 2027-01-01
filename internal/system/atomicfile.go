package system

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// WriteFileAtomically replaces path with data using a unique sibling file.
// Existing symlinks in the destination path are rejected before any write.
func WriteFileAtomically(path string, data []byte, mode os.FileMode) error {
	_, err := writeReaderAtomically(path, bytes.NewReader(data), mode, false, nil, nil)
	return err
}

// WriteReaderAtomically replaces path with data read from reader using a
// unique sibling file. Existing symlinks in the destination path are rejected
// before any write, and the input is copied without buffering it in memory.
func WriteReaderAtomically(path string, reader io.Reader, mode os.FileMode) error {
	_, err := writeReaderAtomically(path, reader, mode, false, nil, nil)
	return err
}

// WriteFileAtomicallyAsInvokingUser performs the same descriptor-relative
// replacement but gives a newly created user-scoped file to SUDO_USER.
func WriteFileAtomicallyAsInvokingUser(path string, data []byte, mode os.FileMode) error {
	_, err := writeReaderAtomically(path, bytes.NewReader(data), mode, true, nil, nil)
	return err
}

// WriteFileAtomicallyWithOwner restores a file with the supplied Unix owner.
// It is used by rollback journals when the destination may have disappeared
// since the snapshot was captured. The owner is applied to the replacement
// inode before it becomes visible at path.
func WriteFileAtomicallyWithOwner(path string, data []byte, mode os.FileMode, uid, gid int) error {
	return WriteFileAtomicallyWithOwnerAndXattrs(path, data, mode, uid, gid, nil)
}

// WriteFileAtomicallyWithOwnerAndXattrs restores both Unix ownership and
// extended attributes captured from the original inode.
func WriteFileAtomicallyWithOwnerAndXattrs(path string, data []byte, mode os.FileMode, uid, gid int, xattrs map[string][]byte) error {
	_, err := writeOwnedFileAtomically(path, data, mode, fileOwner{uid: uid, gid: gid}, xattrs)
	return err
}

// WriteFileAtomicallyAllowGroupFallback updates an ordinary user-owned file.
// When a non-root caller owns the file but cannot assign its prior group, the
// replacement retains the group chosen at creation. The returned GID lets the
// caller report the ownership of the published file.
func WriteFileAtomicallyAllowGroupFallback(path string, data []byte, mode os.FileMode, uid, gid int, xattrs map[string][]byte) (int, error) {
	return writeOwnedFileAtomically(path, data, mode, fileOwner{uid: uid, gid: gid, allowGroupFallback: true}, xattrs)
}

func writeOwnedFileAtomically(path string, data []byte, mode os.FileMode, owner fileOwner, xattrs map[string][]byte) (int, error) {
	if owner.uid < 0 || owner.gid < 0 {
		return -1, fmt.Errorf("invalid file owner %d:%d", owner.uid, owner.gid)
	}
	return writeReaderAtomically(path, bytes.NewReader(data), mode, false, &owner, xattrs)
}

type fileOwner struct {
	uid                int
	gid                int
	allowGroupFallback bool
}

func writeReaderAtomically(path string, reader io.Reader, mode os.FileMode, preferInvokingUser bool, explicitOwner *fileOwner, xattrs map[string][]byte) (int, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, err
	}
	parent, err := openDirectoryFromRoot(filepath.Dir(abs))
	if err != nil {
		return -1, fmt.Errorf("open parent directory for %s: %w", path, err)
	}
	defer parent.Close()
	name := filepath.Base(abs)

	owner := fileOwner{uid: -1, gid: -1}
	var target unix.Stat_t
	err = unix.Fstatat(int(parent.Fd()), name, &target, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		if target.Mode&unix.S_IFMT == unix.S_IFLNK {
			return -1, fmt.Errorf("refusing to replace symlink %s", path)
		}
		if explicitOwner == nil {
			owner.uid, owner.gid = int(target.Uid), int(target.Gid)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return -1, fmt.Errorf("inspect %s: %w", path, err)
	} else if preferInvokingUser {
		invokingUID, invokingGID, _, ok, lookupErr := invokingUserOwnership()
		if lookupErr != nil {
			return -1, lookupErr
		}
		if ok {
			owner.uid, owner.gid = invokingUID, invokingGID
		}
	}
	if explicitOwner != nil {
		owner = *explicitOwner
	}

	tmpName, tmp, err := createAtomicTempAt(parent, mode.Perm())
	if err != nil {
		return -1, fmt.Errorf("create temporary file for %s: %w", path, err)
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = unix.Unlinkat(int(parent.Fd()), tmpName, 0)
		}
	}()
	writtenGID := -1
	if owner.uid >= 0 {
		writtenGID, err = setAtomicFileOwner(tmp, owner)
		if err != nil {
			_ = tmp.Close()
			return -1, fmt.Errorf("set temporary file ownership for %s to %d:%d: %w", path, owner.uid, owner.gid, err)
		}
	}
	if err := tmp.Chmod(mode.Perm()); err != nil {
		_ = tmp.Close()
		return -1, fmt.Errorf("set temporary file mode for %s: %w", path, err)
	}
	if err := setFileXattrs(tmp, xattrs); err != nil {
		_ = tmp.Close()
		return -1, fmt.Errorf("restore extended attributes for %s: %w", path, err)
	}
	if _, err := io.Copy(tmp, reader); err != nil {
		_ = tmp.Close()
		return -1, fmt.Errorf("write temporary file for %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return -1, fmt.Errorf("sync temporary file for %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return -1, fmt.Errorf("close temporary file for %s: %w", path, err)
	}
	if err := unix.Renameat(int(parent.Fd()), tmpName, int(parent.Fd()), name); err != nil {
		return -1, fmt.Errorf("replace %s atomically: %w", path, err)
	}
	removeTemp = false
	if err := unix.Fsync(int(parent.Fd())); err != nil {
		return -1, fmt.Errorf("sync parent directory for %s: %w", path, err)
	}
	return writtenGID, nil
}

func setAtomicFileOwner(file *os.File, owner fileOwner) (int, error) {
	fd := int(file.Fd())
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return -1, err
	}
	if int(stat.Uid) == owner.uid && int(stat.Gid) == owner.gid {
		return owner.gid, nil
	}
	err := unix.Fchown(fd, owner.uid, owner.gid)
	if err == nil {
		return owner.gid, nil
	}
	if owner.allowGroupFallback && errors.Is(err, unix.EPERM) &&
		os.Geteuid() != 0 && owner.uid == os.Geteuid() && int(stat.Uid) == owner.uid {
		return int(stat.Gid), nil
	}
	return -1, err
}

func createAtomicTempAt(parent *os.File, mode os.FileMode) (string, *os.File, error) {
	for attempt := 0; attempt < 16; attempt++ {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", nil, err
		}
		name := ".sys-bootstrap-write-" + hex.EncodeToString(random[:])
		fd, err := unix.Openat(int(parent.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, uint32(mode.Perm()))
		if err == nil {
			return name, os.NewFile(uintptr(fd), name), nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return "", nil, err
		}
	}
	return "", nil, fmt.Errorf("could not allocate unique temporary file")
}
