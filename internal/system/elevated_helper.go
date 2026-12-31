package system

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
)

// RunSelfAsUser runs an internal helper with the account's credentials. Copy
// the running Linux executable rather than reopening argv[0], which can be
// replaced or live behind directories the target account cannot traverse.
func RunSelfAsUser(ctx context.Context, account *user.User, modeName, modeValue string, input []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil, fmt.Errorf("running an internal helper as another user requires Linux root privileges")
	}
	uid, gid, groups, err := parseHelperAccount(account)
	if err != nil {
		return nil, err
	}

	dir, err := os.MkdirTemp("/tmp", "sys-bootstrap-helper-")
	if err != nil {
		return nil, fmt.Errorf("create helper staging directory: %w", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "sys-bootstrap")
	if err := stageRunningHelper(dir, path); err != nil {
		return nil, fmt.Errorf("stage internal helper: %w", err)
	}

	cmd := exec.CommandContext(ctx, path)
	cmd.Dir = "/"
	cmd.Env = []string{
		"HOME=" + account.HomeDir, "USER=" + account.Username, "LOGNAME=" + account.Username,
		modeName + "=" + modeValue,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
		Uid: uid, Gid: gid, Groups: groups,
	}}
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		res := &Result{Stderr: stderr.String()}
		if derived := ResultFromError(err); derived != nil {
			res.ExitCode = derived.ExitCode
		}
		return nil, FormatCommandError("run internal helper", res, err)
	}
	return stdout.Bytes(), nil
}

func parseHelperAccount(account *user.User) (uid, gid uint32, groups []uint32, err error) {
	if account == nil || !filepath.IsAbs(account.HomeDir) {
		return 0, 0, nil, fmt.Errorf("helper target must have an absolute home directory")
	}
	parsedUID, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil || parsedUID == 0 || parsedUID == uint64(^uint32(0)) {
		return 0, 0, nil, fmt.Errorf("invalid non-root helper UID %q", account.Uid)
	}
	parsedGID, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil || parsedGID == uint64(^uint32(0)) {
		return 0, 0, nil, fmt.Errorf("invalid helper GID %q", account.Gid)
	}
	groupIDs, err := account.GroupIds()
	if err != nil {
		return 0, 0, nil, fmt.Errorf("lookup supplementary groups for %s: %w", account.Username, err)
	}
	groups = make([]uint32, 0, len(groupIDs))
	for _, group := range groupIDs {
		id, err := strconv.ParseUint(group, 10, 32)
		if err != nil || id == uint64(^uint32(0)) {
			return 0, 0, nil, fmt.Errorf("invalid helper supplementary GID %q", group)
		}
		groups = append(groups, uint32(id))
	}
	return uint32(parsedUID), uint32(parsedGID), groups, nil
}

func stageRunningHelper(dir, path string) error {
	source, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer source.Close()
	dest, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dest, source)
	chmodErr := dest.Chmod(0o755)
	closeErr := dest.Close()
	for _, err := range []error{copyErr, chmodErr, closeErr} {
		if err != nil {
			return err
		}
	}
	return os.Chmod(dir, 0o711)
}
