package modules

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/frankwei98/sys-bootstrap/internal/logging"
	"github.com/frankwei98/sys-bootstrap/internal/system"
	"github.com/frankwei98/sys-bootstrap/internal/types"
)

// TestLiveSSHTwoPhaseCutover mutates and restores the host SSH daemon. It is
// intentionally opt-in and must only run on a disposable machine with an
// independent recovery console.
func TestLiveSSHTwoPhaseCutover(t *testing.T) {
	fixture := newLiveSSHFixture(t)
	module := NewSSHModule()
	module.SetCheckpoint(func(ctx context.Context, candidates []types.AccessPath) (bool, error) {
		if len(candidates) == 0 {
			return false, fmt.Errorf("no verified access candidates")
		}
		err := fixture.login(ctx, fixture.port)
		return err == nil, err
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cfg := &types.Config{
		SSHPort:        fixture.port,
		SSHAddKey:      true,
		SSHPublicKey:   fixture.publicKey,
		SSHDisableRoot: true,
		SSHDisablePass: true,
	}
	if err := module.Run(ctx, fixture.sys, cfg, fixture.log); err != nil {
		t.Fatalf("two-phase SSH cutover failed: %v", err)
	}

	settings, err := effectiveSSHSettingsForPort(ctx, fixture.target.Username, fixture.port)
	if err != nil {
		t.Fatalf("read final effective settings: %v", err)
	}
	if settings["passwordauthentication"] != "no" {
		t.Fatalf("PasswordAuthentication=%q, want no", settings["passwordauthentication"])
	}
	if settings["kbdinteractiveauthentication"] != "no" {
		t.Fatalf("KbdInteractiveAuthentication=%q, want no", settings["kbdinteractiveauthentication"])
	}
	rootSettings, err := effectiveSSHSettingsForPort(ctx, "root", fixture.port)
	if err != nil {
		t.Fatalf("read root effective settings: %v", err)
	}
	if rootSettings["permitrootlogin"] != "no" {
		t.Fatalf("PermitRootLogin=%q, want no", rootSettings["permitrootlogin"])
	}
	if err := verifyOnlyListeningPorts(ctx, []int{fixture.port}, detectSSHReloadTarget()); err != nil {
		t.Fatalf("final listener set is not exclusive to the requested port: %v", err)
	}
	if err := fixture.login(ctx, fixture.port); err != nil {
		t.Fatalf("finalized SSH policy did not allow a fresh public-key login: %v", err)
	}
}

func TestLiveSSHDeclineKeepsDualPath(t *testing.T) {
	fixture := newLiveSSHFixture(t)
	module := NewSSHModule()
	module.SetCheckpoint(func(ctx context.Context, candidates []types.AccessPath) (bool, error) {
		if len(candidates) == 0 {
			return false, fmt.Errorf("existing authorized_keys did not produce a verified access path")
		}
		return false, fixture.login(ctx, fixture.port)
	})
	cfg := &types.Config{
		SSHPort:        fixture.port,
		SSHDisableRoot: true,
		SSHDisablePass: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	err := module.Run(ctx, fixture.sys, cfg, fixture.log)
	if !errors.Is(err, types.ErrSSHPendingConfirmation) {
		t.Fatalf("declined confirmation returned %v, want pending sentinel", err)
	}
	wanted := append(append([]int{}, fixture.journal.oldPorts...), fixture.port)
	if err := verifyEffectivePorts(ctx, wanted); err != nil {
		t.Fatalf("decline did not retain old and new effective ports: %v", err)
	}
	if err := verifyListeningPorts(ctx, wanted, fixture.journal.reloadTarget); err != nil {
		t.Fatalf("decline did not retain old and new listeners: %v", err)
	}
	if err := fixture.login(ctx, fixture.originalPort); err != nil {
		t.Fatalf("decline did not retain fresh login on the original port: %v", err)
	}
}

type liveSSHFixture struct {
	target       *user.User
	port         int
	originalPort int
	privateKey   string
	publicKey    string
	journal      *sshTransactionJournal
	sys          *system.Context
	log          *logging.Logger
}

func newLiveSSHFixture(t *testing.T) *liveSSHFixture {
	t.Helper()
	if os.Getenv("SYS_BOOTSTRAP_LIVE_SSH") != "1" {
		t.Skip("set SYS_BOOTSTRAP_LIVE_SSH=1 on a disposable VM")
	}
	if os.Geteuid() != 0 {
		t.Fatal("live SSH integration test must run as root")
	}

	username := os.Getenv("SYS_BOOTSTRAP_LIVE_SSH_USER")
	privateKey := os.Getenv("SYS_BOOTSTRAP_LIVE_SSH_KEY")
	publicKeyPath := os.Getenv("SYS_BOOTSTRAP_LIVE_SSH_PUBKEY")
	port, err := strconv.Atoi(os.Getenv("SYS_BOOTSTRAP_LIVE_SSH_PORT"))
	if err != nil || port < 1 || port > 65535 || username == "" || privateKey == "" || publicKeyPath == "" {
		t.Fatal("set valid SYS_BOOTSTRAP_LIVE_SSH_USER, _KEY, _PUBKEY, and _PORT")
	}
	publicKey, err := os.ReadFile(publicKeyPath)
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	target, err := user.Lookup(username)
	if err != nil {
		t.Fatalf("lookup test user: %v", err)
	}
	if target.Uid == "0" {
		t.Fatal("test login requires a non-root user")
	}
	journal, err := captureJournal()
	if err != nil {
		t.Fatalf("capture original SSH state: %v", err)
	}
	if containsSSHPort(journal.oldPorts, port) {
		t.Fatalf("choose a replacement port outside the current listeners %v", journal.oldPorts)
	}

	// The module records these files in its own journal while finalizing.
	// Keep independent snapshots in the fixture so teardown also restores
	// legacy Port directives after a successful transaction.
	configPaths, err := sshConfigPaths(sshConfigPath)
	if err != nil {
		t.Fatalf("enumerate original SSH files: %v", err)
	}
	for _, path := range configPaths {
		if path == managedSSHDropIn {
			continue
		}
		snapshot, err := readSSHConfigFileSnapshot(path)
		if err != nil {
			t.Fatalf("snapshot %s: %v", path, err)
		}
		if _, legacyPorts := commentLegacyPortDirectives(string(snapshot.data), port); len(legacyPorts) > 0 {
			journal.legacyPortFiles = append(journal.legacyPortFiles, snapshot)
		}
	}

	sys, err := system.NewContext()
	if err != nil {
		t.Fatalf("detect system: %v", err)
	}
	sys.InvokingUser = target
	log, err := logging.New(true)
	if err != nil {
		t.Fatalf("create logger: %v", err)
	}
	t.Cleanup(func() { log.Close() })
	fixture := &liveSSHFixture{
		target: target, port: port, privateKey: privateKey, publicKey: strings.TrimSpace(string(publicKey)),
		journal: journal, sys: sys, log: log,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := verifyOnlyListeningPorts(ctx, journal.oldPorts, journal.reloadTarget); err != nil {
		t.Fatalf("original SSH state is unhealthy: %v", err)
	}
	if err := captureAuthorizedKeysSnapshot(journal, sys); err != nil {
		t.Fatalf("capture original authorized_keys: %v", err)
	}
	t.Cleanup(func() {
		if err := rollbackPrepare(context.Background(), journal); err != nil {
			t.Errorf("restore original SSH state: %v", err)
			return
		}
		// If the account already had the fixture key, it should still
		// authenticate through the restored listener after cleanup.
		if fixture.originalPort != 0 && len(journal.authorizedKeys.addedKeys) == 0 {
			if err := fixture.login(context.Background(), fixture.originalPort); err != nil {
				t.Errorf("fresh SSH login after restoring the original listener: %v", err)
			}
		}
	})
	keys, err := validateKeyLines(fixture.publicKey)
	if err != nil {
		t.Fatalf("validate fixture public key: %v", err)
	}
	keyPath := journal.authorizedKeys.path
	added, err := addAuthorizedKeys(ctx, username, target.HomeDir, filepath.Dir(keyPath), keyPath, keys)
	journal.authorizedKeys.addedKeys = added
	if err != nil {
		t.Fatalf("seed original authorized_keys: %v", err)
	}
	for _, oldPort := range journal.oldPorts {
		if err := fixture.login(ctx, oldPort); err == nil {
			fixture.originalPort = oldPort
			break
		} else {
			t.Logf("original port %d did not accept the fixture key: %v", oldPort, err)
		}
	}
	if fixture.originalPort == 0 {
		t.Fatal("no original SSH listener accepted the fixture key")
	}
	return fixture
}

func (f *liveSSHFixture) login(ctx context.Context, port int) error {
	loginCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(loginCtx, "ssh",
		"-F", "/dev/null",
		"-i", f.privateKey,
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "PreferredAuthentications=publickey",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=5",
		"-p", strconv.Itoa(port),
		f.target.Username+"@127.0.0.1", "true",
	)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("fresh SSH login on port %d: %w: %s", port, err, strings.TrimSpace(string(output)))
	}
	return nil
}
