package modules

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/frankwei98/sys-bootstrap/internal/logging"
	"github.com/frankwei98/sys-bootstrap/internal/system"
	"github.com/frankwei98/sys-bootstrap/internal/types"
)

var managedSSHDropIn = "/etc/ssh/sshd_config.d/00-sys-bootstrap.conf"
var effectiveSSHPortsFunc = effectiveSSHPorts
var sshCommandExistsFn = system.CommandExists
var sshdRuntimeDir = "/run/sshd"
var ensureSSHDRunDirFn = ensureSSHDRunDir

// sshTransactionJournal records state before the SSH module mutates anything,
// so rollback can reverse only the tool's own changes.
type sshTransactionJournal struct {
	// Managed drop-in prior state
	hadDropIn   bool
	dropInBytes []byte
	dropInMode  os.FileMode
	dropInUID   int
	dropInGID   int
	dropInXattr map[string][]byte

	// Administrator-owned SSH config files whose legacy Port directives were
	// disabled during finalization. Keep exact snapshots so a failed cutover
	// restores the pre-run configuration byte for byte.
	legacyPortFiles []sshConfigFileSnapshot

	// SSH can be activated either by a traditional service unit or by a
	// systemd socket. Keep the pre-mutation activation target so rollback
	// applies the restored configuration through the same path.
	reloadTarget sshReloadTarget
	oldPorts     []int

	// Firewall rules added by this run
	addedUFWRules []string

	// Key installation happens before prepare. Record only the keys added by
	// this transaction so rollback never restores a whole-file snapshot over
	// keys that another process added during the confirmation window.
	authorizedKeys authorizedKeysRollback

	// Whether prepare completed
	prepared bool
}

type authorizedKeysRollback struct {
	username  string
	home      string
	path      string
	addedKeys []string
}

func captureAuthorizedKeysSnapshot(j *sshTransactionJournal, sys *system.Context) error {
	username := system.TargetUsername(sys)
	if username == "" {
		return nil
	}
	home, err := resolveHome(username)
	if err != nil {
		return fmt.Errorf("cannot determine home for %s: %w", username, err)
	}
	path := filepath.Join(home, ".ssh", "authorized_keys")
	if err := rejectAuthorizedKeysFullPath(home, ".ssh/authorized_keys"); err != nil {
		return err
	}
	j.authorizedKeys.username = username
	j.authorizedKeys.home = home
	j.authorizedKeys.path = path
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot inspect %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("authorized_keys %s is not a regular file", path)
	}
	return nil
}

func rollbackAuthorizedKeys(j *sshTransactionJournal) error {
	state := &j.authorizedKeys
	if state.path == "" || len(state.addedKeys) == 0 {
		return nil
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := rollbackAuthorizedKeysForUser(cleanupCtx, state.username, state.home, state.path, state.addedKeys); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("cannot roll back authorized_keys additions: %w", err)
	}
	return nil
}

type sshConfigFileSnapshot struct {
	path  string
	data  []byte
	mode  os.FileMode
	uid   int
	gid   int
	xattr map[string][]byte
}

type sshReloadTarget struct {
	unit            string
	socketActivated bool
}

// detectSSHDServiceName identifies the SSH service name (ssh or sshd)
// by probing systemctl.
func detectSSHDServiceName() string {
	if res, err := system.Run("systemctl", "list-unit-files"); err == nil && res != nil {
		if strings.Contains(res.Stdout, "ssh.service") {
			return "ssh"
		}
	}
	return "sshd"
}

// systemdUnitActive reports whether a unit is currently active. Socket
// activation is usable while the socket is active even though ssh.service is
// intentionally disabled on Ubuntu 22.10+.
func systemdUnitActive(unit string) bool {
	return systemdUnitActiveContext(context.Background(), unit)
}

func systemdUnitActiveContext(ctx context.Context, unit string) bool {
	res, err := system.RunWithContext(ctx, "systemctl", "is-active", unit)
	return err == nil && res != nil && res.ExitCode == 0 && strings.TrimSpace(res.Stdout) == "active"
}

// detectSSHReloadTarget selects the active socket unit before falling back to
// a traditional SSH service. Ubuntu's socket generator reads sshd_config
// snippets on modern releases, but only after daemon-reload and a socket
// restart.
func detectSSHReloadTarget() sshReloadTarget {
	for _, unit := range []string{"ssh.socket", "sshd.socket"} {
		if systemdUnitActive(unit) {
			return sshReloadTarget{unit: unit, socketActivated: true}
		}
	}
	return sshReloadTarget{unit: detectSSHDServiceName()}
}

// captureJournal records pre-mutation state for rollback.
func captureJournal() (*sshTransactionJournal, error) {
	j := &sshTransactionJournal{}

	// Managed drop-in prior state
	if snapshot, err := readSSHConfigFileSnapshot(managedSSHDropIn); err == nil {
		j.hadDropIn = true
		j.dropInBytes = snapshot.data
		j.dropInMode = snapshot.mode
		j.dropInUID = snapshot.uid
		j.dropInGID = snapshot.gid
		j.dropInXattr = snapshot.xattr
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("cannot read existing managed SSH drop-in: %w", err)
	}

	j.reloadTarget = detectSSHReloadTarget()
	ports, err := effectiveSSHPortsFunc(context.Background())
	if err != nil {
		return nil, fmt.Errorf("cannot capture effective SSH ports: %w", err)
	}
	j.oldPorts = ports
	return j, nil
}

func readSSHConfigFileSnapshot(path string) (sshConfigFileSnapshot, error) {
	f, info, err := system.OpenExistingFileNoFollow(path)
	if err != nil {
		return sshConfigFileSnapshot{}, err
	}
	data, readErr := io.ReadAll(f)
	xattrs, xattrErr := system.CaptureFileXattrs(f)
	closeErr := f.Close()
	if readErr != nil {
		return sshConfigFileSnapshot{}, readErr
	}
	if xattrErr != nil {
		return sshConfigFileSnapshot{}, fmt.Errorf("read extended attributes: %w", xattrErr)
	}
	if closeErr != nil {
		return sshConfigFileSnapshot{}, closeErr
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return sshConfigFileSnapshot{}, fmt.Errorf("cannot determine ownership metadata for %s", path)
	}
	return sshConfigFileSnapshot{
		path:  path,
		data:  append([]byte(nil), data...),
		mode:  info.Mode(),
		uid:   int(stat.Uid),
		gid:   int(stat.Gid),
		xattr: xattrs,
	}, nil
}

// sshdPreCheck examines the global directives processed before the managed
// drop-in. OpenSSH uses the first value it encounters for these settings.
func sshdPreCheck(cfg *types.Config) error {
	managed, err := filepath.Abs(managedSSHDropIn)
	if err != nil {
		return err
	}
	config, err := filepath.Abs(sshConfigPath)
	if err != nil {
		return err
	}
	wanted := make(map[string]bool)
	if cfg.SSHDisableRoot {
		wanted["permitrootlogin"] = true
	}
	if cfg.SSHDisablePass {
		wanted["passwordauthentication"] = true
		wanted["kbdinteractiveauthentication"] = true
	}
	scan := sshManagedConfigPrefix{
		managed: managed,
		base:    filepath.Dir(config),
		wanted:  wanted,
		stack:   make(map[string]bool),
	}
	included, err := scan.visit(config)
	if err != nil {
		return err
	}
	if !included {
		return fmt.Errorf("%s does not have an active global Include for %s", sshConfigPath, managedSSHDropIn)
	}
	return nil
}

type sshManagedConfigPrefix struct {
	managed string
	base    string
	wanted  map[string]bool
	stack   map[string]bool
}

func (s *sshManagedConfigPrefix) visit(path string) (bool, error) {
	if path == s.managed {
		return true, nil
	}
	if s.stack[path] || len(s.stack) > 16 {
		return false, fmt.Errorf("recursive SSH Include involving %s", path)
	}
	file, _, err := system.OpenExistingFileNoFollow(path)
	if err != nil {
		return false, fmt.Errorf("read SSH configuration %s: %w", path, err)
	}
	defer file.Close()
	s.stack[path] = true
	defer delete(s.stack, path)

	scanner := bufio.NewScanner(file)
	inMatch := false
	for line := 1; scanner.Scan(); line++ {
		fields, err := splitSSHConfigFields(scanner.Text())
		if err != nil {
			return false, fmt.Errorf("parse %s:%d: %w", path, line, err)
		}
		if len(fields) == 0 {
			continue
		}
		keyword := strings.ToLower(fields[0])
		if keyword == "match" {
			inMatch = len(fields) < 2 || !strings.EqualFold(strings.Join(fields[1:], " "), "all")
			continue
		}
		if inMatch {
			continue
		}
		if keyword == "include" {
			for _, pattern := range fields[1:] {
				included, err := s.include(pattern)
				if included || err != nil {
					return included, err
				}
			}
			continue
		}
		if keyword == "challengeresponseauthentication" || keyword == "skeyauthentication" {
			keyword = "kbdinteractiveauthentication"
		}
		if s.wanted[keyword] {
			if len(fields) != 2 || !strings.EqualFold(fields[1], "no") {
				return false, fmt.Errorf("%s in %s:%d overrides the requested setting before the managed drop-in", fields[0], path, line)
			}
			delete(s.wanted, keyword)
		}
	}
	return false, scanner.Err()
}

func (s *sshManagedConfigPrefix) include(pattern string) (bool, error) {
	if strings.HasPrefix(pattern, "~") {
		return false, fmt.Errorf("tilde-based SSH Include %q cannot be inspected safely", pattern)
	}
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(s.base, pattern)
	}
	pattern = filepath.Clean(pattern)
	matches, err := openSSHGlob(pattern)
	if err != nil {
		return false, fmt.Errorf("expand SSH Include %q: %w", pattern, err)
	}
	// A first run has no managed file yet. Insert its future path in the same
	// lexical order sshd will use after the file is written.
	if matchesManaged, _ := filepath.Match(pattern, s.managed); matchesManaged {
		matches = append(matches, s.managed)
		sort.Strings(matches)
	}
	for _, path := range matches {
		included, err := s.visit(path)
		if included || err != nil {
			return included, err
		}
	}
	return false, nil
}

// writeManagedDropIn writes the tool's managed config section.
func writeManagedDropIn(port int, permitRootLogin, passwordAuth, kbdInteractiveAuth string) error {
	return writeManagedDropInPorts([]int{port}, permitRootLogin, passwordAuth, kbdInteractiveAuth)
}

func writeManagedDropInPorts(ports []int, permitRootLogin, passwordAuth, kbdInteractiveAuth string) error {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# Managed by sys-bootstrap — do not edit by hand\n"))
	b.WriteString(fmt.Sprintf("# Created: %s\n", time.Now().Format(time.RFC3339)))
	seen := make(map[int]bool)
	for _, port := range ports {
		if port < 1 || port > 65535 || seen[port] {
			continue
		}
		seen[port] = true
		b.WriteString(fmt.Sprintf("Port %d\n", port))
	}
	if len(seen) == 0 {
		return fmt.Errorf("refusing to write managed SSH config without a valid port")
	}
	if permitRootLogin != "" {
		b.WriteString(fmt.Sprintf("PermitRootLogin %s\n", permitRootLogin))
	}
	if passwordAuth != "" {
		b.WriteString(fmt.Sprintf("PasswordAuthentication %s\n", passwordAuth))
	}
	if kbdInteractiveAuth != "" {
		b.WriteString(fmt.Sprintf("KbdInteractiveAuthentication %s\n", kbdInteractiveAuth))
	}
	return system.WriteFileAtomically(managedSSHDropIn, []byte(b.String()), 0o644)
}

func managedAuthPolicyBeforeRun(j *sshTransactionJournal) (string, string, string, error) {
	if !j.hadDropIn {
		return "", "", "", nil
	}
	var state sshConfigState
	if err := mergeSSHConfigState(&state, j.dropInBytes); err != nil {
		return "", "", "", fmt.Errorf("cannot parse existing managed SSH drop-in: %w", err)
	}
	return state.permitRootLogin, state.passwordAuthentication, state.kbdInteractiveAuthentication, nil
}

func effectiveSSHPorts(ctx context.Context) ([]int, error) {
	output, err := querySSHEffectiveOutput(ctx, "", 0)
	if err != nil {
		return nil, err
	}
	return parseEffectiveSSHPorts(output)
}

func querySSHEffectiveOutput(ctx context.Context, username string, localPort int) (string, error) {
	if err := ensureSSHDRunDirFn(); err != nil {
		return "", fmt.Errorf("cannot prepare sshd runtime directory: %w", err)
	}
	opCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	args := []string{"-T", "-f", sshConfigPath}
	if username != "" {
		connection := "user=" + username + ",host=localhost,addr=127.0.0.1"
		if localPort > 0 {
			connection += fmt.Sprintf(",laddr=127.0.0.1,lport=%d", localPort)
		}
		args = append(args, "-C", connection)
	}
	res, err := system.RunWithContext(opCtx, "sshd", args...)
	if err != nil || res == nil || res.ExitCode != 0 {
		queryContext := "global configuration"
		if username != "" {
			queryContext = fmt.Sprintf("user %q", username)
			if localPort > 0 {
				queryContext += fmt.Sprintf(" on local port %d", localPort)
			}
		}
		return "", fmt.Errorf("sshd effective-configuration query failed for %s: %v (%s)", queryContext, err, resultStderr(res))
	}
	return res.Stdout, nil
}

func parseEffectiveSSHPorts(output string) ([]int, error) {
	var ports []int
	seen := make(map[int]bool)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || !strings.EqualFold(fields[0], "port") {
			continue
		}
		port, convErr := strconv.Atoi(fields[1])
		if convErr == nil && port >= 1 && port <= 65535 && !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("sshd -T returned no effective ports")
	}
	sort.Ints(ports)
	return ports, nil
}

func resultStderr(res *system.Result) string {
	if res == nil {
		return "no command result"
	}
	return strings.TrimSpace(res.Stderr)
}

func verifyEffectivePorts(ctx context.Context, wanted []int) error {
	ports, err := effectiveSSHPortsFunc(ctx)
	if err != nil {
		return err
	}
	for _, wantedPort := range wanted {
		found := false
		for _, port := range ports {
			if port == wantedPort {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("effective sshd configuration is missing port %d (effective ports: %v)", wantedPort, ports)
		}
	}
	return nil
}

// verifyOnlyEffectivePorts ensures that the final daemon configuration has no
// listener beyond the port(s) explicitly requested by this transaction.
func verifyOnlyEffectivePorts(ctx context.Context, wanted []int) error {
	ports, err := effectiveSSHPortsFunc(ctx)
	if err != nil {
		return err
	}
	wantedSet := make(map[int]bool, len(wanted))
	for _, port := range wanted {
		wantedSet[port] = true
	}
	if len(ports) != len(wantedSet) {
		return fmt.Errorf("effective sshd ports %v are not exactly the requested ports %v", ports, wanted)
	}
	for _, port := range ports {
		if !wantedSet[port] {
			return fmt.Errorf("effective sshd configuration still exposes unmanaged port %d (effective ports: %v)", port, ports)
		}
	}
	return nil
}

func effectiveSSHSettings(ctx context.Context, username string) (map[string]string, error) {
	return effectiveSSHSettingsForPort(ctx, username, 0)
}

func effectiveSSHSettingsForPort(ctx context.Context, username string, localPort int) (map[string]string, error) {
	output, err := querySSHEffectiveOutput(ctx, username, localPort)
	if err != nil {
		return nil, err
	}
	settings := make(map[string]string)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			settings[strings.ToLower(fields[0])] = strings.ToLower(fields[1])
		}
	}
	return settings, nil
}

func verifyFinalAuthPolicy(ctx context.Context, sys *system.Context, cfg *types.Config) error {
	if err := rejectUnverifiableSSHAuthPolicy(cfg); err != nil {
		return err
	}
	ports, err := effectiveSSHPortsFunc(ctx)
	if err != nil {
		return fmt.Errorf("cannot inspect effective SSH ports for authentication policy: %w", err)
	}
	users := []string{"root"}
	if username := system.TargetUsername(sys); username != "" && username != "root" {
		users = append(users, username)
	}
	if cfg.NewUsername != "" && cfg.NewUsername != "root" && cfg.NewUsername != system.TargetUsername(sys) {
		users = append(users, cfg.NewUsername)
	}
	for _, username := range users {
		for _, port := range ports {
			settings, err := effectiveSSHSettingsForPort(ctx, username, port)
			if err != nil {
				return err
			}
			if cfg.SSHDisableRoot && username == "root" && settings["permitrootlogin"] != "no" {
				return fmt.Errorf("effective PermitRootLogin for root on port %d is %q, want no", port, settings["permitrootlogin"])
			}
			if cfg.SSHDisablePass && settings["passwordauthentication"] != "no" {
				return fmt.Errorf("effective PasswordAuthentication for %s on port %d is %q, want no", username, port, settings["passwordauthentication"])
			}
			if cfg.SSHDisablePass && settings["kbdinteractiveauthentication"] != "no" {
				return fmt.Errorf("effective KbdInteractiveAuthentication for %s on port %d is %q, want no", username, port, settings["kbdinteractiveauthentication"])
			}
		}
	}
	return nil
}

func verifyListeningPorts(ctx context.Context, wanted []int, target sshReloadTarget) error {
	return waitForSSHListeningPorts(ctx, wanted, false, target)
}

// verifyOnlyListeningPorts waits until sshd/socket listeners exactly match the
// requested ports. Finalization must prove that the legacy listener is gone,
// not merely that the replacement port appeared.
func verifyOnlyListeningPorts(ctx context.Context, wanted []int, target sshReloadTarget) error {
	return waitForSSHListeningPorts(ctx, wanted, true, target)
}

func requireSSHListenerInspection() error {
	if !sshCommandExistsFn("ss") {
		return fmt.Errorf("required command ss is unavailable; install iproute2 before running SSH hardening")
	}
	return nil
}

func waitForSSHListeningPorts(ctx context.Context, wanted []int, requireExact bool, target sshReloadTarget) error {
	if err := requireSSHListenerInspection(); err != nil {
		return fmt.Errorf("cannot verify SSH listeners: %w", err)
	}
	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	wantedSet := make(map[int]bool, len(wanted))
	for _, port := range wanted {
		wantedSet[port] = true
	}
	var lastListening map[int]bool
	for {
		if err := opCtx.Err(); err != nil {
			return sshListeningConvergenceError(wanted, lastListening, requireExact, err)
		}
		res, err := system.RunWithContext(opCtx, "ss", "-ltnpH")
		if err != nil || res == nil || res.ExitCode != 0 {
			if ctxErr := opCtx.Err(); ctxErr != nil && lastListening != nil {
				return sshListeningConvergenceError(wanted, lastListening, requireExact, ctxErr)
			}
			return fmt.Errorf("cannot inspect listening TCP ports: %v (%s)", err, resultStderr(res))
		}
		lastListening = parseSSHListeningPorts(res.Stdout, activeSSHSocketListeningPorts(opCtx, target))
		allListening := len(wantedSet) > 0
		for port := range wantedSet {
			if !lastListening[port] {
				allListening = false
				break
			}
		}
		if allListening && (!requireExact || sshListeningPortsMatchExactly(lastListening, wantedSet)) {
			return nil
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-opCtx.Done():
			timer.Stop()
			return sshListeningConvergenceError(wanted, lastListening, requireExact, opCtx.Err())
		case <-timer.C:
		}
	}
}

func sshListeningConvergenceError(wanted []int, lastListening map[int]bool, requireExact bool, cause error) error {
	var observed []int
	for port := range lastListening {
		observed = append(observed, port)
	}
	sort.Ints(observed)
	if requireExact {
		return fmt.Errorf("SSH listeners did not converge exclusively to %v (observed SSH ports: %v): %w", wanted, observed, cause)
	}
	return fmt.Errorf("SSH listeners %v did not become ready (observed SSH ports: %v): %w", wanted, observed, cause)
}

func sshListeningPortsMatchExactly(observed, wanted map[int]bool) bool {
	if len(observed) != len(wanted) {
		return false
	}
	for port := range wanted {
		if !observed[port] {
			return false
		}
	}
	return true
}

func activeSSHSocketListeningPorts(ctx context.Context, target sshReloadTarget) map[int]bool {
	ports := make(map[int]bool)
	if !target.socketActivated || !systemdUnitActiveContext(ctx, target.unit) {
		return ports
	}
	res, err := system.RunWithContext(ctx, "systemctl", "show", target.unit, "--property=Listen", "--value")
	if err != nil || res == nil || res.ExitCode != 0 {
		return ports
	}
	for _, field := range strings.Fields(res.Stdout) {
		address := strings.TrimPrefix(field, "Listen=")
		if idx := strings.LastIndex(address, ":"); idx >= 0 {
			address = address[idx+1:]
		}
		address = strings.Trim(address, "[](),;\"'")
		port, err := strconv.Atoi(address)
		if err == nil && port >= 1 && port <= 65535 {
			ports[port] = true
		}
	}
	return ports
}

func parseSSHListeningPorts(output string, socketPorts map[int]bool) map[int]bool {
	listening := make(map[int]bool)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		address := fields[3]
		idx := strings.LastIndex(address, ":")
		if idx < 0 {
			continue
		}
		port, err := strconv.Atoi(strings.Trim(address[idx+1:], "[]"))
		if err != nil {
			continue
		}
		lowerLine := strings.ToLower(line)
		isSSHD := strings.Contains(lowerLine, `"sshd",`)
		// ss attributes every socket unit owned by PID 1 to the generic systemd
		// process. Accept it as SSH only when the active ssh.socket/sshd.socket
		// unit reports the same port through its Listen property.
		isAttributedSSHSocket := socketPorts[port] && strings.Contains(lowerLine, `"systemd",pid=1,`)
		if isSSHD || isAttributedSSHSocket {
			listening[port] = true
		}
	}
	return listening
}

// removeManagedDropIn removes the tool's managed config file if it exists.
func removeManagedDropIn() error {
	if err := os.Remove(managedSSHDropIn); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// readEffectivePorts reads the managed drop-in's port setting.
func readManagedPort() int {
	data, err := os.ReadFile(managedSSHDropIn)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.EqualFold(fields[0], "port") {
			if p, err := strconv.Atoi(fields[1]); err == nil && p >= 1 && p <= 65535 {
				return p
			}
		}
	}
	return 0
}

// runSSHDValidate runs sshd -t or sshd -T to check configuration.
func runSSHDValidate(ctx context.Context, tFlag string) error {
	if err := ensureSSHDRunDirFn(); err != nil {
		return err
	}
	if res, err := system.RunWithContext(ctx, "sshd", tFlag, "-f", sshConfigPath); err != nil || res == nil || res.ExitCode != 0 {
		return formatCommandErrorForContext(ctx, fmt.Sprintf("sshd %s failed", tFlag), res, err)
	}
	return nil
}

// ensureSSHDRunDir covers socket-activated Ubuntu hosts where ssh.service has
// not run yet, so systemd has not created RuntimeDirectory=/run/sshd. sshd -t
// and sshd -T otherwise fail before the first incoming connection.
func ensureSSHDRunDir() error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if info, err := os.Stat(sshdRuntimeDir); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("sshd runtime path %s is not a directory", sshdRuntimeDir)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("cannot inspect sshd runtime directory %s: %w", sshdRuntimeDir, err)
	}
	if err := os.MkdirAll(sshdRuntimeDir, 0o755); err != nil {
		return fmt.Errorf("cannot create sshd runtime directory %s: %w", sshdRuntimeDir, err)
	}
	return nil
}

// reloadSSH applies an SSH configuration through the active activation path.
func reloadSSH(ctx context.Context, target sshReloadTarget) error {
	if target.socketActivated {
		// daemon-reload runs the Ubuntu generator. For Accept=no, stop the
		// listener and its service together so a concurrent connection cannot
		// reactivate sshd between stopping it and replacing the listener.
		if err := sshSystemctl(ctx, "daemon-reload"); err != nil {
			return err
		}
		service, err := sshSocketService(ctx, target.unit)
		if err != nil {
			return err
		}
		if service == "" {
			return sshSystemctl(ctx, "restart", target.unit)
		}
		if err := sshSystemctl(ctx, "stop", target.unit, service); err != nil {
			return err
		}
		return sshSystemctl(ctx, "start", target.unit)
	}
	return sshSystemctl(ctx, "reload-or-restart", target.unit)
}

func sshSocketService(ctx context.Context, socket string) (string, error) {
	res, err := system.RunWithContext(ctx, "systemctl", "show", socket, "--property=Accept", "--property=Triggers")
	if err != nil || res == nil || res.ExitCode != 0 {
		return "", system.FormatCommandError("inspect socket activation for "+socket, res, err)
	}
	var accept, service string
	for _, line := range strings.Split(res.Stdout, "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "Accept":
			accept = value
		case "Triggers":
			service = value
		}
	}
	if accept == "yes" {
		return "", nil
	}
	if accept != "no" || len(strings.Fields(service)) != 1 || !strings.HasSuffix(service, ".service") {
		return "", fmt.Errorf("cannot identify the service activated by %s", socket)
	}
	res, err = system.RunWithContext(ctx, "systemctl", "show", service, "--property=KillMode", "--value")
	if err != nil || res == nil || res.ExitCode != 0 {
		return "", system.FormatCommandError("inspect session preservation for "+service, res, err)
	}
	if mode := strings.TrimSpace(res.Stdout); mode != "process" {
		return "", fmt.Errorf("cannot safely stop %s with KillMode=%q; established SSH sessions could be terminated", service, mode)
	}
	return service, nil
}

func sshSystemctl(ctx context.Context, args ...string) error {
	res, err := system.RunWithContext(ctx, "systemctl", args...)
	if err != nil || res == nil || res.ExitCode != 0 {
		return system.FormatCommandError("systemctl "+strings.Join(args, " "), res, err)
	}
	return nil
}

// ufwAllowIfMissing checks if the UFW rule exists before adding it, to avoid
// duplicate entries and track only the delta.
func ufwAllowIfMissing(ctx context.Context, port int, log *logging.Logger) (added bool, err error) {
	if res, err := system.RunWithContext(ctx, "ufw", "status", "verbose"); err == nil && res != nil && res.ExitCode == 0 {
		if ufwStatusAllowsPort(res.Stdout, port) {
			return false, nil // Already allowed
		}
	}
	if res, err := system.RunWithContext(ctx, "ufw", "allow", fmt.Sprintf("%d/tcp", port)); err != nil || res == nil || res.ExitCode != 0 {
		return false, formatCommandErrorForContext(ctx, fmt.Sprintf("ufw allow %d/tcp failed", port), res, err)
	}
	return true, nil
}

func ufwStatusAllowsPort(status string, port int) bool {
	needle := fmt.Sprintf("%d/tcp", port)
	barePort := strconv.Itoa(port)
	for _, line := range strings.Split(status, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || (fields[0] != needle && fields[0] != barePort) {
			continue
		}
		actionIndex := 1
		if fields[actionIndex] == "(v6)" {
			actionIndex++
		}
		if actionIndex+2 >= len(fields) || fields[actionIndex] != "ALLOW" || fields[actionIndex+1] != "IN" {
			continue
		}
		from := fields[actionIndex+2:]
		if len(from) == 1 && from[0] == "Anywhere" {
			return true
		}
		if len(from) == 2 && from[0] == "Anywhere" && from[1] == "(v6)" {
			return true
		}
	}
	return false
}

// prepareSSHPhase performs the prepare phase of SSH hardening:
// write permissive drop-in, validate, add UFW, reload, verify.
func prepareSSHPhase(ctx context.Context, sys *system.Context, cfg *types.Config, log *logging.Logger, port int, j *sshTransactionJournal) error {
	log.Info("SSH prepare phase: writing managed drop-in with permissive settings...")

	// Keep the authentication policy already managed by this tool while adding
	// the new port. Omitting it here would temporarily relax a hardened host.
	permitRootLogin, passwordAuth, kbdInteractiveAuth, err := managedAuthPolicyBeforeRun(j)
	if err != nil {
		return err
	}
	preparePorts := append(append([]int{}, j.oldPorts...), port)
	if err := writeManagedDropInPorts(preparePorts, permitRootLogin, passwordAuth, kbdInteractiveAuth); err != nil {
		return fmt.Errorf("cannot write managed sshd config: %w", err)
	}
	log.Successf("Managed SSH drop-in written: port %d", port)

	// Validate with sshd -t
	log.Info("Validating managed SSH configuration...")
	if err := runSSHDValidate(ctx, "-t"); err != nil {
		return fmt.Errorf("managed sshd config validation failed: %w", err)
	}
	if err := verifyEffectivePorts(ctx, preparePorts); err != nil {
		return fmt.Errorf("managed sshd effective-port validation failed: %w", err)
	}
	log.Success("Managed SSH config validation passed")

	// UFW: allow new port if UFW is active and user requested it
	if sys.HasUFW && sys.UFWActive && cfg.SSHAllowUFW {
		log.Infof("Checking UFW for port %d...", port)
		added, err := ufwAllowIfMissing(ctx, port, log)
		if err != nil {
			return fmt.Errorf("UFW setup failed: %w", err)
		}
		if added {
			log.Successf("UFW rule added: allow %d/tcp", port)
			j.addedUFWRules = append(j.addedUFWRules, fmt.Sprintf("%d/tcp", port))
		} else {
			log.Infof("UFW rule for port %d already exists", port)
		}
	}

	// Reload sshd
	log.Infof("Reloading SSH activation unit: %s...", j.reloadTarget.unit)
	if err := reloadSSH(ctx, j.reloadTarget); err != nil {
		return fmt.Errorf("SSH service reload failed: %w", err)
	}
	if err := verifyListeningPorts(ctx, preparePorts, j.reloadTarget); err != nil {
		return fmt.Errorf("SSH listener validation failed: %w", err)
	}
	log.Successf("SSH activation unit %s reloaded", j.reloadTarget.unit)

	j.prepared = true
	return nil
}

// finalizeSSHPhase applies restrictive auth after operator confirmation.
func finalizeSSHPhase(ctx context.Context, sys *system.Context, cfg *types.Config, log *logging.Logger, port int, j *sshTransactionJournal) error {
	log.Info("SSH finalize phase: applying restrictive auth...")

	// Preserve restrictions from an earlier run unless this run explicitly
	// tightens them further.
	permitRootLogin, passwordAuth, kbdInteractiveAuth, err := managedAuthPolicyBeforeRun(j)
	if err != nil {
		return err
	}
	if cfg.SSHDisableRoot {
		permitRootLogin = "no"
	}
	if cfg.SSHDisablePass {
		passwordAuth = "no"
		kbdInteractiveAuth = "no"
	}

	// A port change is a replacement operation, even when the user leaves the
	// authentication policy unchanged. Disable explicit legacy Port directives
	// transactionally so stock images with `Port 22` can complete the cutover.
	disabledPorts, err := disableLegacyPortDirectives(sshConfigPath, port, j)
	if err != nil {
		return fmt.Errorf("cannot disable legacy SSH ports: %w", err)
	}
	if len(disabledPorts) > 0 {
		log.Infof("Disabled legacy SSH Port directives: %v", disabledPorts)
	}

	// Rewrite drop-in with restrictive auth
	if err := writeManagedDropIn(port, permitRootLogin, passwordAuth, kbdInteractiveAuth); err != nil {
		return fmt.Errorf("cannot write final managed sshd config: %w", err)
	}
	log.Success("Managed SSH drop-in updated with restrictive auth")

	// Validate
	log.Info("Validating finalized SSH configuration...")
	if err := runSSHDValidate(ctx, "-t"); err != nil {
		return fmt.Errorf("finalized sshd config validation failed: %w", err)
	}
	if err := verifyEffectivePorts(ctx, []int{port}); err != nil {
		return fmt.Errorf("finalized sshd effective-port validation failed: %w", err)
	}
	if err := verifyOnlyEffectivePorts(ctx, []int{port}); err != nil {
		return fmt.Errorf("finalized sshd exclusive-port validation failed: %w", err)
	}
	if err := verifyFinalAuthPolicy(ctx, sys, cfg); err != nil {
		return fmt.Errorf("finalized sshd authentication-policy validation failed: %w", err)
	}
	log.Success("Finalized SSH config validation passed")

	// Reload
	log.Infof("Reloading SSH activation unit: %s...", j.reloadTarget.unit)
	if err := reloadSSH(ctx, j.reloadTarget); err != nil {
		return fmt.Errorf("SSH service reload failed during finalization: %w", err)
	}
	if err := verifyOnlyListeningPorts(ctx, []int{port}, j.reloadTarget); err != nil {
		return fmt.Errorf("final SSH exclusive-listener validation failed: %w", err)
	}
	log.Successf("SSH activation unit %s reloaded", j.reloadTarget.unit)

	return nil
}

func sshConfigPaths(configPath string) ([]string, error) {
	root, err := filepath.Abs(configPath)
	if err != nil {
		return nil, err
	}
	var paths []string
	seen := make(map[string]bool)
	includeBase := filepath.Dir(root)
	var visit func(string) error
	visit = func(path string) error {
		absPath, absErr := filepath.Abs(path)
		if absErr != nil {
			return absErr
		}
		path = absPath
		if seen[path] {
			return nil
		}
		seen[path] = true
		f, _, openErr := system.OpenExistingFileNoFollow(path)
		if openErr != nil {
			return fmt.Errorf("open SSH config %s: %w", path, openErr)
		}
		data, readErr := io.ReadAll(f)
		closeErr := f.Close()
		if readErr != nil {
			return fmt.Errorf("read SSH config %s: %w", path, readErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close SSH config %s: %w", path, closeErr)
		}
		paths = append(paths, path)
		for lineNumber, line := range strings.Split(string(data), "\n") {
			fields, parseErr := splitSSHConfigFields(line)
			if parseErr != nil {
				return fmt.Errorf("parse %s:%d: %w", path, lineNumber+1, parseErr)
			}
			if len(fields) < 2 || !strings.EqualFold(fields[0], "Include") {
				continue
			}
			for _, pattern := range fields[1:] {
				if strings.HasPrefix(pattern, "~") {
					return fmt.Errorf("tilde-based SSH Include %q in %s:%d cannot be inspected safely", pattern, path, lineNumber+1)
				}
				if !filepath.IsAbs(pattern) {
					// OpenSSH resolves relative sshd_config Include paths from
					// the server configuration directory, including nested ones.
					pattern = filepath.Join(includeBase, pattern)
				}
				matches, globErr := openSSHGlob(pattern)
				if globErr != nil {
					return fmt.Errorf("expand Include pattern %q in %s:%d: %w", pattern, path, lineNumber+1, globErr)
				}
				for _, match := range matches {
					if err := visit(match); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	if err := visit(root); err != nil {
		return nil, err
	}
	return paths, nil
}

func disableLegacyPortDirectives(configPath string, managedPort int, j *sshTransactionJournal) ([]int, error) {
	paths, err := sshConfigPaths(configPath)
	if err != nil {
		return nil, err
	}
	managedPath, err := filepath.Abs(managedSSHDropIn)
	if err != nil {
		return nil, err
	}

	seen := make(map[int]bool)
	for _, path := range paths {
		if path == managedPath {
			continue
		}
		if err := system.RejectSymlinkPath(path); err != nil {
			return nil, fmt.Errorf("refusing unsafe SSH config path %s: %w", path, err)
		}
		snapshot, readErr := readSSHConfigFileSnapshot(path)
		if readErr != nil {
			return nil, readErr
		}
		updated, ports := commentLegacyPortDirectives(string(snapshot.data), managedPort)
		if len(ports) == 0 {
			continue
		}
		j.legacyPortFiles = append(j.legacyPortFiles, snapshot)
		if writeErr := system.WriteFileAtomicallyWithOwnerAndXattrs(path, []byte(updated), snapshot.mode, snapshot.uid, snapshot.gid, snapshot.xattr); writeErr != nil {
			return nil, writeErr
		}
		for _, port := range ports {
			seen[port] = true
		}
	}

	var ports []int
	for port := range seen {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports, nil
}

func commentLegacyPortDirectives(content string, managedPort int) (string, []int) {
	lines := strings.Split(content, "\n")
	seen := make(map[int]bool)
	for index, line := range lines {
		fields, err := splitSSHConfigFields(line)
		if err != nil || len(fields) != 2 || !strings.EqualFold(fields[0], "port") {
			continue
		}
		port, err := strconv.Atoi(fields[1])
		if err != nil || port < 1 || port > 65535 || port == managedPort {
			continue
		}
		lines[index] = "# sys-bootstrap: disabled legacy SSH port during managed cutover: " + line
		seen[port] = true
	}

	var ports []int
	for port := range seen {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return strings.Join(lines, "\n"), ports
}

// rollbackPrepare reverses prepare-phase changes. It uses a separate context
// with timeout to avoid being cancelled with the parent operation.
func rollbackPrepare(ctx context.Context, j *sshTransactionJournal) error {
	// Create independent bounded context for cleanup
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	_ = ctx // parent context is intentionally not used for cleanup

	var rollbackErrs []error
	// Restore managed drop-in
	if j.hadDropIn {
		if err := system.WriteFileAtomicallyWithOwnerAndXattrs(managedSSHDropIn, j.dropInBytes, j.dropInMode, j.dropInUID, j.dropInGID, j.dropInXattr); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("restore managed sshd config: %w", err))
		}
	} else {
		if err := removeManagedDropIn(); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("remove managed sshd config: %w", err))
		}
	}
	for _, snapshot := range j.legacyPortFiles {
		if err := system.WriteFileAtomicallyWithOwnerAndXattrs(snapshot.path, snapshot.data, snapshot.mode, snapshot.uid, snapshot.gid, snapshot.xattr); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("restore SSH config %s: %w", snapshot.path, err))
		}
	}
	if err := rollbackAuthorizedKeys(j); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("restore authorized_keys: %w", err))
	}

	// Remove firewall rules we added
	for _, rule := range j.addedUFWRules {
		if res, err := system.RunWithContext(cleanupCtx, "ufw", "delete", "allow", rule); err != nil || res == nil || res.ExitCode != 0 {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("remove UFW rule %s: %v (%s)", rule, err, resultStderr(res)))
		}
	}

	// Reload sshd to restore effective config
	if err := runSSHDValidate(cleanupCtx, "-t"); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("validate restored sshd config: %w", err))
	} else if err := reloadSSH(cleanupCtx, j.reloadTarget); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("reload restored sshd config: %w", err))
	} else if len(j.oldPorts) > 0 {
		if err := verifyOnlyEffectivePorts(cleanupCtx, j.oldPorts); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("verify restored SSH ports: %w", err))
		} else if err := verifyOnlyListeningPorts(cleanupCtx, j.oldPorts, j.reloadTarget); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("verify restored SSH listeners: %w", err))
		}
	}
	return errors.Join(rollbackErrs...)
}
