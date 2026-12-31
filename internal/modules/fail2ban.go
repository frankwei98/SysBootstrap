package modules

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/frankwei98/sys-bootstrap/internal/logging"
	"github.com/frankwei98/sys-bootstrap/internal/system"
	"github.com/frankwei98/sys-bootstrap/internal/types"
)

// Keep the tool's policy isolated from administrator-owned jail.local and
// other jail.d snippets. A managed drop-in can be safely rewritten without
// deleting unrelated jails or changing their [DEFAULT] values.
var fail2banManagedJailPath = "/etc/fail2ban/jail.d/99-sys-bootstrap.local"
var sshdConfigPath = "/etc/ssh/sshd_config"
var fail2banRunAptFn = system.RunApt
var fail2banDurationRegex = regexp.MustCompile(`^[1-9][0-9]*(?:[smhdw])?$`)

const fail2banEffectiveSSHPortFallbackWarning = "warning: sshd -T could not resolve effective SSH ports, so this preview may omit sshd_config.d drop-ins; run as root to verify"

type Fail2banModule struct{}

type fail2banTransactionJournal struct {
	hadManagedJail    bool
	managedJailBytes  []byte
	managedJailMode   os.FileMode
	managedJailUID    int
	managedJailGID    int
	managedJailXattrs map[string][]byte
	serviceWasEnabled bool
	serviceWasActive  bool
}

func NewFail2banModule() *Fail2banModule { return &Fail2banModule{} }

func (m *Fail2banModule) ID() string             { return "fail2ban" }
func (m *Fail2banModule) Name() string           { return "Fail2ban Protection" }
func (m *Fail2banModule) Description() string    { return "Install fail2ban and enable SSH jail" }
func (m *Fail2banModule) DefaultEnabled() bool   { return false }
func (m *Fail2banModule) RequiresRoot() bool     { return true }
func (m *Fail2banModule) Dependencies() []string { return nil }

func (m *Fail2banModule) Check(ctx context.Context, sys *system.Context, cfg *types.Config) CheckResult {
	missingPackages := fail2banMissingPackages(cfg)
	serviceEnabled := fail2banServiceEnabled()
	jailConfigured, summary := fail2banSSHDJailMatchesConfig(cfg)
	if len(missingPackages) == 0 && serviceEnabled && jailConfigured {
		return CheckResult{Satisfied: true, Message: "fail2ban installed. service enabled. " + summary}
	}
	packageStatus := "fail2ban installed"
	if len(missingPackages) > 0 {
		packageStatus = "missing packages: " + strings.Join(missingPackages, ", ")
	}
	return CheckResult{
		Satisfied: false,
		Message: fmt.Sprintf(
			"%s. service %s. %s",
			packageStatus,
			boolWord(serviceEnabled, "enabled", "disabled"),
			summary,
		),
	}
}

func (m *Fail2banModule) Plan(ctx context.Context, sys *system.Context, cfg *types.Config) ([]types.Step, error) {
	if err := validateFail2banPolicy(cfg); err != nil {
		return nil, err
	}
	var steps []types.Step
	missingPackages := fail2banMissingPackages(cfg)
	if len(missingPackages) > 0 {
		steps = append(steps, types.Step{
			Module:      "fail2ban",
			Title:       "Install fail2ban packages",
			Detail:      "apt-get install " + strings.Join(missingPackages, " "),
			RequiresAPT: true,
		})
	}
	jailConfigured, _ := fail2banSSHDJailMatchesConfig(cfg)
	if !jailConfigured {
		ports, fellBack := resolveEffectiveSSHPortsForFail2ban(cfg)
		detail := fmt.Sprintf("%s (port %s, maxretry %d, findtime %s, bantime %s, backend %s%s)",
			fail2banManagedJailPath,
			fail2banSSHPortSettingForPorts(ports),
			fail2banMaxRetry(cfg),
			fail2banFindTime(cfg),
			fail2banBanTime(cfg),
			fail2banBackend(cfg),
			fail2banIgnoreIPSummary(cfg),
		)
		if fellBack {
			detail += "; " + fail2banEffectiveSSHPortFallbackWarning
		}
		steps = append(steps, types.Step{
			Module: "fail2ban",
			Title:  "Write sshd jail config",
			Detail: detail,
		})
	}
	active := fail2banServiceActive()
	if !fail2banUnitEnabled() || !active {
		steps = append(steps, types.Step{Module: "fail2ban", Title: "Enable fail2ban service", Detail: "systemctl enable --now fail2ban"})
	}
	if active && (!jailConfigured || len(missingPackages) > 0) {
		steps = append(steps, types.Step{Module: "fail2ban", Title: "Restart fail2ban to load the configured jail", Detail: "systemctl restart fail2ban"})
	}
	return steps, nil
}

func (m *Fail2banModule) Run(ctx context.Context, sys *system.Context, cfg *types.Config, log *logging.Logger) error {
	if err := validateFail2banPolicy(cfg); err != nil {
		return err
	}
	jailConfigured, _ := fail2banSSHDJailMatchesConfig(cfg)
	journal, err := captureFail2banTransactionJournal()
	if err != nil {
		return err
	}

	missingPackages := fail2banMissingPackages(cfg)
	if len(missingPackages) > 0 {
		log.Infof("Installing %s...", strings.Join(missingPackages, ", "))
		if res, err := fail2banRunAptFn(ctx, "update", "-y"); err != nil || res == nil || res.ExitCode != 0 {
			return system.FormatCommandError("apt-get update before fail2ban install failed", res, err)
		}
		args := append([]string{"install", "-y"}, missingPackages...)
		if res, err := fail2banRunAptFn(ctx, args...); err != nil || res == nil || res.ExitCode != 0 {
			return system.FormatCommandError("fail2ban installation failed", res, err)
		}
		log.Success("Fail2ban packages installed")
	} else {
		log.Info("fail2ban already installed, skipping package installation")
	}

	if !jailConfigured {
		log.Info("Writing fail2ban sshd jail configuration...")
		if err := writeFail2banManagedJail(cfg); err != nil {
			return fail2banErrorWithRollback(err, journal)
		}
		log.Success("fail2ban sshd jail configured")
	}

	log.Info("Validating fail2ban configuration before service changes...")
	if err := validateFail2banConfig(ctx, "fail2ban configuration validation failed before service changes"); err != nil {
		return fail2banErrorWithRollback(err, journal)
	}

	// Package installation may have started the service. Check its current
	// state separately from the pre-install state saved for rollback.
	enabled, active := fail2banUnitEnabled(), fail2banServiceActive()
	if !enabled || !active {
		log.Info("Enabling fail2ban service...")
		if res, err := system.RunWithContext(ctx, "systemctl", "enable", "--now", "fail2ban"); err != nil || res == nil || res.ExitCode != 0 {
			primaryErr := formatCommandErrorForContext(ctx, "failed to enable fail2ban service", res, err)
			return fail2banErrorWithRollback(primaryErr, journal)
		}
		log.Success("fail2ban service enabled")
	}
	// enable --now starts an inactive unit and leaves an active unit running.
	// A running service needs a restart to pick up a changed jail.
	if active && (!jailConfigured || enabled || len(missingPackages) > 0) {
		log.Info("Restarting fail2ban service...")
		if res, err := system.RunWithContext(ctx, "systemctl", "restart", "fail2ban"); err != nil || res == nil || res.ExitCode != 0 {
			primaryErr := formatCommandErrorForContext(ctx, "failed to restart fail2ban service", res, err)
			return fail2banErrorWithRollback(primaryErr, journal)
		}
		log.Success("fail2ban service restarted")
	}

	log.Info("Checking the running fail2ban sshd jail...")
	if err := waitForFail2banSSHDJail(ctx); err != nil {
		return fail2banErrorWithRollback(err, journal)
	}

	return nil
}

func captureFail2banTransactionJournal() (*fail2banTransactionJournal, error) {
	journal := &fail2banTransactionJournal{
		serviceWasEnabled: fail2banUnitEnabled(),
		serviceWasActive:  fail2banServiceActive(),
	}

	f, info, err := system.OpenExistingFileNoFollow(fail2banManagedJailPath)
	if os.IsNotExist(err) {
		return journal, nil
	}
	if err != nil {
		return nil, fmt.Errorf("capture existing fail2ban managed jail: %w", err)
	}
	data, readErr := io.ReadAll(f)
	xattrs, xattrErr := system.CaptureFileXattrs(f)
	closeErr := f.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read existing fail2ban managed jail: %w", readErr)
	}
	if xattrErr != nil {
		return nil, fmt.Errorf("capture fail2ban managed jail extended attributes: %w", xattrErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close existing fail2ban managed jail: %w", closeErr)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("capture ownership for fail2ban managed jail")
	}
	journal.hadManagedJail = true
	journal.managedJailBytes = append([]byte(nil), data...)
	journal.managedJailMode = info.Mode()
	journal.managedJailUID = int(stat.Uid)
	journal.managedJailGID = int(stat.Gid)
	journal.managedJailXattrs = xattrs
	return journal, nil
}

func fail2banErrorWithRollback(primaryErr error, journal *fail2banTransactionJournal) error {
	if primaryErr == nil || journal == nil {
		return primaryErr
	}
	rollbackErr := rollbackFail2banTransaction(journal)
	if rollbackErr == nil {
		return primaryErr
	}
	return errors.Join(primaryErr, fmt.Errorf("fail2ban rollback failed: %w", rollbackErr))
}

func rollbackFail2banTransaction(journal *fail2banTransactionJournal) error {
	if journal == nil {
		return nil
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var rollbackErrs []error
	if journal.hadManagedJail {
		if err := system.WriteFileAtomicallyWithOwnerAndXattrs(
			fail2banManagedJailPath,
			journal.managedJailBytes,
			journal.managedJailMode,
			journal.managedJailUID,
			journal.managedJailGID,
			journal.managedJailXattrs,
		); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("restore managed jail: %w", err))
		}
	} else if err := os.Remove(fail2banManagedJailPath); err != nil && !os.IsNotExist(err) {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("remove newly created managed jail: %w", err))
	}

	if journal.serviceWasActive {
		if res, err := system.RunWithContext(cleanupCtx, "systemctl", "restart", "fail2ban"); err != nil || res == nil || res.ExitCode != 0 {
			restartErr := system.FormatCommandError("restart restored fail2ban service", res, err)
			if startRes, startErr := system.RunWithContext(cleanupCtx, "systemctl", "start", "fail2ban"); startErr != nil || startRes == nil || startRes.ExitCode != 0 {
				rollbackErrs = append(rollbackErrs, errors.Join(
					fmt.Errorf("restore active fail2ban service: %w", restartErr),
					system.FormatCommandError("start restored fail2ban service", startRes, startErr),
				))
			}
		}
	} else if fail2banServiceActiveContext(cleanupCtx) {
		if res, err := system.RunWithContext(cleanupCtx, "systemctl", "stop", "fail2ban"); err != nil || res == nil || res.ExitCode != 0 {
			rollbackErrs = append(rollbackErrs, system.FormatCommandError("restore inactive fail2ban service", res, err))
		}
	}

	currentlyEnabled := fail2banUnitEnabledContext(cleanupCtx)
	if journal.serviceWasEnabled && !currentlyEnabled {
		if res, err := system.RunWithContext(cleanupCtx, "systemctl", "enable", "fail2ban"); err != nil || res == nil || res.ExitCode != 0 {
			rollbackErrs = append(rollbackErrs, system.FormatCommandError("restore enabled fail2ban service", res, err))
		}
	} else if !journal.serviceWasEnabled && currentlyEnabled {
		if res, err := system.RunWithContext(cleanupCtx, "systemctl", "disable", "fail2ban"); err != nil || res == nil || res.ExitCode != 0 {
			rollbackErrs = append(rollbackErrs, system.FormatCommandError("restore disabled fail2ban service", res, err))
		}
	}
	return errors.Join(rollbackErrs...)
}

func fail2banServiceEnabled() bool {
	return fail2banUnitEnabled() && fail2banServiceActive()
}

func fail2banUnitEnabled() bool {
	return fail2banUnitEnabledContext(context.Background())
}

func fail2banUnitEnabledContext(ctx context.Context) bool {
	if !system.CommandExists("systemctl") {
		return false
	}
	enabledRes, err := system.RunWithContext(ctx, "systemctl", "is-enabled", "fail2ban")
	if err != nil || enabledRes == nil || enabledRes.ExitCode != 0 || strings.TrimSpace(enabledRes.Stdout) != "enabled" {
		return false
	}
	return true
}

func fail2banServiceActive() bool {
	return fail2banServiceActiveContext(context.Background())
}

func fail2banServiceActiveContext(ctx context.Context) bool {
	if !system.CommandExists("systemctl") {
		return false
	}
	activeRes, err := system.RunWithContext(ctx, "systemctl", "is-active", "fail2ban")
	return err == nil && activeRes != nil && activeRes.ExitCode == 0 && strings.TrimSpace(activeRes.Stdout) == "active"
}

func fail2banSSHDJailMatchesConfig(cfg *types.Config) (bool, string) {
	content, err := os.ReadFile(fail2banManagedJailPath)
	if err != nil {
		return false, "sshd jail missing"
	}
	settings := fail2banSSHDSettings(string(content))
	if settings["enabled"] != "true" {
		return false, "sshd jail missing"
	}
	ports, fellBack := resolveEffectiveSSHPortsForFail2ban(cfg)
	expected := map[string]string{
		"port":     fail2banSSHPortSettingForPorts(ports),
		"maxretry": strconv.Itoa(fail2banMaxRetry(cfg)),
		"findtime": fail2banFindTime(cfg),
		"bantime":  fail2banBanTime(cfg),
		"backend":  fail2banBackend(cfg),
		"ignoreip": fail2banIgnoreIP(cfg),
	}
	for key, want := range expected {
		if settings[key] != want {
			return false, "sshd jail differs from target policy"
		}
	}
	summary := "sshd jail configured"
	if fellBack {
		summary += "; " + fail2banEffectiveSSHPortFallbackWarning
	}
	return true, summary
}

// fail2banSSHDSettings parses only the [sshd] section. Substring matching is
// unsafe here: for example, port = 22122 must not satisfy a target port 22.
func fail2banSSHDSettings(content string) map[string]string {
	settings := make(map[string]string)
	inSSHD := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inSSHD = strings.EqualFold(trimmed, "[sshd]")
			continue
		}
		if !inSSHD {
			continue
		}
		key, value, ok := strings.Cut(trimmed, "=")
		if ok {
			settings[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	return settings
}

func writeFail2banManagedJail(cfg *types.Config) error {
	if err := os.MkdirAll(filepath.Dir(fail2banManagedJailPath), 0o755); err != nil {
		return fmt.Errorf("failed to create fail2ban config directory: %w", err)
	}
	maxRetry := fail2banMaxRetry(cfg)
	findTime := fail2banFindTime(cfg)
	banTime := fail2banBanTime(cfg)

	content := fmt.Sprintf(`# Managed by sys-bootstrap. Do not edit by hand.
[sshd]
enabled = true
bantime = %s
findtime = %s
maxretry = %d
ignoreip = %s
backend = %s
port = %s
`, banTime, findTime, maxRetry, fail2banIgnoreIP(cfg), fail2banBackend(cfg), fail2banSSHPortSetting(cfg))
	if err := system.WriteFileAtomically(fail2banManagedJailPath, []byte(content), 0o644); err != nil {
		return fmt.Errorf("failed to install fail2ban jail config: %w", err)
	}
	return nil
}

func fail2banMaxRetry(cfg *types.Config) int {
	if cfg != nil && cfg.Fail2banMaxRetry > 0 {
		return cfg.Fail2banMaxRetry
	}
	return 5
}

func fail2banFindTime(cfg *types.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Fail2banFindTime) != "" {
		return strings.TrimSpace(cfg.Fail2banFindTime)
	}
	return "10m"
}

func fail2banBanTime(cfg *types.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Fail2banBanTime) != "" {
		return strings.TrimSpace(cfg.Fail2banBanTime)
	}
	return "1h"
}

func fail2banBackend(cfg *types.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Fail2banBackend) != "" {
		return strings.TrimSpace(cfg.Fail2banBackend)
	}
	return "systemd"
}

func fail2banMissingPackages(cfg *types.Config) []string {
	var missing []string
	if !system.DpkgInstalled("fail2ban") {
		missing = append(missing, "fail2ban")
	}
	if fail2banBackend(cfg) == "systemd" && !system.DpkgInstalled("python3-systemd") {
		missing = append(missing, "python3-systemd")
	}
	return missing
}

func fail2banIgnoreIP(cfg *types.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Fail2banIgnoreIP) != "" {
		return strings.Join(strings.Fields(cfg.Fail2banIgnoreIP), " ")
	}
	return "127.0.0.1/8 ::1"
}

func fail2banIgnoreIPSummary(cfg *types.Config) string {
	if cfg == nil || strings.TrimSpace(cfg.Fail2banIgnoreIP) == "" {
		return ""
	}
	return fmt.Sprintf(", ignoreip %s", fail2banIgnoreIP(cfg))
}

func validateFail2banPolicy(cfg *types.Config) error {
	if cfg == nil {
		return nil
	}
	if cfg.Fail2banMaxRetry != 0 && cfg.Fail2banMaxRetry < 1 {
		return fmt.Errorf("fail2ban maxretry must be a positive whole number")
	}
	for label, value := range map[string]string{
		"findtime": cfg.Fail2banFindTime,
		"bantime":  cfg.Fail2banBanTime,
	} {
		if value != "" && !fail2banDurationRegex.MatchString(strings.TrimSpace(value)) {
			return fmt.Errorf("fail2ban %s must be a positive duration such as 600, 10m, 1h, 1d, or 1w", label)
		}
	}
	if backend := strings.TrimSpace(cfg.Fail2banBackend); backend != "" {
		switch backend {
		case "systemd", "auto", "polling", "gamin", "pyinotify":
		default:
			return fmt.Errorf("unsupported fail2ban backend %q", backend)
		}
	}
	for _, token := range strings.Fields(cfg.Fail2banIgnoreIP) {
		if _, err := netip.ParsePrefix(token); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(token); err == nil {
			continue
		}
		return fmt.Errorf("invalid fail2ban ignoreip address %q", token)
	}
	return nil
}

func validateFail2banConfig(ctx context.Context, action string) error {
	if res, err := system.RunWithContext(ctx, "fail2ban-client", "-d"); err != nil || res == nil || res.ExitCode != 0 {
		return formatCommandErrorForContext(ctx, action, res, err)
	}
	return nil
}

// systemd can report the unit started before fail2ban has opened its socket
// and loaded its jails.
func waitForFail2banSSHDJail(ctx context.Context) error {
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		res, err := system.RunWithContext(checkCtx, "fail2ban-client", "status", "sshd")
		if err == nil && res != nil && res.ExitCode == 0 {
			return nil
		}
		select {
		case <-checkCtx.Done():
			if err := ctx.Err(); err != nil {
				return err
			}
			return system.FormatCommandError("fail2ban sshd jail did not become available", res, err)
		case <-ticker.C:
		}
	}
}

func effectiveSSHPort(cfg *types.Config) int {
	ports := effectiveSSHPortsForFail2ban(cfg)
	if len(ports) > 0 {
		return ports[0]
	}
	return 22
}

// effectiveSSHPortsForFail2ban resolves the daemon's actual port list via
// sshd -T, including sshd_config.d snippets. A requested SSH port takes
// precedence while the SSH module is configuring that exact target.
func effectiveSSHPortsForFail2ban(cfg *types.Config) []int {
	ports, _ := resolveEffectiveSSHPortsForFail2ban(cfg)
	return ports
}

// resolveEffectiveSSHPortsForFail2ban reports whether it had to fall back to
// parsing only the main sshd_config. That fallback cannot see config drop-ins,
// so plan output must not imply that its port list is authoritative.
func resolveEffectiveSSHPortsForFail2ban(cfg *types.Config) ([]int, bool) {
	if cfg != nil && cfg.SSHPort > 0 {
		return []int{cfg.SSHPort}, false
	}
	if ports, err := effectiveSSHPortsFunc(context.Background()); err == nil && len(ports) > 0 {
		return ports, false
	}
	if content, err := os.ReadFile(sshdConfigPath); err == nil {
		for _, line := range strings.Split(string(content), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) == 2 && strings.EqualFold(fields[0], "port") {
				if port, err := strconv.Atoi(fields[1]); err == nil && port >= 1 && port <= 65535 {
					return []int{port}, true
				}
			}
		}
	}
	return []int{22}, true
}

func fail2banSSHPortSetting(cfg *types.Config) string {
	return fail2banSSHPortSettingForPorts(effectiveSSHPortsForFail2ban(cfg))
}

func fail2banSSHPortSettingForPorts(ports []int) string {
	values := make([]string, 0, len(ports))
	seen := make(map[int]bool, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 || seen[port] {
			continue
		}
		seen[port] = true
		values = append(values, strconv.Itoa(port))
	}
	if len(values) == 0 {
		return "22"
	}
	return strings.Join(values, ",")
}

// EffectiveSSHPortSetting exposes the port list that fail2ban will protect so
// the interactive form and plan can show the user the consequential value.
func EffectiveSSHPortSetting(cfg *types.Config) string {
	return fail2banSSHPortSetting(cfg)
}
