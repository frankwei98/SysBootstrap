package modules

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/frankwei98/sys-bootstrap/internal/logging"
	"github.com/frankwei98/sys-bootstrap/internal/system"
	"github.com/frankwei98/sys-bootstrap/internal/types"
)

type DockerModule struct{}

const dockerRepoKeyFingerprint = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"

var dockerRepoCodename = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)

var dockerRepoPathsFn = dockerRepoPaths
var dockerInstalledFn = func() bool { return system.CommandExists("docker") }
var dockerComposePluginInstalledFn = dockerComposePluginInstalled
var dockerServiceEnabledFn = dockerServiceEnabled
var dockerGroupSatisfiedWithConfigFn = dockerGroupSatisfiedWithConfig
var dockerRepoConfiguredFn = dockerRepoConfigured
var ensureDockerRepoFn = ensureDockerRepo
var dockerRunWithContextFn = system.RunWithContext
var dockerRunAptFn = system.RunApt
var dockerLookupUserFn = user.Lookup

func NewDockerModule() *DockerModule { return &DockerModule{} }

func (m *DockerModule) ID() string             { return "docker" }
func (m *DockerModule) Name() string           { return "Docker Environment" }
func (m *DockerModule) Description() string    { return "Docker Engine, CLI, and Compose plugin" }
func (m *DockerModule) DefaultEnabled() bool   { return false }
func (m *DockerModule) RequiresRoot() bool     { return true }
func (m *DockerModule) Dependencies() []string { return []string{"base"} }

func (m *DockerModule) Check(ctx context.Context, sys *system.Context, cfg *types.Config) CheckResult {
	hasDocker := dockerInstalledFn()
	hasCompose := dockerComposePluginInstalledFn()
	serviceEnabled := dockerServiceEnabledFn()
	groupReady, targetUser := dockerGroupSatisfiedWithConfigFn(sys, cfg)

	if hasDocker && hasCompose && serviceEnabled && groupReady {
		return CheckResult{Satisfied: true, Message: buildDockerCheckMessage(hasDocker, hasCompose, serviceEnabled, targetUser, true)}
	}
	return CheckResult{Satisfied: false, Message: buildDockerCheckMessage(hasDocker, hasCompose, serviceEnabled, targetUser, groupReady)}
}

func (m *DockerModule) Plan(ctx context.Context, sys *system.Context, cfg *types.Config) ([]types.Step, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hasDocker := dockerInstalledFn()
	hasCompose := dockerComposePluginInstalledFn()
	repoReady := dockerRepoConfiguredFn(sys)
	needsRepo := dockerNeedsRepo(hasDocker, hasCompose, repoReady)
	if needsRepo {
		if _, err := dockerRepoArch(sys); err != nil {
			return nil, err
		}
		if _, _, err := dockerRepoInfo(sys); err != nil {
			return nil, err
		}
	}
	targetUser := dockerTargetUsername(sys, cfg)
	// The user module precedes Docker when both are selected. Its configured
	// account may not exist at plan time; Run still validates it before use.
	if cfg == nil || targetUser == "" || targetUser != cfg.NewUsername || !ValidateLinuxUsername(targetUser) {
		if err := ValidateDockerTargetUser(targetUser); err != nil {
			return nil, err
		}
	}
	serviceEnabled := dockerServiceEnabledFn()
	groupReady, _ := dockerGroupSatisfiedWithConfigFn(sys, cfg)

	var steps []types.Step
	if needsRepo {
		steps = append(steps, types.Step{Module: "docker", Title: "Configure Docker apt repository", Detail: "Docker official GPG key and apt source", RequiresAPT: true})
	}
	if !hasDocker {
		steps = append(steps, types.Step{Module: "docker", Title: "Install Docker packages", Detail: "docker-ce, docker-ce-cli, containerd.io, docker-buildx-plugin, docker-compose-plugin", RequiresAPT: true})
	}
	if hasDocker && !hasCompose {
		steps = append(steps, types.Step{Module: "docker", Title: "Install Compose plugin", Detail: "docker-compose-plugin", RequiresAPT: true})
	}
	if !serviceEnabled {
		steps = append(steps, types.Step{Module: "docker", Title: "Enable docker service", Detail: "systemctl enable --now docker"})
	}
	if targetUser != "" && !groupReady {
		steps = append(steps, types.Step{Module: "docker", Title: "Add user to docker group", Detail: targetUser})
		steps = append(steps, types.Step{Module: "docker", Title: "Refresh shell access", Detail: "Re-login or run newgrp docker", Risk: "manual-step"})
	}
	return steps, nil
}

func (m *DockerModule) Run(ctx context.Context, sys *system.Context, cfg *types.Config, log *logging.Logger) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	targetUser := dockerTargetUsername(sys, cfg)
	if err := ValidateDockerTargetUser(targetUser); err != nil {
		return err
	}

	hasDocker := dockerInstalledFn()
	hasCompose := dockerComposePluginInstalledFn()
	repoReady := dockerRepoConfiguredFn(sys)

	if dockerNeedsRepo(hasDocker, hasCompose, repoReady) {
		log.Info("Configuring Docker official apt repository...")
		if err := ensureDockerRepoFn(ctx, sys); err != nil {
			return err
		}
		log.Success("Docker apt repository configured")
	}

	if !hasDocker || !hasCompose {
		if res, err := dockerRunAptFn(ctx, "update", "-y"); err != nil || res == nil || res.ExitCode != 0 {
			return system.FormatCommandError("apt-get update before installing Docker packages failed", res, err)
		}
	}

	if !hasDocker {
		log.Info("Installing Docker packages...")
		if res, err := dockerRunAptFn(ctx, "install", "-y",
			"docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin"); err != nil || res == nil || res.ExitCode != 0 {
			return system.FormatCommandError("Docker package installation failed", res, err)
		}
		log.Success("Docker packages installed")
	} else if !hasCompose {
		log.Info("Installing Docker Compose plugin...")
		if res, err := dockerRunAptFn(ctx, "install", "-y", "docker-compose-plugin"); err != nil || res == nil || res.ExitCode != 0 {
			return system.FormatCommandError("Docker Compose plugin installation failed", res, err)
		}
		log.Success("Docker Compose plugin installed")
	} else {
		log.Info("Docker and Compose plugin already installed, skipping package installation")
	}

	if !dockerServiceEnabledFn() {
		log.Info("Enabling Docker service...")
		if res, err := dockerRunWithContextFn(ctx, "systemctl", "enable", "--now", "docker"); err != nil || res == nil || res.ExitCode != 0 {
			return formatCommandErrorForContext(ctx, "failed to enable Docker service", res, err)
		}
		log.Success("Docker service enabled")
	} else {
		log.Info("Docker service already enabled, skipping")
	}

	groupReady, _ := dockerGroupSatisfiedWithConfigFn(sys, cfg)
	if !groupReady {
		log.Infof("Adding %s to docker group...", targetUser)
		if res, err := dockerRunWithContextFn(ctx, "usermod", "-aG", "docker", targetUser); err != nil || res == nil || res.ExitCode != 0 {
			return formatCommandErrorForContext(ctx, fmt.Sprintf("failed to add %s to docker group", targetUser), res, err)
		}
		log.Successf("%s added to docker group", targetUser)
		log.Warnf("Re-login or run 'newgrp docker' for %s to use Docker without sudo.", targetUser)
	}

	return nil
}

func dockerComposePluginInstalled() bool {
	res, err := system.Run("docker", "compose", "version")
	return err == nil && res != nil && res.ExitCode == 0
}

func dockerRepoConfigured(sys *system.Context) bool {
	keyPath, repoPath := dockerRepoPathsFn(sys)
	keyFile, keyInfo, err := system.OpenExistingFileNoFollow(keyPath)
	if err != nil {
		return false
	}
	_ = keyFile.Close()
	if keyInfo.Size() == 0 {
		return false
	}
	repoOS, codename, err := dockerRepoInfo(sys)
	if err != nil {
		return false
	}
	repoArch, err := dockerRepoArch(sys)
	if err != nil {
		return false
	}
	repoFile, _, err := system.OpenExistingFileNoFollow(repoPath)
	if err != nil {
		return false
	}
	defer repoFile.Close()

	scanner := bufio.NewScanner(repoFile)
	for scanner.Scan() {
		if matchesDockerRepoLine(scanner.Text(), keyPath, repoOS, codename, repoArch) {
			return true
		}
	}
	return false
}

func matchesDockerRepoLine(line, keyPath, repoOS, codename, repoArch string) bool {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "deb" || !strings.HasPrefix(fields[1], "[") {
		return false
	}

	var options []string
	i := 1
	closed := false
	for ; i < len(fields); i++ {
		option := fields[i]
		if i == 1 {
			option = strings.TrimPrefix(option, "[")
		}
		if strings.HasSuffix(option, "]") {
			option = strings.TrimSuffix(option, "]")
			closed = true
		}
		if option != "" {
			options = append(options, option)
		}
		if closed {
			i++
			break
		}
	}
	if !closed || len(fields) != i+3 {
		return false
	}
	if fields[i] != "https://download.docker.com/linux/"+repoOS || fields[i+1] != codename || fields[i+2] != "stable" {
		return false
	}

	wanted := map[string]string{"arch": repoArch, "signed-by": keyPath}
	seen := make(map[string]bool, len(wanted))
	for _, option := range options {
		key, value, ok := strings.Cut(option, "=")
		if expected, required := wanted[key]; required {
			if !ok || value != expected || seen[key] {
				return false
			}
			seen[key] = true
		}
	}
	return len(seen) == len(wanted)
}

func dockerServiceEnabled() bool {
	if !system.CommandExists("systemctl") {
		return false
	}
	enabledRes, err := system.Run("systemctl", "is-enabled", "docker")
	if err != nil || enabledRes == nil || enabledRes.ExitCode != 0 || strings.TrimSpace(enabledRes.Stdout) != "enabled" {
		return false
	}
	activeRes, err := system.Run("systemctl", "is-active", "docker")
	return err == nil && activeRes != nil && activeRes.ExitCode == 0 && strings.TrimSpace(activeRes.Stdout) == "active"
}

func dockerGroupSatisfied(sys *system.Context) (bool, string) {
	return dockerGroupSatisfiedWithConfigFn(sys, nil)
}

func dockerNeedsRepo(hasDocker, hasCompose, repoReady bool) bool {
	if repoReady {
		return false
	}
	return !hasDocker || !hasCompose
}

func dockerGroupSatisfiedWithConfig(sys *system.Context, cfg *types.Config) (bool, string) {
	targetUser := dockerTargetUsername(sys, cfg)
	if targetUser == "" {
		return true, ""
	}
	res, err := system.Run("id", "-nG", targetUser)
	if err != nil || res == nil || res.ExitCode != 0 {
		return false, targetUser
	}
	groups := strings.Fields(strings.TrimSpace(res.Stdout))
	for _, group := range groups {
		if group == "docker" {
			return true, targetUser
		}
	}
	return false, targetUser
}

func dockerTargetUsername(sys *system.Context, cfg *types.Config) string {
	if cfg != nil {
		if targetUser := strings.TrimSpace(cfg.DockerUser); targetUser != "" {
			return targetUser
		}
	}
	return strings.TrimSpace(system.TargetUsername(sys))
}

// ValidateDockerTargetUser verifies that Docker group configuration targets
// an existing Debian/Ubuntu-style local account.
func ValidateDockerTargetUser(username string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return fmt.Errorf("Docker target username is required")
	}
	if !ValidateLinuxUsername(username) {
		return fmt.Errorf("invalid Docker target username %q: use 1-32 lowercase letters, digits, hyphens, or underscores, starting with a letter", username)
	}
	account, err := dockerLookupUserFn(username)
	if err != nil {
		return fmt.Errorf("Docker target user %q does not exist: %w", username, err)
	}
	if account == nil {
		return fmt.Errorf("Docker target user %q does not exist", username)
	}
	return nil
}

func buildDockerCheckMessage(hasDocker, hasCompose, serviceEnabled bool, targetUser string, groupReady bool) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("docker %s", boolWord(hasDocker, "installed", "missing")))
	parts = append(parts, fmt.Sprintf("compose plugin %s", boolWord(hasCompose, "installed", "missing")))
	parts = append(parts, fmt.Sprintf("docker service %s", boolWord(serviceEnabled, "ready", "not ready")))
	if targetUser != "" {
		parts = append(parts, fmt.Sprintf("docker group for %s %s", targetUser, boolWord(groupReady, "ready", "missing")))
	}
	return strings.Join(parts, ". ")
}

func ensureDockerRepo(ctx context.Context, sys *system.Context) error {
	keyPath, repoPath := dockerRepoPathsFn(sys)
	repoOS, codename, err := dockerRepoInfo(sys)
	if err != nil {
		return err
	}
	repoArch, err := dockerRepoArch(sys)
	if err != nil {
		return err
	}
	if dockerRepoConfigured(sys) {
		return nil
	}
	for _, path := range []string{keyPath, repoPath} {
		if err := system.RejectSymlinkPath(path); err != nil {
			return fmt.Errorf("refusing unsafe Docker repository path: %w", err)
		}
	}
	if res, err := dockerRunAptFn(ctx, "update", "-y"); err != nil || res == nil || res.ExitCode != 0 {
		return formatCommandErrorForContext(ctx, "apt-get update before Docker repo setup failed", res, err)
	}
	if res, err := dockerRunAptFn(ctx, "install", "-y", "ca-certificates", "curl", "gnupg"); err != nil || res == nil || res.ExitCode != 0 {
		return formatCommandErrorForContext(ctx, "failed to install Docker repo prerequisites", res, err)
	}
	tmpDir, err := os.MkdirTemp("/tmp", "sys-bootstrap-docker-*")
	if err != nil {
		return fmt.Errorf("create Docker repository staging directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	repoURL := "https://download.docker.com/linux/" + repoOS
	keyFile := filepath.Join(tmpDir, "docker.asc")
	res, err := dockerRunWithContextFn(ctx, "curl", "-fsSL", "--connect-timeout", "10",
		"--max-time", "30", "--retry", "2", "--retry-max-time", "60", "-o", keyFile, repoURL+"/gpg")
	if err != nil || res == nil || res.ExitCode != 0 {
		return formatCommandErrorForContext(ctx, "download Docker repository signing key", res, err)
	}
	res, err = dockerRunWithContextFn(ctx, "gpg", "--batch", "--no-options", "--homedir", tmpDir,
		"--with-colons", "--with-fingerprint", "--show-keys", "--", keyFile)
	if err != nil || res == nil || res.ExitCode != 0 {
		return formatCommandErrorForContext(ctx, "inspect Docker repository signing key", res, err)
	}
	if err := verifyDockerRepoKeyFingerprint(res.Stdout); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	key, _, err := system.OpenExistingFileNoFollow(keyFile)
	if err != nil {
		return fmt.Errorf("open verified Docker signing key: %w", err)
	}
	defer key.Close()
	for _, path := range []string{keyPath, repoPath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fmt.Errorf("create Docker repository directory: %w", err)
		}
	}
	if err := system.WriteReaderAtomically(keyPath, key, 0o644); err != nil {
		return fmt.Errorf("install Docker signing key: %w", err)
	}
	source := fmt.Sprintf("deb [arch=%s signed-by=%s] %s %s stable\n", repoArch, keyPath, repoURL, codename)
	if err := system.WriteFileAtomically(repoPath, []byte(source), 0o644); err != nil {
		return fmt.Errorf("install Docker repository source: %w", err)
	}
	return nil
}

func verifyDockerRepoKeyFingerprint(output string) error {
	var fingerprint string
	primaryPending := false
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(line, ":")
		switch fields[0] {
		case "pub":
			if primaryPending || fingerprint != "" {
				return fmt.Errorf("Docker repository signing key contains multiple primary keys")
			}
			primaryPending = true
		case "sec", "ssb":
			return fmt.Errorf("Docker repository signing key contains unexpected secret key data")
		case "fpr":
			if primaryPending && len(fields) > 9 {
				fingerprint = fields[9]
				primaryPending = false
			}
		}
	}
	if fingerprint != dockerRepoKeyFingerprint {
		return fmt.Errorf("unexpected Docker repository signing key fingerprint %q (expected %s)", fingerprint, dockerRepoKeyFingerprint)
	}
	return nil
}

func dockerRepoPaths(sys *system.Context) (keyPath, repoPath string) {
	return "/etc/apt/keyrings/docker.asc", "/etc/apt/sources.list.d/docker.list"
}

// Docker publishes Ubuntu repositories by their upstream codename. Ubuntu
// derivatives may explicitly identify that suite with UBUNTU_CODENAME.
func dockerRepoInfo(sys *system.Context) (repoOS, codename string, err error) {
	if sys == nil {
		return "", "", fmt.Errorf("cannot determine Docker repository distribution")
	}
	switch {
	case sys.OSID == "debian" || sys.OSID == "ubuntu":
		repoOS, codename = sys.OSID, sys.OSCodename
	case slices.Contains(sys.OSIDLike, "ubuntu") && sys.UbuntuCodename != "":
		repoOS, codename = "ubuntu", sys.UbuntuCodename
	default:
		return "", "", fmt.Errorf("Docker's official apt repository is not automatically configured for %q; configure a supported repository manually", sys.OSID)
	}
	codename = strings.TrimSpace(codename)
	if !dockerRepoCodename.MatchString(codename) {
		return "", "", fmt.Errorf("cannot determine a valid %s codename for Docker repository: %q", repoOS, codename)
	}
	return repoOS, codename, nil
}

func dockerRepoArch(sys *system.Context) (string, error) {
	if sys == nil {
		return "", fmt.Errorf("cannot determine Docker repository architecture")
	}
	switch sys.Arch {
	case "linux/amd64":
		return "amd64", nil
	case "linux/arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("Docker's official apt repository is not automatically configured for architecture %q; supported architectures are linux/amd64 and linux/arm64", sys.Arch)
	}
}
