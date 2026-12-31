package modules

import (
	"archive/zip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/frankwei98/sys-bootstrap/internal/logging"
	"github.com/frankwei98/sys-bootstrap/internal/system"
	"github.com/frankwei98/sys-bootstrap/internal/types"
)

const nvmVersion = "v0.40.4"

var nodeCommandExistsFn = system.CommandExists

type NodeModule struct{}

func NewNodeModule() *NodeModule { return &NodeModule{} }

func (m *NodeModule) ID() string             { return "node" }
func (m *NodeModule) Name() string           { return "Node.js Environment" }
func (m *NodeModule) Description() string    { return "nvm, Node.js LTS, pnpm, and bun" }
func (m *NodeModule) DefaultEnabled() bool   { return false }
func (m *NodeModule) RequiresRoot() bool     { return false }
func (m *NodeModule) Dependencies() []string { return nil }

func (m *NodeModule) Check(ctx context.Context, sys *system.Context, cfg *types.Config) CheckResult {
	nvmScript := filepath.Join(system.NvmDirForContext(sys), "nvm.sh")

	msg := ""
	allInstalled := true
	if _, err := os.Stat(nvmScript); err == nil {
		msg += "nvm installed. "
	} else {
		allInstalled = false
		msg += "nvm missing. "
	}
	if system.NvmCommandExistsForContextWithContext(ctx, sys, "node") {
		msg += "Node.js installed. "
	} else {
		allInstalled = false
		msg += "Node.js missing. "
	}
	if system.NvmCommandExistsForContextWithContext(ctx, sys, "pnpm") {
		msg += "pnpm installed. "
	} else {
		allInstalled = false
		msg += "pnpm missing. "
	}
	if system.NvmCommandExistsForContextWithContext(ctx, sys, "bun") {
		msg += "bun installed. "
	} else {
		allInstalled = false
		msg += "bun missing. "
	}
	if nodeShellPathConfigured(sys) {
		msg += "shell startup configured. "
	} else {
		allInstalled = false
		msg += "shell startup missing. "
	}
	if allInstalled {
		return CheckResult{Satisfied: true, Message: msg}
	}
	return CheckResult{Satisfied: false, Message: msg}
}

func (m *NodeModule) Plan(ctx context.Context, sys *system.Context, cfg *types.Config) ([]types.Step, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var steps []types.Step
	nvmScript := filepath.Join(system.NvmDirForContext(sys), "nvm.sh")

	if _, err := os.Stat(nvmScript); err != nil {
		steps = append(steps, types.Step{Module: "node", Title: "Install nvm", Detail: fmt.Sprintf("nvm %s", nvmVersion)})
	}
	if !system.NvmCommandExistsForContextWithContext(ctx, sys, "node") {
		steps = append(steps, types.Step{Module: "node", Title: "Install Node.js LTS", Detail: "via nvm install --lts"})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !system.NvmCommandExistsForContextWithContext(ctx, sys, "pnpm") {
		steps = append(steps, types.Step{Module: "node", Title: "Install pnpm", Detail: "via Corepack when available, otherwise npm"})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !system.NvmCommandExistsForContextWithContext(ctx, sys, "bun") {
		steps = append(steps, types.Step{Module: "node", Title: "Install bun", Detail: "via official installer"})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !nodeShellPathConfigured(sys) {
		steps = append(steps, types.Step{Module: "node", Title: "Update shell startup", Detail: "Load nvm and bun paths from rc files"})
	}
	return steps, nil
}

func (m *NodeModule) Run(ctx context.Context, sys *system.Context, cfg *types.Config, log *logging.Logger) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, command := range []string{"bash", "curl"} {
		if !nodeCommandExistsFn(command) {
			return fmt.Errorf("required command %s is unavailable; install %s before running the node module", command, command)
		}
	}

	nvmScript := filepath.Join(system.NvmDirForContext(sys), "nvm.sh")

	// Install nvm
	if _, err := os.Stat(nvmScript); err == nil {
		log.Info("nvm already installed, skipping")
	} else {
		log.Infof("Installing nvm %s...", nvmVersion)
		downloadURL := fmt.Sprintf("https://raw.githubusercontent.com/nvm-sh/nvm/%s/install.sh", nvmVersion)
		tmpDir, err := nodeDownloadDir("sys-bootstrap-nvm-*")
		if err != nil {
			return fmt.Errorf("failed to create temporary directory for nvm: %w", err)
		}
		defer os.RemoveAll(tmpDir)
		tmpPath := filepath.Join(tmpDir, "install.sh")
		if err := downloadNodeAsset(ctx, "failed to download nvm install script", tmpPath, downloadURL); err != nil {
			return err
		}
		if err := verifyFileSHA256(tmpPath, nvmInstallSHA256); err != nil {
			return fmt.Errorf("nvm install script verification failed: %w", err)
		}
		script, err := os.Open(tmpPath)
		if err != nil {
			return fmt.Errorf("open verified nvm install script: %w", err)
		}
		defer script.Close()
		if res, err := system.RunAsUserWithReaderContext(ctx, sys, script, "bash", "-s"); err != nil || res == nil || res.ExitCode != 0 {
			return formatCommandErrorForContext(ctx, "nvm installation failed", res, err)
		}
		log.Success("nvm installed")
	}

	if _, err := os.Stat(nvmScript); err != nil {
		return fmt.Errorf("nvm.sh not found at %s after installation", nvmScript)
	}
	if err := ensureNodeShellPathContext(ctx, sys); err != nil {
		return err
	}

	// Install Node.js LTS (must go through nvm-aware shell)
	if system.NvmCommandExistsForContextWithContext(ctx, sys, "node") {
		log.Info("Node.js already installed, skipping")
	} else {
		if err := ctx.Err(); err != nil {
			return err
		}
		log.Info("Installing Node.js LTS...")
		script := "nvm install --lts && nvm use --lts && nvm alias default lts/*"
		if res, err := system.RunInNvmShellForContextWithContext(ctx, sys, script); err != nil || res.ExitCode != 0 {
			return formatCommandErrorForContext(ctx, "Node.js installation failed", res, err)
		}
		log.Success("Node.js LTS installed")
	}

	// Install pnpm
	if system.NvmCommandExistsForContextWithContext(ctx, sys, "pnpm") {
		log.Info("pnpm already installed, skipping")
	} else {
		if err := ctx.Err(); err != nil {
			return err
		}
		log.Info("Installing pnpm...")
		script := `if command -v corepack >/dev/null 2>&1; then
  corepack enable && corepack prepare pnpm@latest --activate
else
  npm install --global pnpm
fi`
		if res, err := system.RunInNvmShellForContextWithContext(ctx, sys, script); err != nil || res.ExitCode != 0 {
			return formatCommandErrorForContext(ctx, "pnpm installation failed", res, err)
		}
		if !system.NvmCommandExistsForContextWithContext(ctx, sys, "pnpm") {
			if err := ctx.Err(); err != nil {
				return err
			}
			return fmt.Errorf("pnpm installation completed but pnpm is still not available on PATH")
		}
		log.Success("pnpm installed")
	}

	// Install bun
	if system.NvmCommandExistsForContextWithContext(ctx, sys, "bun") {
		log.Info("bun already installed, skipping")
	} else {
		if err := ctx.Err(); err != nil {
			return err
		}
		log.Info("Installing bun...")
		if err := installBunContext(ctx, sys, log); err != nil {
			return fmt.Errorf("bun installation failed: %w", err)
		}
		if !system.NvmCommandExistsForContextWithContext(ctx, sys, "bun") {
			if err := ctx.Err(); err != nil {
				return err
			}
			return fmt.Errorf("bun installation completed but bun is still not available on PATH")
		}
		log.Success("bun installed")
	}

	return nil
}

func formatCommandErrorForContext(ctx context.Context, action string, res *system.Result, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return system.FormatCommandError(action, res, err)
}

func nodeShellPathConfigured(sys *system.Context) bool {
	rcFiles := nodeShellRCFiles(sys)
	if len(rcFiles) == 0 {
		return false
	}
	for _, rcFile := range rcFiles {
		content, err := os.ReadFile(rcFile)
		if err != nil {
			return false
		}
		if !nodeShellFileConfigured(string(content)) {
			return false
		}
	}
	return true
}

func nodeShellFileConfigured(content string) bool {
	return strings.Contains(content, `export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"`) &&
		strings.Contains(content, "nvm.sh") &&
		strings.Contains(content, `export BUN_INSTALL="${BUN_INSTALL:-$HOME/.bun}"`) &&
		strings.Contains(content, `export PATH="$BUN_INSTALL/bin:$PATH"`)
}

func ensureNodeShellPath(sys *system.Context) error {
	return ensureNodeShellPathContext(context.Background(), sys)
}

func ensureNodeShellPathContext(ctx context.Context, sys *system.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	home := system.TargetHomeDir(sys)
	if home == "" {
		return fmt.Errorf("cannot determine target home directory for node shell setup")
	}

	script := fmt.Sprintf(`set -e
export HOME=%s
for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile"; do
  touch "$rc"
  if ! grep -qF 'export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"' "$rc"; then
    if ! grep -qF '# SYS_BOOTSTRAP_NODE_ENV' "$rc"; then
      printf '\n# SYS_BOOTSTRAP_NODE_ENV\n' >> "$rc"
    fi
    printf '%%s\n' 'export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"' >> "$rc"
  fi
  if ! grep -qF '"$NVM_DIR/nvm.sh"' "$rc"; then
    printf '%%s\n' '[ -s "$NVM_DIR/nvm.sh" ] && \. "$NVM_DIR/nvm.sh"' >> "$rc"
  fi
  if ! grep -qF 'export BUN_INSTALL="${BUN_INSTALL:-$HOME/.bun}"' "$rc"; then
    printf '%%s\n' 'export BUN_INSTALL="${BUN_INSTALL:-$HOME/.bun}"' >> "$rc"
  fi
  if ! grep -qF 'export PATH="$BUN_INSTALL/bin:$PATH"' "$rc"; then
    printf '%%s\n' 'export PATH="$BUN_INSTALL/bin:$PATH"' >> "$rc"
  fi
done`, shellQuote(home))
	res, err := system.RunAsUserWithInputContext(ctx, sys, "", "bash", "-c", script)
	if err != nil {
		return formatCommandErrorForContext(ctx, "failed to update shell startup files for node", res, err)
	}
	if res.ExitCode != 0 {
		return formatCommandErrorForContext(ctx, "failed to update shell startup files for node", res, nil)
	}
	return nil
}

func nodeShellRCFiles(sys *system.Context) []string {
	home := system.TargetHomeDir(sys)
	if home == "" {
		return nil
	}
	return []string{
		filepath.Join(home, ".zshrc"),
		filepath.Join(home, ".bashrc"),
		filepath.Join(home, ".profile"),
	}
}

// installBun downloads the bun binary from GitHub releases, verifies its
// checksum, and extracts it to ~/.bun/bin.
func installBun(sys *system.Context, log *logging.Logger) error {
	return installBunContext(context.Background(), sys, log)
}

func installBunContext(ctx context.Context, sys *system.Context, log *logging.Logger) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	home := system.TargetHomeDir(sys)
	if home == "" {
		return fmt.Errorf("cannot determine target home directory for bun")
	}

	arch := ""
	if sys != nil {
		arch = sys.Arch
	}
	if arch == "" {
		arch = runtime.GOOS + "/" + runtime.GOARCH
	}
	normalizedArch, err := normalizeBunArch(arch)
	if err != nil {
		return err
	}

	assetName, checksum, err := bunAssetForInstall(normalizedArch)
	if err != nil {
		return err
	}

	binPath := filepath.Join(home, ".bun", "bin", "bun")
	if err := system.RejectSymlinkPathBelow(home, binPath); err != nil {
		return fmt.Errorf("refusing unsafe bun path: %w", err)
	}
	tmpDir, err := nodeDownloadDir("sys-bootstrap-bun-*")
	if err != nil {
		return fmt.Errorf("failed to create temporary directory for bun: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	log.Infof("Downloading bun %s...", bunVersion)
	retryBaseline, err := installBunAsset(ctx, sys, tmpDir, binPath, assetName, checksum)
	if retryBaseline && normalizedArch == "amd64" && assetName != "bun-linux-x64-baseline.zip" && ctx.Err() == nil {
		log.Warnf("Trying bun baseline variant: %v", err)
		_, err = installBunAsset(ctx, sys, tmpDir, binPath, "bun-linux-x64-baseline.zip", bunLinuxX64BaselineSHA256)
	}
	return err
}

func nodeDownloadDir(pattern string) (string, error) {
	if os.Geteuid() == 0 {
		// Use the system temporary directory for privileged artifacts even if
		// the invoking user controls TMPDIR.
		return os.MkdirTemp("/tmp", pattern)
	}
	return os.MkdirTemp("", pattern)
}

func downloadNodeAsset(ctx context.Context, action, path, url string) error {
	res, err := system.RunWithContext(ctx, "curl", "-fsSL", "--connect-timeout", "10",
		"--max-time", "90", "--retry", "2", "--retry-max-time", "90", "-o", path, url)
	if err != nil || res == nil || res.ExitCode != 0 {
		return formatCommandErrorForContext(ctx, action, res, err)
	}
	return ctx.Err()
}

func installBunAsset(ctx context.Context, sys *system.Context, tmpDir, binPath, assetName, checksum string) (retryBaseline bool, err error) {
	url := fmt.Sprintf("https://github.com/oven-sh/bun/releases/download/bun-%s/%s", bunVersion, assetName)
	zipPath := filepath.Join(tmpDir, assetName)
	if err := downloadNodeAsset(ctx, "failed to download bun", zipPath, url); err != nil {
		return true, err
	}
	if err := verifyFileSHA256(zipPath, checksum); err != nil {
		return false, fmt.Errorf("bun checksum verification failed: %w", err)
	}
	tmpBun := filepath.Join(tmpDir, "bun")
	if err := extractBunFromZip(zipPath, tmpBun); err != nil {
		return false, fmt.Errorf("failed to extract bun binary: %w", err)
	}
	binary, err := os.Open(tmpBun)
	if err != nil {
		return false, fmt.Errorf("open verified bun binary: %w", err)
	}
	defer binary.Close()

	return installVerifiedBun(ctx, sys, binary, binPath)
}

func installVerifiedBun(ctx context.Context, sys *system.Context, binary *os.File, binPath string) (retryBaseline bool, err error) {
	// Stream the verified bytes into a sibling file as the target user. A
	// failed verification leaves an existing bun installation untouched.
	const script = `set -eu
dir=$1
target=$2
mkdir -p -- "$dir"
if [ -L "$target" ] || [ -d "$target" ]; then
    printf 'Refusing unsafe bun destination: %s\n' "$target" >&2
    exit 1
fi
staged=$(mktemp "$dir/.bun.XXXXXX")
trap 'rm -f -- "$staged"' EXIT
cat > "$staged"
chmod 0755 "$staged"
"$staged" --version || exit 78
mv -fT -- "$staged" "$target"`
	res, err := system.RunAsUserWithReaderContext(ctx, sys, binary, "bash", "-c", script, "bun-install", filepath.Dir(binPath), binPath)
	if err != nil || res == nil || res.ExitCode != 0 {
		return res != nil && res.ExitCode == 78, formatCommandErrorForContext(ctx, "failed to install verified bun binary", res, err)
	}
	return false, nil
}

// extractBunFromZip extracts the bun binary from a zip archive to destPath.
func extractBunFromZip(zipPath, destPath string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("cannot open zip: %w", err)
	}
	defer r.Close()

	for _, f := range r.File {
		// Look for a file named "bun" (not a directory)
		if f.FileInfo().IsDir() || filepath.Base(f.Name) != "bun" {
			continue
		}

		if err := extractZipEntry(f, destPath); err != nil {
			return err
		}
		return nil
	}

	return fmt.Errorf("bun binary not found in zip archive")
}

// extractZipEntry extracts a single zip file entry to destPath.
func extractZipEntry(f *zip.File, destPath string) error {
	rc, err := f.Open()
	if err != nil {
		return fmt.Errorf("cannot read entry %s in zip: %w", f.Name, err)
	}
	defer rc.Close()

	if err := system.WriteReaderAtomically(destPath, rc, 0o755); err != nil {
		return fmt.Errorf("cannot write %s: %w", f.Name, err)
	}
	return nil
}

// bunAssetForArch returns the asset filename and expected SHA256 for the given architecture.
func bunAssetForArch(arch string) (string, string, error) {
	arch, err := normalizeBunArch(arch)
	if err != nil {
		return "", "", err
	}
	return bunAssetForNormalizedArch(arch, false)
}

func bunAssetForInstall(arch string) (string, string, error) {
	arch, err := normalizeBunArch(arch)
	if err != nil {
		return "", "", err
	}
	return bunAssetForNormalizedArch(arch, arch == "amd64" && !cpuHasAVX2())
}

func bunAssetForNormalizedArch(arch string, baseline bool) (string, string, error) {
	switch arch {
	case "arm64":
		return "bun-linux-aarch64.zip", bunLinuxAarch64SHA256, nil
	case "amd64":
		if baseline {
			return "bun-linux-x64-baseline.zip", bunLinuxX64BaselineSHA256, nil
		}
		return "bun-linux-x64.zip", bunLinuxX64SHA256, nil
	default:
		return "", "", fmt.Errorf("unsupported architecture for bun: %s", arch)
	}
}

func normalizeBunArch(arch string) (string, error) {
	if strings.HasPrefix(arch, "linux/") {
		arch = strings.TrimPrefix(arch, "linux/")
	} else if strings.Contains(arch, "/") {
		return "", fmt.Errorf("unsupported platform for bun: %s", arch)
	}

	switch arch {
	case "amd64", "x86_64":
		return "amd64", nil
	case "arm64", "aarch64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported architecture for bun: %s", arch)
	}
}

func cpuHasAVX2() bool {
	content, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return true
	}
	return cpuInfoHasAVX2(string(content))
}

func cpuInfoHasAVX2(content string) bool {
	for _, field := range strings.Fields(content) {
		if field == "avx2" {
			return true
		}
	}
	return false
}

func rejectSymlinkPaths(paths ...string) error {
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to modify %s: it is a symlink", path)
		}
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to inspect %s: %w", path, err)
		}
	}
	return nil
}
