package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/frankwei98/sys-bootstrap/internal/i18n"
	"github.com/frankwei98/sys-bootstrap/internal/logging"
	"github.com/frankwei98/sys-bootstrap/internal/system"
	"golang.org/x/sys/unix"
)

func init() {
	i18n.SetLang(i18n.LangEN)
}

// --- ValidatePathSafety tests ---

func TestValidatePathSafety_RejectsEmptyPath(t *testing.T) {
	err := ValidatePathSafety("", "/home/user")
	if err == nil {
		t.Error("expected error for empty path")
	}
}

func TestValidatePathSafety_RejectsRoot(t *testing.T) {
	err := ValidatePathSafety("/", "/home/user")
	if err == nil {
		t.Error("expected error for / path")
	}
	if !strings.Contains(err.Error(), "root") {
		t.Errorf("error should mention root, got: %s", err.Error())
	}
}

func TestValidatePathSafety_RejectsHomeItself(t *testing.T) {
	home := "/home/user"
	err := ValidatePathSafety(home, home)
	if err == nil {
		t.Error("expected error when target equals home")
	}
	if !strings.Contains(err.Error(), "home directory itself") {
		t.Errorf("error should mention home directory, got: %s", err.Error())
	}
}

func TestValidatePathSafety_RejectsHomeTrailingSlash(t *testing.T) {
	home := "/home/user"
	err := ValidatePathSafety(home+"/", home)
	if err == nil {
		t.Error("expected error when target is home with trailing slash")
	}
}

func TestValidatePathSafety_RejectsOutsideHome(t *testing.T) {
	tests := []struct {
		name   string
		target string
		home   string
	}{
		{"sibling", "/home/other", "/home/user"},
		{"parent", "/home", "/home/user"},
		{"absolute other", "/etc/passwd", "/home/user"},
		{"tmp", "/tmp/foo", "/home/user"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePathSafety(tt.target, tt.home)
			if err == nil {
				t.Errorf("expected error for target=%s home=%s", tt.target, tt.home)
			}
		})
	}
}

func TestValidatePathSafety_AllowsInsideHome(t *testing.T) {
	tests := []struct {
		name   string
		target string
		home   string
	}{
		{"nvm", "/home/user/.nvm", "/home/user"},
		{"bun", "/home/user/.bun", "/home/user"},
		{"pnpm share", "/home/user/.local/share/pnpm", "/home/user"},
		{"pnpm config", "/home/user/.config/pnpm", "/home/user"},
		{"nested", "/home/user/.nvm/versions/node/v20", "/home/user"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePathSafety(tt.target, tt.home)
			if err != nil {
				t.Errorf("expected no error for target=%s home=%s, got: %v", tt.target, tt.home, err)
			}
		})
	}
}

func TestValidatePathSafety_RejectsRootHome(t *testing.T) {
	err := ValidatePathSafety("/root", "/root")
	if err == nil {
		t.Error("expected error when target is /root itself")
	}
}

func TestValidatePathSafety_AllowsInsideRootHome(t *testing.T) {
	home := t.TempDir()
	err := ValidatePathSafety(filepath.Join(home, ".nvm"), home)
	if err != nil {
		t.Errorf("expected no error for a path inside the root home, got: %v", err)
	}
}

// --- ResolveUserInfo tests ---

func TestResolveUserInfo_ReturnsValidInfo(t *testing.T) {
	info, err := ResolveUserInfo()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Username == "" {
		t.Error("username should not be empty")
	}
	if info.UID == "" {
		t.Error("UID should not be empty")
	}
	if info.HomeDir == "" {
		t.Error("home directory should not be empty")
	}
	if !filepath.IsAbs(info.HomeDir) {
		t.Errorf("home directory should be absolute, got: %s", info.HomeDir)
	}
}

func TestResolveUserInfo_DetectsRoot(t *testing.T) {
	info, err := ResolveUserInfo()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// We might be running as root in CI or as a regular user locally
	if os.Getuid() == 0 {
		if !info.IsRoot {
			t.Error("expected IsRoot=true when uid=0")
		}
	} else {
		if info.IsRoot {
			t.Error("expected IsRoot=false when uid!=0")
		}
	}
}

func TestPrintUserInfo_NoRootWarningForNonRootWithSudoUser(t *testing.T) {
	info := &UserInfo{
		Username: "testuser",
		UID:      "1000",
		HomeDir:  "/home/testuser",
		IsRoot:   false,
		SudoUser: "frankwei",
	}

	out := captureStdout(t, func() {
		PrintUserInfo(info)
	})

	if !strings.Contains(out, "User: testuser  UID: 1000  Home: /home/testuser") {
		t.Fatalf("expected user info in output, got: %q", out)
	}
	if strings.Contains(out, "Running as root") {
		t.Fatalf("did not expect root warning for non-root user, got: %q", out)
	}
	if strings.Contains(out, "Running via sudo for frankwei") {
		t.Fatalf("did not expect SUDO_USER note for non-root user, got: %q", out)
	}
}

func TestPrintUserInfo_ShowsRootWarningForRoot(t *testing.T) {
	info := &UserInfo{
		Username: "root",
		UID:      "0",
		HomeDir:  "/root",
		IsRoot:   true,
	}

	out := captureStdout(t, func() {
		PrintUserInfo(info)
	})

	if !strings.Contains(out, "Running as root") {
		t.Fatalf("expected root warning, got: %q", out)
	}
}

func TestPrintUserInfo_ShowsSudoUserNoteForRootViaSudo(t *testing.T) {
	info := &UserInfo{
		Username: "frankwei",
		UID:      "1000",
		HomeDir:  "/home/frankwei",
		IsRoot:   true,
		SudoUser: "frankwei",
	}

	out := captureStdout(t, func() { PrintUserInfo(info) })
	if !strings.Contains(out, "Running via sudo for frankwei; uninstall targets /home/frankwei") {
		t.Fatalf("expected the invoking user's confirmed destination, got: %q", out)
	}
	if strings.Contains(out, "/root") {
		t.Fatalf("uninstall output points to root's home: %q", out)
	}
}

// --- ScanUninstallItems tests ---

func TestScanUninstallItems_DetectsNVM(t *testing.T) {
	home := t.TempDir()
	nvmDir := filepath.Join(home, ".nvm")
	os.MkdirAll(nvmDir, 0o755)

	t.Setenv("NVM_DIR", nvmDir)

	items := ScanUninstallItems(home)
	found := false
	for _, item := range items {
		if item.ID == "nvm" {
			found = true
			if len(item.Dirs) == 0 {
				t.Error("nvm item should have dirs")
			}
			if item.Dirs[0] != nvmDir {
				t.Errorf("nvm dir = %s, want %s", item.Dirs[0], nvmDir)
			}
		}
	}
	if !found {
		t.Error("expected nvm item in scan results")
	}
}

func TestScanUninstallItemsIgnoresEnvironmentOutsideTargetHome(t *testing.T) {
	home := t.TempDir()
	externalNVM := filepath.Join(t.TempDir(), ".nvm")
	if err := os.MkdirAll(externalNVM, 0o755); err != nil {
		t.Fatalf("create external nvm directory: %v", err)
	}
	t.Setenv("NVM_DIR", externalNVM)

	for _, item := range ScanUninstallItems(home) {
		if item.ID == "nvm" {
			t.Fatalf("outside-home NVM_DIR must not be selected for uninstall: %#v", item)
		}
	}
}

func TestScanUninstallItems_DetectsBun(t *testing.T) {
	home := t.TempDir()
	bunDir := filepath.Join(home, ".bun")
	os.MkdirAll(bunDir, 0o755)

	t.Setenv("BUN_INSTALL", bunDir)

	items := ScanUninstallItems(home)
	found := false
	for _, item := range items {
		if item.ID == "bun" {
			found = true
			if len(item.Dirs) == 0 {
				t.Error("bun item should have dirs")
			}
		}
	}
	if !found {
		t.Error("expected bun item in scan results")
	}
}

func TestScanUninstallItems_DetectsPnpm(t *testing.T) {
	home := t.TempDir()
	pnpmDir := filepath.Join(home, ".local", "share", "pnpm")
	os.MkdirAll(pnpmDir, 0o755)

	items := ScanUninstallItems(home)
	found := false
	for _, item := range items {
		if item.ID == "pnpm" {
			found = true
			if len(item.Dirs) == 0 {
				t.Error("pnpm item should have dirs")
			}
		}
	}
	if !found {
		t.Error("expected pnpm item in scan results")
	}
}

func TestScanUninstallItems_DetectsPnpmConfig(t *testing.T) {
	home := t.TempDir()
	configDir := filepath.Join(home, ".config", "pnpm")
	os.MkdirAll(configDir, 0o755)

	items := ScanUninstallItems(home)
	found := false
	for _, item := range items {
		if item.ID == "pnpm" {
			found = true
			hasConfig := false
			for _, d := range item.Dirs {
				if d == configDir {
					hasConfig = true
				}
			}
			if !hasConfig {
				t.Error("pnpm should include .config/pnpm dir")
			}
		}
	}
	if !found {
		t.Error("expected pnpm item in scan results")
	}
}

func TestScanUninstallItems_DetectsPnpmBothDirs(t *testing.T) {
	home := t.TempDir()
	pnpmDir := filepath.Join(home, ".local", "share", "pnpm")
	configDir := filepath.Join(home, ".config", "pnpm")
	os.MkdirAll(pnpmDir, 0o755)
	os.MkdirAll(configDir, 0o755)

	items := ScanUninstallItems(home)
	for _, item := range items {
		if item.ID == "pnpm" {
			if len(item.Dirs) != 2 {
				t.Errorf("pnpm should have 2 dirs, got %d", len(item.Dirs))
			}
		}
	}
}

func TestScanUninstallItems_AIOnlyWhenInstalled(t *testing.T) {
	home := t.TempDir()
	items := ScanUninstallItems(home)

	// AI items should only appear if the commands actually exist in the nvm shell.
	// In CI/test environments without nvm, these commands won't exist,
	// so we just verify the scan doesn't unconditionally include them.
	hasClaude := false
	hasCodex := false
	for _, item := range items {
		if item.ID == "ai-claude" {
			hasClaude = true
			if item.PkgName != "@anthropic-ai/claude-code" {
				t.Errorf("claude pkg = %q, want @anthropic-ai/claude-code", item.PkgName)
			}
		}
		if item.ID == "ai-codex" {
			hasCodex = true
			if item.PkgName != "@openai/codex" {
				t.Errorf("codex pkg = %q, want @openai/codex", item.PkgName)
			}
		}
	}

	// Verify detection logic: if command exists, item must be present; if not, must be absent.
	// We can't assert presence/absence absolutely since it depends on the test environment.
	if hasClaude && !system.NvmCommandExists("claude") {
		t.Error("ai-claude included but 'claude' command not found in nvm shell")
	}
	if hasCodex && !system.NvmCommandExists("codex") {
		t.Error("ai-codex included but 'codex' command not found in nvm shell")
	}
	if !hasClaude && system.NvmCommandExists("claude") {
		t.Error("ai-claude not included but 'claude' command exists in nvm shell")
	}
	if !hasCodex && system.NvmCommandExists("codex") {
		t.Error("ai-codex not included but 'codex' command exists in nvm shell")
	}
}

func TestScanUninstallItemsSelectsActualAIPackageOwner(t *testing.T) {
	tests := []struct {
		name       string
		pnpmScript string
		npmScript  string
		wantClaude string
		wantCodex  string
	}{
		{
			name: "split inventories",
			pnpmScript: `#!/bin/sh
printf '%s\n' '[{"dependencies":{"@anthropic-ai/claude-code":{"version":"1.0.0"}}}]'
`,
			npmScript: `#!/bin/sh
printf '%s\n' '{"dependencies":{"@openai/codex":{"version":"1.0.0"}}}'
`,
			wantClaude: "pnpm",
			wantCodex:  "npm",
		},
		{
			name: "inventory probes fail",
			pnpmScript: `#!/bin/sh
exit 17
`,
			npmScript: `#!/bin/sh
exit 18
`,
			wantClaude: "",
			wantCodex:  "",
		},
		{
			name: "inventory output is invalid",
			pnpmScript: `#!/bin/sh
printf '%s\n' 'not-json'
`,
			npmScript: `#!/bin/sh
printf '%s\n' '{invalid-json'
`,
			wantClaude: "",
			wantCodex:  "",
		},
		{
			name: "valid inventory despite nonzero exit",
			pnpmScript: `#!/bin/sh
printf '%s\n' '{"dependencies":{"@anthropic-ai/claude-code":{"version":"1.0.0"}}}'
exit 1
`,
			npmScript: `#!/bin/sh
printf '%s\n' '{"dependencies":{"@openai/codex":{"version":"1.0.0"}}}'
exit 1
`,
			wantClaude: "pnpm",
			wantCodex:  "npm",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			fakeBin := filepath.Join(home, "fake-bin")
			nvmDir := filepath.Join(home, ".nvm")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatalf("create fake bin: %v", err)
			}
			if err := os.MkdirAll(nvmDir, 0o755); err != nil {
				t.Fatalf("create fake nvm dir: %v", err)
			}
			if err := os.WriteFile(filepath.Join(nvmDir, "nvm.sh"), []byte("export PATH=\"$HOME/fake-bin:$PATH\"\n"), 0o644); err != nil {
				t.Fatalf("write fake nvm.sh: %v", err)
			}
			for _, name := range []string{"claude", "codex"} {
				writeAppTestExecutable(t, filepath.Join(fakeBin, name), "#!/bin/sh\nexit 0\n")
			}
			writeAppTestExecutable(t, filepath.Join(fakeBin, "pnpm"), tt.pnpmScript)
			writeAppTestExecutable(t, filepath.Join(fakeBin, "npm"), tt.npmScript)

			items := make(map[string]UninstallItem)
			for _, item := range ScanUninstallItems(home) {
				items[item.ID] = item
			}
			claude, ok := items["ai-claude"]
			if !ok {
				t.Fatal("Claude command exists but scan omitted ai-claude")
			}
			codex, ok := items["ai-codex"]
			if !ok {
				t.Fatal("Codex command exists but scan omitted ai-codex")
			}
			if claude.PkgManager != tt.wantClaude {
				t.Errorf("Claude package manager = %q, want %q", claude.PkgManager, tt.wantClaude)
			}
			if codex.PkgManager != tt.wantCodex {
				t.Errorf("Codex package manager = %q, want %q", codex.PkgManager, tt.wantCodex)
			}
		})
	}
}

func writeAppTestExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write executable %s: %v", path, err)
	}
}

// --- FilterInstalledItems tests ---

func TestFilterInstalledItems_WithDirs(t *testing.T) {
	items := []UninstallItem{
		{ID: "nvm", Dirs: []string{"/home/user/.nvm"}},
		{ID: "bun", Dirs: nil},
	}
	filtered := FilterInstalledItems(items)
	if len(filtered) != 1 {
		t.Errorf("expected 1 item (nvm has dirs), got %d", len(filtered))
	}
	if filtered[0].ID != "nvm" {
		t.Errorf("expected nvm, got %s", filtered[0].ID)
	}
}

func TestFilterInstalledItems_WithPkgManager(t *testing.T) {
	items := []UninstallItem{
		{ID: "ai-claude", PkgName: "@anthropic-ai/claude-code", PkgManager: "pnpm"},
	}
	filtered := FilterInstalledItems(items)
	if len(filtered) != 1 {
		t.Errorf("expected 1 item, got %d", len(filtered))
	}
}

func TestFilterInstalledItems_EmptyDirsNoPkg(t *testing.T) {
	items := []UninstallItem{
		{ID: "ai-codex", PkgName: "@openai/codex", PkgManager: ""},
		{ID: "empty", Dirs: nil, PkgName: "", PkgManager: ""},
	}
	filtered := FilterInstalledItems(items)
	if len(filtered) != 1 {
		t.Errorf("expected 1 item (known package without pkg manager should remain), got %d", len(filtered))
	}
	if filtered[0].ID != "ai-codex" {
		t.Errorf("expected ai-codex, got %s", filtered[0].ID)
	}
}

// --- BuildUninstallPlan tests ---

func TestBuildUninstallPlan_CollectsDirs(t *testing.T) {
	home := t.TempDir()
	nvmDir := filepath.Join(home, ".nvm")
	os.MkdirAll(nvmDir, 0o755)

	items := []UninstallItem{
		{ID: "nvm", Dirs: []string{nvmDir}},
	}
	plan := BuildUninstallPlan(items, home)
	if len(plan.DirsToDelete) != 1 {
		t.Errorf("expected 1 dir, got %d", len(plan.DirsToDelete))
	}
	if plan.DirsToDelete[0] != nvmDir {
		t.Errorf("dir = %s, want %s", plan.DirsToDelete[0], nvmDir)
	}
}

func TestBuildUninstallPlan_RetainsUnsafePathsForExecutionCheck(t *testing.T) {
	home := t.TempDir()
	items := []UninstallItem{
		{ID: "bad", Dirs: []string{"/etc"}},
	}
	plan := BuildUninstallPlan(items, home)
	if len(plan.DirsToDelete) != 1 {
		t.Errorf("expected unsafe dir to remain visible for execution-time rejection, got %d", len(plan.DirsToDelete))
	}
}

func TestBuildUninstallPlan_CollectsCommands(t *testing.T) {
	home := t.TempDir()
	items := []UninstallItem{
		{ID: "ai-claude", PkgName: "@anthropic-ai/claude-code", PkgManager: "pnpm"},
		{ID: "ai-codex", PkgName: "@openai/codex", PkgManager: "npm"},
	}
	plan := BuildUninstallPlan(items, home)
	if len(plan.Commands) != 2 {
		t.Errorf("expected 2 commands, got %d", len(plan.Commands))
	}
	if plan.Commands[0] != "pnpm remove -g @anthropic-ai/claude-code" {
		t.Errorf("cmd[0] = %q", plan.Commands[0])
	}
	if plan.Commands[1] != "npm uninstall -g @openai/codex" {
		t.Errorf("cmd[1] = %q", plan.Commands[1])
	}
}

func TestBuildUninstallPlan_DetectsRCFiles(t *testing.T) {
	home := t.TempDir()
	// Create .bashrc and .zshrc
	os.WriteFile(filepath.Join(home, ".bashrc"), []byte("# bashrc\n"), 0o644)
	os.WriteFile(filepath.Join(home, ".zshrc"), []byte("# zshrc\n"), 0o644)

	plan := BuildUninstallPlan(nil, home)
	if len(plan.RCFiles) != 2 {
		t.Errorf("expected 2 rc files, got %d", len(plan.RCFiles))
	}
}

// --- CleanShellRC tests ---

func TestCleanShellRCRefusesToOverwriteConcurrentChanges(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(string, []byte) error
	}{
		{
			name: "same inode content change",
			mutate: func(path string, content []byte) error {
				return os.WriteFile(path, content, 0o644)
			},
		},
		{
			name: "inode replacement",
			mutate: func(path string, content []byte) error {
				if err := os.Rename(path, path+".before-concurrent-replace"); err != nil {
					return err
				}
				return os.WriteFile(path, content, 0o644)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rcFile := filepath.Join(t.TempDir(), ".bashrc")
			original := []byte("export NVM_DIR=\"$HOME/.nvm\"\nalias keep='original'\n")
			concurrent := []byte("# concurrent update\nalias keep='concurrent'\n")
			if err := os.WriteFile(rcFile, original, 0o644); err != nil {
				t.Fatalf("write original rc: %v", err)
			}

			originalWriter := writeShellRCIfUnchanged
			writeShellRCIfUnchanged = func(path string, expected []byte, metadata shellRCMetadata, cleaned []byte) error {
				if err := tt.mutate(path, concurrent); err != nil {
					return err
				}
				return originalWriter(path, expected, metadata, cleaned)
			}
			t.Cleanup(func() { writeShellRCIfUnchanged = originalWriter })

			_, err := CleanShellRC([]string{rcFile}, []string{"nvm"}, false, nil)
			if err == nil {
				t.Fatal("CleanShellRC overwrote a concurrent rc update; want conflict error")
			}
			if !strings.Contains(err.Error(), "changed during cleanup") {
				t.Fatalf("CleanShellRC error = %v, want clear concurrent-change conflict", err)
			}
			got, readErr := os.ReadFile(rcFile)
			if readErr != nil {
				t.Fatalf("read rc after conflict: %v", readErr)
			}
			if !bytes.Equal(got, concurrent) {
				t.Fatalf("concurrent rc update was overwritten:\ngot:  %q\nwant: %q", got, concurrent)
			}
		})
	}
}

func TestCleanShellRC_RemovesNVMLines(t *testing.T) {
	home := t.TempDir()
	rcFile := filepath.Join(home, ".bashrc")
	content := `# .bashrc
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && source "$NVM_DIR/nvm.sh"
# other stuff
export PATH="$PATH:/usr/local/bin"
`
	os.WriteFile(rcFile, []byte(content), 0o644)

	// Create backup source
	backupFile := filepath.Join(home, ".bashrc.bak.sys-bootstrap")

	log := createTestLogger(t)
	removed, err := CleanShellRC([]string{rcFile}, []string{"nvm"}, false, log)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if removed != 2 {
		t.Errorf("expected 2 lines removed, got %d", removed)
	}

	// Verify backup was created
	if _, err := os.Stat(backupFile); os.IsNotExist(err) {
		t.Error("expected backup file to be created")
	}

	// Verify content was cleaned
	result, _ := os.ReadFile(rcFile)
	resultStr := string(result)
	if strings.Contains(resultStr, "NVM_DIR") {
		t.Error("NVM_DIR line should have been removed")
	}
	if strings.Contains(resultStr, "nvm.sh") {
		t.Error("nvm.sh line should have been removed")
	}
	if !strings.Contains(resultStr, "PATH") {
		t.Error("PATH line should be preserved")
	}
	if !strings.Contains(resultStr, "# other stuff") {
		t.Error("other comments should be preserved")
	}
}

func TestCleanShellRC_RemovesNodeEnvironmentMarker(t *testing.T) {
	home := t.TempDir()
	rcFile := filepath.Join(home, ".bashrc")
	content := `# SYS_BOOTSTRAP_NODE_ENV
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
[ -s "$NVM_DIR/nvm.sh" ] && \. "$NVM_DIR/nvm.sh"
export BUN_INSTALL="${BUN_INSTALL:-$HOME/.bun}"
export PATH="$BUN_INSTALL/bin:$PATH"
`
	if err := os.WriteFile(rcFile, []byte(content), 0o644); err != nil {
		t.Fatalf("write rc file: %v", err)
	}

	removed, err := CleanShellRC([]string{rcFile}, []string{"nvm", "bun"}, false, createTestLogger(t))
	if err != nil {
		t.Fatalf("CleanShellRC failed: %v", err)
	}
	if removed != 5 {
		t.Fatalf("removed = %d, want entire five-line managed block", removed)
	}
	cleaned, err := os.ReadFile(rcFile)
	if err != nil {
		t.Fatalf("read cleaned rc file: %v", err)
	}
	if strings.Contains(string(cleaned), "SYS_BOOTSTRAP_NODE_ENV") || strings.Contains(string(cleaned), "NVM_DIR") || strings.Contains(string(cleaned), "BUN_INSTALL") {
		t.Fatalf("managed node environment remnants remain:\n%s", cleaned)
	}
}

func TestCleanShellRC_RemovesBunLines(t *testing.T) {
	home := t.TempDir()
	rcFile := filepath.Join(home, ".zshrc")
	content := `# .zshrc
export BUN_INSTALL="$HOME/.bun"
export PATH="$BUN_INSTALL/bin:$PATH"
# keep this
`
	os.WriteFile(rcFile, []byte(content), 0o644)

	log := createTestLogger(t)
	removed, err := CleanShellRC([]string{rcFile}, []string{"bun"}, false, log)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if removed != 2 {
		t.Errorf("expected 2 lines removed, got %d", removed)
	}

	result, _ := os.ReadFile(rcFile)
	resultStr := string(result)
	if strings.Contains(resultStr, "BUN_INSTALL") {
		t.Error("BUN_INSTALL line should have been removed")
	}
	if strings.Contains(resultStr, ".bun/bin") {
		t.Error(".bun/bin PATH line should have been removed")
	}
	if !strings.Contains(resultStr, "# keep this") {
		t.Error("other comments should be preserved")
	}
}

func TestCleanShellRC_RemovesPnpmLines(t *testing.T) {
	home := t.TempDir()
	rcFile := filepath.Join(home, ".bashrc")
	content := `# SYS_BOOTSTRAP_PNPM_HOME
export PNPM_HOME="$HOME/.local/share/pnpm"
export PATH="$PNPM_HOME:$PATH"
`
	os.WriteFile(rcFile, []byte(content), 0o644)

	log := createTestLogger(t)
	removed, err := CleanShellRC([]string{rcFile}, []string{"pnpm"}, false, log)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if removed != 3 {
		t.Errorf("expected 3 lines removed, got %d", removed)
	}

	result, _ := os.ReadFile(rcFile)
	resultStr := string(result)
	if strings.Contains(resultStr, "PNPM_HOME") {
		t.Error("PNPM_HOME line should have been removed")
	}
	if strings.Contains(resultStr, "SYS_BOOTSTRAP_PNPM_HOME") {
		t.Error("pnpm marker should have been removed")
	}
}

func TestCleanShellRCPreservesCompositeCommands(t *testing.T) {
	rcFile := filepath.Join(t.TempDir(), ".bashrc")
	content := `export NVM_DIR="$HOME/.nvm"; echo keep-nvm
[ -s "$NVM_DIR/nvm.sh" ] && source "$NVM_DIR/nvm.sh"; export KEEP_NVM=1
export NVM_DIR="$HOME/.nvm" KEEP_NVM_ASSIGNMENT=1
export BUN_INSTALL="$HOME/.bun" && echo keep-bun
export PATH="$BUN_INSTALL/bin:$PATH"; export KEEP_BUN=1
export PATH="$BUN_INSTALL/bin:$PATH:/keep-bun"
export PNPM_HOME="$HOME/.local/share/pnpm"; echo keep-pnpm
export PATH="$PNPM_HOME:$PATH" && export KEEP_PNPM=1
export PNPM_HOME="$HOME/.local/share/pnpm" KEEP_PNPM_ASSIGNMENT=1
export PATH="$PNPM_HOME:$PATH:/keep-pnpm"
`
	if err := os.WriteFile(rcFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	removed, err := CleanShellRC([]string{rcFile}, []string{"nvm", "bun", "pnpm"}, false, createTestLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if removed != 0 {
		t.Fatalf("removed = %d, want no composite command removed", removed)
	}
	got, err := os.ReadFile(rcFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Fatalf("composite commands changed:\n got %q\nwant %q", got, content)
	}
}

func TestCleanShellRCPreservesOriginalMetadataInFileAndBackup(t *testing.T) {
	rcFile := filepath.Join(t.TempDir(), ".bashrc")
	if err := os.WriteFile(rcFile, []byte("export NVM_DIR=\"$HOME/.nvm\"\nalias keep='yes'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	originalInfo, err := os.Stat(rcFile)
	if err != nil {
		t.Fatal(err)
	}
	originalStat, ok := originalInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("cannot inspect original rc ownership")
	}
	xattrName := "user.sys-bootstrap-rc-test"
	if runtime.GOOS == "darwin" {
		xattrName = "com.sys-bootstrap.rc-test"
	}
	xattrValue := []byte("preserve-me")
	f, err := os.OpenFile(rcFile, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = unix.Fsetxattr(int(f.Fd()), xattrName, xattrValue, 0)
	_ = f.Close()
	if err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EPERM) {
			t.Skipf("extended attributes unavailable: %v", err)
		}
		t.Fatal(err)
	}

	removed, err := CleanShellRC([]string{rcFile}, []string{"nvm"}, false, createTestLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	for _, path := range []string{rcFile, rcFile + ".bak.sys-bootstrap"} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != originalInfo.Mode().Perm() {
			t.Errorf("%s mode = %v, want %v", path, info.Mode().Perm(), originalInfo.Mode().Perm())
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatalf("cannot inspect ownership for %s", path)
		}
		if stat.Uid != originalStat.Uid || stat.Gid != originalStat.Gid {
			t.Errorf("%s owner = %d:%d, want %d:%d", path, stat.Uid, stat.Gid, originalStat.Uid, originalStat.Gid)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(xattrValue))
		n, err := unix.Fgetxattr(int(f.Fd()), xattrName, got)
		_ = f.Close()
		if err != nil {
			t.Errorf("read %s xattr: %v", path, err)
		} else if string(got[:n]) != string(xattrValue) {
			t.Errorf("%s xattr = %q, want %q", path, got[:n], xattrValue)
		}
	}
}

func TestCleanShellRC_DryRunDoesNotModify(t *testing.T) {
	home := t.TempDir()
	rcFile := filepath.Join(home, ".bashrc")
	content := `export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && source "$NVM_DIR/nvm.sh"
`
	os.WriteFile(rcFile, []byte(content), 0o644)

	log := createTestLogger(t)
	removed, err := CleanShellRC([]string{rcFile}, []string{"nvm"}, true, log)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if removed != 2 {
		t.Errorf("expected 2 lines counted, got %d", removed)
	}

	// File should be unchanged
	result, _ := os.ReadFile(rcFile)
	if string(result) != content {
		t.Error("dry run should not modify the file")
	}

	// No backup should exist
	backupFile := rcFile + ".bak.sys-bootstrap"
	if _, err := os.Stat(backupFile); !os.IsNotExist(err) {
		t.Error("dry run should not create backup")
	}
}

func TestCleanShellRC_NoMatchNoChange(t *testing.T) {
	home := t.TempDir()
	rcFile := filepath.Join(home, ".bashrc")
	content := `# normal bashrc
export PATH="$PATH:/usr/local/bin"
alias ll='ls -la'
`
	os.WriteFile(rcFile, []byte(content), 0o644)

	log := createTestLogger(t)
	removed, err := CleanShellRC([]string{rcFile}, []string{"nvm", "bun", "pnpm"}, false, log)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if removed != 0 {
		t.Errorf("expected 0 lines removed, got %d", removed)
	}

	result, _ := os.ReadFile(rcFile)
	if string(result) != content {
		t.Error("file should be unchanged when no patterns match")
	}
}

func TestCleanShellRC_RejectsFIFOWithoutBlocking(t *testing.T) {
	rcFile := filepath.Join(t.TempDir(), ".bashrc")
	if err := syscall.Mkfifo(rcFile, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := CleanShellRC([]string{rcFile}, []string{"nvm"}, true, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO should be rejected")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO validation blocked instead of rejecting the special file")
	}
}

func TestCleanShellRC_PreservesNonTargetPatterns(t *testing.T) {
	home := t.TempDir()
	rcFile := filepath.Join(home, ".bashrc")
	content := `export NVM_DIR="$HOME/.nvm"
export BUN_INSTALL="$HOME/.bun"
export PATH="$PATH:/usr/local/bin"
`
	os.WriteFile(rcFile, []byte(content), 0o644)

	// Only clean nvm, not bun
	log := createTestLogger(t)
	removed, err := CleanShellRC([]string{rcFile}, []string{"nvm"}, false, log)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if removed != 1 {
		t.Errorf("expected 1 line removed (only nvm), got %d", removed)
	}

	result, _ := os.ReadFile(rcFile)
	resultStr := string(result)
	if strings.Contains(resultStr, "NVM_DIR") {
		t.Error("NVM_DIR should have been removed")
	}
	if !strings.Contains(resultStr, "BUN_INSTALL") {
		t.Error("BUN_INSTALL should be preserved (not in target IDs)")
	}
}

// --- buildPkgRemoveCmd tests ---

func TestBuildPkgRemoveCmd_Pnpm(t *testing.T) {
	cmd := buildPkgRemoveCmd("pnpm", "@anthropic-ai/claude-code")
	if cmd != "pnpm remove -g @anthropic-ai/claude-code" {
		t.Errorf("cmd = %q", cmd)
	}
}

func TestBuildPkgRemoveCmd_Npm(t *testing.T) {
	cmd := buildPkgRemoveCmd("npm", "@openai/codex")
	if cmd != "npm uninstall -g @openai/codex" {
		t.Errorf("cmd = %q", cmd)
	}
}

func TestBuildPkgRemoveCmd_Unknown(t *testing.T) {
	cmd := buildPkgRemoveCmd("yarn", "foo")
	if cmd != "" {
		t.Errorf("expected empty for unknown manager, got %q", cmd)
	}
}

// --- detectRCFiles tests ---

func TestDetectRCFiles_ReturnsExistingFiles(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".bashrc"), []byte(""), 0o644)
	os.WriteFile(filepath.Join(home, ".zshrc"), []byte(""), 0o644)

	files := detectRCFiles(home)
	if len(files) != 2 {
		t.Errorf("expected 2 files, got %d", len(files))
	}
}

func TestDetectRCFiles_SkipsMissingFiles(t *testing.T) {
	home := t.TempDir()
	// Don't create any files
	files := detectRCFiles(home)
	if len(files) != 0 {
		t.Errorf("expected 0 files, got %d", len(files))
	}
}

func TestDetectRCFiles_IncludesProfile(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".profile"), []byte(""), 0o644)
	os.WriteFile(filepath.Join(home, ".bash_profile"), []byte(""), 0o644)

	files := detectRCFiles(home)
	if len(files) != 2 {
		t.Errorf("expected 2 files, got %d", len(files))
	}
}

// --- ScanUninstallItems empty environment ---

func TestScanUninstallItems_NothingInstalled(t *testing.T) {
	home := t.TempDir()
	// Don't create any dirs, and point env vars to non-existent paths
	t.Setenv("NVM_DIR", filepath.Join(home, "nonexistent-nvm"))
	t.Setenv("BUN_INSTALL", filepath.Join(home, "nonexistent-bun"))
	t.Setenv("PNPM_HOME", filepath.Join(home, "nonexistent-pnpm"))

	items := ScanUninstallItems(home)
	// With no nvm/bun/pnpm dirs and no claude/codex commands, only AI items
	// might appear if the commands happen to exist in the test environment.
	// Directory-based items must be absent.
	for _, item := range items {
		if item.ID == "nvm" || item.ID == "bun" || item.ID == "pnpm" {
			t.Errorf("unexpected directory-based item %q when nothing is installed", item.ID)
		}
	}
}

// --- ExecuteUninstall tests ---

func TestUninstallSkipsSharedEnvironmentDirectories(t *testing.T) {
	for _, env := range []string{"PNPM_HOME", "NVM_DIR", "BUN_INSTALL"} {
		t.Run(env, func(t *testing.T) {
			home := t.TempDir()
			shared := filepath.Join(home, ".local")
			if err := os.Mkdir(shared, 0o755); err != nil {
				t.Fatal(err)
			}
			keep := filepath.Join(shared, "unrelated")
			if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv(env, shared)
			t.Setenv("PATH", "/usr/bin:/bin")
			standard := filepath.Join(home, ".nvm")
			if err := os.Mkdir(standard, 0o755); err != nil {
				t.Fatal(err)
			}
			plan := BuildUninstallPlan(ScanUninstallItems(home), home)
			for _, dryRun := range []bool{true, false} {
				if err := ExecuteUninstall(context.Background(), plan, home, dryRun, createTestLogger(t)); err != nil {
					t.Fatalf("dryRun=%v: %v", dryRun, err)
				}
			}
			if _, err := os.Stat(standard); !os.IsNotExist(err) {
				t.Fatalf("standard directory was not removed: %v", err)
			}
			if data, err := os.ReadFile(keep); err != nil || string(data) != "keep" {
				t.Fatalf("unrelated data modified: %q, %v", data, err)
			}
		})
	}
}

func TestExecuteUninstall_RemovesDirs(t *testing.T) {
	home := t.TempDir()
	targetDir := filepath.Join(home, ".nvm")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.txt"), []byte("data"), 0o644)

	plan := UninstallPlan{
		Items:        []UninstallItem{{ID: "nvm", Dirs: []string{targetDir}}},
		DirsToDelete: []string{targetDir},
	}

	log := createTestLogger(t)
	err := ExecuteUninstall(context.Background(), plan, home, false, log)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, err := os.Stat(targetDir); !os.IsNotExist(err) {
		t.Error("expected directory to be removed")
	}
}

func TestExecuteUninstall_DryRunDoesNotRemove(t *testing.T) {
	home := t.TempDir()
	targetDir := filepath.Join(home, ".bun")
	os.MkdirAll(targetDir, 0o755)

	plan := UninstallPlan{
		Items:        []UninstallItem{{ID: "bun", Dirs: []string{targetDir}}},
		DirsToDelete: []string{targetDir},
	}

	log := createTestLogger(t)
	err := ExecuteUninstall(context.Background(), plan, home, true, log)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, err := os.Stat(targetDir); os.IsNotExist(err) {
		t.Error("dry run should not remove directory")
	}
}

func TestExecuteUninstall_DryRunRejectsUnsafePath(t *testing.T) {
	home := t.TempDir()
	plan := UninstallPlan{DirsToDelete: []string{"/tmp/outside-home"}}

	err := ExecuteUninstall(context.Background(), plan, home, true, createTestLogger(t))
	if err == nil || !strings.Contains(err.Error(), "unsafe uninstall path") {
		t.Fatalf("dry-run error = %v, want unsafe path rejection", err)
	}
}

func TestExecuteUninstall_CancellationDuringShellRCCleanupIsReported(t *testing.T) {
	home := t.TempDir()
	rcFile := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(rcFile, []byte("export NVM_DIR=\"$HOME/.nvm\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := UninstallPlan{
		Items:   []UninstallItem{{ID: "nvm"}},
		RCFiles: []string{rcFile},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	originalWriter := writeShellRCIfUnchanged
	writeShellRCIfUnchanged = func(path string, expected []byte, metadata shellRCMetadata, cleaned []byte) error {
		cancel()
		return originalWriter(path, expected, metadata, cleaned)
	}
	t.Cleanup(func() { writeShellRCIfUnchanged = originalWriter })

	err := ExecuteUninstall(ctx, plan, home, false, createTestLogger(t))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ExecuteUninstall error = %v, want context.Canceled", err)
	}
}

func TestValidateUninstallPlanRejectsUnsafePathBeforePreview(t *testing.T) {
	home := t.TempDir()
	plan := UninstallPlan{DirsToDelete: []string{"/tmp/outside-home"}}

	err := ValidateUninstallPlan(plan, home)
	if err == nil || !strings.Contains(err.Error(), "unsafe uninstall path") {
		t.Fatalf("validation error = %v, want unsafe path rejection", err)
	}
}

func TestValidateUninstallPlanProtectsCustomInstallations(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".nvm")
	nested := filepath.Join(root, "custom-tool")
	alias := filepath.Join(home, "custom-alias")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(nested, alias); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		custom string
		reject bool
	}{
		{name: "same directory", custom: root, reject: true},
		{name: "nested directory", custom: nested, reject: true},
		{name: "alias", custom: alias, reject: true},
		{name: "prefix sibling", custom: root + "-custom"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			items := []UninstallItem{
				{ID: "nvm", Dirs: []string{root}},
				{ID: "bun", ManualDirs: []string{tt.custom}},
			}
			selectedPlan := BuildUninstallPlan(items, home, "nvm")
			if len(selectedPlan.Items) != 1 || selectedPlan.Items[0].ID != "nvm" {
				t.Fatalf("expected only nvm in the selected plan: %+v", selectedPlan.Items)
			}
			for _, plan := range []UninstallPlan{selectedPlan, BuildUninstallPlan(items, home)} {
				err := ValidateUninstallPlan(plan, home)
				if tt.reject {
					if err == nil || !strings.Contains(err.Error(), "would affect custom installation "+tt.custom) {
						t.Fatalf("validation error = %v, want protection for %s", err, tt.custom)
					}
				} else if err != nil {
					t.Fatalf("directory sharing only a prefix should be allowed: %v", err)
				}
			}
		})
	}
}

func TestValidateUninstallPlanRejectsUnsafeRCBackupBeforePreview(t *testing.T) {
	home := t.TempDir()
	rcFile := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(rcFile, []byte("export NVM_DIR=\"$HOME/.nvm\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(home, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, rcFile+".bak.sys-bootstrap"); err != nil {
		t.Fatal(err)
	}
	plan := UninstallPlan{
		Items:   []UninstallItem{{ID: "nvm"}},
		RCFiles: []string{rcFile},
	}

	err := ValidateUninstallPlan(plan, home)
	if err == nil || !strings.Contains(err.Error(), "unsafe shell rc backup path") {
		t.Fatalf("validation error = %v, want unsafe backup rejection", err)
	}
}

func TestExecuteUninstall_SkipsUnsafePaths(t *testing.T) {
	home := t.TempDir()
	// Try to remove a path outside home — should be skipped
	plan := UninstallPlan{
		Items:        []UninstallItem{{ID: "bad", Dirs: []string{"/tmp/outside-home"}}},
		DirsToDelete: []string{"/tmp/outside-home"},
	}

	log := createTestLogger(t)
	err := ExecuteUninstall(context.Background(), plan, home, false, log)
	if err == nil {
		t.Fatal("expected unsafe path error")
	}
	// The warning is retained, and the failure is also propagated to the caller.
}

func TestExecuteUninstall_CleansRC(t *testing.T) {
	home := t.TempDir()
	rcFile := filepath.Join(home, ".bashrc")
	os.WriteFile(rcFile, []byte("export NVM_DIR=\"$HOME/.nvm\"\nkeep this\n"), 0o644)

	plan := UninstallPlan{
		Items:   []UninstallItem{{ID: "nvm"}},
		RCFiles: []string{rcFile},
	}

	log := createTestLogger(t)
	err := ExecuteUninstall(context.Background(), plan, home, false, log)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, _ := os.ReadFile(rcFile)
	if strings.Contains(string(result), "NVM_DIR") {
		t.Error("NVM_DIR should have been cleaned from RC")
	}
	if !strings.Contains(string(result), "keep this") {
		t.Error("unrelated lines should be preserved")
	}
}

func TestExecuteUninstall_SkipsPkgRemovalWhenPkgManagerUnavailable(t *testing.T) {
	home := t.TempDir()
	plan := UninstallPlan{
		Items: []UninstallItem{
			{
				ID:         "ai-claude",
				Name:       "Claude Code",
				PkgName:    "@anthropic-ai/claude-code",
				PkgManager: "",
			},
		},
	}

	log := createTestLogger(t)
	for _, dryRun := range []bool{true, false} {
		err := ExecuteUninstall(context.Background(), plan, home, dryRun, log)
		if err == nil || !strings.Contains(err.Error(), "no supported package manager") {
			t.Fatalf("dryRun=%v: expected missing package manager error, got %v", dryRun, err)
		}
	}
}

func TestExecuteUninstall_CancelledContextPreventsDeletion(t *testing.T) {
	home := t.TempDir()
	targetDir := filepath.Join(home, ".must-remain")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	plan := UninstallPlan{
		Items:        []UninstallItem{{ID: "test", Dirs: []string{targetDir}}},
		DirsToDelete: []string{targetDir},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := ExecuteUninstall(ctx, plan, home, false, createTestLogger(t))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ExecuteUninstall error = %v, want context.Canceled", err)
	}
	if _, statErr := os.Stat(targetDir); statErr != nil {
		t.Fatalf("cancelled uninstall modified target: %v", statErr)
	}
}

func TestExecuteUninstall_CancellationPreservesEarlierFailures(t *testing.T) {
	home := t.TempDir()
	fakeBin := t.TempDir()
	fakeNPM := filepath.Join(fakeBin, "npm")
	if err := os.WriteFile(fakeNPM, []byte("#!/bin/sh\nwhile :; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	plan := UninstallPlan{
		Items: []UninstallItem{
			{
				Name:    "missing manager",
				PkgName: "first-package",
			},
			{
				Name:       "slow package",
				PkgName:    "second-package",
				PkgManager: "npm",
			},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	err := ExecuteUninstall(ctx, plan, home, false, createTestLogger(t))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ExecuteUninstall error = %v, want context deadline exceeded", err)
	}
	if !strings.Contains(err.Error(), "cannot remove first-package: no supported package manager identified") {
		t.Fatalf("ExecuteUninstall error = %v, want earlier package failure preserved", err)
	}
}

// --- FormatUninstallPlan tests ---

func TestFormatUninstallPlan_WithDirsAndCommands(t *testing.T) {
	plan := UninstallPlan{
		DirsToDelete: []string{"/home/user/.nvm", "/home/user/.bun"},
		Commands:     []string{"pnpm remove -g @anthropic-ai/claude-code"},
		RCFiles:      []string{"/home/user/.zshrc"},
	}

	result := FormatUninstallPlan(plan)
	if !strings.Contains(result, "/home/user/.nvm") {
		t.Error("should contain nvm dir")
	}
	if !strings.Contains(result, "/home/user/.bun") {
		t.Error("should contain bun dir")
	}
	if !strings.Contains(result, "pnpm remove -g") {
		t.Error("should contain pnpm command")
	}
	if !strings.Contains(result, "/home/user/.zshrc") {
		t.Error("should contain rc file")
	}
}

func TestFormatUninstallPlan_EmptyPlan(t *testing.T) {
	plan := UninstallPlan{}
	result := FormatUninstallPlan(plan)
	if result != "" {
		t.Errorf("expected empty string for empty plan, got: %q", result)
	}
}

func TestFormatUninstallPlanShowsSelectedManualDirectories(t *testing.T) {
	home := t.TempDir()
	selected := filepath.Join(home, "custom-nvm")
	unselected := filepath.Join(home, "custom-bun")
	items := []UninstallItem{
		{ID: "nvm", ManualDirs: []string{selected}},
		{ID: "bun", ManualDirs: []string{unselected}},
	}
	preview := FormatUninstallPlan(BuildUninstallPlan(items, home, "nvm"))
	want := i18n.T("uninstall_plan_manual_dirs") + "\n  - " + selected + "\n\n"
	if preview != want {
		t.Fatalf("manual-only preview = %q, want %q", preview, want)
	}
}

func TestFormatUninstallPlan_DirsOnly(t *testing.T) {
	plan := UninstallPlan{
		DirsToDelete: []string{"/home/user/.nvm"},
	}
	result := FormatUninstallPlan(plan)
	if !strings.Contains(result, "/home/user/.nvm") {
		t.Error("should contain dir")
	}
	if strings.Contains(result, "Commands") {
		t.Error("should not contain commands section when empty")
	}
	if strings.Contains(result, "RC") {
		t.Error("should not contain RC section when empty")
	}
}

// --- Helper to create a test logger ---

func createTestLogger(t *testing.T) *logging.Logger {
	t.Helper()
	log, err := logging.New(true) // quiet mode for tests
	if err != nil {
		t.Fatalf("cannot create logger: %v", err)
	}
	t.Cleanup(func() { log.Close() })
	return log
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create stdout pipe: %v", err)
	}
	os.Stdout = w

	outputCh := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		outputCh <- buf.String()
	}()

	fn()

	_ = w.Close()
	os.Stdout = oldStdout
	out := <-outputCh
	_ = r.Close()
	return out
}
