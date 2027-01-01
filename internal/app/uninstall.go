package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/frankwei98/sys-bootstrap/internal/i18n"
	"github.com/frankwei98/sys-bootstrap/internal/logging"
	"github.com/frankwei98/sys-bootstrap/internal/system"
)

// UninstallItem represents a user-level software item that can be uninstalled.
type UninstallItem struct {
	ID          string   // e.g. "nvm", "bun", "pnpm", "ai-claude", "ai-codex"
	Name        string   // human-readable name
	Description string   // what it is
	Dirs        []string // absolute paths to delete (may be empty)
	ManualDirs  []string // detected custom paths to leave for manual cleanup
	PkgManager  string   // "pnpm", "npm", or ""
	PkgName     string   // npm package name, e.g. "@anthropic-ai/claude-code"
}

// UserInfo holds the effective user plus the user-scoped home directory that
// install and uninstall operations should target.
type UserInfo struct {
	Username string
	UID      string
	HomeDir  string
	IsRoot   bool
	SudoUser string // SUDO_USER env var, if set
}

// ResolveUserInfo determines the current effective user and target home
// directory. A sudo-launched uninstall operates on the invoking user's home,
// matching the install path used for user-level tools.
func ResolveUserInfo() (*UserInfo, error) {
	u, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("cannot determine current user: %w", err)
	}

	targetUser := u
	sudoUser := os.Getenv("SUDO_USER")
	if u.Uid == "0" && sudoUser != "" && sudoUser != "root" {
		invokingUser, lookupErr := user.Lookup(sudoUser)
		if lookupErr != nil {
			return nil, fmt.Errorf("cannot determine sudo invoking user %q: %w", sudoUser, lookupErr)
		}
		targetUser = invokingUser
	}

	info := &UserInfo{
		Username: targetUser.Username,
		UID:      targetUser.Uid,
		HomeDir:  targetUser.HomeDir,
		IsRoot:   u.Uid == "0",
		SudoUser: sudoUser,
	}

	// Ensure home directory exists and is absolute
	if info.HomeDir == "" {
		return nil, fmt.Errorf("home directory is empty for user %s", info.Username)
	}
	absHome, err := filepath.Abs(info.HomeDir)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve home directory %s: %w", info.HomeDir, err)
	}
	info.HomeDir = absHome

	return info, nil
}

// ValidatePathSafety checks that the resolved target path is safe to delete:
// - Not empty
// - Not "/"
// - Not the home directory itself
// - Must be inside the home directory
func ValidatePathSafety(target, homeDir string) error {
	if target == "" {
		return fmt.Errorf("refusing to delete empty path")
	}

	absTarget, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("cannot resolve path %s: %w", target, err)
	}

	// Clean both paths for comparison
	cleanTarget := filepath.Clean(absTarget)
	absHome, err := filepath.Abs(homeDir)
	if err != nil {
		return fmt.Errorf("cannot resolve home directory %s: %w", homeDir, err)
	}
	cleanHome := filepath.Clean(absHome)

	if cleanTarget == "/" {
		return fmt.Errorf("refusing to delete root path /")
	}

	if cleanTarget == cleanHome {
		return fmt.Errorf("refusing to delete home directory itself: %s", cleanHome)
	}
	// Check that target is inside home directory
	if !strings.HasPrefix(cleanTarget+string(filepath.Separator), cleanHome+string(filepath.Separator)) {
		return fmt.Errorf("path %s is outside home directory %s", cleanTarget, cleanHome)
	}
	if err := system.RejectSymlinkPathBelow(cleanHome, cleanTarget); err != nil {
		return fmt.Errorf("unsafe target path %s: %w", cleanTarget, err)
	}
	// A home directory may itself be a platform-managed symlink. Resolve both
	// paths when possible so a user-controlled home link cannot make an inside
	// lexical path point outside the real home tree.
	if realHome, err := resolveExistingPath(cleanHome); err == nil {
		if realTarget, targetErr := resolveExistingPath(cleanTarget); targetErr == nil {
			if !strings.HasPrefix(realTarget+string(filepath.Separator), realHome+string(filepath.Separator)) {
				return fmt.Errorf("path %s resolves outside home directory %s", cleanTarget, cleanHome)
			}
		}
	}

	return nil
}

func resolveExistingPath(path string) (string, error) {
	current := filepath.Clean(path)
	var suffix []string
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", err
		}
		suffix = append(suffix, filepath.Base(current))
		current = parent
	}
}

const (
	nvmUninstallDir        = ".nvm"
	bunUninstallDir        = ".bun"
	pnpmDataUninstallDir   = ".local/share/pnpm"
	pnpmConfigUninstallDir = ".config/pnpm"
)

// ScanUninstallItems detects user-level software installed in the given home directory.
func ScanUninstallItems(homeDir string) []UninstallItem {
	var items []UninstallItem

	for _, tool := range []struct {
		id, name, env, defaultDir string
	}{
		{"nvm", "nvm / Node.js", "NVM_DIR", nvmUninstallDir},
		{"bun", "bun", "BUN_INSTALL", bunUninstallDir},
		{"pnpm", "pnpm (user-level)", "PNPM_HOME", pnpmDataUninstallDir},
	} {
		defaultPath := filepath.Join(homeDir, tool.defaultDir)
		item := UninstallItem{
			ID: tool.id, Name: tool.name, Description: i18n.T("uninstall_item_" + tool.id + "_desc"),
		}
		if dirExists(defaultPath) {
			item.Dirs = append(item.Dirs, defaultPath)
		}
		if tool.id == "pnpm" {
			configDir := filepath.Join(homeDir, pnpmConfigUninstallDir)
			if dirExists(configDir) {
				item.Dirs = append(item.Dirs, configDir)
			}
		}
		custom := userScopedEnvDir(tool.env, homeDir, defaultPath)
		if !standardUninstallDir(homeDir, tool.id, custom) && dirExists(custom) {
			item.ManualDirs = append(item.ManualDirs, custom)
		}
		if len(item.Dirs) > 0 || len(item.ManualDirs) > 0 {
			items = append(items, item)
		}
	}

	// 4-5. AI CLI: command presence controls whether the item is visible, but
	// package-manager ownership must come from that manager's global inventory.
	const claudePackage = "@anthropic-ai/claude-code"
	const codexPackage = "@openai/codex"
	hasClaude := system.NvmCommandExistsForHome(homeDir, "claude")
	hasCodex := system.NvmCommandExistsForHome(homeDir, "codex")
	var aiPackages []string
	if hasClaude {
		aiPackages = append(aiPackages, claudePackage)
	}
	if hasCodex {
		aiPackages = append(aiPackages, codexPackage)
	}
	packageManagers := detectAIPackageManagers(homeDir, aiPackages)
	if hasClaude {
		items = append(items, UninstallItem{
			ID:          "ai-claude",
			Name:        "Claude Code",
			Description: i18n.T("uninstall_item_claude_desc"),
			PkgManager:  packageManagers[claudePackage],
			PkgName:     claudePackage,
		})
	}
	if hasCodex {
		items = append(items, UninstallItem{
			ID:          "ai-codex",
			Name:        "Codex",
			Description: i18n.T("uninstall_item_codex_desc"),
			PkgManager:  packageManagers[codexPackage],
			PkgName:     codexPackage,
		})
	}

	return items
}

// userScopedEnvDir only honors an environment override when it stays inside
// the resolved target home. sudo can preserve root's NVM_DIR/BUN_INSTALL,
// which must never redirect a user-targeted uninstall back to /root.
func userScopedEnvDir(envName, homeDir, fallback string) string {
	candidate := strings.TrimSpace(os.Getenv(envName))
	if candidate == "" {
		return fallback
	}
	absCandidate, err := filepath.Abs(candidate)
	if err != nil {
		return fallback
	}
	cleanHome := filepath.Clean(homeDir)
	cleanCandidate := filepath.Clean(absCandidate)
	if cleanCandidate != cleanHome && strings.HasPrefix(cleanCandidate+string(filepath.Separator), cleanHome+string(filepath.Separator)) {
		return absCandidate
	}
	return fallback
}

type globalPackageList struct {
	Dependencies         map[string]json.RawMessage `json:"dependencies"`
	DevDependencies      map[string]json.RawMessage `json:"devDependencies"`
	OptionalDependencies map[string]json.RawMessage `json:"optionalDependencies"`
}

// detectAIPackageManagers returns a manager only when its global inventory
// positively identifies the package. Failed probes and ownership conflicts are
// deliberately left unresolved rather than guessed from command availability.
func detectAIPackageManagers(homeDir string, packages []string) map[string]string {
	owners := make(map[string]string)
	if len(packages) == 0 {
		return owners
	}

	inventories := make(map[string]map[string]struct{})
	for _, manager := range []string{"pnpm", "npm"} {
		if inventory, ok := readGlobalPackageInventory(homeDir, manager); ok {
			inventories[manager] = inventory
		}
	}
	for _, packageName := range packages {
		owner := ""
		ambiguous := false
		for _, manager := range []string{"pnpm", "npm"} {
			if _, installed := inventories[manager][packageName]; !installed {
				continue
			}
			if owner != "" {
				ambiguous = true
				break
			}
			owner = manager
		}
		if owner != "" && !ambiguous {
			owners[packageName] = owner
		}
	}
	return owners
}

func readGlobalPackageInventory(homeDir, manager string) (map[string]struct{}, bool) {
	var script string
	switch manager {
	case "pnpm":
		script = "pnpm list --global --depth=0 --json"
	case "npm":
		script = "npm list --global --depth=0 --json"
	default:
		return nil, false
	}
	res, err := system.RunInNvmShellForHome(homeDir, script)
	if err != nil || res == nil {
		return nil, false
	}
	inventory, err := parseGlobalPackageInventory([]byte(res.Stdout))
	return inventory, err == nil
}

func parseGlobalPackageInventory(data []byte) (map[string]struct{}, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, fmt.Errorf("empty package inventory")
	}

	var lists []globalPackageList
	if data[0] == '[' {
		if err := json.Unmarshal(data, &lists); err != nil {
			return nil, err
		}
	} else {
		var list globalPackageList
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, err
		}
		lists = append(lists, list)
	}

	packages := make(map[string]struct{})
	for _, list := range lists {
		for _, dependencies := range []map[string]json.RawMessage{list.Dependencies, list.DevDependencies, list.OptionalDependencies} {
			for packageName := range dependencies {
				packages[packageName] = struct{}{}
			}
		}
	}
	return packages, nil
}

// FilterInstalledItems returns only items that have something to uninstall
// (either directories exist, a package is known, or a package manager is available).
func FilterInstalledItems(items []UninstallItem) []UninstallItem {
	var result []UninstallItem
	for _, item := range items {
		hasDir := len(item.Dirs) > 0 || len(item.ManualDirs) > 0
		hasPkg := item.PkgName != ""
		hasPkgManager := item.PkgManager != ""
		if hasDir || hasPkg || hasPkgManager {
			result = append(result, item)
		}
	}
	return result
}

// UninstallPlan describes what would happen during an uninstall.
type UninstallPlan struct {
	Items        []UninstallItem
	DirsToDelete []string
	Commands     []string
	RCFiles      []string

	protectedDirs []string
}

// BuildUninstallPlan plans the selected items (all by default) and protects
// custom installation paths from the entire scan.
func BuildUninstallPlan(items []UninstallItem, homeDir string, selectedIDs ...string) UninstallPlan {
	var plan UninstallPlan
	selected := make(map[string]bool, len(selectedIDs))
	for _, id := range selectedIDs {
		selected[id] = true
	}
	for _, item := range items {
		plan.protectedDirs = append(plan.protectedDirs, item.ManualDirs...)
		if len(selected) > 0 && !selected[item.ID] {
			continue
		}
		plan.Items = append(plan.Items, item)

		// Collect directories
		for _, d := range item.Dirs {
			// Keep even unsafe paths in the plan so ExecuteUninstall can report
			// the rejected operation instead of silently returning success with
			// zero deletions.
			plan.DirsToDelete = append(plan.DirsToDelete, d)
		}

		// Collect package removal commands
		if item.PkgName != "" && item.PkgManager != "" {
			cmd := buildPkgRemoveCmd(item.PkgManager, item.PkgName)
			plan.Commands = append(plan.Commands, cmd)
		}
	}

	// Detect rc files that need cleanup
	plan.RCFiles = detectRCFiles(homeDir)

	return plan
}

// buildPkgRemoveCmd constructs the package removal command.
func buildPkgRemoveCmd(manager, pkg string) string {
	switch manager {
	case "pnpm":
		return fmt.Sprintf("pnpm remove -g %s", pkg)
	case "npm":
		return fmt.Sprintf("npm uninstall -g %s", pkg)
	default:
		return ""
	}
}

// rcCleanupPatterns defines shell rc lines to remove for each tool.
// Patterns use (?i) for case-insensitive matching to handle variations like
// "Export NVM_DIR" or "export Nvm_Dir". The ^ anchor prevents matching
// mid-line occurrences (e.g. inside comments or case statements).
var rcCleanupPatterns = map[string][]*regexp.Regexp{
	"nvm": {
		regexp.MustCompile(`(?i)^\s*#\s*SYS_BOOTSTRAP_NODE_ENV\s*$`),
		regexp.MustCompile(`(?i)^\s*(?:export\s+)?NVM_DIR=["']?(?:\$HOME/\.nvm|\$\{NVM_DIR:-\$HOME/\.nvm\})["']?\s*(?:#.*)?$`),
		regexp.MustCompile(`(?i)^\s*(?:\[\s+-s\s+["']?\$NVM_DIR/nvm\.sh["']?\s*\]\s*&&\s*)?(?:source|\\?\.)\s+["']?\$NVM_DIR/nvm\.sh["']?\s*(?:#.*)?$`),
		regexp.MustCompile(`(?i)^\s*(?:\[\s+-s\s+["']?\$NVM_DIR/bash_completion["']?\s*\]\s*&&\s*)?(?:source|\\?\.)\s+["']?\$NVM_DIR/bash_completion["']?\s*(?:#.*)?$`),
	},
	"bun": {
		regexp.MustCompile(`(?i)^\s*(?:export\s+)?BUN_INSTALL=["']?(?:\$HOME/\.bun|\$\{BUN_INSTALL:-\$HOME/\.bun\})["']?\s*(?:#.*)?$`),
		regexp.MustCompile(`(?i)^\s*(?:export\s+)?PATH=["']?\$\{?BUN_INSTALL\}?/bin:\$PATH["']?\s*(?:#.*)?$`),
	},
	"pnpm": {
		regexp.MustCompile(`(?i)^\s*#\s*SYS_BOOTSTRAP_PNPM_HOME\s*$`),
		regexp.MustCompile(`(?i)^\s*(?:export\s+)?PNPM_HOME=["']?(?:\$HOME/\.local/share/pnpm|\$\{PNPM_HOME:-\$HOME/\.local/share/pnpm\})["']?\s*(?:#.*)?$`),
		regexp.MustCompile(`(?i)^\s*(?:export\s+)?PATH=["']?(?:\$\{?PNPM_HOME\}?/bin:)?\$\{?PNPM_HOME\}?:\$PATH["']?\s*(?:#.*)?$`),
	},
}

// detectRCFiles returns rc files in the home directory that exist.
func detectRCFiles(homeDir string) []string {
	candidates := []string{".bashrc", ".zshrc", ".profile", ".bash_profile"}
	var result []string
	for _, name := range candidates {
		path := filepath.Join(homeDir, name)
		if fileExists(path) && system.RejectSymlinkPath(path) == nil {
			result = append(result, path)
		}
	}
	return result
}

// CleanShellRC removes shell rc lines matching nvm/bun/pnpm initialization patterns
// from the given rc files. Returns the number of lines removed.
// If dryRun is true, only counts lines without modifying files.
func CleanShellRC(rcFiles []string, itemIDs []string, dryRun bool, log *logging.Logger) (int, error) {
	return CleanShellRCContext(context.Background(), rcFiles, itemIDs, dryRun, log)
}

// CleanShellRCContext is the context-aware form of CleanShellRC. It checks
// cancellation before and after each file cleanup and around every write.
func CleanShellRCContext(ctx context.Context, rcFiles []string, itemIDs []string, dryRun bool, log *logging.Logger) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	totalRemoved := 0

	// Collect applicable patterns
	var patterns []*regexp.Regexp
	for _, id := range itemIDs {
		if pats, ok := rcCleanupPatterns[id]; ok {
			patterns = append(patterns, pats...)
		}
	}
	if len(patterns) == 0 {
		return 0, nil
	}

	for _, rcFile := range rcFiles {
		if err := ctx.Err(); err != nil {
			return totalRemoved, err
		}
		removed, err := cleanSingleRC(ctx, rcFile, patterns, dryRun, log)
		if err != nil {
			return totalRemoved, err
		}
		totalRemoved += removed
		if err := ctx.Err(); err != nil {
			return totalRemoved, err
		}
	}

	return totalRemoved, nil
}

var writeShellRCIfUnchanged = replaceShellRCIfUnchanged

type shellRCMetadata struct {
	info   os.FileInfo
	uid    int
	gid    int
	xattrs map[string][]byte
}

func replaceShellRCIfUnchanged(rcFile string, expected []byte, metadata shellRCMetadata, cleaned []byte) error {
	current, currentInfo, err := system.OpenExistingFileNoFollow(rcFile)
	if err != nil {
		return fmt.Errorf("shell rc changed during cleanup; cannot verify %s: %w", rcFile, err)
	}
	currentData, readErr := io.ReadAll(current)
	closeErr := current.Close()
	if readErr != nil {
		return fmt.Errorf("shell rc changed during cleanup; cannot verify %s: %w", rcFile, readErr)
	}
	if closeErr != nil {
		return fmt.Errorf("shell rc changed during cleanup; cannot close verification snapshot for %s: %w", rcFile, closeErr)
	}
	if !os.SameFile(metadata.info, currentInfo) || !bytes.Equal(expected, currentData) {
		return fmt.Errorf("shell rc changed during cleanup; refusing to overwrite concurrent update to %s", rcFile)
	}
	return system.WriteFileAtomicallyWithOwnerAndXattrs(
		rcFile, cleaned, metadata.info.Mode(), metadata.uid, metadata.gid, metadata.xattrs,
	)
}

// cleanSingleRC cleans a single rc file. Returns lines removed.
func cleanSingleRC(ctx context.Context, rcFile string, patterns []*regexp.Regexp, dryRun bool, log *logging.Logger) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := system.RejectSymlinkPath(rcFile); err != nil {
		return 0, fmt.Errorf("refusing unsafe shell rc path %s: %w", rcFile, err)
	}
	// Read and inspect the same no-follow inode so FIFOs, devices, and path
	// replacement races cannot block or change the snapshot after validation.
	rc, rcInfo, err := system.OpenExistingFileNoFollow(rcFile)
	if err != nil {
		return 0, fmt.Errorf("cannot read %s: %w", rcFile, err)
	}
	data, err := io.ReadAll(rc)
	xattrs, xattrErr := system.CaptureFileXattrs(rc)
	closeErr := rc.Close()
	if err != nil {
		return 0, fmt.Errorf("cannot read %s: %w", rcFile, err)
	}
	if xattrErr != nil {
		return 0, fmt.Errorf("cannot capture metadata for %s: %w", rcFile, xattrErr)
	}
	if closeErr != nil {
		return 0, fmt.Errorf("cannot close %s: %w", rcFile, closeErr)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	rcStat, ok := rcInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("cannot capture ownership for %s", rcFile)
	}
	metadata := shellRCMetadata{
		info:   rcInfo,
		uid:    int(rcStat.Uid),
		gid:    int(rcStat.Gid),
		xattrs: xattrs,
	}

	rawLines := strings.Split(string(data), "\n")
	// If file ends with newline, Split produces a trailing empty string.
	// Drop it to avoid a spurious blank line on rewrite.
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}

	var lines []string
	removed := 0
	for _, line := range rawLines {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		matched := false
		for _, pat := range patterns {
			if pat.MatchString(line) {
				matched = true
				break
			}
		}
		if matched {
			removed++
			if log != nil {
				log.Infof(i18n.T("uninstall_rc_remove_line"), rcFile, line)
			}
		} else {
			lines = append(lines, line)
		}
	}

	if removed == 0 {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return 0, nil
	}

	if dryRun {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return removed, nil
	}

	// Backup original before modifying
	backupPath := rcFile + ".bak.sys-bootstrap"
	if err := system.RejectSymlinkPath(backupPath); err != nil {
		return removed, fmt.Errorf("refusing unsafe backup path %s: %w", backupPath, err)
	}
	if err := ctx.Err(); err != nil {
		return removed, err
	}
	if err := system.WriteFileAtomicallyWithOwnerAndXattrs(
		backupPath, data, rcInfo.Mode(), metadata.uid, metadata.gid, metadata.xattrs,
	); err != nil {
		return removed, fmt.Errorf("cannot backup %s: %w", rcFile, err)
	}
	if log != nil {
		log.Infof(i18n.T("uninstall_rc_backup"), backupPath)
	}
	if err := ctx.Err(); err != nil {
		return removed, err
	}

	// Write cleaned content atomically so a pre-existing symlink cannot redirect
	// the privileged write to another file.
	if err := writeShellRCIfUnchanged(rcFile, data, metadata, []byte(strings.Join(lines, "\n")+"\n")); err != nil {
		return removed, fmt.Errorf("cannot write %s: %w", rcFile, err)
	}
	if err := ctx.Err(); err != nil {
		return removed, err
	}
	return removed, nil
}

// Environment overrides identify candidates, but cannot establish exclusive
// ownership of a directory. Only recursively delete a selected tool's standard
// directories. Custom locations may be shared prefixes and need manual cleanup.
func standardUninstallDir(home, id, dir string) bool {
	switch id {
	case "nvm":
		return dir == filepath.Join(home, nvmUninstallDir)
	case "bun":
		return dir == filepath.Join(home, bunUninstallDir)
	case "pnpm":
		return dir == filepath.Join(home, pnpmDataUninstallDir) ||
			dir == filepath.Join(home, pnpmConfigUninstallDir)
	}
	return false
}

// A custom directory can also refer to a standard deletion tree through an
// alias elsewhere in the user's home.
func protectedUninstallDir(root string, protectedDirs []string) string {
	if len(protectedDirs) == 0 {
		return ""
	}
	contains := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	realRoot, rootErr := resolveExistingPath(root)
	for _, path := range protectedDirs {
		if contains(root, path) {
			return path
		}
		if rootErr == nil {
			if realPath, err := resolveExistingPath(path); err == nil && contains(realRoot, realPath) {
				return path
			}
		}
	}
	return ""
}

// ValidateUninstallPlan performs every path-safety check that can reject an
// uninstall before the plan is displayed or any package command is run.
func ValidateUninstallPlan(plan UninstallPlan, homeDir string) error {
	var failures []error
	itemIDs := make([]string, len(plan.Items))
	allowedDirs := make(map[string]bool)
	for i, item := range plan.Items {
		itemIDs[i] = item.ID
		for _, dir := range item.Dirs {
			if standardUninstallDir(homeDir, item.ID, dir) {
				allowedDirs[dir] = true
			}
		}
	}
	for _, dir := range plan.DirsToDelete {
		if err := ValidatePathSafety(dir, homeDir); err != nil {
			failures = append(failures, fmt.Errorf("unsafe uninstall path %s: %w", dir, err))
		} else if !allowedDirs[dir] {
			failures = append(failures, fmt.Errorf("unsafe uninstall path %s: only standard tool directories can be removed automatically; review custom locations manually", dir))
		} else if conflict := protectedUninstallDir(dir, plan.protectedDirs); conflict != "" {
			failures = append(failures, fmt.Errorf("unsafe uninstall path %s: removing it would affect custom installation %s; review both paths for manual cleanup", dir, conflict))
		}
	}
	for _, rcFile := range plan.RCFiles {
		if err := ValidatePathSafety(rcFile, homeDir); err != nil {
			failures = append(failures, fmt.Errorf("unsafe shell rc path %s: %w", rcFile, err))
			continue
		}
		removed, err := CleanShellRC([]string{rcFile}, itemIDs, true, nil)
		if err != nil {
			failures = append(failures, fmt.Errorf("cannot preview shell rc cleanup for %s: %w", rcFile, err))
			continue
		}
		if removed > 0 {
			backupPath := rcFile + ".bak.sys-bootstrap"
			if err := ValidatePathSafety(backupPath, homeDir); err != nil {
				failures = append(failures, fmt.Errorf("unsafe shell rc backup path %s: %w", backupPath, err))
			}
		}
	}
	return errors.Join(failures...)
}

// ExecuteUninstall performs the actual uninstallation.
// If dryRun is true, only prints what would be done without making changes.
func ExecuteUninstall(ctx context.Context, plan UninstallPlan, homeDir string, dryRun bool, log *logging.Logger) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateUninstallPlan(plan, homeDir); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var failures []error
	joinContextError := func(ctxErr error) error {
		if len(failures) == 0 {
			return ctxErr
		}
		return errors.Join(append(append([]error{}, failures...), ctxErr)...)
	}
	// 1. Remove package manager packages
	for _, item := range plan.Items {
		for _, dir := range item.ManualDirs {
			log.Warnf(i18n.T("uninstall_manual_dir"), dir)
		}
		if err := ctx.Err(); err != nil {
			return joinContextError(err)
		}
		if item.PkgName == "" {
			continue
		}

		cmd := buildPkgRemoveCmd(item.PkgManager, item.PkgName)
		if cmd == "" {
			log.Warnf(i18n.T("uninstall_cmd_skipped_no_pkgmgr"), item.Name, item.PkgName)
			failures = append(failures, fmt.Errorf("cannot remove %s: no supported package manager identified", item.PkgName))
			continue
		}
		if dryRun {
			log.Infof(i18n.T("uninstall_dry_run_cmd"), cmd)
			continue
		}
		log.Infof(i18n.T("uninstall_running_cmd"), cmd)
		res, err := system.RunInNvmShellForHomeContext(ctx, homeDir, cmd)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return joinContextError(ctxErr)
		}
		if err != nil || res == nil || res.ExitCode != 0 {
			stderr := ""
			if res != nil {
				stderr = res.Stderr
			}
			log.Warnf(i18n.T("uninstall_cmd_failed"), cmd, stderr)
			failures = append(failures, fmt.Errorf("uninstall command %q failed: %v (%s)", cmd, err, stderr))
		} else {
			log.Successf(i18n.T("uninstall_cmd_done"), cmd)
		}
	}

	// 2. Remove directories
	for _, dir := range plan.DirsToDelete {
		if err := ctx.Err(); err != nil {
			return joinContextError(err)
		}
		if err := ValidatePathSafety(dir, homeDir); err != nil {
			log.Warnf(i18n.T("uninstall_path_unsafe"), dir, err)
			failures = append(failures, fmt.Errorf("unsafe uninstall path %s: %w", dir, err))
			continue
		}
		if dryRun {
			log.Infof(i18n.T("uninstall_dry_run_dir"), dir)
			continue
		}
		log.Infof(i18n.T("uninstall_removing_dir"), dir)
		if err := system.RemoveAllBeneathContext(ctx, homeDir, dir); err != nil {
			log.Warnf(i18n.T("uninstall_dir_failed"), dir, err)
			failures = append(failures, fmt.Errorf("remove %s: %w", dir, err))
		} else {
			log.Successf(i18n.T("uninstall_dir_removed"), dir)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return joinContextError(ctxErr)
		}
	}

	// 3. Clean shell rc files
	if err := ctx.Err(); err != nil {
		return joinContextError(err)
	}
	itemIDs := make([]string, len(plan.Items))
	for i, item := range plan.Items {
		itemIDs[i] = item.ID
	}
	removed, err := CleanShellRCContext(ctx, plan.RCFiles, itemIDs, dryRun, log)
	if err != nil {
		log.Warnf(i18n.T("uninstall_rc_failed"), err)
		failures = append(failures, fmt.Errorf("clean shell rc files: %w", err))
	} else if removed > 0 {
		if dryRun {
			log.Infof(i18n.T("uninstall_dry_run_rc"), removed)
		} else {
			log.Successf(i18n.T("uninstall_rc_cleaned"), removed)
		}
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return joinContextError(ctxErr)
	}

	return errors.Join(failures...)
}

// PrintUserInfo displays the current effective user information.
func PrintUserInfo(info *UserInfo) {
	fmt.Println(i18n.Tf("uninstall_user_info", info.Username, info.UID, info.HomeDir))
	if info.IsRoot {
		if info.SudoUser != "" && info.SudoUser != "root" {
			fmt.Println(i18n.Tf("uninstall_sudo_user_info", info.SudoUser, info.HomeDir))
		} else {
			fmt.Println(i18n.T("uninstall_root_warning"))
		}
	}
}

// FormatUninstallPlan returns the plan as a human-readable string.
func FormatUninstallPlan(plan UninstallPlan) string {
	var b strings.Builder

	if len(plan.DirsToDelete) > 0 {
		fmt.Fprintln(&b, i18n.T("uninstall_plan_dirs"))
		for _, d := range plan.DirsToDelete {
			fmt.Fprintf(&b, "  - %s\n", d)
		}
		fmt.Fprintln(&b)
	}

	var manualDirs []string
	for _, item := range plan.Items {
		manualDirs = append(manualDirs, item.ManualDirs...)
	}
	if len(manualDirs) > 0 {
		fmt.Fprintln(&b, i18n.T("uninstall_plan_manual_dirs"))
		for _, dir := range manualDirs {
			fmt.Fprintf(&b, "  - %s\n", dir)
		}
		fmt.Fprintln(&b)
	}

	if len(plan.Commands) > 0 {
		fmt.Fprintln(&b, i18n.T("uninstall_plan_cmds"))
		for _, c := range plan.Commands {
			fmt.Fprintf(&b, "  - %s\n", c)
		}
		fmt.Fprintln(&b)
	}

	if len(plan.RCFiles) > 0 {
		fmt.Fprintln(&b, i18n.T("uninstall_plan_rc"))
		for _, f := range plan.RCFiles {
			fmt.Fprintf(&b, "  - %s\n", f)
		}
	}

	return b.String()
}

// PrintUninstallPlan displays what the uninstall will do.
func PrintUninstallPlan(plan UninstallPlan) {
	fmt.Println(i18n.T("uninstall_plan_title"))
	fmt.Print(FormatUninstallPlan(plan))
}

// Helper functions

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func fileExists(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}
