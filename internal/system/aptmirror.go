package system

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"
)

// aptMirrorReplacements matches the root URI of an official APT repository.
var aptMirrorReplacements = map[string]string{
	"http://deb.debian.org/debian":          "https://mirrors.cernet.edu.cn/debian",
	"https://deb.debian.org/debian":         "https://mirrors.cernet.edu.cn/debian",
	"http://archive.ubuntu.com/ubuntu":      "https://mirrors.cernet.edu.cn/ubuntu",
	"https://archive.ubuntu.com/ubuntu":     "https://mirrors.cernet.edu.cn/ubuntu",
	"http://ports.ubuntu.com/ubuntu-ports":  "https://mirrors.cernet.edu.cn/ubuntu-ports",
	"https://ports.ubuntu.com/ubuntu-ports": "https://mirrors.cernet.edu.cn/ubuntu-ports",
}

var deb822FieldWord = regexp.MustCompile(`[^\s]+`)

// securityPatterns lists substrings that identify a security APT source.
// Any source line containing one of these is left untouched.
var securityPatterns = []string{
	"security.debian.org",
	"security.ubuntu.com",
	"deb.debian.org/debian-security",
}

// SwitchResult reports what was changed.
type SwitchResult struct {
	ChangedFiles []string
}

// SwitchAPTMirrorToCernet rewrites Debian/Ubuntu official APT sources to use
// the CERNET mirror. It backs up all modified files and returns a restore
// function that can be called if apt-get update fails.
//
// Only processes .list and .sources files. Security sources are kept as-is.
// Third-party sources are untouched.
func SwitchAPTMirrorToCernet() (*SwitchResult, func() error, error) {
	result := &SwitchResult{}
	var backups []backupEntry

	// Process /etc/apt/sources.list
	if changed, bk, err := switchAPTSourceFile("/etc/apt/sources.list"); err != nil {
		return result, nil, fmt.Errorf("processing /etc/apt/sources.list: %w", err)
	} else if changed {
		result.ChangedFiles = append(result.ChangedFiles, "/etc/apt/sources.list")
		backups = append(backups, bk)
	}

	// Process /etc/apt/sources.list.d/*.list
	listFiles, _ := filepath.Glob("/etc/apt/sources.list.d/*.list")
	for _, f := range listFiles {
		if changed, bk, err := switchAPTSourceFile(f); err != nil {
			processErr := fmt.Errorf("processing %s: %w", f, err)
			return result, nil, restoreAfterAPTSwitchFailure(processErr, backups)
		} else if changed {
			result.ChangedFiles = append(result.ChangedFiles, f)
			backups = append(backups, bk)
		}
	}

	// Process /etc/apt/sources.list.d/*.sources (DEB822 format)
	sourcesFiles, _ := filepath.Glob("/etc/apt/sources.list.d/*.sources")
	for _, f := range sourcesFiles {
		if changed, bk, err := switchAPTSourceFile(f); err != nil {
			processErr := fmt.Errorf("processing %s: %w", f, err)
			return result, nil, restoreAfterAPTSwitchFailure(processErr, backups)
		} else if changed {
			result.ChangedFiles = append(result.ChangedFiles, f)
			backups = append(backups, bk)
		}
	}

	restoreFunc := func() error {
		return restoreAll(backups)
	}

	return result, restoreFunc, nil
}

// APTMirrorNeedsSwitchToCernet reports whether any supported official APT
// source still points at Debian or Ubuntu upstream. It is read-only so module
// Check and Plan can agree before Run performs the switch.
func APTMirrorNeedsSwitchToCernet() (bool, error) {
	paths := []string{"/etc/apt/sources.list"}
	for _, pattern := range []string{
		"/etc/apt/sources.list.d/*.list",
		"/etc/apt/sources.list.d/*.sources",
	} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return false, fmt.Errorf("listing APT sources with %s: %w", pattern, err)
		}
		paths = append(paths, matches...)
	}
	return aptMirrorNeedsSwitchInFiles(paths)
}

func aptMirrorNeedsSwitchInFiles(paths []string) (bool, error) {
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return false, fmt.Errorf("reading %s: %w", path, err)
		}

		original := string(content)
		rewritten, err := rewriteAPTSourceContent(path, original)
		if err != nil {
			return false, err
		}
		if rewritten != original {
			return true, nil
		}
	}
	return false, nil
}

type backupEntry struct {
	path    string
	content []byte
	mode    os.FileMode
	uid     int
	gid     int
	xattrs  map[string][]byte
}

func captureAPTSourceBackup(path string, f *os.File, info os.FileInfo, content []byte) (backupEntry, error) {
	xattrs, err := CaptureFileXattrs(f)
	if err != nil {
		return backupEntry{}, fmt.Errorf("capturing extended attributes for %s: %w", path, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return backupEntry{}, fmt.Errorf("capturing ownership for %s", path)
	}
	return backupEntry{
		path:    path,
		content: content,
		mode:    info.Mode(),
		uid:     int(stat.Uid),
		gid:     int(stat.Gid),
		xattrs:  xattrs,
	}, nil
}

func restoreAll(backups []backupEntry) error {
	var failures []error
	for _, b := range backups {
		if err := WriteFileAtomicallyWithOwnerAndXattrs(b.path, b.content, b.mode, b.uid, b.gid, b.xattrs); err != nil {
			failures = append(failures, fmt.Errorf("restoring %s: %w", b.path, err))
		}
	}
	return errors.Join(failures...)
}

func restoreAfterAPTSwitchFailure(processErr error, backups []backupEntry) error {
	restoreErr := restoreAll(backups)
	if restoreErr == nil {
		return processErr
	}
	return errors.Join(processErr, fmt.Errorf("rolling back APT source changes: %w", restoreErr))
}

// isSecuritySource returns true if the line contains a security host or path
// that should not be redirected.
func isSecuritySource(line string) bool {
	for _, pat := range securityPatterns {
		if strings.Contains(line, pat) {
			return true
		}
	}
	return false
}

// switchAPTSourceFile uses one open descriptor for the source bytes and all
// metadata needed for replacement and rollback.
func switchAPTSourceFile(path string) (bool, backupEntry, error) {
	f, info, err := OpenExistingFileNoFollow(path)
	if os.IsNotExist(err) {
		return false, backupEntry{}, nil
	}
	if err != nil {
		return false, backupEntry{}, err
	}
	defer f.Close()
	content, err := io.ReadAll(f)
	if err != nil {
		return false, backupEntry{}, err
	}
	original := string(content)
	rewritten, err := rewriteAPTSourceContent(path, original)
	if err != nil || rewritten == original {
		return false, backupEntry{}, err
	}

	backup, err := captureAPTSourceBackup(path, f, info, content)
	if err != nil {
		return false, backupEntry{}, err
	}
	if err := WriteFileAtomicallyWithOwnerAndXattrs(path, []byte(rewritten), backup.mode, backup.uid, backup.gid, backup.xattrs); err != nil {
		return false, backupEntry{}, err
	}
	return true, backup, nil
}

func rewriteAPTSourceContent(path, content string) (string, error) {
	if filepath.Ext(path) == ".sources" {
		return rewriteSourcesContent(content), nil
	}
	lines := strings.Split(content, "\n")
	for index, line := range lines {
		// Leave malformed files with excessively large lines untouched.
		if len(line) >= 4*1024*1024 {
			return "", fmt.Errorf("APT source line %d is too long in %s", index+1, path)
		}
		lines[index] = rewriteListLine(line)
	}
	return strings.Join(lines, "\n"), nil
}

// rewriteListLine locates the URI after the deb type and optional bracketed
// options. It preserves the original whitespace and any trailing comment.
func rewriteListLine(line string) string {
	directive := strings.TrimLeftFunc(line, unicode.IsSpace)
	typeEnd := strings.IndexFunc(directive, unicode.IsSpace)
	if typeEnd < 0 || (directive[:typeEnd] != "deb" && directive[:typeEnd] != "deb-src") || isSecuritySource(line) {
		return line
	}
	rest := strings.TrimLeftFunc(directive[typeEnd:], unicode.IsSpace)
	if strings.HasPrefix(rest, "[") {
		bracketEnd := strings.IndexByte(rest, ']')
		if bracketEnd < 0 {
			return line
		}
		rest = strings.TrimLeftFunc(rest[bracketEnd+1:], unicode.IsSpace)
	}
	uriEnd := strings.IndexFunc(rest, unicode.IsSpace)
	if uriEnd < 0 {
		return line
	}
	fields := strings.Fields(rest[uriEnd:])
	if len(fields) == 0 || hasSecuritySuite(fields[:1]) {
		return line
	}
	offset := len(line) - len(rest)
	return line[:offset] + replaceAPTURI(rest[:uriEnd]) + rest[uriEnd:]
}

func replaceAPTURI(uri string) string {
	root := strings.TrimRight(uri, "/")
	if mirror, ok := aptMirrorReplacements[root]; ok {
		return mirror + uri[len(root):]
	}
	return uri
}

func hasSecuritySuite(suites []string) bool {
	for _, suite := range suites {
		if strings.HasSuffix(strings.ToLower(suite), "-security") {
			return true
		}
	}
	return false
}

// rewriteSourcesContent rewrites DEB822 .sources content stanza by stanza.
// Preserves blank lines between stanzas and trailing newlines.
func rewriteSourcesContent(content string) string {
	lines := strings.Split(content, "\n")
	var result []string
	var stanzaLines []string

	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			// End of stanza: rewrite and emit
			if len(stanzaLines) > 0 {
				result = append(result, rewriteStanzaLines(stanzaLines)...)
				stanzaLines = nil
			}
			result = append(result, line) // preserve blank line
		} else {
			stanzaLines = append(stanzaLines, line)
		}
	}
	// Handle trailing stanza without trailing blank line
	if len(stanzaLines) > 0 {
		result = append(result, rewriteStanzaLines(stanzaLines)...)
	}

	return strings.Join(result, "\n")
}

// rewriteStanzaLines preserves a stanza if any of its suites serves security
// updates. This includes Ubuntu ports stanzas sharing the main archive URI.
func rewriteStanzaLines(lines []string) []string {
	if isSecuritySource(strings.Join(lines, "\n")) {
		return lines
	}
	result := append([]string(nil), lines...)
	var field string
	for index, line := range lines {
		trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		value := line
		if line == trimmed {
			name, fieldValue, _ := strings.Cut(line, ":")
			field = strings.ToLower(name)
			value = fieldValue
		}
		switch field {
		case "suites":
			if hasSecuritySuite(strings.Fields(value)) {
				return lines
			}
		case "uris":
			result[index] = line[:len(line)-len(value)] + deb822FieldWord.ReplaceAllStringFunc(value, replaceAPTURI)
		}
	}
	return result
}
