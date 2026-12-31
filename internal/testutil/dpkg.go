package testutil

import (
	"os"
	"path/filepath"
	"testing"
)

// StubDpkgInstalled writes a dpkg-query fixture for tests that put dir on PATH.
func StubDpkgInstalled(t testing.TB, dir string, installed bool) {
	t.Helper()
	script := "#!/bin/sh\nexit 1\n"
	if installed {
		script = "#!/bin/sh\necho installed\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "dpkg-query"), []byte(script), 0o755); err != nil {
		t.Fatalf("write dpkg-query fixture: %v", err)
	}
}
