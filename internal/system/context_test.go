package system

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestDetectUFWStatusTreatsCommandFailureAsUnknown(t *testing.T) {
	original := ufwStatusOutputFn
	ufwStatusOutputFn = func() ([]byte, error) {
		return nil, errors.New("permission denied")
	}
	t.Cleanup(func() { ufwStatusOutputFn = original })

	active, known := detectUFWStatus()
	if known || active {
		t.Fatalf("detectUFWStatus() = active %v, known %v; want unknown", active, known)
	}
}

func TestNewContext(t *testing.T) {
	ctx, err := NewContext()
	if err != nil {
		// On macOS, /etc/os-release doesn't exist — this is expected
		if runtime.GOOS != "linux" {
			t.Skipf("Skipping on %s (no /etc/os-release): %v", runtime.GOOS, err)
		}
		t.Fatalf("NewContext() error: %v", err)
	}

	if ctx.CurrentUser == nil {
		t.Error("CurrentUser should not be nil")
	}

	if ctx.Arch == "" {
		t.Error("Arch should not be empty")
	}

	if runtime.GOOS == "linux" {
		if ctx.OSID == "" {
			t.Error("OSID should not be empty on Linux")
		}
	}
}

func TestReadOSRelease(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    Context
	}{
		{
			name:    "unquoted",
			content: "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
			want:    Context{OSID: "debian", OSIDLike: []string{}, OSVersion: "12", OSVersionMajor: 12, OSCodename: "bookworm"},
		},
		{
			name: "single quotes",
			content: "ID='linuxmint'\nID_LIKE='ubuntu debian'\nVERSION_ID='22.1'\n" +
				"VERSION_CODENAME='xia'\nUBUNTU_CODENAME='noble'\n",
			want: Context{
				OSID: "linuxmint", OSIDLike: []string{"ubuntu", "debian"}, OSVersion: "22.1",
				OSVersionMajor: 22, OSCodename: "xia", UbuntuCodename: "noble",
			},
		},
		{
			name: "double quotes",
			content: "ID=\"ubuntu\"\nID_LIKE=\"debian\"\nVERSION_ID=\"24.04\"\n" +
				"VERSION_CODENAME=\"noble\"\nUBUNTU_CODENAME=\"noble\"\n",
			want: Context{
				OSID: "ubuntu", OSIDLike: []string{"debian"}, OSVersion: "24.04",
				OSVersionMajor: 24, OSCodename: "noble", UbuntuCodename: "noble",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ctx Context
			if err := ctx.readOSRelease(strings.NewReader(tt.content)); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(ctx, tt.want) {
				t.Errorf("parsed os-release = %+v, want %+v", ctx, tt.want)
			}
		})
	}
}

func TestCommandExists(t *testing.T) {
	if !CommandExists("go") {
		t.Error("expected 'go' command to exist")
	}

	if CommandExists("nonexistent_command_xyz_12345") {
		t.Error("expected nonexistent command to not exist")
	}
}

func TestCommandExistsFallsBackToSbinPaths(t *testing.T) {
	dir := t.TempDir()
	cmdPath := filepath.Join(dir, "sshd")
	if err := os.WriteFile(cmdPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("WriteFile() failed: %v", err)
	}

	orig := []string{"/usr/local/sbin", "/usr/sbin", "/sbin"}
	t.Cleanup(func() {
		sbinSearchPaths = orig
	})
	sbinSearchPaths = []string{dir}

	if !commandExists("sshd") {
		t.Fatal("expected commandExists to find sshd via sbin fallback path")
	}
}

func TestParseUFWActive(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want bool
	}{
		{"active", "Status: active\n", true},
		{"inactive", "Status: inactive\n", false},
		{"verbose active", "Status: active\nLogging: on (low)\n", true},
		{"empty", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseUFWActive(tt.out); got != tt.want {
				t.Errorf("parseUFWActive(%q) = %v, want %v", tt.out, got, tt.want)
			}
		})
	}
}

func TestSupportTier(t *testing.T) {
	tests := []struct {
		name string
		ctx  Context
		want SupportTier
	}{
		{
			name: "primary debian",
			ctx:  Context{OSID: "debian", OSVersionMajor: 12, HasApt: true},
			want: SupportTierPrimary,
		},
		{
			name: "apt compatible",
			ctx:  Context{OSID: "linuxmint", OSVersionMajor: 22, HasApt: true},
			want: SupportTierAptCompatible,
		},
		{
			name: "unsupported",
			ctx:  Context{OSID: "arch", HasApt: false},
			want: SupportTierUnsupported,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ctx.SupportTier(); got != tt.want {
				t.Fatalf("SupportTier() = %q, want %q", got, tt.want)
			}
		})
	}
}
