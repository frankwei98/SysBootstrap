package system

import (
	"context"
	"errors"
	"os"
	"os/user"
	"runtime"
	"strings"
	"testing"
)

func TestRunSelfAsUserHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := RunSelfAsUser(ctx, &user.User{Username: "alice", Uid: "1000", Gid: "1000", HomeDir: "/home/alice"}, "MODE", "1", nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunSelfAsUser(canceled) = %v, want context.Canceled", err)
	}
}

func TestRunSelfAsUserRequiresLinuxRoot(t *testing.T) {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		t.Skip("requires non-Linux or non-root environment")
	}
	_, err := RunSelfAsUser(context.Background(), &user.User{Username: "alice", Uid: "1000", Gid: "1000", HomeDir: "/home/alice"}, "MODE", "1", nil)
	if err == nil || !strings.Contains(err.Error(), "requires Linux root privileges") {
		t.Fatalf("RunSelfAsUser() = %v, want Linux root requirement error", err)
	}
}

func TestParseHelperAccountValidation(t *testing.T) {
	tests := []struct {
		name    string
		account *user.User
		wantErr string
	}{
		{
			name:    "nil account",
			account: nil,
			wantErr: "absolute home directory",
		},
		{
			name:    "relative home directory",
			account: &user.User{Username: "alice", Uid: "1000", Gid: "1000", HomeDir: "home/alice"},
			wantErr: "absolute home directory",
		},
		{
			name:    "root uid rejected",
			account: &user.User{Username: "root", Uid: "0", Gid: "0", HomeDir: "/root"},
			wantErr: "invalid non-root helper UID",
		},
		{
			name:    "invalid uid format",
			account: &user.User{Username: "alice", Uid: "abc", Gid: "1000", HomeDir: "/home/alice"},
			wantErr: "invalid non-root helper UID",
		},
		{
			name:    "uint32 max uid sentinel rejected",
			account: &user.User{Username: "nobody", Uid: "4294967295", Gid: "1000", HomeDir: "/home/nobody"},
			wantErr: "invalid non-root helper UID",
		},
		{
			name:    "invalid gid format",
			account: &user.User{Username: "alice", Uid: "1000", Gid: "bad", HomeDir: "/home/alice"},
			wantErr: "invalid helper GID",
		},
		{
			name:    "uint32 max gid sentinel rejected",
			account: &user.User{Username: "alice", Uid: "1000", Gid: "4294967295", HomeDir: "/home/alice"},
			wantErr: "invalid helper GID",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, _, err := parseHelperAccount(tt.account)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("parseHelperAccount() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}
