package modules

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/frankwei98/sys-bootstrap/internal/logging"
	"github.com/frankwei98/sys-bootstrap/internal/system"
	"github.com/frankwei98/sys-bootstrap/internal/types"
)

func TestTimezoneModuleInterface(t *testing.T) {
	m := NewTimezoneModule()
	if m.ID() != "timezone" {
		t.Fatalf("ID() = %q, want timezone", m.ID())
	}
	if !m.RequiresRoot() {
		t.Fatal("timezone module should require root")
	}
}

func TestTimezonePlanRejectsMissingTarget(t *testing.T) {
	m := NewTimezoneModule()
	steps, err := m.Plan(context.Background(), &system.Context{}, &types.Config{})
	if err == nil {
		t.Fatalf("Plan() = %#v, nil; want an explicit-target error", steps)
	}
	if !strings.Contains(err.Error(), "timezone must be selected explicitly") {
		t.Fatalf("Plan() error = %q, want explicit-target guidance", err)
	}
}

func TestTimezoneCheckComparesRequestedTarget(t *testing.T) {
	tempBin := t.TempDir()
	timedatectl := filepath.Join(tempBin, "timedatectl")
	if err := os.WriteFile(timedatectl, []byte("#!/bin/sh\nprintf 'Asia/Singapore\\n'\n"), 0o755); err != nil {
		t.Fatalf("write timedatectl stub: %v", err)
	}
	t.Setenv("PATH", tempBin)

	check := NewTimezoneModule().Check(context.Background(), &system.Context{}, &types.Config{Timezone: "Etc/UTC"})
	if check.Satisfied {
		t.Fatalf("Check() = %#v, want requested timezone mismatch to be unsatisfied", check)
	}
}

func TestTimezonePlanNoStepsWhenAlreadyTarget(t *testing.T) {
	if !system.CommandExists("timedatectl") {
		t.Skip("timedatectl not available")
	}
	current, ok := currentTimezoneContext(context.Background())
	if !ok || current == "" {
		t.Skip("current timezone not available")
	}

	m := NewTimezoneModule()
	steps, err := m.Plan(context.Background(), &system.Context{}, &types.Config{Timezone: current})
	if err != nil {
		t.Fatalf("Plan failed: %v", err)
	}
	if len(steps) != 0 {
		t.Fatalf("steps len = %d, want 0 when target equals current timezone", len(steps))
	}
}

func TestTimezoneRunRejectsMissingTargetBeforeSystemMutation(t *testing.T) {
	log, err := logging.New(true)
	if err != nil {
		t.Fatalf("logging.New failed: %v", err)
	}
	defer log.Close()

	err = NewTimezoneModule().Run(context.Background(), &system.Context{}, &types.Config{}, log)
	if err == nil || !strings.Contains(err.Error(), "timezone must be selected explicitly") {
		t.Fatalf("Run() error = %v, want explicit-target guidance", err)
	}
}

func TestTimezoneRunSetsRequestedTimezone(t *testing.T) {
	origPath := os.Getenv("PATH")
	t.Cleanup(func() {
		_ = os.Setenv("PATH", origPath)
	})

	tempBin := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "timezone-run.log")
	writeFakeCommand(t, tempBin, "timedatectl", `#!/bin/sh
echo "timedatectl $*" >> "$SYSBOOTSTRAP_TEST_LOG"
case "$1" in
  show)
    echo "Etc/UTC"
    exit 0
    ;;
  set-timezone)
    exit 0
    ;;
esac
exit 0
`)
	t.Setenv("SYSBOOTSTRAP_TEST_LOG", logFile)
	t.Setenv("PATH", tempBin+":"+origPath)

	log, err := logging.New(true)
	if err != nil {
		t.Fatalf("logging.New failed: %v", err)
	}
	defer log.Close()

	m := NewTimezoneModule()
	cfg := &types.Config{Timezone: "Asia/Shanghai"}
	if err := m.Run(context.Background(), &system.Context{}, cfg, log); err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	content, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read log file failed: %v", err)
	}
	text := string(content)
	if !strings.Contains(text, "timedatectl set-timezone Asia/Shanghai") {
		t.Fatalf("timezone run log missing set-timezone command:\n%s", text)
	}
}

func TestTimezonePlanRequiresTimedatectl(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := NewTimezoneModule().Plan(context.Background(), &system.Context{}, &types.Config{Timezone: "Etc/UTC"})
	if err == nil || !strings.Contains(err.Error(), "timedatectl is not available") {
		t.Fatalf("Plan() = %v, want missing timedatectl guidance", err)
	}
}
