package modules

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/frankwei98/sys-bootstrap/internal/logging"
	"github.com/frankwei98/sys-bootstrap/internal/system"
	"github.com/frankwei98/sys-bootstrap/internal/types"
)

type TimezoneModule struct{}

func NewTimezoneModule() *TimezoneModule { return &TimezoneModule{} }

func (m *TimezoneModule) ID() string             { return "timezone" }
func (m *TimezoneModule) Name() string           { return "Timezone Configuration" }
func (m *TimezoneModule) Description() string    { return "Configure system timezone" }
func (m *TimezoneModule) DefaultEnabled() bool   { return false }
func (m *TimezoneModule) RequiresRoot() bool     { return true }
func (m *TimezoneModule) Dependencies() []string { return nil }

func (m *TimezoneModule) Check(ctx context.Context, sys *system.Context, cfg *types.Config) CheckResult {
	if !system.CommandExists("timedatectl") {
		return CheckResult{Satisfied: false, Message: "timedatectl not available"}
	}
	target, err := requestedTimezone(cfg)
	if err != nil {
		return CheckResult{Satisfied: false, Message: err.Error()}
	}
	if _, err := time.LoadLocation(target); err != nil {
		return CheckResult{Satisfied: false, Message: fmt.Sprintf("invalid timezone %q: %v", target, err)}
	}
	current, ok := currentTimezoneContext(ctx)
	if !ok || current == "" {
		return CheckResult{Satisfied: false, Message: "timezone not detected"}
	}
	return CheckResult{
		Satisfied: current == target,
		Message:   fmt.Sprintf("current timezone: %s; requested: %s", current, target),
	}
}

func (m *TimezoneModule) Plan(ctx context.Context, sys *system.Context, cfg *types.Config) ([]types.Step, error) {
	target, err := requestedTimezone(cfg)
	if err != nil {
		return nil, err
	}
	if !system.CommandExists("timedatectl") {
		return nil, fmt.Errorf("timedatectl is not available on this system")
	}
	if _, err := time.LoadLocation(target); err != nil {
		return nil, fmt.Errorf("invalid timezone %q: %w", target, err)
	}
	current, ok := currentTimezoneContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ok && current == target {
		return nil, nil
	}
	return []types.Step{
		{Module: "timezone", Title: "Set system timezone", Detail: target},
	}, nil
}

func (m *TimezoneModule) Run(ctx context.Context, sys *system.Context, cfg *types.Config, log *logging.Logger) error {
	target, err := requestedTimezone(cfg)
	if err != nil {
		return err
	}
	if !system.CommandExists("timedatectl") {
		return fmt.Errorf("timedatectl is not available on this system")
	}
	if _, err := time.LoadLocation(target); err != nil {
		return fmt.Errorf("invalid timezone %q: %w", target, err)
	}
	current, ok := currentTimezoneContext(ctx)
	if ok && current == target {
		log.Infof("Timezone already set to %s, skipping", target)
		return nil
	}
	log.Infof("Setting timezone to %s...", target)
	if res, err := system.RunWithContext(ctx, "timedatectl", "set-timezone", target); err != nil || res == nil || res.ExitCode != 0 {
		return formatCommandErrorForContext(ctx, "failed to set timezone", res, err)
	}
	log.Successf("Timezone set to %s", target)
	return nil
}

func requestedTimezone(cfg *types.Config) (string, error) {
	if cfg == nil || strings.TrimSpace(cfg.Timezone) == "" {
		return "", fmt.Errorf("timezone must be selected explicitly")
	}
	return strings.TrimSpace(cfg.Timezone), nil
}

func currentTimezoneContext(ctx context.Context) (string, bool) {
	if !system.CommandExists("timedatectl") {
		return "", false
	}
	res, err := system.RunWithContext(ctx, "timedatectl", "show", "--property=Timezone", "--value")
	if err != nil || res == nil || res.ExitCode != 0 {
		return "", false
	}
	tz := strings.TrimSpace(res.Stdout)
	return tz, tz != ""
}
