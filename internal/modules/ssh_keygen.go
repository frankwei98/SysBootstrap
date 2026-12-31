package modules

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/frankwei98/sys-bootstrap/internal/logging"
	"github.com/frankwei98/sys-bootstrap/internal/system"
	"github.com/frankwei98/sys-bootstrap/internal/types"
)

var sshKeygenCommandExistsFn = system.CommandExists

type SSHKeygenModule struct{}

func NewSSHKeygenModule() *SSHKeygenModule { return &SSHKeygenModule{} }

func (m *SSHKeygenModule) ID() string             { return "ssh_keygen" }
func (m *SSHKeygenModule) Name() string           { return "SSH Key Generation" }
func (m *SSHKeygenModule) Description() string    { return "Generate SSH keypair" }
func (m *SSHKeygenModule) DefaultEnabled() bool   { return false }
func (m *SSHKeygenModule) RequiresRoot() bool     { return false }
func (m *SSHKeygenModule) Dependencies() []string { return nil }

func (m *SSHKeygenModule) Check(ctx context.Context, sys *system.Context, cfg *types.Config) CheckResult {
	keyType, err := requestedKeygenType(cfg)
	if err != nil {
		return CheckResult{Message: err.Error()}
	}
	keyFile, err := checkedKeygenPath(sys, keyType)
	if err != nil {
		return CheckResult{Message: err.Error()}
	}
	overwrite := cfg != nil && cfg.KeygenOverwrite
	if _, err := os.Stat(keyFile); err == nil {
		if overwrite {
			return CheckResult{Satisfied: false, Message: fmt.Sprintf("%s key exists and overwrite was requested", keyType)}
		}
		if _, err := os.Stat(keyFile + ".pub"); err != nil {
			return CheckResult{Satisfied: false, Message: fmt.Sprintf("%s public key is missing", keyType)}
		}
		return CheckResult{Satisfied: true, Message: fmt.Sprintf("%s key already exists", keyType)}
	}
	return CheckResult{Satisfied: false, Message: "No SSH key found"}
}

func (m *SSHKeygenModule) Plan(ctx context.Context, sys *system.Context, cfg *types.Config) ([]types.Step, error) {
	if cfg == nil {
		return nil, nil
	}
	keyType, err := requestedKeygenType(cfg)
	if err != nil {
		return nil, err
	}
	keyFile, err := checkedKeygenPath(sys, keyType)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(keyFile); err == nil && !cfg.KeygenOverwrite {
		if _, err := os.Stat(keyFile + ".pub"); err == nil {
			return nil, nil
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("inspect SSH public key: %w", err)
		}
		return []types.Step{
			{Module: "ssh_keygen", Title: "Recover SSH public key", Detail: keyFile + ".pub"},
		}, nil
	}
	return []types.Step{
		{Module: "ssh_keygen", Title: "Generate SSH keypair", Detail: fmt.Sprintf("Type: %s", keyType)},
	}, nil
}

func (m *SSHKeygenModule) Run(ctx context.Context, sys *system.Context, cfg *types.Config, log *logging.Logger) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !sshKeygenCommandExistsFn("ssh-keygen") {
		return fmt.Errorf("ssh-keygen is required; install openssh-client (for example: sudo apt-get install openssh-client)")
	}

	if cfg == nil {
		cfg = &types.Config{}
	}
	keyType, err := requestedKeygenType(cfg)
	if err != nil {
		return err
	}
	keyFile, err := checkedKeygenPath(sys, keyType)
	if err != nil {
		return err
	}
	sshDir := filepath.Dir(keyFile)
	if sys != nil && sys.InvokingUser != nil {
		if res, err := system.RunAsUserWithInputContext(ctx, sys, "", "mkdir", "-p", "--", sshDir); err != nil || res == nil || res.ExitCode != 0 {
			return formatCommandErrorForContext(ctx, "failed to create .ssh directory", res, err)
		}
	} else if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return fmt.Errorf("failed to create .ssh directory: %w", err)
	}
	if err := chmodKeygenPath(ctx, sys, sshDir, 0o700); err != nil {
		return err
	}

	// Check if key already exists
	if _, err := os.Stat(keyFile); err == nil {
		if !cfg.KeygenOverwrite {
			publicKeyFile := keyFile + ".pub"
			if _, err := os.Stat(publicKeyFile); err == nil {
				log.Warnf("Key already exists: %s", keyFile)
				log.Info("Skipping key generation (use overwrite option to replace)")
				return nil
			} else if !os.IsNotExist(err) {
				return fmt.Errorf("inspect SSH public key: %w", err)
			}

			res, err := system.RunAsUserWithInputContext(ctx, sys, "", "ssh-keygen", "-y", "-f", keyFile)
			if err != nil || res == nil || res.ExitCode != 0 {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				recoveryErr := system.FormatCommandError("failed to recover SSH public key", res, err)
				log.Warnf("Unable to recover SSH public key for existing private key; keeping the private key unchanged: %v", recoveryErr)
				return nil
			}
			publicKey := strings.TrimSpace(res.Stdout)
			if publicKey == "" {
				return fmt.Errorf("failed to recover SSH public key: ssh-keygen returned empty output")
			}
			if !ValidatePublicKey(publicKey) {
				return fmt.Errorf("failed to recover SSH public key: ssh-keygen returned an invalid public key")
			}
			if err := system.WriteFileAtomicallyAsInvokingUser(publicKeyFile, []byte(publicKey+"\n"), 0o644); err != nil {
				return fmt.Errorf("write recovered SSH public key: %w", err)
			}
			log.Successf("SSH public key recovered: %s", publicKeyFile)
			return nil
		}
		log.Warnf("Overwriting existing key: %s", keyFile)
	}

	// Build comment
	comment := cfg.KeygenComment
	if comment == "" {
		hostname, _ := os.Hostname()
		comment = system.TargetUsername(sys) + "@" + hostname
	}

	// Generate key
	log.Warn("Key will be created without passphrase (suitable for automation)")
	var args []string
	if keyType == "ed25519" {
		args = []string{"-t", "ed25519", "-C", comment, "-f", keyFile, "-N", ""}
	} else {
		args = []string{"-t", "rsa", "-b", "4096", "-C", comment, "-f", keyFile, "-N", ""}
	}

	// When overwriting, pipe "y" to confirm
	input := ""
	if cfg.KeygenOverwrite {
		input = "y\n"
	}
	if res, err := system.RunAsUserWithInputContext(ctx, sys, input, "ssh-keygen", args...); err != nil || res == nil || res.ExitCode != 0 {
		return formatCommandErrorForContext(ctx, "ssh-keygen failed", res, err)
	}
	if _, err := checkedKeygenPath(sys, keyType); err != nil {
		return err
	}
	if err := chmodKeygenPath(ctx, sys, keyFile, 0o600); err != nil {
		return err
	}
	if err := chmodKeygenPath(ctx, sys, keyFile+".pub", 0o644); err != nil {
		return err
	}

	log.Success("SSH key generated:")
	log.Infof("  Private: %s", keyFile)
	log.Infof("  Public:  %s.pub", keyFile)

	pubContent, err := os.ReadFile(keyFile + ".pub")
	if err == nil {
		log.Info("Public key content:")
		fmt.Println(string(pubContent))
	}

	return nil
}

func requestedKeygenType(cfg *types.Config) (string, error) {
	if cfg == nil || cfg.KeygenType == "" {
		return "ed25519", nil
	}
	switch cfg.KeygenType {
	case "ed25519", "rsa":
		return cfg.KeygenType, nil
	default:
		return "", fmt.Errorf("invalid SSH key type %q: use ed25519 or rsa", cfg.KeygenType)
	}
}

func checkedKeygenPath(sys *system.Context, keyType string) (string, error) {
	home := system.TargetHomeDir(sys)
	if home == "" {
		return "", fmt.Errorf("cannot determine target home directory for SSH key generation")
	}
	path := filepath.Join(home, ".ssh", "id_"+keyType)
	for _, keyPath := range []string{path, path + ".pub"} {
		if err := system.RejectSymlinkPathBelow(home, keyPath); err != nil {
			return "", fmt.Errorf("refusing unsafe SSH key path: %w", err)
		}
		if info, err := os.Lstat(keyPath); err == nil && !info.Mode().IsRegular() {
			return "", fmt.Errorf("refusing non-regular SSH key path %s", keyPath)
		} else if err != nil && !os.IsNotExist(err) {
			return "", fmt.Errorf("inspect SSH key path %s: %w", keyPath, err)
		}
	}
	return path, nil
}

func chmodKeygenPath(ctx context.Context, sys *system.Context, path string, mode os.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if sys != nil && sys.InvokingUser != nil {
		res, err := system.RunAsUserWithInputContext(ctx, sys, "", "chmod", strconv.FormatUint(uint64(mode), 8), "--", path)
		if err != nil || res == nil || res.ExitCode != 0 {
			return formatCommandErrorForContext(ctx, "failed to set permissions on "+path, res, err)
		}
		return nil
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("failed to set permissions on %s: %w", path, err)
	}
	return nil
}
