package runner

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// CgroupMode represents how systemd-run scopes are invoked on this host.
type CgroupMode string

const (
	CgroupModeNone   CgroupMode = "none"
	CgroupModeUser   CgroupMode = "user"
	CgroupModeSystem CgroupMode = "system"
)

// CgroupConfig controls per-script and 2 GB protection resource limits.
type CgroupConfig struct {
	MemoryLimitMB int
	CPUQuotaPct   int
	Protection2GB bool
}

// DetectCgroupMode probes whether systemd-run --scope works on this host.
// Falls back to CgroupModeNone on containers/LXC/VPS hosts without cgroups v2 delegation.
func DetectCgroupMode() CgroupMode {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return CgroupModeNone
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Try user-level delegated cgroup scope first (preferred for non-root micro-orch user).
	if err := exec.CommandContext(ctx, "systemd-run", "--user", "--scope", "--quiet", "--", "true").Run(); err == nil {
		return CgroupModeUser
	}

	// Fall back to system scope if running with privileges.
	if err := exec.CommandContext(ctx, "systemd-run", "--scope", "--quiet", "--", "true").Run(); err == nil {
		return CgroupModeSystem
	}

	return CgroupModeNone
}

// WrapWithCgroup wraps bin + args with systemd-run --scope resource limits when available.
// If cgroups v2 is unavailable or no limits are configured, it returns bin and args unchanged.
func WrapWithCgroup(mode CgroupMode, cfg CgroupConfig, bin string, args []string) (string, []string) {
	if mode == CgroupModeNone {
		return bin, args
	}
	if cfg.MemoryLimitMB <= 0 && !cfg.Protection2GB && cfg.CPUQuotaPct <= 0 {
		return bin, args
	}

	sArgs := make([]string, 0, 12+len(args))
	if mode == CgroupModeUser {
		sArgs = append(sArgs, "--user")
	}
	sArgs = append(sArgs, "--scope", "--quiet")

	if cfg.MemoryLimitMB > 0 {
		highMB := int(float64(cfg.MemoryLimitMB) * 0.85)
		if highMB < 16 {
			highMB = cfg.MemoryLimitMB
		}
		sArgs = append(sArgs,
			"-p", fmt.Sprintf("MemoryHigh=%dM", highMB),
			"-p", fmt.Sprintf("MemoryMax=%dM", cfg.MemoryLimitMB),
		)
	} else if cfg.Protection2GB {
		sArgs = append(sArgs,
			"-p", "MemoryHigh=70%",
			"-p", "MemoryMax=80%",
		)
	}

	cpuQuota := cfg.CPUQuotaPct
	if cpuQuota <= 0 && cfg.Protection2GB {
		cpuQuota = 80
	}
	if cpuQuota > 0 {
		sArgs = append(sArgs, "-p", fmt.Sprintf("CPUQuota=%d%%", cpuQuota))
	}

	sArgs = append(sArgs, "--", bin)
	sArgs = append(sArgs, args...)
	return "systemd-run", sArgs
}
