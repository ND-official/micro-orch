//go:build unix

package runner

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const defaultGracePeriod = 5 * time.Second

// configureProcessGroup places the child process in its own process group (PGID = PID)
// so stopping or timing out terminates the entire subprocess tree cleanly.
func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

// gracefulStopGroup sends SIGTERM to the entire process group (-pgid), waits up to grace
// for waitDone to close, and escalates to SIGKILL if any process in the group survives.
func gracefulStopGroup(pgid int, waitDone <-chan struct{}, grace time.Duration) {
	if pgid <= 0 {
		return
	}
	if grace <= 0 {
		grace = defaultGracePeriod
	}

	_ = syscall.Kill(-pgid, syscall.SIGTERM)

	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-waitDone:
		// Reap any straggling background children that survived leader exit.
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	case <-timer.C:
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-waitDone
	}
}

// sampleProcessTreeRSSMB sums VmRSS (in MB) across all Linux processes belonging to pgid.
// Returns 0 on non-Linux Unix systems where /proc is absent.
func sampleProcessTreeRSSMB(pgid int) float64 {
	if pgid <= 0 {
		return 0
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}

	var totalKB int64
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if readProcPGID(pid) != pgid {
			continue
		}
		totalKB += readProcVmRSSKB(pid)
	}
	return float64(totalKB) / 1024.0
}

func readProcPGID(pid int) int {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return -1
	}
	s := string(raw)
	// Field 2 (comm) may contain spaces/parens; split after the last ')'.
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return -1
	}
	fields := strings.Fields(s[idx+2:])
	// fields[0]=state, fields[1]=ppid, fields[2]=pgrp
	if len(fields) < 3 {
		return -1
	}
	pgrp, err := strconv.Atoi(fields[2])
	if err != nil {
		return -1
	}
	return pgrp
}

func readProcVmRSSKB(pid int) int64 {
	f, err := os.Open(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return 0
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseInt(fields[1], 10, 64)
				if err == nil {
					return kb
				}
			}
			return 0
		}
	}
	return 0
}
