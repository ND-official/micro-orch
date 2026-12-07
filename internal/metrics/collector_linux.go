//go:build linux

package metrics

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type cpuTimes struct {
	idle  uint64
	total uint64
}

type netCounters struct {
	rxBytes uint64
	txBytes uint64
	at      time.Time
}

// ProcReader reads CPU, RAM, Swap, Disk, and Network stats directly from Linux /proc
// and statfs with zero subprocesses and minimal allocations.
type ProcReader struct {
	mu       sync.Mutex
	diskPath string
	prevCPU  cpuTimes
	hasCPU   bool
	prevNet  netCounters
	hasNet   bool
}

// NewProcReader creates a Linux /proc metrics reader anchored to diskPath.
func NewProcReader(diskPath string) *ProcReader {
	if diskPath == "" {
		diskPath = "/"
	}
	return &ProcReader{diskPath: diskPath}
}

// ReadSample collects a single point-in-time hardware metrics sample.
func (r *ProcReader) ReadSample(activeScripts int) Sample {
	now := time.Now().UTC()

	cpuPct := r.readCPUPct()
	ramUsed, ramTotal, swapUsed := readMemInfoMB()
	diskUsed, diskTotal := readDiskGB(r.diskPath)
	netRX, netTX := r.readNetKBps(now)

	return Sample{
		Timestamp:          now.Unix(),
		CPUPct:             round1(cpuPct),
		RAMUsedMB:          round1(ramUsed),
		RAMTotalMB:         round1(ramTotal),
		DiskUsedGB:         round2(diskUsed),
		DiskTotalGB:        round2(diskTotal),
		NetRXKB:            round1(netRX),
		NetTXKB:            round1(netTX),
		SwapUsedMB:         round1(swapUsed),
		ActiveScriptsCount: activeScripts,
	}
}

func (r *ProcReader) readCPUPct() float64 {
	cur, ok := readProcStatCPU()
	if !ok {
		return 0
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.hasCPU {
		r.prevCPU = cur
		r.hasCPU = true
		return 0
	}

	deltaTotal := cur.total - r.prevCPU.total
	deltaIdle := cur.idle - r.prevCPU.idle
	r.prevCPU = cur

	if deltaTotal == 0 {
		return 0
	}
	busy := float64(deltaTotal-deltaIdle) / float64(deltaTotal) * 100.0
	if busy < 0 {
		return 0
	}
	if busy > 100 {
		return 100
	}
	return busy
}

func readProcStatCPU() (cpuTimes, bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return cpuTimes{}, false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return cpuTimes{}, false
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return cpuTimes{}, false
	}

	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			continue
		}
		total += v
		// fields[4]=idle, fields[5]=iowait
		if i == 4 || i == 5 {
			idle += v
		}
	}
	return cpuTimes{idle: idle, total: total}, true
}

func readMemInfoMB() (usedMB, totalMB, swapUsedMB float64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, 0
	}
	defer f.Close()

	var memTotalKB, memAvailKB, swapTotalKB, swapFreeKB uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			memTotalKB = val
		case "MemAvailable:":
			memAvailKB = val
		case "SwapTotal:":
			swapTotalKB = val
		case "SwapFree:":
			swapFreeKB = val
		}
	}

	if memTotalKB >= memAvailKB {
		usedMB = float64(memTotalKB-memAvailKB) / 1024.0
	}
	totalMB = float64(memTotalKB) / 1024.0
	if swapTotalKB >= swapFreeKB {
		swapUsedMB = float64(swapTotalKB-swapFreeKB) / 1024.0
	}
	return usedMB, totalMB, swapUsedMB
}

func readDiskGB(path string) (usedGB, totalGB float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bavail * bsize
	var used uint64
	if total >= free {
		used = total - free
	}
	const gb = 1024.0 * 1024.0 * 1024.0
	return float64(used) / gb, float64(total) / gb
}

func (r *ProcReader) readNetKBps(now time.Time) (rxKB, txKB float64) {
	curRX, curTX, ok := readProcNetDev()
	if !ok {
		return 0, 0
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.hasNet {
		r.prevNet = netCounters{rxBytes: curRX, txBytes: curTX, at: now}
		r.hasNet = true
		return 0, 0
	}

	dt := now.Sub(r.prevNet.at).Seconds()
	var dRX, dTX uint64
	if curRX >= r.prevNet.rxBytes {
		dRX = curRX - r.prevNet.rxBytes
	}
	if curTX >= r.prevNet.txBytes {
		dTX = curTX - r.prevNet.txBytes
	}
	r.prevNet = netCounters{rxBytes: curRX, txBytes: curTX, at: now}

	if dt <= 0 {
		return 0, 0
	}
	return (float64(dRX) / 1024.0) / dt, (float64(dTX) / 1024.0) / dt
}

func readProcNetDev() (rxTotal, txTotal uint64, ok bool) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for i := 0; sc.Scan(); i++ {
		if i < 2 {
			continue // skip header lines
		}
		line := strings.TrimSpace(sc.Text())
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 == nil && err2 == nil {
			rxTotal += rx
			txTotal += tx
		}
	}
	return rxTotal, txTotal, true
}
