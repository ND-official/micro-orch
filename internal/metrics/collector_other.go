//go:build !linux

package metrics

import "time"

// ProcReader stub for non-Linux development platforms.
type ProcReader struct {
	diskPath string
}

func NewProcReader(diskPath string) *ProcReader {
	return &ProcReader{diskPath: diskPath}
}

func (r *ProcReader) ReadSample(activeScripts int) Sample {
	return Sample{
		Timestamp:          time.Now().UTC().Unix(),
		ActiveScriptsCount: activeScripts,
	}
}
