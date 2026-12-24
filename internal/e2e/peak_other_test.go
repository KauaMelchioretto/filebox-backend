//go:build !windows

package e2e

import (
	"fmt"
	"os"
	"strings"
)

// peakMemory returns the largest resident size so far of a running process, 0 if unknown.
func peakMemory(pid int) uint64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(b)) {
		var kib uint64
		if n, _ := fmt.Sscanf(line, "VmHWM: %d kB", &kib); n == 1 {
			return kib << 10
		}
	}
	return 0
}
