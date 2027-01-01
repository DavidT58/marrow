package main

import (
	"os"
	"runtime/debug"
)

// The Go collector of the library. Most of what a script allocates lives for a few steps, and at
// 100% the collector runs all through an evaluation that allocates much; at 400% it runs about a
// quarter as often. The bound on the whole Go memory keeps the peak of 12 concurrent worst
// scripts (8 of blocks, 2 pending, 2 estimates) below about 1.5 GB. A string costs one memory
// unit for each 8 bytes, so one transaction script keeps at most about 112 MB, and 12 keep about
// 1.35 GB. A bound under what is live does not lower the peak: the collector then runs all the
// time, up to half of the processors, and evaluation takes twice as long. GOGC and GOMEMLIMIT of
// the operator win.
const (
	gcPercent   = 400
	memoryBound = 1280 << 20
)

func init() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(gcPercent)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(memoryBound)
	}
}
