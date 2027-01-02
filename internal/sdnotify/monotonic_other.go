//go:build !linux

package sdnotify

import "time"

var monoStart = time.Now()

func monotonicUsec() int64 {
	return time.Since(monoStart).Microseconds()
}
