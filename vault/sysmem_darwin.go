package vault

import "golang.org/x/sys/unix"

// SystemMemory returns total physical memory in bytes, or 0 if unknown.
func SystemMemory() uint64 {
	n, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0
	}
	return n
}
