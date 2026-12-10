//go:build !linux && !darwin && !windows

package vault

// SystemMemory returns total physical memory in bytes, or 0 if unknown.
func SystemMemory() uint64 { return 0 }
