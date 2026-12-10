package vault

import (
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// KDFParams are Argon2id cost parameters.
type KDFParams struct {
	MemoryKiB uint32 // memory cost in KiB
	Time      uint32 // number of passes
	Threads   uint8  // parallelism (lanes), 1..MaxThreads
}

const (
	MinMemoryKiB = 8 << 10  // 8 MiB
	MaxMemoryKiB = 16 << 20 // 16 GiB
	MaxTime      = 100
	MaxThreads   = 4
)

// Preset is a named set of Argon2id parameters.
type Preset struct {
	Name        string
	Description string
	Params      KDFParams
}

// Presets, weakest to strongest. "standard" is the default.
var Presets = []Preset{
	{"fast", "quick unlock, low-value data", KDFParams{256 << 10, 3, 4}},
	{"standard", "recommended default", KDFParams{1 << 20, 4, 4}},
	{"strong", "long-term storage", KDFParams{2 << 20, 6, 4}},
	{"paranoid", "maximum; needs 4 GiB RAM to open", KDFParams{4 << 20, 10, 4}},
}

// DefaultKDF returns the "standard" preset.
func DefaultKDF() KDFParams { return Presets[1].Params }

// PresetByName looks up a preset.
func PresetByName(name string) (KDFParams, bool) {
	for _, p := range Presets {
		if p.Name == name {
			return p.Params, true
		}
	}
	return KDFParams{}, false
}

// Validate checks that the parameters are within supported bounds. The same
// bounds are enforced when opening a vault, so a hostile file cannot make us
// allocate unbounded memory.
func (p KDFParams) Validate() error {
	switch {
	case p.MemoryKiB < MinMemoryKiB || p.MemoryKiB > MaxMemoryKiB:
		return fmt.Errorf("argon2 memory must be between %s and %s", FormatBytes(MinMemoryKiB<<10), FormatBytes(MaxMemoryKiB<<10))
	case p.Time < 1 || p.Time > MaxTime:
		return fmt.Errorf("argon2 time cost must be between 1 and %d", MaxTime)
	case p.Threads < 1 || p.Threads > MaxThreads:
		return fmt.Errorf("argon2 parallelism must be between 1 and %d", MaxThreads)
	}
	return nil
}

func (p KDFParams) String() string {
	return fmt.Sprintf("Argon2id m=%s t=%d p=%d", FormatBytes(int64(p.MemoryKiB)<<10), p.Time, p.Threads)
}

// normalizePassphrase returns a NEW buffer holding pw in Unicode NFC, so the
// same passphrase typed on different operating systems gives the same key.
// (norm.NFC.Bytes may return its input unchanged; we must never wipe memory
// owned by the caller.)
func normalizePassphrase(pw []byte) []byte { return norm.NFC.Append(nil, pw...) }

func argon2Key(pw, salt []byte, p KDFParams) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	n := normalizePassphrase(pw)
	k := argon2.IDKey(n, salt, p.Time, p.MemoryKiB, p.Threads, keySize)
	wipe(n)
	// Hand the large Argon2 buffer back to the OS straight away.
	debug.FreeOSMemory()
	return k, nil
}

// ---- time estimation ----

type calibration struct {
	fixedPerMiB float64 // ns per MiB independent of passes (allocation, setup)
	passPerMiB  float64 // ns per MiB per pass
}

var (
	calMu  sync.Mutex
	calMap = map[uint8]calibration{}
)

const calMiB = 128

func timeArgon(t uint32, threads uint8) time.Duration {
	debug.FreeOSMemory()
	start := time.Now()
	argon2.IDKey([]byte("calibration"), make([]byte, saltSize), t, calMiB<<10, threads, keySize)
	debug.FreeOSMemory() // a real unlock also returns the memory; count it
	return time.Since(start)
}

func calibrate(threads uint8) calibration {
	calMu.Lock()
	defer calMu.Unlock()
	if c, ok := calMap[threads]; ok {
		return c
	}
	d1 := min(timeArgon(1, threads), timeArgon(1, threads))
	d3 := min(timeArgon(3, threads), timeArgon(3, threads))
	pass := float64(d3-d1) / 2 / calMiB
	fixed := float64(d1)/calMiB - pass
	if pass <= 0 {
		pass, fixed = float64(d1)/calMiB, 0
	}
	if fixed < 0 {
		fixed = 0
	}
	c := calibration{fixed, pass}
	calMap[threads] = c
	return c
}

// EstimateDuration predicts how long one Argon2id derivation with p takes on
// this machine. The first call per thread count runs a short benchmark
// (well under a second); later calls are instant.
func EstimateDuration(p KDFParams) time.Duration {
	if p.Threads < 1 {
		p.Threads = 1
	}
	c := calibrate(p.Threads)
	mib := float64(p.MemoryKiB) / 1024
	return time.Duration(mib * (c.fixedPerMiB + c.passPerMiB*float64(p.Time)))
}

// Measure runs one real derivation with p and returns how long it took.
func Measure(p KDFParams) (time.Duration, error) {
	if err := p.Validate(); err != nil {
		return 0, err
	}
	start := time.Now()
	_, err := argon2Key([]byte("benchmark"), make([]byte, saltSize), p)
	return time.Since(start), err
}

// KDFSummary is a human-readable description of the cost of a parameter set.
type KDFSummary struct {
	Params        KDFParams
	Estimate      time.Duration
	SystemMemory  uint64 // bytes; 0 if unknown
	MemoryWarning string
}

func Summarize(p KDFParams) KDFSummary {
	s := KDFSummary{Params: p, Estimate: EstimateDuration(p), SystemMemory: SystemMemory()}
	need := uint64(p.MemoryKiB) << 10
	switch {
	case s.SystemMemory > 0 && need > s.SystemMemory*3/4:
		s.MemoryWarning = fmt.Sprintf("needs %s but this machine has %s; it may fail or swap heavily", FormatBytes(int64(need)), FormatBytes(int64(s.SystemMemory)))
	case need > 2<<30:
		s.MemoryWarning = fmt.Sprintf("every computer that opens this vault needs %s of free RAM", FormatBytes(int64(need)))
	}
	return s
}

func (s KDFSummary) String() string {
	out := fmt.Sprintf("%s\nEstimated unlock time on this computer: ~%s   RAM needed: %s",
		s.Params, FormatDuration(s.Estimate), FormatBytes(int64(s.Params.MemoryKiB)<<10))
	if s.MemoryWarning != "" {
		out += "\nWarning: " + s.MemoryWarning
	}
	return out
}

// FormatDuration renders a duration compactly ("850 ms", "2.4 s", "1m 30s").
func FormatDuration(d time.Duration) string {
	switch {
	case d < time.Second:
		return fmt.Sprintf("%d ms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1f s", d.Seconds())
	default:
		return d.Round(time.Second).String()
	}
}

// FormatBytes renders a byte count with binary units.
func FormatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	v := float64(n) / float64(div)
	if v == float64(int64(v)) {
		return fmt.Sprintf("%d %ciB", int64(v), "KMGTPE"[exp])
	}
	return fmt.Sprintf("%.1f %ciB", v, "KMGTPE"[exp])
}
