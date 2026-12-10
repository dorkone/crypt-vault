package main

import (
	"runtime"
	"slices"
	"testing"
)

func TestSplitArgs(t *testing.T) {
	cases := map[string][]string{
		`add 'a b/c.txt' d`:     {"add", "a b/c.txt", "d"},
		`"x y" z`:               {"x y", "z"},
		`  ls   -l  `:           {"ls", "-l"},
		`file:///tmp/a%20b.txt`: {"/tmp/a b.txt"},
		`'it'"'"'s here'`:       {"it's here"},
		`''`:                    {""},
	}
	if runtime.GOOS != "windows" {
		cases[`/home/a\ b/c.txt`] = []string{"/home/a b/c.txt"}
	}
	for in, want := range cases {
		got, err := splitArgs(in)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%q -> %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := splitArgs(`'open`); err == nil {
		t.Error("unterminated quote accepted")
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]uint32{"512M": 512 << 10, "1G": 1 << 20, "1.5GiB": 3 << 19, "65536K": 65536, "256": 256 << 10} {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("%q -> %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "x", "-1G", "99999G"} {
		if _, err := parseSize(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
