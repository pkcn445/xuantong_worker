//go:build amd64

package bof

import "testing"

func TestSplitQualified(t *testing.T) {
	cases := []struct {
		in      string
		mod, fn string
		ok      bool
	}{
		{"KERNEL32$CreateFileA", "KERNEL32", "CreateFileA", true},
		{"ws2_32$socket", "ws2_32", "socket", true},
		{"NTDLL$RtlAllocateHeap", "NTDLL", "RtlAllocateHeap", true},
		{"a$b$c", "a", "b$c", true},
		{"CreateFileA", "", "", false},
		{"$CreateFileA", "", "", false},
		{"KERNEL32$", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		mod, fn, ok := SplitQualified(c.in)
		if mod != c.mod || fn != c.fn || ok != c.ok {
			t.Errorf("SplitQualified(%q) = (%q, %q, %v), want (%q, %q, %v)",
				c.in, mod, fn, ok, c.mod, c.fn, c.ok)
		}
	}
}
