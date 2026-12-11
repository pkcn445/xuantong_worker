package bof

import "strings"

// SplitQualified splits a Cobalt Strike style DLL-qualified import name
// ("KERNEL32$CreateFileA") into its module and export names. It reports ok
// only when a '$' separates a non-empty module from a non-empty export; CS
// module names never contain '$', so the first '$' wins.
func SplitQualified(name string) (mod, fn string, ok bool) {
	i := strings.IndexByte(name, '$')
	if i <= 0 || i >= len(name)-1 {
		return "", "", false
	}
	return name[:i], name[i+1:], true
}
