package bof

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// MaxFormatArgs is the number of varargs the Windows BeaconPrintf and
// BeaconFormatPrintf callbacks capture (type/format plus these are the fixed
// callback arity). More varargs cannot be read through syscall.NewCallback.
const MaxFormatArgs = 12

// FormatPrintf implements the integer/pointer/wide-string subset of C printf
// used by BeaconPrintf and BeaconFormatPrintf. readString resolves a char*
// argument and readWide a wchar_t* argument (UTF-16, decoded to UTF-8); max is
// the maximum number of units (bytes / UTF-16 code units) to inspect, matching
// C's precision for %s/%S and preventing reads past a non-NUL-terminated
// length-prefixed string.
//
// Wide verbs follow MSVC narrow-printf semantics: %S, %ls and %ws read a wide
// string, %lc/%wc a wide character, and %hs (or %hS) is explicitly narrow.
// A nil readWide renders a marker instead of the string.
//
// Floating point varargs are not available through syscall.NewCallback (they
// travel in XMM registers), so %f/%g/%e/%a render an explicit marker while
// still consuming one positional slot to keep later integer arguments aligned.
// Unknown conversion verbs consume one slot for the same reason: varargs
// carry no type information, and skipping the slot would shift every later
// argument.
func FormatPrintf(format string, args []uintptr, readString func(uintptr, int) string, readWide func(uintptr, int) string) string {
	var b strings.Builder
	argi := 0
	next := func() (uintptr, bool) {
		if argi >= len(args) {
			return 0, false
		}
		v := args[argi]
		argi++
		return v, true
	}
	for i := 0; i < len(format); {
		c := format[i]
		if c != '%' {
			b.WriteByte(c)
			i++
			continue
		}
		i++
		if i >= len(format) {
			b.WriteByte('%')
			break
		}
		if format[i] == '%' {
			b.WriteByte('%')
			i++
			continue
		}

		// Flags.
		flags := ""
		for i < len(format) && strings.ContainsRune("-+ #0", rune(format[i])) {
			flags += string(format[i])
			i++
		}
		// Width.
		width := ""
		if i < len(format) && format[i] == '*' {
			i++
			v, ok := next()
			if !ok {
				b.WriteString("<缺少参数>")
				continue
			}
			width = strconv.Itoa(int(int32(v)))
			if len(width) > 0 && width[0] == '-' {
				flags += "-"
				width = width[1:]
			}
		} else {
			for i < len(format) && format[i] >= '0' && format[i] <= '9' {
				width += string(format[i])
				i++
			}
		}
		// Precision.
		prec := ""
		if i < len(format) && format[i] == '.' {
			i++
			prec = "."
			if i < len(format) && format[i] == '*' {
				i++
				v, ok := next()
				if !ok {
					b.WriteString("<缺少参数>")
					continue
				}
				prec += strconv.Itoa(int(int32(v)))
			} else {
				for i < len(format) && format[i] >= '0' && format[i] <= '9' {
					prec += string(format[i])
					i++
				}
			}
		}
		// Length modifier.
		length := ""
		if i < len(format) {
			switch {
			case strings.HasPrefix(format[i:], "hh"):
				length, i = "hh", i+2
			case strings.HasPrefix(format[i:], "ll"):
				length, i = "ll", i+2
			case strings.HasPrefix(format[i:], "h"):
				length, i = "h", i+1
			case strings.HasPrefix(format[i:], "l"):
				length, i = "l", i+1
			case strings.HasPrefix(format[i:], "w"):
				// MS extension: %ws and %wc behave like %ls/%lc.
				length, i = "w", i+1
			case strings.HasPrefix(format[i:], "z"):
				length, i = "z", i+1
			case strings.HasPrefix(format[i:], "j"):
				length, i = "j", i+1
			case strings.HasPrefix(format[i:], "t"):
				length, i = "t", i+1
			case strings.HasPrefix(format[i:], "L"):
				length, i = "L", i+1
			case strings.HasPrefix(format[i:], "I32"):
				length, i = "I32", i+3
			case strings.HasPrefix(format[i:], "I64"):
				length, i = "I64", i+3
			}
		}
		if i >= len(format) {
			b.WriteString("<截断的格式串>")
			break
		}
		verb := format[i]
		i++

		spec := "%" + flags + width + prec
		switch verb {
		case 'n':
			_, _ = next()
			b.WriteString("<%n 被拒绝>")
		case 'f', 'F', 'e', 'E', 'g', 'G', 'a', 'A':
			_, _ = next()
			b.WriteString("<浮点参数不支持>")
		case 's', 'S':
			// MSVC narrow-printf semantics: %S flips the default, %h forces
			// narrow, %l/%w/%ll force wide.
			wide := verb == 'S'
			switch length {
			case "h", "hh":
				wide = false
			case "l", "w", "ll":
				wide = true
			}
			v, ok := next()
			if !ok {
				b.WriteString("<缺少参数>")
				continue
			}
			s := formatStringArg(v, wide, readString, readWide, prec)
			if width != "" {
				if w, err := strconv.Atoi(width); err == nil && w > len(s) {
					pad := strings.Repeat(" ", w-len(s))
					if strings.Contains(flags, "-") {
						s += pad
					} else {
						s = pad + s
					}
				}
			}
			b.WriteString(s)
		case 'c':
			v, ok := next()
			if !ok {
				b.WriteString("<缺少参数>")
				continue
			}
			if length == "l" || length == "w" {
				b.WriteString(string(utf16.Decode([]uint16{uint16(v)})))
			} else {
				b.WriteString(fmt.Sprintf(spec+"c", rune(int32(v))))
			}
		case 'p':
			v, ok := next()
			if !ok {
				b.WriteString("<缺少参数>")
				continue
			}
			b.WriteString(fmt.Sprintf("0x%x", uint64(v)))
		case 'd', 'i', 'u', 'o', 'x', 'X':
			v, ok := next()
			if !ok {
				b.WriteString("<缺少参数>")
				continue
			}
			if verb == 'd' || verb == 'i' {
				b.WriteString(fmt.Sprintf(spec+"d", signedValue(v, length)))
			} else {
				uv := unsignedValue(v, length)
				vb := verb
				if vb == 'u' {
					vb = 'd'
				}
				b.WriteString(fmt.Sprintf(spec+string(vb), uv))
			}
		default:
			// Unknown verb: still consume one positional slot. Varargs carry
			// no type information; skipping the slot would misalign every
			// later argument.
			_, _ = next()
			b.WriteString("<不支持的格式 %")
			b.WriteByte(verb)
			b.WriteString(">")
		}
	}
	return b.String()
}

// formatStringArg renders one %s/%S argument. Narrow precision counts bytes;
// wide precision counts UTF-16 units and is enforced inside readWide's max
// (byte-truncating the decoded UTF-8 would corrupt multi-byte characters).
func formatStringArg(v uintptr, wide bool, readString, readWide func(uintptr, int) string, prec string) string {
	if v == 0 {
		return "(null)"
	}
	precN, hasPrec := parsePrecision(prec)
	if hasPrec && precN == 0 {
		return ""
	}
	maxRead := 1 << 20
	if hasPrec {
		maxRead = precN
		if maxRead > 1<<20 {
			maxRead = 1 << 20
		}
	}
	if wide {
		if readWide == nil {
			return "<宽字符串不可用>"
		}
		return readWide(v, maxRead)
	}
	if readString == nil {
		return "(null)"
	}
	s := readString(v, maxRead)
	// C's precision for %s counts bytes, not runes.
	if hasPrec && len(s) > precN {
		s = s[:precN]
	}
	return s
}

// parsePrecision converts the parsed ".N" precision text into a byte count.
// A negative precision (%.*s with a negative argument) means "omitted" in C,
// so has is false. A bare "." means precision zero.
func parsePrecision(prec string) (n int, has bool) {
	if prec == "" {
		return 0, false
	}
	s := strings.TrimPrefix(prec, ".")
	if s == "" {
		return 0, true
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func signedValue(v uintptr, length string) int64 {
	switch length {
	case "hh":
		return int64(int8(v))
	case "h":
		return int64(int16(v))
	case "l", "I32":
		return int64(int32(v))
	case "ll", "I64", "j", "t":
		return int64(v)
	case "z":
		return int64(v)
	default:
		return int64(int32(v))
	}
}

func unsignedValue(v uintptr, length string) uint64 {
	switch length {
	case "hh":
		return uint64(uint8(v))
	case "h":
		return uint64(uint16(v))
	case "l", "I32":
		return uint64(uint32(v))
	case "ll", "I64", "j", "t", "z":
		return uint64(v)
	default:
		return uint64(uint32(v))
	}
}
