//go:build amd64

package bof

import (
	"strings"
	"testing"
	"unicode/utf16"
)

func formatFixture() (func(uintptr, int) string, func(uintptr, int) string) {
	strs := map[uintptr]string{
		0x1000: "world",
		0x2000: "abcdef",
		0x3000: "",
	}
	read := func(p uintptr, max int) string {
		s := strs[p]
		if max < 0 {
			max = 0
		}
		if len(s) > max {
			s = s[:max]
		}
		return s
	}
	wstrs := map[uintptr]string{
		0x5000: "宽字符hello",
		0x6000: "abc",
	}
	readWide := func(p uintptr, max int) string {
		s := wstrs[p]
		if max < 0 {
			max = 0
		}
		// max counts UTF-16 code units, like C's precision for %ls.
		units := utf16.Encode([]rune(s))
		if len(units) > max {
			units = units[:max]
		}
		return string(utf16.Decode(units))
	}
	return read, readWide
}

func TestFormatBasic(t *testing.T) {
	read, _ := formatFixture()
	args := []uintptr{0x1000, 42, 42, 0x2a, 0x2a, 'Z', 0x1234}
	got := FormatPrintf("hello %s %d %u %x %X %c %p %%", args, read, nil)
	want := "hello world 42 42 2a 2A Z 0x1234 %"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestFormatSignAndLength(t *testing.T) {
	read, _ := formatFixture()
	args := []uintptr{0xffffffff, 0xffffffff, 0xffffffffffffffff, 0x1234, 0xff, 0xffff}
	got := FormatPrintf("%d|%u|%lld|%hd|%hhd|%I32d", args, read, nil)
	want := "-1|4294967295|-1|4660|-1|65535"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestFormatWidthPrecision(t *testing.T) {
	read, _ := formatFixture()
	args := []uintptr{0x2a, 8, 42, 4, 0x2000, 0x1000}
	got := FormatPrintf("%08x|%*d|%.*s|%.3s", args, read, nil)
	want := "0000002a|      42|abcd|wor"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestFormatStringNull(t *testing.T) {
	read, _ := formatFixture()
	if got := FormatPrintf("%s", []uintptr{0}, read, nil); got != "(null)" {
		t.Fatalf("got %q", got)
	}
	if got := FormatPrintf("%S", []uintptr{0}, read, nil); got != "(null)" {
		t.Fatalf("got %q", got)
	}
}

// TestFormatUTF8PrecisionCountsBytes 断言 %.*s 的精度按字节计算（C 语义），
// 多字节 UTF-8 不会因为 Go fmt 的 rune 精度而多输出后续字节。
func TestFormatUTF8PrecisionCountsBytes(t *testing.T) {
	// 20 字节的 UTF-8 文本，后面紧跟一个 0x06（模拟 Z 参数后面的长度前缀）。
	const text = "端到端 BOF 测试"
	if len(text) != 20 {
		t.Fatalf("fixture length=%d", len(text))
	}
	read := func(_ uintptr, max int) string {
		s := text + "\x06"
		if len(s) > max {
			s = s[:max]
		}
		return s
	}
	got := FormatPrintf("%.*s", []uintptr{20, 0x4000}, read, nil)
	if got != text {
		t.Fatalf("got %q (len=%d), want %q", got, len(got), text)
	}
}

// TestFormatPrecisionDoesNotReadPastLimit 断言带精度的 %s 最多只读取
// precision 个字节，不会为了找 NUL 扫描更多内存。
func TestFormatPrecisionDoesNotReadPastLimit(t *testing.T) {
	var gotMax int
	read := func(_ uintptr, max int) string {
		gotMax = max
		return "abcdef"
	}
	if got := FormatPrintf("%.4s", []uintptr{0x1000}, read, nil); got != "abcd" {
		t.Fatalf("got %q", got)
	}
	if gotMax != 4 {
		t.Fatalf("read max=%d, want 4", gotMax)
	}
}

// TestFormatWidePrecisionCountsUnits 断言 %S 的精度按 UTF-16 码元计算，
// 读取器只拿到精度个码元，输出按码元截断而不是按字节。
func TestFormatWidePrecisionCountsUnits(t *testing.T) {
	_, readWide := formatFixture()
	var gotMax int
	readWideCap := func(p uintptr, max int) string {
		gotMax = max
		return readWide(p, max)
	}
	if got := FormatPrintf("%.2S", []uintptr{0x5000}, nil, readWideCap); got != "宽字" {
		t.Fatalf("got %q", got)
	}
	if gotMax != 2 {
		t.Fatalf("read max=%d, want 2", gotMax)
	}
}

func TestFormatPrecisionZeroReadsNothing(t *testing.T) {
	called := false
	read := func(_ uintptr, _ int) string {
		called = true
		return "x"
	}
	if got := FormatPrintf("%.0s", []uintptr{0x1000}, read, nil); got != "" {
		t.Fatalf("got %q", got)
	}
	if called {
		t.Fatal("precision 0 should not read the source")
	}
}

func TestFormatNegativePrecisionOmitted(t *testing.T) {
	read, _ := formatFixture()
	got := FormatPrintf("%.*s", []uintptr{^uintptr(0), 0x2000}, read, nil)
	if got != "abcdef" {
		t.Fatalf("got %q", got)
	}
}

func TestFormatStringWidthCountsBytes(t *testing.T) {
	// "端" 占 3 字节；C 的字段宽度按字节补齐。
	read := func(_ uintptr, _ int) string { return "端" }
	got := FormatPrintf("%6s|%-6s", []uintptr{0x1000, 0x1000}, read, nil)
	if got != "   端|端   " {
		t.Fatalf("got %q", got)
	}
}

// TestFormatWideVerbs 覆盖 MSVC 窄 printf 的宽字符语义：
// %S/%ls/%ws 宽串、%hs 显式窄串。
func TestFormatWideVerbs(t *testing.T) {
	read, readWide := formatFixture()
	args := []uintptr{0x5000, 0x5000, 0x5000, 0x1000}
	got := FormatPrintf("%S|%ls|%ws|%hs", args, read, readWide)
	want := "宽字符hello|宽字符hello|宽字符hello|world"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestFormatWideAlignment(t *testing.T) {
	read, readWide := formatFixture()
	got := FormatPrintf("%S d=%d", []uintptr{0x5000, 42}, read, readWide)
	if !strings.HasSuffix(got, " d=42") {
		t.Fatalf("integer after wide string misaligned: %q", got)
	}
}

// TestFormatExplicitNarrowS：%hS 强制窄串（%S 的默认宽语义被 h 覆盖）。
func TestFormatExplicitNarrowS(t *testing.T) {
	read, readWide := formatFixture()
	got := FormatPrintf("%hS", []uintptr{0x1000}, read, readWide)
	if got != "world" {
		t.Fatalf("got %q", got)
	}
}

func TestFormatWideChar(t *testing.T) {
	read, _ := formatFixture()
	if got := FormatPrintf("%lc|%wc", []uintptr{'z', 'z'}, read, nil); got != "z|z" {
		t.Fatalf("got %q", got)
	}
}

func TestFormatWideNilReader(t *testing.T) {
	read, _ := formatFixture()
	got := FormatPrintf("%S d=%d", []uintptr{0x5000, 7}, read, nil)
	if !strings.Contains(got, "宽字符串不可用") {
		t.Fatalf("got %q", got)
	}
	if !strings.HasSuffix(got, " d=7") {
		t.Fatalf("integer after nil-reader wide misaligned: %q", got)
	}
}

func TestFormatFloatMarkerKeepsAlignment(t *testing.T) {
	read, _ := formatFixture()
	got := FormatPrintf("%f %d", []uintptr{0, 7}, read, nil)
	if !strings.Contains(got, "浮点参数不支持") {
		t.Fatalf("got %q", got)
	}
	if !strings.HasSuffix(got, " 7") {
		t.Fatalf("integer after float misaligned: %q", got)
	}
}

func TestFormatRejectsN(t *testing.T) {
	read, _ := formatFixture()
	got := FormatPrintf("%n", []uintptr{0x1000}, read, nil)
	if !strings.Contains(got, "%n") {
		t.Fatalf("got %q", got)
	}
}

func TestFormatMissingAndUnknown(t *testing.T) {
	read, _ := formatFixture()
	if got := FormatPrintf("%d", nil, read, nil); !strings.Contains(got, "缺少参数") {
		t.Fatalf("got %q", got)
	}
	if got := FormatPrintf("%q", []uintptr{1}, read, nil); !strings.Contains(got, "不支持") {
		t.Fatalf("got %q", got)
	}
}

// TestFormatUnknownVerbConsumesSlot 断言未知动词消耗一个参数位，
// 其后的参数不错位（对齐浮点分支的策略）。
func TestFormatUnknownVerbConsumesSlot(t *testing.T) {
	read, _ := formatFixture()
	got := FormatPrintf("%q %d", []uintptr{1, 42}, read, nil)
	if !strings.Contains(got, "不支持的格式 %q") {
		t.Fatalf("missing unknown-verb marker: %q", got)
	}
	if !strings.HasSuffix(got, " 42") {
		t.Fatalf("integer after unknown verb misaligned: %q", got)
	}
}
