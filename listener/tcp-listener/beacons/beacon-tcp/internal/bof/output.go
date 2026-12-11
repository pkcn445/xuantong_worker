package bof

import (
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"
)

// Beacon callback output types.
const (
	CallbackOutput     = 0x00
	CallbackError      = 0x0d
	CallbackOutputOEM  = 0x1e
	CallbackOutputUTF8 = 0x20
	// CallbackScreenshot 与 CallbackKeystrokes 的取值与 Cobalt Strike 内部
	// 回调类型一致（公开协议研究口径）：截图是二进制（PNG/JPEG），键击是文本。
	CallbackScreenshot = 0x03
	CallbackKeystrokes = 0x04
)

// screenshot 标记块的起止标记。前端按这两个标记把任务结果里的 base64
// 块渲染成图片；解码后的字节与 BOF 输出的原始图片一致。
const (
	ScreenshotBlockBegin = "[VB-SCREENSHOT:png-base64 len=%d]"
	ScreenshotBlockEnd   = "[/VB-SCREENSHOT]"
)

// MaxOutput is the raw output cap collected for one BOF task.
const MaxOutput = 512 * 1024

// Chunk is one BeaconOutput/BeaconPrintf chunk.
type Chunk struct {
	Kind int32
	Data []byte
}

// Output collects BOF output chunks. It is safe for use from BOF-spawned
// threads because BeaconOutput callbacks may arrive on any thread.
type Output struct {
	mu        sync.Mutex
	chunks    []Chunk
	size      int
	truncated bool
}

// Add appends a chunk, copying at most the remaining budget.
func (o *Output) Add(kind int32, data []byte) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.truncated {
		return
	}
	remaining := MaxOutput - o.size
	if remaining <= 0 {
		o.truncated = true
		return
	}
	if len(data) > remaining {
		data = data[:remaining]
		o.truncated = true
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	o.chunks = append(o.chunks, Chunk{Kind: kind, Data: cp})
	o.size += len(cp)
}

// Truncated reports whether the raw cap was hit.
func (o *Output) Truncated() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.truncated
}

// Size returns the number of bytes collected so far (capped at MaxOutput).
func (o *Output) Size() int {
	if o == nil {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.size
}

// Chunks returns a copy of the collected chunks (for tests and diagnostics).
func (o *Output) Chunks() []Chunk {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]Chunk, len(o.chunks))
	for i, c := range o.chunks {
		out[i] = Chunk{Kind: c.Kind, Data: append([]byte(nil), c.Data...)}
	}
	return out
}

// ConvertFunc turns raw chunk bytes into text. Returning false means the
// bytes are not printable text and should be rendered as hex.
type ConvertFunc func(kind int32, data []byte) (string, bool)

// Render renders the collected output. convert may be nil, in which case a
// UTF-8/hex renderer is used; the Windows template passes a GBK-aware
// converter here.
func (o *Output) Render(convert ConvertFunc) string {
	if o == nil {
		return ""
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if convert == nil {
		convert = DefaultConvert
	}
	var b strings.Builder
	var last byte
	for _, c := range o.chunks {
		if c.Kind == CallbackScreenshot && len(c.Data) > 0 {
			// 截图是二进制，绕过文本转换器：base64 标记块是任务结果里
			// 唯一不骗人的承载形态（GBK/十六进制都会让它不可用）。
			// 整块压成单行：前端按行渲染任务结果，跨行块会被拆散。
			if b.Len() > 0 && last != '\n' {
				b.WriteByte('\n')
			}
			fmt.Fprintf(&b, ScreenshotBlockBegin+"%s"+ScreenshotBlockEnd+"\n",
				len(c.Data), base64.StdEncoding.EncodeToString(c.Data))
			last = '\n'
			continue
		}
		text, ok := convert(c.Kind, c.Data)
		if !ok {
			kind := c.Kind
			text = fmt.Sprintf("[hex type=0x%x] %x", kind, c.Data)
		}
		if text == "" {
			continue
		}
		if c.Kind == CallbackError {
			text = "[!] " + text
		}
		if b.Len() > 0 && last != '\n' {
			b.WriteByte('\n')
			last = '\n'
		}
		b.WriteString(text)
		last = text[len(text)-1]
	}
	s := b.String()
	if o.truncated {
		if s != "" && !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		s += "[输出超过 512 KiB 上限，已截断]"
	}
	if len(s) > MaxOutput {
		s = truncateUTF8(s, MaxOutput) + "\n[输出超过 512 KiB 上限，已截断]"
	}
	return s
}

// String renders with the default converter.
func (o *Output) String() string { return o.Render(nil) }

// DefaultConvert renders UTF-8 text or reports binary. OEM/error chunks are
// treated like UTF-8 here; the Windows template supplies a GBK fallback.
func DefaultConvert(kind int32, data []byte) (string, bool) {
	if len(data) == 0 {
		return "", true
	}
	data = trimTrailingNUL(data)
	switch kind {
	case CallbackOutputUTF8:
		return strings.ToValidUTF8(string(data), "�"), true
	case CallbackOutput, CallbackKeystrokes, CallbackOutputOEM, CallbackError:
		if utf8.Valid(data) {
			return string(data), true
		}
		return "", false
	default:
		if utf8.Valid(data) && isMostlyPrintable(data) {
			return string(data), true
		}
		return "", false
	}
}

// GBKConvert builds a converter that first accepts UTF-8, then delegates to
// decode for GBK/OEM bytes, and falls back to hex.
func GBKConvert(decode func([]byte) ([]byte, error)) ConvertFunc {
	return func(kind int32, data []byte) (string, bool) {
		if len(data) == 0 {
			return "", true
		}
		data = trimTrailingNUL(data)
		if utf8.Valid(data) && isMostlyPrintable(data) {
			return string(data), true
		}
		if decode != nil {
			if out, err := decode(data); err == nil && utf8.Valid(out) {
				return string(out), true
			}
		}
		return "", false
	}
}

func trimTrailingNUL(b []byte) []byte {
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return b
}

func isMostlyPrintable(b []byte) bool {
	bad := 0
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			bad++
		}
	}
	return bad*4 <= len(b)
}

func truncateUTF8(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
