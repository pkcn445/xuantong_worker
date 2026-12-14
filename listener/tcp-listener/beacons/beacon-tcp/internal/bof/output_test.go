//go:build amd64

package bof

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestOutputRender(t *testing.T) {
	var o Output
	o.Add(CallbackOutputUTF8, []byte("hello"))
	o.Add(CallbackOutput, []byte("world"))
	o.Add(CallbackError, []byte("bad"))
	o.Add(0x55, []byte{0x00, 0x01})
	got := o.String()
	if !strings.Contains(got, "hello") || !strings.Contains(got, "world") {
		t.Fatalf("missing text: %q", got)
	}
	if !strings.Contains(got, "[!] bad") {
		t.Fatalf("missing error prefix: %q", got)
	}
	if !strings.Contains(got, "[hex type=0x55] 0001") {
		t.Fatalf("missing hex: %q", got)
	}
}

func TestOutputTruncation(t *testing.T) {
	var o Output
	o.Add(CallbackOutputUTF8, []byte(strings.Repeat("a", MaxOutput+1024)))
	if !o.Truncated() {
		t.Fatal("expected truncated")
	}
	got := o.String()
	if !strings.Contains(got, "512 KiB") {
		t.Fatalf("missing notice: %q", got[len(got)-64:])
	}
}

func TestGBKConvert(t *testing.T) {
	conv := GBKConvert(func(b []byte) ([]byte, error) {
		if len(b) == 2 && b[0] == 0xd6 && b[1] == 0xd0 {
			return []byte("中"), nil
		}
		return nil, nil
	})
	got, ok := conv(CallbackOutputOEM, []byte{0xd6, 0xd0})
	if !ok || got != "中" {
		t.Fatalf("got %q ok=%v", got, ok)
	}
}

func TestOutputChunksCopy(t *testing.T) {
	var o Output
	data := []byte("abc")
	o.Add(CallbackOutputUTF8, data)
	data[0] = 'x'
	chunks := o.Chunks()
	if string(chunks[0].Data) != "abc" {
		t.Fatalf("chunk not copied: %q", chunks[0].Data)
	}
}

func TestScreenshotRender(t *testing.T) {
	var o Output
	png := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff}
	o.Add(CallbackOutput, []byte("before"))
	o.Add(CallbackScreenshot, png)
	o.Add(CallbackOutput, []byte("after"))
	got := o.String()
	block := "[VB-SCREENSHOT:png-base64 len=10]" + base64.StdEncoding.EncodeToString(png) + "[/VB-SCREENSHOT]"
	begin := strings.Index(got, block)
	if begin < 0 {
		t.Fatalf("missing single-line screenshot block: %q", got)
	}
	// 二进制不进 GBK/十六进制路径：raw 字节与 0x89 的 hex 形式都不应出现。
	if strings.Contains(got, "[hex") || strings.Contains(got, "\x89") {
		t.Fatalf("screenshot leaked through text path: %q", got)
	}
	if !strings.Contains(got, "before") || !strings.Contains(got, "after") {
		t.Fatalf("text chunks lost: %q", got)
	}
	if strings.Index(got, "before") > begin || strings.Index(got, "after") < begin {
		t.Fatalf("chunk order broken: %q", got)
	}
}

func TestScreenshotEmptySkipped(t *testing.T) {
	var o Output
	o.Add(CallbackScreenshot, nil)
	if got := o.String(); got != "" {
		t.Fatalf("empty screenshot should render nothing: %q", got)
	}
}

func TestKeystrokesRender(t *testing.T) {
	var o Output
	o.Add(CallbackKeystrokes, []byte("abc\r\n"))
	got := o.String()
	if got != "abc\r\n" {
		t.Fatalf("keystrokes should render as text: %q", got)
	}
}

func TestKeystrokesGBKFallback(t *testing.T) {
	conv := GBKConvert(func(b []byte) ([]byte, error) {
		if len(b) == 2 && b[0] == 0xd6 && b[1] == 0xd0 {
			return []byte("中"), nil
		}
		return nil, nil
	})
	got, ok := conv(CallbackKeystrokes, []byte{0xd6, 0xd0})
	if !ok || got != "中" {
		t.Fatalf("got %q ok=%v", got, ok)
	}
}
