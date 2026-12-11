package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestPayloadRoundTrip 校父/子进程之间的载荷编解码。
func TestPayloadRoundTrip(t *testing.T) {
	image := []byte("fake-image-bytes")
	args := []byte{0, 1, 2, 3}
	var buf bytes.Buffer
	if err := writePayload(&buf, image, args); err != nil {
		t.Fatal(err)
	}
	payload := append([]byte(nil), buf.Bytes()...)
	gotImage, gotArgs, err := readPayload(bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotImage, image) || !bytes.Equal(gotArgs, args) {
		t.Fatalf("载荷往返不符：%q %v", gotImage, gotArgs)
	}
	// 截断的载荷必须报错而不是静默读短。
	if _, _, err := readPayload(bytes.NewReader(payload[:len(payload)-2])); err == nil {
		t.Fatal("截断载荷应当报错")
	}
}

// TestParseChildOutput 校哨兵切分：正常结果、插件 stdout 噪音、崩溃无结果。
func TestParseChildOutput(t *testing.T) {
	ok := []byte("plugin noise\nXTRESULT:{\"ok\":true,\"output\":\"hello\"}")
	out, err := parseChildOutput(ok)
	if err != nil || out != "hello" {
		t.Fatalf("正常结果解析不符：%q %v", out, err)
	}

	// 插件把输出写到 stdout、结果 JSON 里 output 为空：回落到 stdout 文本。
	noise := []byte("BOF printed this\nXTRESULT:{\"ok\":true,\"output\":\"\"}")
	out, err = parseChildOutput(noise)
	if err != nil || !strings.Contains(out, "BOF printed this") {
		t.Fatalf("stdout 回落不符：%q %v", out, err)
	}

	// 失败结果：带错误原因。
	failed := []byte("XTRESULT:{\"ok\":false,\"output\":\"partial\",\"error\":\"boom\"}")
	out, err = parseChildOutput(failed)
	if err == nil || !strings.Contains(err.Error(), "boom") || !strings.Contains(out, "partial") {
		t.Fatalf("失败结果解析不符：%q %v", out, err)
	}

	// 没有哨兵：说明子进程在写结果前就崩了。
	if _, err := parseChildOutput([]byte("only noise")); err == nil {
		t.Fatal("缺哨兵应当报错")
	}
}

// TestFirstLines 校错误摘要的裁剪（只保留前几行与字符上限）。
func TestFirstLines(t *testing.T) {
	got := firstLines("a\nb\nc\nd", 2, 100)
	if got != "a / b" {
		t.Fatalf("行裁剪不符：%q", got)
	}
	long := strings.Repeat("x", 500)
	if out := firstLines(long, 1, 20); len([]rune(out)) != 21 {
		t.Fatalf("字符裁剪不符：%d", len([]rune(out)))
	}
}
