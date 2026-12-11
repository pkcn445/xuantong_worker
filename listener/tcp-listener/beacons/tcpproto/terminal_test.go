package tcpproto

import (
	"encoding/hex"
	"strings"
	"testing"
)

// testTerminalKeyHex 是测试用会话密钥（32 位 hex，解码为 0x00..0x0f）。
const testTerminalKeyHex = "000102030405060708090a0b0c0d0e0f"

// TestParseTerminal 校 0xB3 内容解析：三段、地址形态、密钥形态与路径保留。
func TestParseTerminal(t *testing.T) {
	valid := map[string]Terminal{
		"ws://192.168.1.5:27004/pty/abc|" + testTerminalKeyHex + "|cmd.exe": {
			WSAddr: "ws://192.168.1.5:27004/pty/abc", KeyHex: testTerminalKeyHex, Exec: "cmd.exe",
		},
		// wss 也接受（由 beacon 决定是否支持）；路径里含 | 时第三段完整保留。
		" wss://h:1/r|" + testTerminalKeyHex + "| /bin/bash --noprofile ": {
			WSAddr: "wss://h:1/r", KeyHex: testTerminalKeyHex, Exec: "/bin/bash --noprofile",
		},
		// 可执行路径段里的 | 不截断（SplitN 3）。
		"ws://h/r|" + testTerminalKeyHex + "|cmd.exe /c a|b": {
			WSAddr: "ws://h/r", KeyHex: testTerminalKeyHex, Exec: "cmd.exe /c a|b",
		},
	}
	for content, want := range valid {
		got, err := ParseTerminal(content)
		if err != nil {
			t.Fatalf("合法内容被拒（%q）：%v", content, err)
		}
		if got != want {
			t.Fatalf("解析不符（%q）：got=%+v want=%+v", content, got, want)
		}
	}

	invalid := []string{
		"",
		"ws://h/r|" + testTerminalKeyHex,      // 两段
		"|" + testTerminalKeyHex + "|cmd.exe", // 空地址
		"http://h/r|" + testTerminalKeyHex + "|cmd.exe",     // 非 ws(s)
		"ws://h/r|0123456789abcdef|cmd.exe",                 // 16 位旧共享密钥
		"ws://h/r|" + strings.Repeat("zz", 16) + "|cmd.exe", // 非十六进制
		"ws://h/r|" + testTerminalKeyHex + "|",              // 空可执行路径
	}
	for _, content := range invalid {
		if _, err := ParseTerminal(content); err == nil {
			t.Fatalf("非法内容应当被拒：%q", content)
		}
	}
}

// TestTerminalFrameKey 校会话密钥长度与十六进制校验。
func TestTerminalFrameKey(t *testing.T) {
	raw, err := TerminalFrameKey(testTerminalKeyHex)
	if err != nil {
		t.Fatalf("合法密钥被拒：%v", err)
	}
	if len(raw) != TerminalKeyBytes || raw[0] != 0x00 || raw[15] != 0x0f {
		t.Fatalf("解码结果不符：%x", raw)
	}
	for _, bad := range []string{"", "zz", strings.Repeat("0", 30), strings.Repeat("0", 34), strings.Repeat("g", 32)} {
		if _, err := TerminalFrameKey(bad); err == nil {
			t.Fatalf("非法密钥应当被拒：%q", bad)
		}
	}
}

// TestTerminalAAD 固定 AAD 构造：与平台 `pkg/crypto.CipherAAD + CipherSubjectFromKey`
// 逐字节一致（密钥 0x00..0x0f 的指纹是 be45cb2605bf36be）。
func TestTerminalAAD(t *testing.T) {
	raw, err := TerminalFrameKey(testTerminalKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	const fp = "be45cb2605bf36be"
	if got := TerminalKeyFingerprint(raw); got != fp {
		t.Fatalf("密钥指纹不符：%q", got)
	}
	if got := TerminalAAD(TerminalDirectionRequest, raw); got != "vb3|req|"+fp {
		t.Fatalf("req AAD 不符：%q", got)
	}
	if got := TerminalAAD(TerminalDirectionResponse, raw); got != "vb3|rsp|"+fp {
		t.Fatalf("rsp AAD 不符：%q", got)
	}
	if got := TerminalCapabilityPlain(); got != "XVB3CAP|3" {
		t.Fatalf("能力声明帧不符：%q", got)
	}
}

// TestSealOpenTerminal 校 v3 密文往返、方向绑定与篡改拒绝。
func TestSealOpenTerminal(t *testing.T) {
	key, err := TerminalFrameKey(testTerminalKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{"whoami\r\n", "", "中文输出 / utf-8 一起走", "binary\x00\xff bytes"} {
		sealed, err := SealTerminal(plain, key, TerminalDirectionRequest)
		if err != nil {
			t.Fatalf("加密失败：%v", err)
		}
		if !strings.HasPrefix(sealed, "v3:") {
			t.Fatalf("密文缺少 v3 前缀：%q", sealed)
		}
		// 原始 16 字节密钥以十六进制出现在密文里是不可接受的（只是密文，不该等价于明文密钥）。
		if strings.Contains(sealed, testTerminalKeyHex) {
			t.Fatal("密文里出现了会话密钥原文")
		}
		got, ok := OpenTerminal(sealed, key, TerminalDirectionRequest)
		if !ok || got != plain {
			t.Fatalf("同方向解密不符：ok=%v got=%q want=%q", ok, got, plain)
		}
		if _, ok := OpenTerminal(sealed, key, TerminalDirectionResponse); ok {
			t.Fatal("跨方向解密必须失败（AAD 绑定方向）")
		}
	}

	sealed, _ := SealTerminal("hello", key, TerminalDirectionRequest)
	// 篡改密文中间的一个字节（翻转 tag 或密文位）必须被认证拒绝。
	raw, err := hex.DecodeString(strings.TrimPrefix(sealed, "v3:"))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01
	tampered := "v3:" + hex.EncodeToString(raw)
	if _, ok := OpenTerminal(tampered, key, TerminalDirectionRequest); ok {
		t.Fatal("被篡改的密文必须拒收")
	}
	// 另一把密钥解不开。
	other, _ := TerminalFrameKey(strings.Repeat("11", 16))
	if _, ok := OpenTerminal(sealed, other, TerminalDirectionRequest); ok {
		t.Fatal("换密钥必须解不开")
	}
	// 非 v3 前缀（旧格式/垃圾）明确拒绝。
	if _, ok := OpenTerminal("deadbeef", key, TerminalDirectionRequest); ok {
		t.Fatal("非 v3 内容必须拒收")
	}
}
