package xt

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

const testKey = "0123456789abcdef"

// TestCryptText 校验符号流密码可逆、确定、只在 base64 字符集内变换。
func TestCryptText(t *testing.T) {
	key := KeyBytes(testKey)
	text := []byte(base64.StdEncoding.EncodeToString([]byte("x2|ping")))
	ct := CryptText(text, key)
	if bytes.Equal(ct, text) {
		t.Fatal("密文不应等于明文")
	}
	if len(ct) != len(text) {
		t.Fatalf("符号密码不应改变长度: %d != %d", len(ct), len(text))
	}
	// 逐字节必须仍在 base64 字符集（'=' 原样）
	for i, c := range ct {
		if c == '=' {
			continue
		}
		if strings.IndexByte(b64Alphabet, c) < 0 {
			t.Fatalf("第 %d 字节 %q 不在 base64 字符集", i, c)
		}
	}
	if !bytes.Equal(CryptText(ct, key), text) {
		t.Fatal("CryptText 必须自反可逆")
	}
	if !bytes.Equal(ct, CryptText(text, key)) {
		t.Fatal("同密钥下 CryptText 应确定")
	}
	if bytes.Equal(ct, CryptText(text, KeyBytes("fedcba9876543210"))) {
		t.Fatal("不同密钥应得到不同密文")
	}
	// 哥斯拉 XOR 方案：ci=pi^key[(i+1)&15]，这里必须不再相等
	xor := make([]byte, len(text))
	for i := range text {
		xor[i] = text[i] ^ key[(i+1)&15]
	}
	if bytes.Equal(ct, xor) {
		t.Fatal("CryptText 不应退化成哥斯拉 XOR")
	}
}

func TestValidateKey(t *testing.T) {
	ok := []string{"0123456789abcdef", "ABCDEFGHIJKLMNOP", "a_b-c@d!#e.f=g+h"}
	for _, k := range ok {
		if err := ValidateKey(k); err != nil {
			t.Fatalf("%q 应合法: %v", k, err)
		}
	}
	bad := []string{"", "short", "0123456789abcdef0", `0123456789"bcdef`, `0123456789|bcdef`, `0123456789\bcdef`, "0123456789%bcdef", "0123456789$bcdef"}
	for _, k := range bad {
		if err := ValidateKey(k); err == nil {
			t.Fatalf("%q 应非法", k)
		}
	}
}

func TestRequestRoundTrip(t *testing.T) {
	plain := BuildRequest("write", []byte("/tmp/a.bin"), []byte("17"), []byte("\x00\x01binary|with|pipes"))
	if !strings.HasPrefix(string(plain), WireTag+"|write|") {
		t.Fatalf("请求应带版本标记: %q", plain)
	}
	op, args, err := ParseRequest(plain)
	if err != nil {
		t.Fatal(err)
	}
	if op != "write" || len(args) != 3 {
		t.Fatalf("解析结果不对: op=%q args=%d", op, len(args))
	}
	if string(args[0]) != "/tmp/a.bin" || string(args[1]) != "17" || !bytes.Equal(args[2], []byte("\x00\x01binary|with|pipes")) {
		t.Fatalf("参数还原不一致: %q", args)
	}
	// 旧版（v1，无版本标记）必须被拒绝
	if _, _, err := ParseRequest([]byte("ping")); err == nil {
		t.Fatal("无版本标记的请求应报错")
	}
}

func TestResponseRoundTrip(t *testing.T) {
	msg := []byte("命令执行成功!\n你好")
	raw := BuildResponse(true, msg)
	if !strings.HasPrefix(string(raw), WireTag+"|ok|") {
		t.Fatalf("响应应带版本标记: %q", raw)
	}
	got, err := ParseResponse(raw)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("ok 响应不一致: %q %v", got, err)
	}
	if _, err := ParseResponse(BuildResponse(false, []byte("文件不存在"))); err == nil || !strings.Contains(err.Error(), "文件不存在") {
		t.Fatalf("err 响应应带原因: %v", err)
	}
	if _, err := ParseResponse([]byte("ok|aGk=")); err == nil {
		t.Fatal("无版本标记的响应应报错")
	}
}

func TestSSERoundTrip(t *testing.T) {
	content := strings.Repeat("QUJDREVGR0g", 40) // 长 base64：应被切成多段
	sse := BuildSSE("chatcmpl-1", "gpt-4o-mini", 1700000000, content)
	got, err := ParseSSEContent(sse)
	if err != nil {
		t.Fatal(err)
	}
	if got != content {
		t.Fatalf("SSE 增量拼接不一致: got %d chars want %d", len(got), len(content))
	}
	// 普通对话文本（不是 SSE）应报错
	if _, err := ParseSSEContent([]byte("hello")); err == nil {
		t.Fatal("非事件流应报错")
	}
	// 只有错误 JSON、没有 choices 的流：拼出空内容（由上层 base64 解码/对话框判错）
	if got, err := ParseSSEContent([]byte("data: {\"error\":{\"message\":\"bad\"}}")); err != nil || got != "" {
		t.Fatalf("错误 JSON 应得空内容: %q %v", got, err)
	}
}

func TestEncodeDecodeReq(t *testing.T) {
	plain := BuildRequest("ping")
	wire := EncodeReq(plain, KeyBytes(testKey))
	back, err := DecodeReq(wire, KeyBytes(testKey))
	if err != nil || !bytes.Equal(back, plain) {
		t.Fatalf("请求加解密不一致: %q %v", back, err)
	}
	if strings.Contains(wire, "=") && !strings.HasSuffix(wire, "=") {
		t.Fatalf("'=' 只应出现在末尾: %q", wire)
	}
	if !strings.HasPrefix(string(plain), WireTag+"|ping") {
		t.Fatalf("请求应保留版本标记与 op（加密前）: %q", plain)
	}
}

// TestClientToken 校验动态查杀防护令牌的派生（与四种载荷逐字节一致）。
func TestClientToken(t *testing.T) {
	const want = "690645b9e8adcc81a0fde5d9c166257e"
	tok := ClientToken(testKey)
	if tok != want {
		t.Fatalf("ClientToken(%q) = %q, want %q", testKey, tok, want)
	}
	if len(tok) != 32 || strings.ToLower(tok) != tok {
		t.Fatalf("令牌应为 32 位小写十六进制：%q", tok)
	}
}
