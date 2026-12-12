package codec

import (
	"bytes"
	"testing"
)

// TestKeyFromPass 密钥派生必须与冰蝎官方马一致（默认口令 rebeyond）。
func TestKeyFromPass(t *testing.T) {
	if got := KeyFromPass("rebeyond"); got != "e45e329feb5d925b" {
		t.Fatalf("默认口令的密钥应为 e45e329feb5d925b，实际 %s", got)
	}
	if got := KeyFromPass("pass"); len(got) != 16 {
		t.Fatalf("密钥长度应为 16，实际 %d", len(got))
	}
}

// TestRoundTrip 四种语言的加解密必须能还原明文。
func TestRoundTrip(t *testing.T) {
	key := KeyFromPass("pass")
	plain := []byte("status:c3VjY2Vzcw==\nmsg:aGVsbG8=")
	for _, lang := range []Lang{LangPHP, LangJSP, LangASPX, LangASP} {
		c, err := New(lang, key)
		if err != nil {
			t.Fatalf("%s：构造编解码器失败：%v", lang, err)
		}
		body, err := c.Encode(plain)
		if err != nil {
			t.Fatalf("%s：编码失败：%v", lang, err)
		}
		out, err := c.Decode(body)
		if err != nil {
			t.Fatalf("%s：解码失败：%v", lang, err)
		}
		if !bytes.Equal(out, plain) {
			t.Fatalf("%s：往返不一致\n得到 %q\n期望 %q", lang, out, plain)
		}
	}
}

// TestXORConvention 与经典 ASP 的异或约定一致：第 i 个字节用 key[(i+1)&15]。
func TestXORConvention(t *testing.T) {
	key := []byte("9334081c4df2ecf4")
	in := []byte("ABCDEFGHIJKLMNOP")
	got := xorKey(in, key)
	for i := range in {
		want := in[i] ^ key[(i+1)&0xF]
		if got[i] != want {
			t.Fatalf("第 %d 字节异或不对：%02x != %02x", i, got[i], want)
		}
	}
}

// TestNormalizeLang 后缀推断。
func TestNormalizeLang(t *testing.T) {
	cases := map[string]Lang{
		"http://1.2.3.4/shell.php":       LangPHP,
		"http://1.2.3.4/shell.jsp":       LangJSP,
		"http://1.2.3.4/shell.jspx":      LangJSP,
		"http://1.2.3.4/shell.aspx":      LangASPX,
		"http://1.2.3.4/shell.ashx":      LangASPX,
		"http://1.2.3.4/shell.asp":       LangASP,
		"http://1.2.3.4/a/b/shell.php?x": LangPHP,
	}
	for in, want := range cases {
		got, err := NormalizeLang(in)
		if err != nil {
			t.Fatalf("%s：%v", in, err)
		}
		if got != want {
			t.Fatalf("%s：应为 %s，实际 %s", in, want, got)
		}
	}
	if _, err := NormalizeLang("http://1.2.3.4/shell.exe"); err == nil {
		t.Fatal("未知后缀应该报错")
	}
}
