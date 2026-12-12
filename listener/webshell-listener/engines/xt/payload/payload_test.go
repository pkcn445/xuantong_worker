package payload

import (
	"strings"
	"testing"
)

const testKey = "0123456789abcdef"

func TestRenderDeterministic(t *testing.T) {
	for _, lang := range []string{"php", "jsp", "aspx", "asp"} {
		a, err := Render(lang, testKey, 42)
		if err != nil {
			t.Fatalf("%s: %v", lang, err)
		}
		b, err := Render(lang, testKey, 42)
		if err != nil {
			t.Fatal(err)
		}
		if a.Body+a.Decl+a.Main != b.Body+b.Decl+b.Main {
			t.Fatalf("%s 同种子应生成相同产物", lang)
		}
		c, err := Render(lang, testKey, 43)
		if err != nil {
			t.Fatal(err)
		}
		if a.Body+a.Decl+a.Main == c.Body+c.Decl+c.Main {
			t.Fatalf("%s 不同种子应生成不同产物", lang)
		}
	}
}

func TestRenderObfuscated(t *testing.T) {
	for _, lang := range []string{"php", "jsp", "aspx", "asp"} {
		sh, err := Render(lang, testKey, 7)
		if err != nil {
			t.Fatalf("%s: %v", lang, err)
		}
		all := sh.Body + sh.Decl + sh.Main
		if all == "" {
			t.Fatalf("%s 产物为空", lang)
		}
		for _, bad := range []string{
			testKey, "xt_crypt", "xtCrypt", "XTK", "xt_body", "xtBody",
			"x2|", `"content"`, "content\":", "Content-Type",
		} {
			if strings.Contains(all, bad) {
				t.Fatalf("%s 产物仍含明文特征 %q", lang, bad)
			}
		}
		for i := 0; i < len(all); i++ {
			if all[i] >= 0x80 {
				t.Fatalf("%s 产物含非 ASCII 字节（offset %d）", lang, i)
			}
		}
		// 至少要有解码函数调用（base64 字符串或数字数组）
		if !strings.Contains(all, "base64") && !strings.Contains(all, "Array(") {
			t.Fatalf("%s 产物缺少字符串解码器", lang)
		}
	}
}

func TestLexPHPStrings(t *testing.T) {
	toks := lexPHP(`$a = 'x\'y'; $b = "a\nb"; // c` + "\n" + `$c = 1;`)
	var got *token
	for i := range toks {
		if toks[i].kind == tkString {
			got = &toks[i]
			break
		}
	}
	if got == nil || got.text != `'x\'y'` || got.val != "x'y" {
		t.Fatalf("PHP 单引号解析错误: %+v", got)
	}
}

func TestLexVBStrings(t *testing.T) {
	toks := lexVB("a = \"he said \"\"hi\"\"\" ' comment\nb = 1\n")
	var got *token
	for i := range toks {
		if toks[i].kind == tkString {
			got = &toks[i]
			break
		}
	}
	if got == nil || got.val != `he said "hi"` {
		t.Fatalf("VBScript 字符串解析错误: %+v", got)
	}
}

func TestLexCLikeCommentsAndStrings(t *testing.T) {
	src := "String a = \"x\\\"y\"; // c\nint b = 1; /* z */"
	toks := lexCLike(src, false)
	found := ""
	for _, tk := range toks {
		if tk.kind == tkString {
			found = tk.val
		}
	}
	if found != `x"y` {
		t.Fatalf("Java/C# 字符串解析错误: %q", found)
	}
}
