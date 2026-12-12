package gen

import (
	"strings"
	"testing"
)

const testKey = "0123456789abcdef"

func TestGenerateAllLanguages(t *testing.T) {
	cases := []struct {
		lang, variant, file, codec string
		must                       []string
	}{
		{"php", "", "chat.php", "xuantong_webshell:php", []string{"<?php", "base64_decode"}},
		{"jsp", "", "chat.jsp", "xuantong_webshell:jsp", []string{"<%@ page", "<%!"}},
		{"jspx", "", "chat.jspx", "xuantong_webshell:jsp", []string{"<jsp:root", "&lt;"}},
		{"aspx", "", "chat.aspx", "xuantong_webshell:aspx", []string{"<%@ Page", "<script runat=\"server\">"}},
		{"ashx", "", "chat.ashx", "xuantong_webshell:aspx", []string{"WebHandler", "IHttpHandler"}},
		{"asp", "", "chat.asp", "xuantong_webshell:asp", []string{"<%@ Language=\"VBScript\" %>", "InStr("}},
	}
	for _, c := range cases {
		sh, err := Generate(c.lang, testKey, c.variant)
		if err != nil {
			t.Fatalf("%s 生成失败: %v", c.lang, err)
		}
		if sh.Filename != c.file || sh.Codec != c.codec {
			t.Fatalf("%s 文件名/标识不对: %s %s", c.lang, sh.Filename, sh.Codec)
		}
		if len(sh.Data) == 0 {
			t.Fatalf("%s 产物为空", c.lang)
		}
		got := string(sh.Data)
		for _, m := range c.must {
			if !strings.Contains(got, m) {
				t.Fatalf("%s 产物缺少 %q", c.lang, m)
			}
		}
		// 明文密钥不能出现在产物里（生成期已编码）
		if strings.Contains(got, testKey) {
			t.Fatalf("%s 产物里出现了明文密钥", c.lang)
		}
		// 不能有哥斯拉式标识符/异或套路
		for _, bad := range []string{"xt_crypt", "xtCrypt", "XTK", "xt_body", "xtBody", "(i + 1) & 15"} {
			if strings.Contains(got, bad) {
				t.Fatalf("%s 产物仍含旧特征 %q", c.lang, bad)
			}
		}
		// 只允许 ASCII：目标脚本代码页不可控
		for i, b := range sh.Data {
			if b >= 0x80 {
				t.Fatalf("%s 产物含非 ASCII 字节（offset %d）", c.lang, i)
			}
		}
	}
}

func TestGenerateRandomizesEachBuild(t *testing.T) {
	a, err := Generate("php", testKey, "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate("php", testKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Data) == string(b.Data) {
		t.Fatal("两次生成的产物不应相同（每次随机混淆）")
	}
}

func TestGenerateRejectsBadInput(t *testing.T) {
	if _, err := Generate("ruby", testKey, ""); err == nil {
		t.Fatal("不支持的脚本类型应报错")
	}
	if _, err := Generate("php", "short", ""); err == nil {
		t.Fatal("密钥长度不对应报错")
	}
	if _, err := Generate("php", "", ""); err == nil {
		t.Fatal("空密钥应报错")
	}
}

func TestLanguage(t *testing.T) {
	for in, want := range map[string]string{
		"PHP": "php", "phtml": "php", "jspx": "jsp", "ashx": "aspx", "asa": "asp",
	} {
		if got := Language(in); got != want {
			t.Fatalf("Language(%q)=%q want %q", in, got, want)
		}
	}
	if Language("go") != "" {
		t.Fatal("未知语言应返回空")
	}
}

func TestNoGodzillaXorPattern(t *testing.T) {
	// 生成物里不应出现哥斯拉 PHP XOR 的典型循环片段
	for _, lang := range []string{"php", "jsp", "aspx", "asp"} {
		sh, err := Generate(lang, testKey, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"^ 15", "& (KeyLen - 1)", "XOR_BASE64"} {
			if strings.Contains(string(sh.Data), bad) {
				t.Fatalf("%s 产物含哥斯拉特征 %q", lang, bad)
			}
		}
	}
}
