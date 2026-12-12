// Package gen 生成冰蝎马文件（PHP / JSP / JSPX / ASPX / ASHX / ASP）。
//
// 冰蝎马里只有一处随口令变化：密钥常量 `e45e329feb5d925b`（默认口令 rebeyond
// 的 md5 前 16 位）。生成 = 把模板里的这个常量换成 md5(口令)[:16]，与官方
// 客户端「新建 shell」的行为一致。
package gen

import (
	_ "embed"
	"fmt"
	"strings"

	"xuantong/webshelllistener/engines/behinder/codec"
)

// 默认密钥（模板里预置的 rebeyond 口令对应的密钥）。
const defaultKey = "e45e329feb5d925b"

var (
	//go:embed assets/shell.php
	tplPHP []byte
	//go:embed assets/shell.jsp
	tplJSP []byte
	//go:embed assets/shell.jspx
	tplJSPX []byte
	//go:embed assets/shell_java9.jsp
	tplJSP9 []byte
	//go:embed assets/shell.aspx
	tplASPX []byte
	//go:embed assets/shell.ashx
	tplASHX []byte
	//go:embed assets/shell.asp
	tplASP []byte
)

// Shell 是一个生成结果。
type Shell struct {
	Data     []byte
	Filename string
	Lang     codec.Lang
}

// Generate 按脚本类型生成马文件。
//
// variant 用于 java/csharp 的后缀变体：jspx / ashx，其余语言忽略。
func Generate(lang codec.Lang, pass, variant string) (*Shell, error) {
	if strings.TrimSpace(pass) == "" {
		return nil, fmt.Errorf("口令不能为空")
	}
	key := codec.KeyFromPass(pass)
	sub := func(tpl []byte) []byte {
		return []byte(strings.ReplaceAll(string(tpl), defaultKey, key))
	}
	switch lang {
	case codec.LangPHP:
		return &Shell{Data: sub(tplPHP), Filename: "shell.php", Lang: lang}, nil
	case codec.LangJSP:
		if strings.EqualFold(variant, "jspx") {
			return &Shell{Data: sub(tplJSPX), Filename: "shell.jspx", Lang: lang}, nil
		}
		if strings.EqualFold(variant, "java9") {
			return &Shell{Data: sub(tplJSP9), Filename: "shell_java9.jsp", Lang: lang}, nil
		}
		return &Shell{Data: sub(tplJSP), Filename: "shell.jsp", Lang: lang}, nil
	case codec.LangASPX:
		if strings.EqualFold(variant, "ashx") {
			return &Shell{Data: sub(tplASHX), Filename: "shell.ashx", Lang: lang}, nil
		}
		return &Shell{Data: sub(tplASPX), Filename: "shell.aspx", Lang: lang}, nil
	case codec.LangASP:
		return &Shell{Data: sub(tplASP), Filename: "shell.asp", Lang: lang}, nil
	}
	return nil, fmt.Errorf("不支持的脚本类型: %s", lang)
}

// Variants 返回该语言支持的后缀变体（供 builder 菜单用）。
func Variants(lang codec.Lang) []string {
	switch lang {
	case codec.LangJSP:
		return []string{"jsp", "jspx", "java9"}
	case codec.LangASPX:
		return []string{"aspx", "ashx"}
	}
	return []string{string(lang)}
}
