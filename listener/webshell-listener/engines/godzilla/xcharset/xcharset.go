// Package xcharset 处理马端字符集（对应 core/Encoding）。
package xcharset

import (
	"fmt"
	"strings"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

// Encoding 返回按名字查到的编码；UTF-8 返回 nil 表示无需转换。
func Encoding(name string) (encoding.Encoding, error) {
	switch strings.ToUpper(strings.ReplaceAll(name, "_", "-")) {
	case "", "UTF-8", "UTF8", "US-ASCII", "ASCII":
		return nil, nil
	case "GBK", "GB2312", "GB-2312", "CP936":
		return simplifiedchinese.GBK, nil
	case "GB18030":
		return simplifiedchinese.GB18030, nil
	case "BIG5":
		return traditionalchinese.Big5, nil
	case "ISO-8859-1", "LATIN1":
		return charmap.ISO8859_1, nil
	case "WINDOWS-1252", "CP1252":
		return charmap.Windows1252, nil
	case "SHIFT-JIS", "SJIS", "CP932":
		return japanese.ShiftJIS, nil
	case "EUC-KR", "CP949":
		return korean.EUCKR, nil
	}
	return nil, fmt.Errorf("不支持的字符集 %q（支持 UTF-8 / GBK / GB2312 / GB18030 / BIG5 / ISO-8859-1）", name)
}

// Encode 把 UTF-8 字符串转成马端字节。
func Encode(enc encoding.Encoding, s string) ([]byte, error) {
	if enc == nil {
		return []byte(s), nil
	}
	return enc.NewEncoder().Bytes([]byte(s))
}

// Decode 把马端字节转回 UTF-8 字符串。
func Decode(enc encoding.Encoding, b []byte) (string, error) {
	if enc == nil {
		return string(b), nil
	}
	out, err := enc.NewDecoder().Bytes(b)
	if err != nil {
		return string(b), err // 解码失败就原样返回，别把结果吞掉
	}
	return string(out), nil
}

// FromCodepage 把 Windows 代码页映射成字符集名。
// 认不出来就返回空串，调用方自己决定回退。
func FromCodepage(cp int) string {
	switch cp {
	case 65001:
		return "UTF-8"
	case 936, 20936: // 936 = GBK/ANSI zh-CN，20936 = GB2312
		return "GBK"
	case 54936:
		return "GB18030"
	case 950:
		return "BIG5"
	case 1252:
		return "WINDOWS-1252"
	case 932:
		return "SHIFT-JIS"
	case 949:
		return "EUC-KR"
	case 28591:
		return "ISO-8859-1"
	case 20127:
		return "US-ASCII"
	}
	return ""
}
