package payload

import "strings"

// splitArgs 复刻 util/functions.SplitArgs 的核心行为：
// 按空白切分，双引号内不切分（引号本身被去掉）。
//
// 两个容易搞错的地方：
//   - 哥斯拉这版 isEscapeable() 恒返回 false，所以**反斜杠不是转义符**，
//     Windows 路径 C://a//b 会原样保留（当转义处理会把路径吃掉）；
//   - 只有双引号是引号，单引号是普通字符。
func splitArgs(input string) []string {
	runes := []rune(strings.TrimSpace(input))
	var out []string
	var cur strings.Builder
	inQuote, started := false, false

	for i := 0; i < len(runes); i++ {
		c := runes[i]
		switch {
		case c == '"':
			inQuote = !inQuote
			started = true
		case !inQuote && (c == ' ' || c == '\t'):
			if started {
				out = append(out, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteRune(c)
			started = true
		}
	}
	if started {
		out = append(out, cur.String())
	}
	return out
}
