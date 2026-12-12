package payload

// 轻量词法分析：只服务于生成期混淆，不需要完整语法。
//
// 四套词法都保留「代码 / 字符串 / 注释 / 空白」的边界，混淆器只改标识符、
// 字符串字面量与空白，不重排语句，因此不会破坏语法。

import "strings"

type tokKind int

const (
	tkIdent tokKind = iota
	tkNumber
	tkString
	tkChar
	tkComment
	tkSpace
	tkPunct
)

type token struct {
	kind   tokKind
	text   string
	val    string // tkString 解码后的运行期值
	quote  byte
	interp bool // PHP 双引号中含 $ 插值，不能内联编码
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// lexPHP 处理 <?php 体内的代码（本生成器的模板不含 HTML 段）。
func lexPHP(src string) []token {
	var out []token
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case isSpace(c):
			j := i
			for j < len(src) && isSpace(src[j]) {
				j++
			}
			out = append(out, token{kind: tkSpace, text: src[i:j]})
			i = j
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			j := i
			for j < len(src) && src[j] != '\n' {
				j++
			}
			out = append(out, token{kind: tkComment, text: src[i:j]})
			i = j
		case c == '#':
			j := i
			for j < len(src) && src[j] != '\n' {
				j++
			}
			out = append(out, token{kind: tkComment, text: src[i:j]})
			i = j
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				j = len(src)
			} else {
				j = i + 2 + j + 2
			}
			out = append(out, token{kind: tkComment, text: src[i:j]})
			i = j
		case c == '\'' || c == '"':
			end, val, interp := scanPHPString(src, i)
			out = append(out, token{kind: tkString, text: src[i:end], val: val, quote: c, interp: interp})
			i = end
		case c == '$' && i+1 < len(src) && isIdentStart(src[i+1]):
			j := i + 1
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			out = append(out, token{kind: tkIdent, text: src[i:j]})
			i = j
		case isIdentStart(c):
			j := i
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			out = append(out, token{kind: tkIdent, text: src[i:j]})
			i = j
		case isDigit(c):
			j := i
			for j < len(src) && (isDigit(src[j]) || src[j] == '.' || src[j] == 'x' || src[j] == 'X' ||
				(src[j] >= 'a' && src[j] <= 'f') || (src[j] >= 'A' && src[j] <= 'F')) {
				j++
			}
			out = append(out, token{kind: tkNumber, text: src[i:j]})
			i = j
		default:
			n := punctLen(src[i:], phpOps)
			out = append(out, token{kind: tkPunct, text: src[i : i+n]})
			i += n
		}
	}
	return out
}

// scanPHPString 返回字符串结束位置、运行期值与是否含插值。
func scanPHPString(src string, start int) (end int, val string, interp bool) {
	quote := src[start]
	i := start + 1
	var b strings.Builder
	for i < len(src) {
		c := src[i]
		if c == quote {
			return i + 1, b.String(), interp
		}
		if c == '\\' && i+1 < len(src) {
			n := src[i+1]
			if quote == '\'' {
				// 单引号只认 \\ 与 \'
				if n == '\\' || n == '\'' {
					b.WriteByte(n)
				} else {
					b.WriteByte('\\')
					b.WriteByte(n)
				}
				i += 2
				continue
			}
			switch n {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'v':
				b.WriteByte('\v')
			case 'f':
				b.WriteByte('\f')
			case '0':
				b.WriteByte(0)
			case '\\', '"', '\'', '$':
				b.WriteByte(n)
			case 'x':
				if i+3 < len(src) && isHex(src[i+2]) && isHex(src[i+3]) {
					b.WriteByte(hexVal(src[i+2])<<4 | hexVal(src[i+3]))
					i += 4
					continue
				}
				b.WriteByte('\\')
				b.WriteByte(n)
			default:
				b.WriteByte('\\')
				b.WriteByte(n)
			}
			i += 2
			continue
		}
		if quote == '"' && c == '$' && i+1 < len(src) && (isIdentStart(src[i+1]) || src[i+1] == '{') {
			interp = true
		}
		b.WriteByte(c)
		i++
	}
	return len(src), b.String(), interp
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

var phpOps = []string{
	"===", "!==", "<<=", ">>=", "**=", "...",
	"->", "=>", "::", "==", "!=", "<=", ">=", "&&", "||", "??", ".=", "+=", "-=", "*=", "/=",
	"%=", "&=", "|=", "^=", "<<", ">>", "++", "--", "**",
}

var cOps = []string{
	">>>=", "<<=", ">>=", "...", "->", "::", "==", "!=", "<=", ">=", "&&", "||", "??",
	"+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "++", "--", "=>", "??=",
}

// punctLen 取最长匹配的运算符（缺省 1 字节）。
func punctLen(s string, ops []string) int {
	best := 1
	for _, op := range ops {
		if len(op) > best && strings.HasPrefix(s, op) {
			best = len(op)
		}
	}
	if best > len(s) {
		best = len(s)
	}
	return best
}

// lexCLike 处理 Java / C# 源码（两者字符串与注释语法足够接近）。
func lexCLike(src string, verbatimStrings bool) []token {
	var out []token
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case isSpace(c):
			j := i
			for j < len(src) && isSpace(src[j]) {
				j++
			}
			out = append(out, token{kind: tkSpace, text: src[i:j]})
			i = j
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			j := i
			for j < len(src) && src[j] != '\n' {
				j++
			}
			out = append(out, token{kind: tkComment, text: src[i:j]})
			i = j
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				j = len(src)
			} else {
				j = i + 2 + j + 2
			}
			out = append(out, token{kind: tkComment, text: src[i:j]})
			i = j
		case verbatimStrings && c == '@' && i+1 < len(src) && src[i+1] == '"':
			end, val := scanVerbatim(src, i+1)
			out = append(out, token{kind: tkString, text: src[i:end], val: val, quote: '"'})
			i = end
		case c == '"':
			end, val := scanCLikeString(src, i, '"')
			out = append(out, token{kind: tkString, text: src[i:end], val: val, quote: '"'})
			i = end
		case c == '\'':
			end, val := scanCLikeString(src, i, '\'')
			out = append(out, token{kind: tkChar, text: src[i:end], val: val, quote: '\''})
			i = end
		case isIdentStart(c):
			j := i
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			out = append(out, token{kind: tkIdent, text: src[i:j]})
			i = j
		case isDigit(c):
			j := i
			for j < len(src) && (isIdentPart(src[j]) || src[j] == '.') {
				j++
			}
			out = append(out, token{kind: tkNumber, text: src[i:j]})
			i = j
		default:
			n := punctLen(src[i:], cOps)
			out = append(out, token{kind: tkPunct, text: src[i : i+n]})
			i += n
		}
	}
	return out
}

func scanCLikeString(src string, start int, quote byte) (end int, val string) {
	i := start + 1
	var b strings.Builder
	for i < len(src) {
		c := src[i]
		if c == quote {
			return i + 1, b.String()
		}
		if c == '\\' && i+1 < len(src) {
			n := src[i+1]
			switch n {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'v':
				b.WriteByte('\v')
			case '0':
				b.WriteByte(0)
			case '\\', '"', '\'', '?':
				b.WriteByte(n)
			case 'u':
				if i+5 < len(src) && isHex(src[i+2]) && isHex(src[i+3]) && isHex(src[i+4]) && isHex(src[i+5]) {
					r := rune(hexVal(src[i+2]))<<12 | rune(hexVal(src[i+3]))<<8 |
						rune(hexVal(src[i+4]))<<4 | rune(hexVal(src[i+5]))
					b.WriteRune(r)
					i += 6
					continue
				}
				b.WriteByte('\\')
				b.WriteByte(n)
			case 'x':
				if i+3 < len(src) && isHex(src[i+2]) && isHex(src[i+3]) {
					b.WriteByte(hexVal(src[i+2])<<4 | hexVal(src[i+3]))
					i += 4
					continue
				}
				b.WriteByte('\\')
				b.WriteByte(n)
			default:
				b.WriteByte('\\')
				b.WriteByte(n)
			}
			i += 2
			continue
		}
		b.WriteByte(c)
		i++
	}
	return len(src), b.String()
}

func scanVerbatim(src string, quotePos int) (end int, val string) {
	i := quotePos + 1
	var b strings.Builder
	for i < len(src) {
		if src[i] == '"' {
			if i+1 < len(src) && src[i+1] == '"' {
				b.WriteByte('"')
				i += 2
				continue
			}
			return i + 1, b.String()
		}
		b.WriteByte(src[i])
		i++
	}
	return len(src), b.String()
}

// lexVB 处理 VBScript（换行是语句分隔符，必须原样保留）。
func lexVB(src string) []token {
	var out []token
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case isSpace(c):
			j := i
			for j < len(src) && isSpace(src[j]) {
				j++
			}
			out = append(out, token{kind: tkSpace, text: src[i:j]})
			i = j
		case c == '\'':
			j := i
			for j < len(src) && src[j] != '\n' {
				j++
			}
			out = append(out, token{kind: tkComment, text: src[i:j]})
			i = j
		case c == '"':
			j := i + 1
			var b strings.Builder
			for j < len(src) {
				if src[j] == '"' {
					if j+1 < len(src) && src[j+1] == '"' {
						b.WriteByte('"')
						j += 2
						continue
					}
					j++
					break
				}
				b.WriteByte(src[j])
				j++
			}
			out = append(out, token{kind: tkString, text: src[i:j], val: b.String(), quote: '"'})
			i = j
		case isIdentStart(c):
			j := i
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			out = append(out, token{kind: tkIdent, text: src[i:j]})
			i = j
		case isDigit(c):
			j := i
			for j < len(src) && (isIdentPart(src[j]) || src[j] == '.' || src[j] == '&') {
				j++
			}
			out = append(out, token{kind: tkNumber, text: src[i:j]})
			i = j
		default:
			n := punctLen(src[i:], vbOps)
			out = append(out, token{kind: tkPunct, text: src[i : i+n]})
			i += n
		}
	}
	return out
}

var vbOps = []string{"<>", "<=", ">=", ":="}
