// Package codec 负责哥斯拉的传输层加解密（Cryption）。
//
// 每个 Codec 对应 core/imp/Cryption 的一个实现：
//   - Encode: 把参数明文打包成可直接作为 HTTP body 的字节
//   - Decode: 从 HTTP 响应原文里截取并还原出明文
//   - Wraps:  是否需要在外层再拼 reqLeft/reqRight（isSendRLData）
package codec

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Codec 是一种哥斯拉加密器。
type Codec interface {
	Name() string
	Encode(plain []byte) ([]byte, error)
	Decode(resp []byte) ([]byte, error)
	// Wraps 对应 isSendRLData()
	Wraps() bool
}

// ContentTyper 是可选接口：声明该加密器需要的 Content-Type。
// RAW 系必须返回空串——否则 ASP.NET 之类会按表单抢先解析 body，导致服务端读不到原始流。
type ContentTyper interface {
	ContentType() string
}

// Factory 由密码和密钥构造 Codec。
type Factory func(pass, secretKey string) Codec

var registry = map[string]Factory{}

func register(names []string, f Factory) {
	for _, n := range names {
		registry[n] = f
	}
}

// New 按注册名创建 Codec。
func New(name, pass, secretKey string) (Codec, error) {
	f, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf("不支持的加密器 %q（可用: %v）", name, Names())
	}
	return f(pass, secretKey), nil
}

// Names 返回已支持的加密器，按字母序。
func Names() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ErrTruncated 响应被截断：只回了左标记。
var ErrTruncated = errors.New("马端执行中断（只返回了左标记，常见于数据库连接失败、未捕获的异常）")

var ErrMarkerNotFound = errors.New("响应中未找到左右标记（密钥/密码不匹配，或马未正常工作）")

// md5Hex 返回小写 32 位 md5。
func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// key16 对应 ShellEntity.getSecretKeyX(): md5(secretKey) 前 16 位字符。
func key16(secretKey string) string { return md5Hex(secretKey)[:16] }

// xorShift 与服务端 encode($D,$K) 一致：out[i] = in[i] ^ key[(i+1)&0x0F]
func xorShift(data, key []byte) []byte {
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ key[(i+1)&0x0F]
	}
	return out
}

// bounds 计算左右标记，upper 为 true 时转大写（Java/C# 系）。
func bounds(pass, key string, upper bool) (string, string) {
	m := md5Hex(pass + key)
	l, r := m[:16], m[16:]
	if upper {
		return upper16(l), upper16(r)
	}
	return l, r
}

// md5BigIntHex 复刻 JSP 马的标记生成方式：
// new java.math.BigInteger(1, digest).toString(16) —— **不补前导零**。
// （PHP 的 md5() 一定补零到 32 位，所以只有 Java/C# 系的标记有这个问题）
func md5BigIntHex(pass, key string) string {
	h := strings.TrimLeft(md5Hex(pass+key), "0")
	if h == "" {
		return "0"
	}
	return h
}

// boundsBig 返回按 BigInteger 语义（不补零）切分的左右标记。
func boundsBig(pass, key string, upper bool) (string, string) {
	h := md5BigIntHex(pass, key)
	if len(h) < 32 {
		// 上游 substring(0,16)/substring(16) 会得到 16 位 + 剩余位
		if len(h) < 16 {
			return h, ""
		}
	}
	l, r := h[:16], h[16:]
	if upper {
		return upper16(l), upper16(r)
	}
	return l, r
}

func upper16(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'f' {
			b[i] -= 32
		}
	}
	return string(b)
}

// middle 截取 left 与 right 之间的内容（对应 functions.subMiddleStr）。
func middle(resp []byte, left, right string) ([]byte, error) {
	i := indexOf(resp, []byte(left), 0)
	if i < 0 {
		return nil, ErrMarkerNotFound
	}
	i += len(left)
	j := indexOf(resp, []byte(right), i)
	if j < 0 {
		// 左标记有了、右标记没了 = 马端执行到一半挂掉（PHP 8 上 mysqli 抛异常、
		// 未捕获的 Error 等都会这样），不是密钥问题，别当会话丢失去重投。
		return nil, ErrTruncated
	}
	return resp[i:j], nil
}

func indexOf(hay, needle []byte, from int) int {
	if from > len(hay) {
		return -1
	}
	for i := from; i+len(needle) <= len(hay); i++ {
		match := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
