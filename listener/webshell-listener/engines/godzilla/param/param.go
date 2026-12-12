// Package param 实现哥斯拉的参数二进制序列化格式。
//
// 格式（无结尾分隔符）：
//
//	重复 N 次: key(ASCII, 0x21~0x7E) + 0x02 + int32 小端长度 + value 字节
//
// 对应 util/http/Parameter.java 的 serialize / unSerialize。
package param

import "encoding/binary"

const nextValue = 0x02

// Marshal 按哥斯拉规则序列化参数表。
// 注意 key 必须是可打印 ASCII，否则服务端解析会截断。
func Marshal(m map[string][]byte) []byte {
	n := 0
	for k, v := range m {
		n += len(k) + 1 + 4 + len(v)
	}
	out := make([]byte, 0, n)
	var lenBuf [4]byte
	for k, v := range m {
		out = append(out, k...)
		out = append(out, nextValue)
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(v)))
		out = append(out, lenBuf[:]...)
		out = append(out, v...)
	}
	return out
}

// Unmarshal 解析哥斯拉参数流。
// 与服务端行为一致：遇到 0x02 前的内容是 key，随后 4 字节小端长度 + value；
// 出现 <=0x20 或 >0x7E 的字节视为流结束。
func Unmarshal(buf []byte) map[string][]byte {
	res := make(map[string][]byte)
	key := make([]byte, 0, 24)
	for i := 0; i < len(buf); i++ {
		c := buf[i]
		if c == nextValue {
			if i+5 > len(buf) {
				break // 长度字段不完整
			}
			n := int(binary.LittleEndian.Uint32(buf[i+1 : i+5]))
			start := i + 5
			if start+n > len(buf) {
				n = len(buf) - start // 容忍截断
			}
			if n < 0 {
				break
			}
			res[string(key)] = buf[start : start+n]
			i = start + n - 1
			key = key[:0]
			continue
		}
		if c <= 0x20 || c > 0x7E {
			break // 非法 key 字符，流结束
		}
		key = append(key, c)
	}
	return res
}
