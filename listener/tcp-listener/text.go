package main

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// b64NamePrefix 是后门为「非 UTF-8 文件名」加的前缀。
//
// 后门在 Windows 中文系统上拿到的文件名是 GBK 字节；JSON 序列化会把非法 UTF-8
// 替换成 U+FFFD，原始名字就永久丢了。因此后门对这类名字做 base64 转义，监听器
// 收到后再解码成本地可读文本——监听器才是持有 x/text 的一侧（后门必须能只用
// 标准库在 Win7 上编译）。
const b64NamePrefix = "b64:"

// replacementRune 是无法解码时的替换字符。
const replacementRune = "\uFFFD"

// decodeText 把后门送上来的字节串转成可安全写进 proto string 的 UTF-8 文本。
//
// 顺序：合法 UTF-8 直接返回 → 尝试 GB18030（GBK 超集，中文 Windows 的默认
// 代码页）→ 仍失败则按 U+FFFD 逐字节替换。proto 的 string 字段必须是合法
// UTF-8，否则 gRPC 序列化直接失败——那样 master 会看到「节点故障」而不是
// 任务结果。
func decodeText(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if utf8.Valid(b) {
		return string(b)
	}
	if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b); err == nil && utf8.Valid(decoded) {
		return string(decoded)
	}
	return strings.ToValidUTF8(string(b), replacementRune)
}

// normalizeDirEntries 把目录清单里的文件名统一成 UTF-8。
//
// 后门对非 UTF-8 名字做了 "b64:" 转义；这里解码并按 GB18030 还原成本地可读文本，
// 让 master 的目录视图不出现乱码。条目不足四列时按原样补齐，保持形状稳定。
func normalizeDirEntries(entries [][]string) [][]string {
	out := make([][]string, 0, len(entries))
	for _, row := range entries {
		normalized := make([]string, 0, len(row))
		for i, cell := range row {
			if i == 0 {
				normalized = append(normalized, decodeDirName(cell))
				continue
			}
			normalized = append(normalized, strings.ToValidUTF8(cell, replacementRune))
		}
		out = append(out, normalized)
	}
	return out
}

// decodeDirName 还原单个文件名。
func decodeDirName(name string) string {
	name = strings.ToValidUTF8(name, replacementRune)
	rest, ok := strings.CutPrefix(name, b64NamePrefix)
	if !ok {
		return name
	}
	raw, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		return name
	}
	return decodeText(raw)
}

// sizeUnits 是文件大小的进位单位（1024 进制，与前端 formatBytes 同一口径）。
var sizeUnits = []string{"B", "KB", "MB", "GB", "TB", "PB"}

// formatSize 把字节数格式化成 master 目录视图期望的**人类可读串**。
//
// 为什么必须在这里格式化：master 的目录树只做 `名称*大小*权限` 的字符串切分，
// 「大小」列直接展示、并交给一个 `^([\d.]+)\s*([KMGTPE]?B)?$` 的解析器换算排序，
// 因此内置监听器给的是 "2.72 KB" 这样的串。给裸字节（"2790"）虽然也能被解析成
// 字节数，但界面会原样显示成 2790，和平台其它节点不一致——这正是实机对比出来的
// 差异。口径：B 取整、其余保留两位小数；非正数统一 "0 B"。
func formatSize(bytes int64) string {
	if bytes <= 0 {
		return "0 B"
	}
	if bytes < 1024 {
		return strconv.FormatInt(bytes, 10) + " B"
	}
	value := float64(bytes)
	unit := 0
	for value >= 1024 && unit < len(sizeUnits)-1 {
		value /= 1024
		unit++
	}
	return strconv.FormatFloat(value, 'f', 2, 64) + " " + sizeUnits[unit]
}
