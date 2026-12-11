package tcpproto

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// 凭据段在摘要里的替换标记。
const redacted = "***"

// 默认摘要长度（字符数）。
const defaultSummaryRunes = 160

// Summarize 生成任务内容的**脱敏摘要**，用于任务日志与 GetTaskResults.content。
//
// 存储与送达的 content 永远保持逐字节不变；本函数只服务于「展示」这一条路径。
//
// 返回值必须是**内容本身**（脱敏后），不能带类型码前缀：master 的任务日志把
// `content` 原样存成任务摘要，前端按 `content == 用户请求的路径` 判断「本次列目录
// 任务是否已回显」（目录页等它等到超时就是这里对不上）。类型码在 TaskResult.type
// 里单独返回，不需要塞进 content。
// 脱敏口径（与 spec/listener-plugin-loading.md §7 及平台 taskredact 一致）：
//
//	0xA8 插件加载      第 2 段（一次性拉取凭据）→ ***
//	0xA5 投递文件      第 2 段（拉取凭据）→ ***
//	0xA6 回传文件      第 2 段（推送凭据）→ ***
//	0xA3 / 0xB4        第 3 段（拉取凭据）→ ***
//	0xB3 超级终端      第 2 段（会话密钥）→ ***
//	0xB5 端口转发      第 2 段（转发 key）→ ***
//	0xB6 建横向中继    第 4 段（relay_key）→ ***
//	0xB8 横向投递      第 4 段（登录凭据）与第 7 段（PULL 凭据）→ ***
//	0xB9 令牌操纵      第 3 段（b64 口令）→ ***
//
// 其余任务类型的摘要就是「脱敏后的内容原文」。参数段（0xA8 第 5 段）可能很长，
// 摘要按 maxRunes 截断并加尾标；<=0 时取默认 160。
func Summarize(taskType string, content []byte, maxRunes int) string {
	typ := NormalizeType(taskType)
	text := string(content)
	if text == "" {
		return ""
	}
	return Truncate(RedactContent(typ, text), maxRunes)
}

// RedactContent 按任务类型抹掉内容里的凭据段，返回可直接展示/落库的文本。
//
// 段数不足时不追加、不报错，只对已存在的段做替换——脱敏不会因为格式异常而漏掉内容，也不会因解析失败而报错
// （监听器不参与内容语义，任何启发式判断都不能阻断展示）。
//
// 两条规则合起来保证「凭据不泄漏」：
//
//  1. **形态正确时**按各任务类型的凭据下标替换（可能有多段，如 0xB8 的登录
//     凭据与 PULL 凭据），并逐个替换**全部候选下标**——只脱敏一个下标时，
//     段数异常会让凭据落到别的下标上而漏掉。
//  2. **形态不符时**（段数不在该任务的合法段数集合内）无法判断凭据落在哪，
//     此时按 fail-closed 处理：第 2 段起全部替换。宁可少显示，也不让明文
//     秘密进任务日志。
func RedactContent(taskType, content string) string {
	rule, ok := redactionRules[NormalizeType(taskType)]
	if !ok {
		return content
	}
	parts := strings.SplitN(content, "|", rule.splitN)
	if !rule.wellFormed(len(parts)) {
		// 形态异常：凭据位置不可知，第 2 段起全部脱敏。
		return redactFrom(parts, 1)
	}
	return redactAt(parts, rule.idxs)
}

// redactionRule 是一类任务的脱敏口径。
type redactionRule struct {
	// splitN 是解析口径（段数上限）：最后一段保留剩余全部内容（含分隔符）。
	splitN int
	// expected 是该任务各合法形态的段数集合。
	expected []int
	// idxs 是凭据候选下标（0 起）。
	idxs []int
}

// wellFormed 判断实际段数是否落在该任务的合法形态内。
func (r redactionRule) wellFormed(n int) bool {
	for _, e := range r.expected {
		if e == n {
			return true
		}
	}
	return false
}

// redactionRules 是各任务类型的脱敏口径表。
var redactionRules = map[string]redactionRule{
	// 0xA8 五段：数据面地址 | 一次性拉取凭据 | 文件类型 | 执行方式 | 参数
	TaskPluginLoad: {splitN: 5, expected: []int{5}, idxs: []int{1}},
	// 0xA5 四段：数据面地址 | 拉取凭据 | 落地名 | 目标目录
	TaskFileUpload: {splitN: 4, expected: []int{4}, idxs: []int{1}},
	// 0xA6 三段：数据面地址 | 推送凭据 | 目标文件路径
	TaskFileDownload: {splitN: 3, expected: []int{3}, idxs: []int{1}},
	// 0xA3 / 0xB4 五段：… | … | 拉取凭据 | …
	TaskProcessClone:  {splitN: 5, expected: []int{5}, idxs: []int{2}},
	TaskProcessInject: {splitN: 5, expected: []int{5}, idxs: []int{2}},
	// 0xB3 三段：终端 ws 地址 | 会话密钥 | 可执行路径
	TaskTerminal: {splitN: 3, expected: []int{3}, idxs: []int{1}},
	// 0xB5 六段：… | 转发 key | …
	TaskPortForward: {splitN: 6, expected: []int{6}, idxs: []int{1}},
	// 0xB6：xtl1|ws|中继ws|relay_key|link_id|传输|方向|父级地址|超时|重试
	// stream 形态第 3 段是 "-"（没有 relay_key），段数少一个。
	TaskRelayLink: {splitN: 10, expected: []int{10, 9}, idxs: []int{3}},
	// 0xB8：xtle1|技术|目标|凭据|数据面地址|拉取路由|PULL凭据|文件名|sha256|目标侧名|cleanup|link_id|extra
	TaskLateralExec: {splitN: 13, expected: []int{13}, idxs: []int{3, 6}},
	// 0xB9：make|b64用户|b64口令|登录类型 / steal|PID / revert / status
	TaskTokenOps: {splitN: 4, expected: []int{4, 2, 1}, idxs: []int{2}},
}

// redactAt 把第 idxs 段（0 起）替换为 ***；空段保持原样（它本身就说明没有凭据）。
func redactAt(parts []string, idxs []int) string {
	changed := false
	for _, idx := range idxs {
		if idx < 0 || idx >= len(parts) || parts[idx] == "" {
			continue
		}
		parts[idx] = redacted
		changed = true
	}
	if !changed {
		return strings.Join(parts, "|")
	}
	return strings.Join(parts, "|")
}

// redactFrom 把第 from 段起全部替换为 ***（fail-closed 路径）。
func redactFrom(parts []string, from int) string {
	for i := from; i < len(parts); i++ {
		if parts[i] == "" {
			continue
		}
		parts[i] = redacted
	}
	return strings.Join(parts, "|")
}

// Truncate 按字符数截断文本，超出时追加尾标说明。
func Truncate(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = defaultSummaryRunes
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return fmt.Sprintf("%s…（摘要超长，已截断，共 %d 字节）", s[:i], len(s))
		}
		count++
	}
	return s
}
