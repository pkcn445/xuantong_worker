package tcpproto

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// 横向链路任务内容（0xB6 / 0xB7）的编解码。
//
// 0xB6（父级中继）有两种形态，段位不同：
//
//	xtl1|ws|<中继地址>|<relay_key>|<link_id>|<传输>|<方向>|<父级地址>|<连接超时>|<重试间隔>
//	xtl1|stream|-|<子链路 link_id>|<传输>|<方向>|<父级地址>|<连接超时>|<重试间隔>
//
// ws 形态是「节点直连中继通道」：父级拿 relay_key 连上监听器节点的中继端点，
// 与叶子传输之间做字节搬运。stream 形态是「多级中继」：父级自身也是内网叶子，
// 它在自己的上行链路上开一条 OPEN(relay) 流当通道，因此不带 relay_key（第 3 段是
// 固定占位 "-"，保持段位稳定）。
//
// 解析侧兼容历史遗留的无占位段 8 段写法；新代码一律用 9 段（stream）/ 10 段（ws）。
//
// 本模块只做编解码与形状校验，不含任何编排逻辑：谁该收到 0xB6、什么时候下发、
// 链路怎么建，都不在这里。

const (
	// RelayMagic 是 0xB6 内容的固定前缀。
	RelayMagic = "xtl1"

	// RelayFormWS 是「节点直连中继通道」形态：中继地址带 relay_key。
	RelayFormWS = "ws"
	// RelayFormStream 是「多级中继」形态：经父级自身的上行链路中继，无 relay_key。
	RelayFormStream = "stream"

	// RelayPlaceholder 是 stream 形态第 3 段的固定占位（不含 relay_key）。
	RelayPlaceholder = "-"
)

// 横向链路传输与方向取值。
const (
	// RelayTransportTCP 是 TCP 传输（跨平台）。
	RelayTransportTCP = "tcp"
	// RelayTransportSMB 是 SMB 命名管道传输（仅 Windows）。
	RelayTransportSMB = "smb"

	// RelayDirectionBind 表示叶子监听、父级拨入。
	RelayDirectionBind = "bind"
	// RelayDirectionReverse 表示父级监听、叶子拨出。
	RelayDirectionReverse = "reverse"
)

// Relay 的缺省超时（秒）。规范给的是「缺省 600 / 5」。
const (
	// DefaultRelayConnectTimeout 是父级建立中继的连接超时（秒）。
	DefaultRelayConnectTimeout = 600
	// DefaultRelayRetryInterval 是父级断线后的重拨间隔（秒）。
	DefaultRelayRetryInterval = 5
)

// 中继通道（父级 ↔ 监听器节点）的握手行。
//
// 父级连上监听器节点的中继端点后，先发一行握手、再把叶子字节原样搬过去。
// 握手行是**单行文本**（以 \n 结束）：
//
//	hello|xtlateral-relay/v1|<link_id>|<edge_id>|<route>|<relay_key>
//	ready|<link_id>
//	error|<code>|<reason>
//
// link_id 与 edge_id 让节点知道「谁要接哪条链路」；route 是节点本地的随机路径
// （端点不可枚举）；relay_key 是 per-link 凭据，节点用常数时间比较。
//
// 节点对「链路不存在 / 路由不对 / 密钥不对」一律回同一个码（404），不区分：
// 区分开就等于给扫描者一个 oracle，能判断某个 link_id 是否存在。
const (
	// RelayHelloPrefix 是中继握手行的固定前缀。
	RelayHelloPrefix = "hello|xtlateral-relay/v1"
	// RelayReadyPrefix 是中继就绪应答的前缀。
	RelayReadyPrefix = "ready|"
	// RelayErrorPrefix 是中继错误应答的前缀。
	RelayErrorPrefix = "error|"
)

// 中继通道的错误码。数值与规范 §8.1 的 WebSocket 关闭码对齐，便于对照排查。
const (
	// RelayCodeNotFound 是「链路不存在 / 路由不对 / 密钥不对」的统一伪装码。
	RelayCodeNotFound = 404
	// RelayCodeRevoked 表示链路已被操作员撤销。
	RelayCodeRevoked = 4001
	// RelayCodeExpired 表示链路已过期。
	RelayCodeExpired = 4002
	// RelayCodeMismatch 表示 edge_id 与该链路的父级主机不符。
	RelayCodeMismatch = 4003
	// RelayCodeProtocol 表示协议错误或背压。
	RelayCodeProtocol = 4004
	// RelayCodeShutdown 表示节点正在关闭（可重试）。
	RelayCodeShutdown = 4005
	// RelayCodeSuperseded 表示同一链路已有更新的中继接管。
	RelayCodeSuperseded = 4006
)

// RelayHello 是中继握手行的解析结果。
type RelayHello struct {
	// LinkID 是链路标识（32 位十六进制）。
	LinkID string
	// EdgeID 是父级主机标识（父级的 beacon_id）。
	EdgeID string
	// Route 是节点本地的随机路径。
	Route string
	// RelayKey 是 per-link 中继凭据（不得落盘、不得写日志）。
	RelayKey string
}

// BuildRelayHello 生成中继握手行。
func BuildRelayHello(linkID, edgeID, route, relayKey string) (string, error) {
	if !isHexLen(linkID, 32) {
		return "", fmt.Errorf("中继握手的 link_id 必须是 32 位十六进制")
	}
	if strings.TrimSpace(edgeID) == "" {
		return "", fmt.Errorf("中继握手缺少 edge_id")
	}
	if strings.TrimSpace(route) == "" {
		return "", fmt.Errorf("中继握手缺少路由")
	}
	if !isHexLen(relayKey, 64) {
		return "", fmt.Errorf("中继握手的 relay_key 必须是 64 位十六进制")
	}
	parts := []string{"hello", "xtlateral-relay/v1", linkID, edgeID, route, relayKey}
	for _, p := range parts {
		if strings.ContainsAny(p, "|\n\r") {
			return "", fmt.Errorf("中继握手字段不能含分隔符或换行")
		}
	}
	return strings.Join(parts, "|") + "\n", nil
}

// ParseRelayHello 解析中继握手行（去掉行尾换行）。
func ParseRelayHello(line string) (RelayHello, error) {
	line = strings.TrimRight(line, "\r\n")
	parts := strings.Split(line, "|")
	if len(parts) != 6 || parts[0] != "hello" || parts[1] != "xtlateral-relay/v1" {
		return RelayHello{}, fmt.Errorf("中继握手行格式非法")
	}
	if !isHexLen(parts[2], 32) {
		return RelayHello{}, fmt.Errorf("中继握手的 link_id 必须是 32 位十六进制")
	}
	if strings.TrimSpace(parts[3]) == "" {
		return RelayHello{}, fmt.Errorf("中继握手缺少 edge_id")
	}
	if strings.TrimSpace(parts[4]) == "" {
		return RelayHello{}, fmt.Errorf("中继握手缺少路由")
	}
	if !isHexLen(parts[5], 64) {
		return RelayHello{}, fmt.Errorf("中继握手的 relay_key 必须是 64 位十六进制")
	}
	return RelayHello{LinkID: parts[2], EdgeID: parts[3], Route: parts[4], RelayKey: parts[5]}, nil
}

// ParseRelayReply 解析中继端点的应答行。
//
// ready 为 true 表示中继通道已建立；否则 code 与 reason 给出可读原因。
func ParseRelayReply(line string) (ready bool, code int, reason string, err error) {
	line = strings.TrimRight(line, "\r\n")
	switch {
	case strings.HasPrefix(line, RelayReadyPrefix):
		linkID := strings.TrimSpace(strings.TrimPrefix(line, RelayReadyPrefix))
		if !isHexLen(linkID, 32) {
			return false, 0, "", fmt.Errorf("中继就绪应答缺少 link_id")
		}
		return true, 0, "", nil
	case strings.HasPrefix(line, RelayErrorPrefix):
		parts := strings.SplitN(strings.TrimPrefix(line, RelayErrorPrefix), "|", 2)
		code, cerr := strconv.Atoi(strings.TrimSpace(parts[0]))
		if cerr != nil {
			return false, 0, "", fmt.Errorf("中继错误应答的码非法")
		}
		reason = ""
		if len(parts) == 2 {
			reason = strings.TrimSpace(parts[1])
		}
		return false, code, reason, nil
	default:
		return false, 0, "", fmt.Errorf("中继应答格式非法")
	}
}

// Relay 是 0xB6 的解析结果。
//
// ws 形态：RelayURL 与 RelayKey 有值，LinkID 是本链路标识。
// stream 形态：RelayURL 与 RelayKey 为空，LinkID 是**子链路**的标识。
type Relay struct {
	// Form 是 RelayFormWS 或 RelayFormStream。
	Form string
	// RelayURL 是中继通道地址（仅 ws 形态）。本节点的实现形如
	// tcp://<host>:<port>/<随机路由>。
	RelayURL string
	// RelayKey 是 per-link 中继凭据（仅 ws 形态）。父级不得落盘、不得写日志。
	RelayKey string
	// LinkID 是链路标识（ws 形态）或子链路标识（stream 形态），32 位十六进制。
	LinkID string
	// Transport 是 tcp 或 smb。
	Transport string
	// Direction 是 bind 或 reverse。
	Direction string
	// ParentAddr 是父级要拨（bind）或要听（reverse）的地址。
	ParentAddr string
	// ConnectTimeout 是连接超时（秒）。
	ConnectTimeout int
	// RetryInterval 是重试间隔（秒）。
	RetryInterval int
}

// IsStream 判断是否为多级中继形态。
func (r Relay) IsStream() bool { return r.Form == RelayFormStream }

// BuildRelay 生成 0xB6 内容（ws 形态十段）。
//
// 参数按 ws 形态的语义给出：relayURL 是中继端点地址，relayKey 是 per-link 凭据，
// linkID 是本链路标识。父级地址、超时与重试由调用方按现场决定。
//
// 生成的形态与 ParseRelay 完全对称：解析→重建 得到同一段位。
func BuildRelay(relayURL, relayKey, linkID, transport, direction, parentAddr string, connectTimeout, retryInterval int) (string, error) {
	if strings.TrimSpace(relayURL) == "" {
		return "", fmt.Errorf("中继地址不能为空")
	}
	if strings.ContainsAny(relayURL, "|") {
		return "", fmt.Errorf("中继地址不能含分隔符")
	}
	if !isHexLen(relayKey, 64) {
		return "", fmt.Errorf("relay_key 必须是 64 位十六进制")
	}
	if !isHexLen(linkID, 32) {
		return "", fmt.Errorf("link_id 必须是 32 位十六进制")
	}
	if transport != RelayTransportTCP && transport != RelayTransportSMB {
		return "", fmt.Errorf("不支持的横向传输：%q", transport)
	}
	if direction != RelayDirectionBind && direction != RelayDirectionReverse {
		return "", fmt.Errorf("不支持的横向方向：%q", direction)
	}
	if strings.TrimSpace(parentAddr) == "" {
		return "", fmt.Errorf("父级地址不能为空")
	}
	if strings.ContainsAny(parentAddr, "|") {
		return "", fmt.Errorf("父级地址不能含分隔符")
	}
	if connectTimeout <= 0 {
		connectTimeout = DefaultRelayConnectTimeout
	}
	if retryInterval <= 0 {
		retryInterval = DefaultRelayRetryInterval
	}
	parts := []string{
		RelayMagic, RelayFormWS, relayURL, relayKey, linkID,
		transport, direction, parentAddr,
		strconv.Itoa(connectTimeout), strconv.Itoa(retryInterval),
	}
	return strings.Join(parts, "|"), nil
}

// ParseRelay 解析 0xB6 内容。
//
// ws 形态十段、stream 形态九段；历史遗留的无占位段八段写法按 stream 形态解析。
// 形态不符时返回错误，不做「尽力而为」的猜测——父级拿到的段位决定它连哪里、
// 用哪把密钥，猜错就是连错主机或用错密钥。
func ParseRelay(content string) (Relay, error) {
	parts := strings.Split(content, "|")
	switch len(parts) {
	case 10:
		return parseRelayWS(parts)
	case 9:
		return parseRelayStream(parts)
	case 8:
		// 历史遗留：无占位段的 stream 写法（第 3 段直接是子链路标识）。
		// 补上占位段后与九段写法同形。
		legacy := make([]string, 0, 9)
		legacy = append(legacy, parts[0], parts[1], RelayPlaceholder)
		legacy = append(legacy, parts[2:]...)
		return parseRelayStream(legacy)
	default:
		return Relay{}, fmt.Errorf("%s 任务内容段数非法：期望 10 段（ws）或 9 段（stream），实际 %d 段",
			TaskRelayLink, len(parts))
	}
}

// parseRelayWS 解析 ws 形态（十段）。
func parseRelayWS(parts []string) (Relay, error) {
	if parts[0] != RelayMagic {
		return Relay{}, fmt.Errorf("%s 任务内容前缀非法：%q", TaskRelayLink, parts[0])
	}
	if parts[1] != RelayFormWS {
		return Relay{}, fmt.Errorf("%s 任务内容形态非法：%q", TaskRelayLink, parts[1])
	}
	if strings.TrimSpace(parts[2]) == "" {
		return Relay{}, fmt.Errorf("%s 任务内容缺少中继地址", TaskRelayLink)
	}
	if !isHexLen(parts[3], 64) {
		return Relay{}, fmt.Errorf("%s 任务内容的 relay_key 必须是 64 位十六进制", TaskRelayLink)
	}
	if !isHexLen(parts[4], 32) {
		return Relay{}, fmt.Errorf("%s 任务内容的 link_id 必须是 32 位十六进制", TaskRelayLink)
	}
	r := Relay{
		Form:       RelayFormWS,
		RelayURL:   parts[2],
		RelayKey:   parts[3],
		LinkID:     parts[4],
		Transport:  parts[5],
		Direction:  parts[6],
		ParentAddr: parts[7],
	}
	if err := r.finish(parts[8], parts[9]); err != nil {
		return Relay{}, err
	}
	return r, nil
}

// parseRelayStream 解析 stream 形态（九段，第 3 段是固定占位）。
func parseRelayStream(parts []string) (Relay, error) {
	if parts[0] != RelayMagic {
		return Relay{}, fmt.Errorf("%s 任务内容前缀非法：%q", TaskRelayLink, parts[0])
	}
	if parts[1] != RelayFormStream {
		return Relay{}, fmt.Errorf("%s 任务内容形态非法：%q", TaskRelayLink, parts[1])
	}
	if parts[2] != RelayPlaceholder {
		return Relay{}, fmt.Errorf("%s 任务内容的 stream 形态第 3 段必须是占位 %q", TaskRelayLink, RelayPlaceholder)
	}
	if !isHexLen(parts[3], 32) {
		return Relay{}, fmt.Errorf("%s 任务内容的子链路标识必须是 32 位十六进制", TaskRelayLink)
	}
	r := Relay{
		Form:       RelayFormStream,
		LinkID:     parts[3],
		Transport:  parts[4],
		Direction:  parts[5],
		ParentAddr: parts[6],
	}
	if err := r.finish(parts[7], parts[8]); err != nil {
		return Relay{}, err
	}
	return r, nil
}

// finish 校验并补齐传输、方向与两个时间参数。
func (r *Relay) finish(timeoutText, retryText string) error {
	if r.Transport != RelayTransportTCP && r.Transport != RelayTransportSMB {
		return fmt.Errorf("%s 任务内容的传输非法：%q", TaskRelayLink, r.Transport)
	}
	if r.Direction != RelayDirectionBind && r.Direction != RelayDirectionReverse {
		return fmt.Errorf("%s 任务内容的方向非法：%q", TaskRelayLink, r.Direction)
	}
	if strings.TrimSpace(r.ParentAddr) == "" {
		return fmt.Errorf("%s 任务内容缺少父级地址", TaskRelayLink)
	}
	if strings.ContainsAny(r.ParentAddr, "|") {
		return fmt.Errorf("%s 任务内容的父级地址不能含分隔符", TaskRelayLink)
	}
	timeout, err := relaySeconds(timeoutText, DefaultRelayConnectTimeout)
	if err != nil {
		return fmt.Errorf("%s 任务内容的连接超时非法：%w", TaskRelayLink, err)
	}
	retry, err := relaySeconds(retryText, DefaultRelayRetryInterval)
	if err != nil {
		return fmt.Errorf("%s 任务内容的重试间隔非法：%w", TaskRelayLink, err)
	}
	r.ConnectTimeout = timeout
	r.RetryInterval = retry
	return nil
}

// relaySeconds 解析一个秒数；空串取缺省值，非正数按缺省处理。
func relaySeconds(text string, def int) (int, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return def, nil
	}
	v, err := strconv.Atoi(text)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("%q 不是正整数", text)
	}
	return v, nil
}

// ParseRelayClose 解析 0xB7 内容（单段：link_id）。
func ParseRelayClose(content string) (string, error) {
	linkID := strings.TrimSpace(content)
	if !isHexLen(linkID, 32) {
		return "", fmt.Errorf("%s 任务内容的 link_id 必须是 32 位十六进制", TaskRelayUnlink)
	}
	return linkID, nil
}

// isHexLen 判断 s 是否是长度恰为 n 的十六进制串（大小写均可）。
func isHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
