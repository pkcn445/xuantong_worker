package tcpproto

// 0xB5 端口转发的任务内容与 open 控制帧解析。
//
// 事实来源：sdk/beaconsdk/task.go 的 Forward / ParseForward / ParseForwardOpen
// （平台内置后门与代理节点共用同一套语义）；本文件是 go 1.20 的逐字段同形实现，
// 供 tcpbeacon（go 1.20 模块，不能引用声明 go 1.27 的 SDK）使用。
//
// 任务内容（master 拼装，六段；第 5/6 段可缺省为 port/direct，兼容旧四段格式）：
//
//	代理节点控制ws地址|16位转发key|目标地址或-|转发ID|模式(port|socks5)|传输(direct|lateral)
//
// 后门主动出站连接控制 WebSocket（hello|proxyv1 → ready），每收到一条 open 控制帧
// 就为目标 TCP 连接开一条数据 WebSocket 并双向加密转发。

import (
	"fmt"
	"strconv"
	"strings"
)

// Forward 是 0xB5 任务内容的解析结果。
type Forward struct {
	// ControlWS 是代理节点控制 WebSocket 地址（不含查询串）。
	ControlWS string
	// ForwardKey 是 16 位转发 key（控制/数据 WebSocket 的鉴权凭据）。
	ForwardKey string
	// Target 是固定目标地址；mode=socks5 时为 "-"，真实目标由 open 帧动态下发。
	Target string
	// ForwardID 是转发标识（进程内去重键）。
	ForwardID string
	// Mode 是目标模式：port（固定目标，缺省）或 socks5（动态目标）。
	Mode string
	// Transport 是数据面传输：direct（后门直拨代理节点，缺省）或 lateral
	// （经横向链路 OPEN(connect) 中转，仅内网叶子后门可用）。
	Transport string
}

// Forward 的模式与传输取值（与 proxy_worker 侧一致）。
const (
	// ForwardModePort：固定目标转发，行为与旧四段 0xB5 一致。
	ForwardModePort = "port"
	// ForwardModeSOCKS5：动态目标转发，目标由 open 控制帧第 4 段下发。
	ForwardModeSOCKS5 = "socks5"
	// ForwardTransportDirect：beacon 直拨代理节点控制/数据 WebSocket（缺省）。
	ForwardTransportDirect = "direct"
	// ForwardTransportLateral：经横向链路 OPEN(connect) 字节流承载 WebSocket。
	ForwardTransportLateral = "lateral"
)

// ParseForward 解析 0xB5 内容（兼容旧四段格式：第 5/6 段缺省 port/direct）。
func ParseForward(content string) (Forward, error) {
	parts := strings.SplitN(content, "|", 6)
	if len(parts) < 4 {
		return Forward{}, segError("0xB5", 4, len(parts))
	}
	f := Forward{
		ControlWS:  parts[0],
		ForwardKey: parts[1],
		Target:     parts[2],
		ForwardID:  parts[3],
		Mode:       ForwardModePort,
		Transport:  ForwardTransportDirect,
	}
	if len(parts) >= 5 {
		if v := strings.TrimSpace(parts[4]); v != "" {
			f.Mode = v
		}
	}
	if len(parts) >= 6 {
		if v := strings.TrimSpace(parts[5]); v != "" {
			f.Transport = v
		}
	}
	switch f.Mode {
	case ForwardModePort, ForwardModeSOCKS5:
	default:
		return Forward{}, fmt.Errorf("0xB5 未知目标模式：%q", f.Mode)
	}
	switch f.Transport {
	case ForwardTransportDirect, ForwardTransportLateral:
	default:
		return Forward{}, fmt.Errorf("0xB5 未知数据面传输：%q", f.Transport)
	}
	return f, nil
}

// ForwardOpen 是 0xB5 控制隧道的 open 控制帧解析结果：
//
//	open|<stream_token>|<stream_key>[|<动态目标或密文格式版本>][|<密文格式版本>]
//
// 段数随模式与密文协商结果变化：
//   - mode=port：open|token|stream_key，协商 v3 时追加第 4 段密文格式版本；
//   - mode=socks5：open|token|stream_key|target，协商 v3 时追加第 5 段版本。
//
// Target 为空表示使用 0xB5 任务内容里的固定目标（兼容固定目标转发）。
type ForwardOpen struct {
	Token     string
	StreamKey string
	Target    string
	// CipherVer 是控制帧可选的密文格式版本（0 表示旧格式 / 未声明）。
	CipherVer int
}

// ParseForwardOpen 解析 open 控制帧。mode 取 0xB5 的 Forward.Mode：socks5 时
// 第 4 段是动态目标、第 5 段是可选密文格式版本；port 时第 4 段是可选密文
// 格式版本。帧格式非法时返回错误，调用端按协议回 error|<token>|<原因>。
func ParseForwardOpen(frame, mode string) (ForwardOpen, error) {
	text, ok := strings.CutPrefix(frame, "open|")
	if !ok {
		return ForwardOpen{}, fmt.Errorf("不是 open 控制帧：%q", frame)
	}
	parts := strings.Split(text, "|")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ForwardOpen{}, fmt.Errorf("open 控制帧段数不足或令牌为空：%q", frame)
	}
	o := ForwardOpen{Token: parts[0], StreamKey: parts[1]}
	if mode == ForwardModeSOCKS5 {
		if len(parts) >= 3 {
			o.Target = strings.TrimSpace(parts[2])
		}
		if len(parts) >= 4 {
			o.CipherVer = intArgOr(parts[3], 0)
		}
		return o, nil
	}
	if len(parts) >= 3 {
		o.CipherVer = intArgOr(parts[2], 0)
	}
	return o, nil
}

// intArgOr 把十进制整数段落解析为 int；非法或缺失时取缺省值。
//
// 与 SDK 的 beaconsdk 实现同口径：只认完整十进制整数（"10.0.0.9:3389" 这类
// 非整数段必须回落缺省值，不能被 Sscanf 截出前导 "10"）。
func intArgOr(raw string, fallback int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}
