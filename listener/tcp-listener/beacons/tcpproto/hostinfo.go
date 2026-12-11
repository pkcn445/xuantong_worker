package tcpproto

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// HostInfo 是后门上线时上报的主机信息（HELLO.HostInfo 的 JSON 形状）。
//
// 字段名与语义与 xuantong/sdk/beaconsdk.HostInfo 逐字一致：监听器把它翻译成
// HostInfoMsg 透传给 master。两端都引用本结构，避免字段名各写一遍再漂移。
type HostInfo struct {
	ID             string `json:"id"`
	Hostname       string `json:"hostname"`
	Username       string `json:"username"`
	OsVersion      string `json:"os_version"`
	OsType         string `json:"os_type"`
	Cpu            string `json:"cpu"`
	LocalIP        string `json:"local_ip"`
	RemoteIP       string `json:"remote_ip"`
	CodeType       string `json:"code_type"`
	SleepTime      string `json:"sleep_time"`
	AliveTime      int64  `json:"alive_time"`
	Remark         string `json:"remark"`
	CurrentProcess string `json:"current_process"`
	Caps           string `json:"caps"`
	BeaconID       string `json:"beacon_id"`
	JitterPercent  int    `json:"jitter_percent"`
}

// MarshalHostInfo 序列化主机信息。
func MarshalHostInfo(h HostInfo) ([]byte, error) { return json.Marshal(h) }

// ParseHostInfo 反序列化主机信息，并补上缺省项：beacon_id 缺失时回落 id。
func ParseHostInfo(b []byte) (HostInfo, error) {
	var h HostInfo
	if err := json.Unmarshal(b, &h); err != nil {
		return HostInfo{}, fmt.Errorf("主机信息不是合法 JSON：%w", err)
	}
	if h.BeaconID == "" {
		h.BeaconID = h.ID
	}
	return h, nil
}

// RandomHex 生成 n 字节随机数的十六进制串（2n 个字符）。
func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewSessionID 生成 32 位十六进制的会话标识。
func NewSessionID() (string, error) { return RandomHex(16) }

// NewTaskID 生成 UUID 形态（8-4-4-4-12）的稳定任务标识。
//
// 版本位按 RFC 4122（v4 + variant），便于 master 侧与日志工具按 UUID 解析。
func NewTaskID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// NewPSK 生成 32 字节预共享密钥。
//
// 返回值是原始字节：落盘时写 hex，绝不进日志 / meta / capability。
func NewPSK() ([]byte, error) {
	b := make([]byte, PSKSize)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// ParsePSK 把 hex 文本解析成 32 字节 PSK。
func ParsePSK(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("PSK 不是合法 hex：%w", err)
	}
	if len(b) != PSKSize {
		return nil, fmt.Errorf("PSK 长度必须是 %d 字节，实际 %d", PSKSize, len(b))
	}
	return b, nil
}
