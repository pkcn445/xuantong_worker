package tcpproto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// 终端面（pty_worker，0xB3）的线格式。
//
// 终端面**不是本监听器的数据面**：后门按 0xB3 内容里的 WebSocket 地址直连
// pty_worker，字节流不经监听器、也不经 master。本模块只收敛两件与平台约定
// 强相关的东西：任务内容解析（`ws地址|会话密钥|可执行路径`）与终端面密文格式。
//
// 格式与平台实现一致（`internal/ptyworker/pty` + `pkg/crypto`，见
// `sdk/spec/beacon-development.md` §7）：
//
//   - 会话密钥：pty_worker 按会话铸发，32 位十六进制（AES-128 原始 16 字节）；
//   - 密文：v3 认证加密 `"v3:" + hex(nonce12 ‖ 密文 ‖ tag16)`（AES-128-GCM）；
//   - AAD：`vb3|<方向>|<会话密钥指纹>`——方向 `req` = 后门→终端节点、
//     `rsp` = 终端节点→后门；指纹 = `hex(SHA-256(会话密钥)[:8])`。
//
// 后门连上终端节点后先发一条**加密的能力声明帧**（明文 `XVB3CAP|3`，按 req
// 方向加密），终端节点据此把回帧切到 v3；解不开时终端节点按旧格式处理存量后门。

const (
	// TerminalKeyBytes 是终端会话密钥的字节长度（AES-128）。
	TerminalKeyBytes = 16
	// TerminalKeyHexLen 是终端会话密钥的十六进制文本长度。
	TerminalKeyHexLen = 2 * TerminalKeyBytes
	// TerminalCapabilityMagic 是能力声明帧的固定前缀。
	TerminalCapabilityMagic = "XVB3CAP"
	// TerminalCapabilityVersion 是本端声明的密文格式版本（v3 认证加密）。
	TerminalCapabilityVersion = 3
	// TerminalDirectionRequest 是「后门 → 终端节点」方向标识。
	TerminalDirectionRequest = "req"
	// TerminalDirectionResponse 是「终端节点 → 后门」方向标识。
	TerminalDirectionResponse = "rsp"
	// terminalCipherPrefix 是 v3 密文的 ASCII 前缀（与平台 pkg/crypto 一致）。
	terminalCipherPrefix = "v3:"
	// terminalAADPrefix 是终端面 AAD 的域前缀。
	terminalAADPrefix = "vb3|"
)

// ErrTerminalContent 是 0xB3 内容格式错误的哨兵错误。
var ErrTerminalContent = errors.New("0xB3 内容格式非法")

// Terminal 是 0xB3 任务内容的解析结果。
type Terminal struct {
	// WSAddr 是终端节点 WebSocket 地址（`ws://host:port/<随机路由>`）。
	WSAddr string
	// KeyHex 是后端侧会话密钥（32 位十六进制）。
	KeyHex string
	// Exec 是要拉起的可执行路径（master 按主机平台填缺省值）。
	Exec string
}

// ParseTerminal 解析 0xB3 内容：`终端节点ws地址|32位hex会话密钥|可执行路径`。
//
// 可执行路径段用 SplitN(3) 保留，路径里出现 `|`（极罕见）不会被截断；地址与
// 密钥段做基本形态校验，避免把明显非法的内容带进数据面拨号阶段。
func ParseTerminal(content string) (Terminal, error) {
	parts := strings.SplitN(strings.TrimSpace(content), "|", 3)
	if len(parts) != 3 {
		return Terminal{}, errors.Join(ErrTerminalContent,
			errors.New("需要三段：终端ws地址|会话密钥|可执行路径"))
	}
	t := Terminal{
		WSAddr: strings.TrimSpace(parts[0]),
		KeyHex: strings.TrimSpace(parts[1]),
		Exec:   strings.TrimSpace(parts[2]),
	}
	switch {
	case t.WSAddr == "":
		return Terminal{}, errors.Join(ErrTerminalContent, errors.New("终端 ws 地址为空"))
	case !strings.HasPrefix(t.WSAddr, "ws://") && !strings.HasPrefix(t.WSAddr, "wss://"):
		return Terminal{}, errors.Join(ErrTerminalContent, errors.New("终端地址必须以 ws:// 或 wss:// 开头"))
	case t.Exec == "":
		return Terminal{}, errors.Join(ErrTerminalContent, errors.New("可执行路径为空"))
	}
	if _, err := TerminalFrameKey(t.KeyHex); err != nil {
		return Terminal{}, err
	}
	return t, nil
}

// TerminalFrameKey 把 0xB3 第 2 段的 32 位十六进制会话密钥解成 16 字节帧密钥。
//
// 长度是 pty_worker 铸发时的自描述：恒为 32 个十六进制字符（AES-128）。
// 不支持的旧「部署级共享密钥」形态在本实现里明确拒绝（平台已全面切到会话密钥）。
func TerminalFrameKey(keyHex string) ([]byte, error) {
	keyHex = strings.TrimSpace(keyHex)
	if len(keyHex) != TerminalKeyHexLen {
		return nil, errors.Join(ErrTerminalContent,
			errors.New("会话密钥必须是 32 个十六进制字符"))
	}
	raw, err := hex.DecodeString(keyHex)
	if err != nil || len(raw) != TerminalKeyBytes {
		return nil, errors.Join(ErrTerminalContent,
			errors.New("会话密钥不是合法的十六进制文本"))
	}
	return raw, nil
}

// TerminalCapabilityPlain 返回能力声明帧的明文（`XVB3CAP|3`）。
func TerminalCapabilityPlain() string {
	return TerminalCapabilityMagic + "|" + strconv.Itoa(TerminalCapabilityVersion)
}

// TerminalKeyFingerprint 返回会话密钥的指纹（`hex(SHA-256(密钥)[:8])`）。
//
// 用作 AAD 的内容标识：双方都持有会话密钥，指纹让 AAD 与密钥本体脱钩
// （AAD 参与认证计算，但不必直接暴露密钥字节）。
func TerminalKeyFingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// TerminalAAD 构造终端面 v3 帧的 AAD：`vb3|<方向>|<会话密钥指纹>`。
func TerminalAAD(direction string, key []byte) string {
	return terminalAADPrefix + direction + "|" + TerminalKeyFingerprint(key)
}

// SealTerminal 用终端会话密钥做 v3 认证加密，返回 `"v3:" + hex(nonce‖ct‖tag)`。
func SealTerminal(plain string, key []byte, direction string) (string, error) {
	aead, err := terminalAEAD(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nonce, []byte(plain), []byte(TerminalAAD(direction, key)))
	out := make([]byte, 0, len(nonce)+len(sealed))
	out = append(out, nonce...)
	out = append(out, sealed...)
	return terminalCipherPrefix + hex.EncodeToString(out), nil
}

// OpenTerminal 解开一帧 v3 终端密文；认证失败（密钥/AAD/密文不符）返回 ok=false。
//
// 与「解密成功但明文为空」严格区分：空明文是合法终端输出，不能当失败处理。
func OpenTerminal(ciphertext string, key []byte, direction string) (string, bool) {
	ciphertext = strings.TrimSpace(ciphertext)
	if !strings.HasPrefix(ciphertext, terminalCipherPrefix) {
		return "", false
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(ciphertext, terminalCipherPrefix))
	if err != nil {
		return "", false
	}
	aead, err := terminalAEAD(key)
	if err != nil {
		return "", false
	}
	if len(raw) < aead.NonceSize()+aead.Overhead() {
		return "", false
	}
	nonce := raw[:aead.NonceSize()]
	plain, err := aead.Open(nil, nonce, raw[aead.NonceSize():], []byte(TerminalAAD(direction, key)))
	if err != nil {
		return "", false
	}
	return string(plain), true
}

// terminalAEAD 按终端会话密钥构造 AES-128-GCM。
func terminalAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != TerminalKeyBytes {
		return nil, errors.Join(ErrTerminalContent,
			errors.New("终端会话密钥长度非法（应为 16 字节）"))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
