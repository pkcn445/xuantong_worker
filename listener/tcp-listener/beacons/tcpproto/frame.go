// Package tcpproto 实现 XTLP/1——TCP 监听器与其配套后门之间的控制面线协议。
//
// # 定位
//
// master 与监听器之间走 gRPC（xt-worker-contract/v1）；监听器与后门之间走本协议。
// 本模块只包含**协议本身**：帧、握手、密钥派生、消息编解码、任务内容解析与凭据
// 脱敏。它不依赖 xuantong/sdk（beacon 必须用 Go 1.20 编译，而 SDK 声明 go 1.27，
// 后者无法被前者引用），因此这里只用标准库，且模块本身锁在 go 1.20。
//
// # 线格式
//
// 每一帧 = 24 字节头 + 密文。帧头即 AEAD 的附加认证数据（AAD）：
//
//	偏移 长度 字段
//	0    4    magic  "XTLP"
//	4    1    version 1
//	5    1    type    帧类型
//	6    2    flags   保留，置 0
//	8    4    reserved 置 0
//	12   8    seq     单调递增序号（大端）
//	20   4    length  密文长度（含 16 字节 tag，大端）
//
// nonce = dir(4, 大端) || seq(8, 大端)：方向 1 为 beacon→listener，2 为反向。
// 因此同一密钥下两个方向的 nonce 空间不会重叠，无需为每条连接重新取随机数。
//
// 握手阶段的三类帧（HELLO / HELLO_ACK / ERROR）是明文，body 自带 HMAC；握手完成后
// 所有帧都用 HKDF 派生的会话密钥做 AES-256-GCM 加密。接收端**要求 seq 严格等于
// 期望值**：多一帧、少一帧、重放一帧都直接断链——控制通道不做重传，宁可重连。
package tcpproto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
)

// 协议常量。
const (
	// Magic 是帧头魔数。
	Magic = "XTLP"
	// Version 是线协议版本。
	Version uint8 = 1
	// HeaderSize 是帧头长度。
	HeaderSize = 24
	// MaxPayload 是单帧明文上限（1 MiB）。命令输出在发送侧截断到 512 KiB，
	// 留出余量给进程快照（≤512 KiB）等带外数据。
	MaxPayload = 1 << 20
	// keySize 是 AES-256 密钥长度。
	keySize = 32
)

// 帧类型。
const (
	// FrameHello 是后门的上线请求（明文 + HMAC）。
	FrameHello FrameType = 0x01
	// FrameHelloAck 是监听器的上线应答（明文 + HMAC）。
	FrameHelloAck FrameType = 0x02
	// FrameError 是明文的错误帧（握手阶段或拒绝服务）。
	FrameError FrameType = 0x03
	// FramePoll 是后门领取任务（加密）。
	FramePoll FrameType = 0x10
	// FramePollAck 是任务应答（加密，可携带一条任务）。
	FramePollAck FrameType = 0x11
	// FrameResult 是任务结果回报（加密）。
	FrameResult FrameType = 0x12
	// FrameResultAck 是结果回执（加密）。
	FrameResultAck FrameType = 0x13
	// FramePing 是心跳探测（加密）。
	FramePing FrameType = 0x14
	// FramePong 是心跳应答（加密）。
	FramePong FrameType = 0x15
	// FrameSessionError 是**会话内**的错误帧（加密）。
	//
	// 为什么需要单独一个帧类型：FrameError 是明文帧（握手阶段用），body 不带
	// 任何认证。放在会话中间用，中间人就能注入一个明文 ERROR 把会话打死
	// （DoS）——这正是「会话内明文 ERROR 帧无认证」那条已知偏离。
	//
	// 会话内的错误一律走这个加密帧类型：它受会话密钥的 AEAD 保护，中间人
	// 伪造不出（改一个字节就解密失败），也拿不到「对端报了错」这个信号。
	FrameSessionError FrameType = 0x16
)

// 通信方向，用于 nonce 前缀与密钥选择。
const (
	// DirC2S 表示 beacon → listener。
	DirC2S uint32 = 1
	// DirS2C 表示 listener → beacon。
	DirS2C uint32 = 2
)

// FrameType 是帧类型码。
type FrameType uint8

// String 返回帧类型的可读名（日志与错误信息用）。
func (t FrameType) String() string {
	switch t {
	case FrameHello:
		return "HELLO"
	case FrameHelloAck:
		return "HELLO_ACK"
	case FrameError:
		return "ERROR"
	case FramePoll:
		return "POLL"
	case FramePollAck:
		return "POLL_ACK"
	case FrameResult:
		return "RESULT"
	case FrameResultAck:
		return "RESULT_ACK"
	case FramePing:
		return "PING"
	case FramePong:
		return "PONG"
	case FrameSessionError:
		return "SESSION_ERROR"
	}
	return fmt.Sprintf("UNKNOWN(0x%02X)", uint8(t))
}

// IsPlaintext 判断该帧类型是否在握手阶段以明文发送（body 自带 HMAC）。
func (t FrameType) IsPlaintext() bool {
	switch t {
	case FrameHello, FrameHelloAck, FrameError:
		return true
	}
	return false
}

// Header 是解码后的帧头。
type Header struct {
	Version  uint8
	Type     FrameType
	Flags    uint16
	Reserved uint32
	Seq      uint64
	Length   uint32
}

// Marshal 把帧头编码成 24 字节（同时作为 AAD）。
func (h Header) Marshal() []byte {
	b := make([]byte, HeaderSize)
	copy(b[0:4], Magic)
	b[4] = h.Version
	b[5] = byte(h.Type)
	binary.BigEndian.PutUint16(b[6:8], h.Flags)
	binary.BigEndian.PutUint32(b[8:12], h.Reserved)
	binary.BigEndian.PutUint64(b[12:20], h.Seq)
	binary.BigEndian.PutUint32(b[20:24], h.Length)
	return b
}

// ParseHeader 解析并校验 24 字节帧头。
//
// 只校验魔数、版本与长度上限；seq 的连续性由 Session 负责（读取端要求严格等于
// 期望值），这样帧层保持无状态、可单独测试。
func ParseHeader(b []byte) (Header, error) {
	if len(b) < HeaderSize {
		return Header{}, fmt.Errorf("帧头长度不足：%d/%d", len(b), HeaderSize)
	}
	if string(b[0:4]) != Magic {
		return Header{}, fmt.Errorf("帧魔数非法：%q", b[0:4])
	}
	h := Header{
		Version:  b[4],
		Type:     FrameType(b[5]),
		Flags:    binary.BigEndian.Uint16(b[6:8]),
		Reserved: binary.BigEndian.Uint32(b[8:12]),
		Seq:      binary.BigEndian.Uint64(b[12:20]),
		Length:   binary.BigEndian.Uint32(b[20:24]),
	}
	if h.Version != Version {
		return Header{}, fmt.Errorf("协议版本不受支持：%d（期望 %d）", h.Version, Version)
	}
	if h.Length > MaxPayload+16 {
		return Header{}, fmt.Errorf("帧长度超限：%d", h.Length)
	}
	return h, nil
}

// Nonce 按 (方向, 序号) 构造 12 字节 nonce。
func Nonce(dir uint32, seq uint64) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint32(b[0:4], dir)
	binary.BigEndian.PutUint64(b[4:12], seq)
	return b
}

// Cipher 是单方向的 AEAD 封装：一个方向一把密钥、一个固定方向码。
type Cipher struct {
	aead cipher.AEAD
	dir  uint32
}

// NewCipher 用 32 字节密钥与方向码构造 Cipher。
func NewCipher(key []byte, dir uint32) (*Cipher, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("会话密钥长度必须是 %d 字节，实际 %d", keySize, len(key))
	}
	if dir != DirC2S && dir != DirS2C {
		return nil, fmt.Errorf("方向码非法：%d", dir)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead, dir: dir}, nil
}

// Seal 把一条帧编码成「帧头 + 密文」。
func (c *Cipher) Seal(typ FrameType, seq uint64, payload []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("帧明文超限：%d", len(payload))
	}
	hdr := Header{Version: Version, Type: typ, Seq: seq, Length: uint32(len(payload) + c.aead.Overhead())}
	head := hdr.Marshal()
	out := make([]byte, 0, HeaderSize+int(hdr.Length))
	out = append(out, head...)
	return c.aead.Seal(out, Nonce(c.dir, seq), payload, head), nil
}

// Open 校验并解开一帧密文。hdr.Length 必须与密文长度一致，否则拒绝——
// 长度字段同时是 AAD 的一部分，截断/拼接都会被 GCM 校验挡下。
func (c *Cipher) Open(hdr Header, ct []byte) ([]byte, error) {
	if int(hdr.Length) != len(ct) {
		return nil, fmt.Errorf("帧长度与实际密文不符：声明 %d，实际 %d", hdr.Length, len(ct))
	}
	if len(ct) < c.aead.Overhead() {
		return nil, errors.New("密文长度不足")
	}
	pt, err := c.aead.Open(nil, Nonce(c.dir, hdr.Seq), ct, hdr.Marshal())
	if err != nil {
		return nil, errDecrypt
	}
	return pt, nil
}

// errDecrypt 是统一的解密失败错误：不区分「密钥不对」与「密文被改」，
// 避免给对端提供判断依据。
var errDecrypt = errors.New("帧认证失败（密钥不匹配或密文被篡改）")
