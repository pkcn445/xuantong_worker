package tcpproto

import (
	"errors"
	"fmt"
	"io"
	"sync"
)

// Side 标识本端角色，决定收发方向与密钥选择。
type Side uint8

const (
	// SideBeacon 是后门侧：发 c2s、收 s2c。
	SideBeacon Side = 1
	// SideListener 是监听器侧：发 s2c、收 c2s。
	SideListener Side = 2
)

// ErrSequence 表示收到乱序 / 重放 / 缺帧：控制通道不做重传，一律断链重连。
var ErrSequence = errors.New("帧序号不连续（疑似重放或缺帧）")

// Session 是一条已握手连接的有状态编解码器：单向密钥 + 严格递增序号。
//
// 发送序号从 1 开始，每写一帧加一；接收端要求对端序号**严格等于**期望值。
// 因此同一连接内不可能出现重放，也不允许两端出现帧丢失（TCP 本身保序，出现
// 不连续只可能是对端实现错误或中间人注入）。
//
// 并发约定：**写侧可并发，读侧单线程**。写锁保护发送序号——nonce 由
// (方向, 序号) 构成，序号一旦重复就会在同一个密钥下复用 GCM nonce，
// 那会泄漏明文异或关系并让攻击者可伪造帧。读侧保持单线程是因为一帧只
// 会被一个读取者消费；写侧允许并发是因为心跳与任务回报可能来自不同执行单元。
type Session struct {
	send *Cipher
	recv *Cipher

	sendMu  sync.Mutex
	sendSeq uint64

	recvMu  sync.Mutex
	recvSeq uint64
}

// NewSession 按角色装配收发密钥。beacon 侧发 kC2S、收 kS2C，监听器侧相反。
func NewSession(kC2S, kS2C []byte, side Side) (*Session, error) {
	if len(kC2S) != keySize || len(kS2C) != keySize {
		return nil, fmt.Errorf("会话密钥长度非法：c2s=%d s2c=%d", len(kC2S), len(kS2C))
	}
	var sendKey, recvKey []byte
	var sendDir, recvDir uint32
	switch side {
	case SideBeacon:
		sendKey, sendDir = kC2S, DirC2S
		recvKey, recvDir = kS2C, DirS2C
	case SideListener:
		sendKey, sendDir = kS2C, DirS2C
		recvKey, recvDir = kC2S, DirC2S
	default:
		return nil, fmt.Errorf("未知端角色：%d", side)
	}
	send, err := NewCipher(sendKey, sendDir)
	if err != nil {
		return nil, err
	}
	recv, err := NewCipher(recvKey, recvDir)
	if err != nil {
		return nil, err
	}
	return &Session{send: send, recv: recv, sendSeq: 1, recvSeq: 1}, nil
}

// SendSeq 返回下一帧将使用的发送序号（测试与日志用）。
func (s *Session) SendSeq() uint64 {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	return s.sendSeq
}

// RecvSeq 返回下一帧期望的接收序号（测试与日志用）。
func (s *Session) RecvSeq() uint64 {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	return s.recvSeq
}

// Write 加密并写出一帧（自动递增序号）。
//
// 序号自增与帧写出在同一把锁内完成：并发写者不会拿到重复序号，
// 也就不会在同一个会话密钥下复用 GCM nonce。
func (s *Session) Write(w io.Writer, typ FrameType, payload []byte) error {
	if typ.IsPlaintext() {
		return fmt.Errorf("会话建立后不允许发送明文帧：%s", typ)
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	frame, err := s.send.Seal(typ, s.sendSeq, payload)
	if err != nil {
		return err
	}
	if _, err := w.Write(frame); err != nil {
		return err
	}
	s.sendSeq++
	return nil
}

// Read 读入并解开一帧：先读帧头，再读密文，最后校验序号与认证。
//
// allowPlaintext 为 true 时允许 ERROR 明文帧通过（用于已在会话中的对端报告
// 协议级错误）；HELLO / HELLO_ACK 永远不允许出现在加密阶段。
func (s *Session) Read(r io.Reader, allowPlaintext bool) (FrameType, []byte, error) {
	hdr, ct, err := readRaw(r)
	if err != nil {
		return 0, nil, err
	}
	if hdr.Type.IsPlaintext() {
		if allowPlaintext && hdr.Type == FrameError {
			return hdr.Type, ct, nil
		}
		return 0, nil, fmt.Errorf("会话中收到非预期明文帧：%s", hdr.Type)
	}
	s.recvMu.Lock()
	expected := s.recvSeq
	s.recvMu.Unlock()
	if hdr.Seq != expected {
		return 0, nil, fmt.Errorf("%w：期望 %d，收到 %d", ErrSequence, expected, hdr.Seq)
	}
	pt, err := s.recv.Open(hdr, ct)
	if err != nil {
		return 0, nil, err
	}
	s.recvMu.Lock()
	s.recvSeq++
	s.recvMu.Unlock()
	return hdr.Type, pt, nil
}

// WriteError 写出一条**加密**的会话内错误帧。
//
// 会话内的错误不再用明文 FrameError：明文帧不带认证，中间人注入一个就能把
// 会话打死（DoS）。加密后伪造需要会话密钥，中间人拿不到。
func (s *Session) WriteError(w io.Writer, e ProtoError) error {
	body, err := e.Encode()
	if err != nil {
		return err
	}
	return s.Write(w, FrameSessionError, body)
}

// ReadError 从一条已解密的会话内错误帧里取出错误内容。
func ReadError(payload []byte) (ProtoError, error) {
	return DecodeProtoError(payload)
}

// WritePlainFrame 写出握手阶段的明文帧（HELLO / HELLO_ACK / ERROR）。
func WritePlainFrame(w io.Writer, typ FrameType, body []byte) error {
	if !typ.IsPlaintext() {
		return fmt.Errorf("该帧类型不允许明文发送：%s", typ)
	}
	hdr := Header{Version: Version, Type: typ, Length: uint32(len(body))}
	if _, err := w.Write(hdr.Marshal()); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// ReadPlainFrame 读出一个明文帧（只接受握手阶段的三类帧）。
func ReadPlainFrame(r io.Reader) (FrameType, []byte, error) {
	hdr, body, err := readRaw(r)
	if err != nil {
		return 0, nil, err
	}
	if !hdr.Type.IsPlaintext() {
		return 0, nil, fmt.Errorf("握手阶段收到加密帧：%s", hdr.Type)
	}
	return hdr.Type, body, nil
}

// maxHandshakeLen 是明文帧（握手 / 错误）的长度上限：主机信息 JSON 远小于此值。
const maxHandshakeLen = 64 << 10

// readRaw 读出一帧的帧头与 body/密文原始字节。
func readRaw(r io.Reader) (Header, []byte, error) {
	head := make([]byte, HeaderSize)
	if _, err := io.ReadFull(r, head); err != nil {
		return Header{}, nil, err
	}
	hdr, err := ParseHeader(head)
	if err != nil {
		return Header{}, nil, err
	}
	if hdr.Type.IsPlaintext() && hdr.Length > maxHandshakeLen {
		return Header{}, nil, fmt.Errorf("明文帧长度超限：%d", hdr.Length)
	}
	body := make([]byte, hdr.Length)
	if _, err := io.ReadFull(r, body); err != nil {
		return Header{}, nil, err
	}
	return hdr, body, nil
}
