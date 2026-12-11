package tcpproto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// 握手常量。
const (
	// NonceSize 是双方随机数长度。
	NonceSize = 32
	// MacSize 是握手帧的 HMAC-SHA256 长度。
	MacSize = 32
	// HandshakeSkew 是握手时间戳的允许偏差（与 sdk/lateral 同口径）。
	HandshakeSkew = 300 * time.Second

	domainHello = "xtlp-hello-v1"
	domainAck   = "xtlp-ack-v1"
	infoC2S     = "xtlp/v1 c2s"
	infoS2C     = "xtlp/v1 s2c"
)

// PSKSize 是预共享密钥长度。
const PSKSize = 32

// ErrHandshake 是握手失败的统一错误（不区分是 MAC 错还是字段错，
// 只在服务端日志里细化，避免给未认证的对端提供探测信息）。
var ErrHandshake = errors.New("XTLP 握手失败")

// Hello 是后门的上线请求。
//
// 明文 body = ver(1) | beacon_id_len(1) | beacon_id | nonce_c(32) | ts(8, 大端) |
// caps_len(2) | caps | hostinfo_len(2) | hostinfo(JSON)
// 末尾追加 mac = HMAC-SHA256(psk, "xtlp-hello-v1" || body)。
type Hello struct {
	// Version 是线协议版本（当前恒为 1）。
	Version uint8
	// BeaconID 是后门自报的稳定主机标识（跨重启不变）。
	BeaconID string
	// NonceC 是后门生成的 32 字节随机数，参与会话密钥派生。
	NonceC []byte
	// TS 是后门的 Unix 秒时间戳。
	TS int64
	// Caps 是逗号分隔的后门能力标识（原样进 HostInfoMsg.caps）。
	Caps string
	// HostInfo 是后门上报的主机信息 JSON（字段与 beaconsdk.HostInfo 一致）。
	HostInfo []byte
}

// NewHello 生成一个带随机数的上线请求。hostInfoJSON 会被原样透传。
func NewHello(beaconID, caps string, hostInfoJSON []byte, now time.Time) (Hello, error) {
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return Hello{}, err
	}
	return Hello{
		Version:  Version,
		BeaconID: beaconID,
		NonceC:   nonce,
		TS:       now.Unix(),
		Caps:     caps,
		HostInfo: hostInfoJSON,
	}, nil
}

// body 编码不含 MAC 的 body 部分。
func (h Hello) body() ([]byte, error) {
	if len(h.BeaconID) == 0 || len(h.BeaconID) > 200 {
		return nil, fmt.Errorf("%w：beacon_id 长度非法（%d）", ErrHandshake, len(h.BeaconID))
	}
	if len(h.NonceC) != NonceSize {
		return nil, fmt.Errorf("%w：nonce 长度非法（%d）", ErrHandshake, len(h.NonceC))
	}
	var b bytes.Buffer
	b.WriteByte(h.Version)
	b.WriteByte(byte(len(h.BeaconID)))
	b.WriteString(h.BeaconID)
	b.Write(h.NonceC)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(h.TS))
	b.Write(ts[:])
	if err := writeLen16(&b, []byte(h.Caps)); err != nil {
		return nil, err
	}
	if err := writeLen16(&b, h.HostInfo); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Encode 返回可发送的 HELLO 帧 body（body + MAC）。
func (h Hello) Encode(psk []byte) ([]byte, error) {
	body, err := h.body()
	if err != nil {
		return nil, err
	}
	return append(body, signMAC(psk, domainHello, body)...), nil
}

// ParseHello 校验 MAC 并解析 HELLO 帧 body。
//
// psk 错误、字段截断、版本不符都返回 ErrHandshake 的包装错误。
func ParseHello(psk, payload []byte) (Hello, error) {
	if len(payload) < 1+1+MacSize {
		return Hello{}, fmt.Errorf("%w：HELLO 长度不足", ErrHandshake)
	}
	body, mac := payload[:len(payload)-MacSize], payload[len(payload)-MacSize:]
	if !verifyMAC(psk, domainHello, body, mac) {
		return Hello{}, fmt.Errorf("%w：HELLO 认证失败", ErrHandshake)
	}
	r := newReader(body)
	ver, err := r.byte()
	if err != nil {
		return Hello{}, err
	}
	if ver != Version {
		return Hello{}, fmt.Errorf("%w：协议版本不受支持（%d）", ErrHandshake, ver)
	}
	id, err := r.bytes8()
	if err != nil {
		return Hello{}, err
	}
	nonce, err := r.nbytes(NonceSize)
	if err != nil {
		return Hello{}, err
	}
	ts, err := r.u64()
	if err != nil {
		return Hello{}, err
	}
	caps, err := r.bytes16()
	if err != nil {
		return Hello{}, err
	}
	info, err := r.bytes16()
	if err != nil {
		return Hello{}, err
	}
	if r.remaining() != 0 {
		return Hello{}, fmt.Errorf("%w：HELLO 存在多余字节（%d）", ErrHandshake, r.remaining())
	}
	return Hello{
		Version:  ver,
		BeaconID: string(id),
		NonceC:   nonce,
		TS:       int64(ts),
		Caps:     string(caps),
		HostInfo: info,
	}, nil
}

// HelloAck 是监听器的上线应答。
//
// 明文 body = ver(1) | nonce_s(32) | ts(8) | session_id_len(1) | session_id
// 末尾追加 mac = HMAC-SHA256(psk, "xtlp-ack-v1" || nonce_c || body)——把客户端的
// nonce 绑进 MAC，让应答不能跨连接重放。
type HelloAck struct {
	Version   uint8
	NonceS    []byte
	TS        int64
	SessionID string
}

// NewHelloAck 生成应答，SessionID 由调用方提供（建议 32 位十六进制）。
func NewHelloAck(sessionID string, now time.Time) (HelloAck, error) {
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return HelloAck{}, err
	}
	return HelloAck{Version: Version, NonceS: nonce, TS: now.Unix(), SessionID: sessionID}, nil
}

func (a HelloAck) body() ([]byte, error) {
	if len(a.NonceS) != NonceSize {
		return nil, fmt.Errorf("%w：nonce_s 长度非法（%d）", ErrHandshake, len(a.NonceS))
	}
	if len(a.SessionID) == 0 || len(a.SessionID) > 200 {
		return nil, fmt.Errorf("%w：session_id 长度非法（%d）", ErrHandshake, len(a.SessionID))
	}
	var b bytes.Buffer
	b.WriteByte(a.Version)
	b.Write(a.NonceS)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(a.TS))
	b.Write(ts[:])
	b.WriteByte(byte(len(a.SessionID)))
	b.WriteString(a.SessionID)
	return b.Bytes(), nil
}

// Encode 返回可发送的 HELLO_ACK 帧 body（body + MAC，绑定客户端的 nonce_c）。
func (a HelloAck) Encode(psk, nonceC []byte) ([]byte, error) {
	body, err := a.body()
	if err != nil {
		return nil, err
	}
	return append(body, signAckMAC(psk, nonceC, body)...), nil
}

// ParseHelloAck 校验 MAC 并解析 HELLO_ACK 帧 body。
func ParseHelloAck(psk, nonceC, payload []byte) (HelloAck, error) {
	if len(payload) < 1+NonceSize+8+1+MacSize {
		return HelloAck{}, fmt.Errorf("%w：HELLO_ACK 长度不足", ErrHandshake)
	}
	body, mac := payload[:len(payload)-MacSize], payload[len(payload)-MacSize:]
	if !verifyACKMAC(psk, nonceC, body, mac) {
		return HelloAck{}, fmt.Errorf("%w：HELLO_ACK 认证失败", ErrHandshake)
	}
	r := newReader(body)
	ver, err := r.byte()
	if err != nil {
		return HelloAck{}, err
	}
	if ver != Version {
		return HelloAck{}, fmt.Errorf("%w：协议版本不受支持（%d）", ErrHandshake, ver)
	}
	nonce, err := r.nbytes(NonceSize)
	if err != nil {
		return HelloAck{}, err
	}
	ts, err := r.u64()
	if err != nil {
		return HelloAck{}, err
	}
	sid, err := r.bytes8()
	if err != nil {
		return HelloAck{}, err
	}
	if r.remaining() != 0 {
		return HelloAck{}, fmt.Errorf("%w：HELLO_ACK 存在多余字节（%d）", ErrHandshake, r.remaining())
	}
	return HelloAck{Version: ver, NonceS: nonce, TS: int64(ts), SessionID: string(sid)}, nil
}

// ValidTimestamp 判断时间戳是否落在允许窗口内（双向比较，容忍时钟回拨）。
func ValidTimestamp(ts int64, now time.Time) bool {
	delta := now.Unix() - ts
	if delta < 0 {
		delta = -delta
	}
	return delta <= int64(HandshakeSkew/time.Second)
}

// DeriveKeys 按 HKDF-SHA256 派生双向会话密钥。
//
//	prk    = HMAC-SHA256(salt = nonce_c || nonce_s, ikm = psk)
//	k_c2s  = HMAC-SHA256(prk, "xtlp/v1 c2s" || 0x01)
//	k_s2c  = HMAC-SHA256(prk, "xtlp/v1 s2c" || 0x01)
//
// 两次 expand 各取 32 字节，正好一轮，无需迭代。
func DeriveKeys(psk, nonceC, nonceS []byte) (kC2S, kS2C []byte, err error) {
	if len(psk) != PSKSize {
		return nil, nil, fmt.Errorf("PSK 长度必须是 %d 字节，实际 %d", PSKSize, len(psk))
	}
	if len(nonceC) != NonceSize || len(nonceS) != NonceSize {
		return nil, nil, fmt.Errorf("握手随机数长度非法：c=%d s=%d", len(nonceC), len(nonceS))
	}
	salt := make([]byte, 0, NonceSize*2)
	salt = append(salt, nonceC...)
	salt = append(salt, nonceS...)
	prk := hmacSHA256(salt, psk)
	return hkdfExpand(prk, []byte(infoC2S), keySize), hkdfExpand(prk, []byte(infoS2C), keySize), nil
}

// NewSessionKeys 是 DeriveKeys + NewSession 的组合，监听器与后门共用。
func NewSessionKeys(psk, nonceC, nonceS []byte, side Side) (*Session, error) {
	kC2S, kS2C, err := DeriveKeys(psk, nonceC, nonceS)
	if err != nil {
		return nil, err
	}
	return NewSession(kC2S, kS2C, side)
}

// hkdfExtract 是 RFC 5869 的 extract 步骤。
func hkdfExtract(salt, ikm []byte) []byte { return hmacSHA256(salt, ikm) }

// hkdfExpand 是 RFC 5869 的 expand 步骤（SHA-256，单块即够）。
func hkdfExpand(prk, info []byte, n int) []byte {
	out := make([]byte, 0, n)
	var prev []byte
	for i := byte(1); len(out) < n; i++ {
		h := hmac.New(sha256.New, prk)
		h.Write(prev)
		h.Write(info)
		h.Write([]byte{i})
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

// hmacSHA256 计算 HMAC-SHA256(key, data)。
func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// signMAC 计算握手签名：HMAC(psk, domain || body)。
func signMAC(psk []byte, domain string, body []byte) []byte {
	h := hmac.New(sha256.New, psk)
	h.Write([]byte(domain))
	h.Write(body)
	return h.Sum(nil)
}

// signAckMAC 计算应答签名：HMAC(psk, domain || nonce_c || body)。
func signAckMAC(psk, nonceC, body []byte) []byte {
	h := hmac.New(sha256.New, psk)
	h.Write([]byte(domainAck))
	h.Write(nonceC)
	h.Write(body)
	return h.Sum(nil)
}

// verifyMAC 以常量时间比较签名。
func verifyMAC(psk []byte, domain string, body, mac []byte) bool {
	return subtle.ConstantTimeCompare(signMAC(psk, domain, body), mac) == 1
}

// verifyACKMAC 以常量时间比较应答签名。
func verifyACKMAC(psk, nonceC, body, mac []byte) bool {
	return subtle.ConstantTimeCompare(signAckMAC(psk, nonceC, body), mac) == 1
}
