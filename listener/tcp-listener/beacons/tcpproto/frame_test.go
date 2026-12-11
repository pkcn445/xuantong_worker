package tcpproto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// testPSK 是固定的 32 字节密钥（0x00..0x1f），供所有向量测试复用。
var testPSK = []byte{
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
}

// TestHeaderRoundTrip 校验帧头编解码与基本校验。
func TestHeaderRoundTrip(t *testing.T) {
	h := Header{Version: Version, Type: FramePoll, Seq: 42, Length: 123}
	raw := h.Marshal()
	if len(raw) != HeaderSize {
		t.Fatalf("帧头长度 %d，期望 %d", len(raw), HeaderSize)
	}
	back, err := ParseHeader(raw)
	if err != nil {
		t.Fatalf("解析帧头失败：%v", err)
	}
	if back != h {
		t.Fatalf("帧头往返不一致：%+v != %+v", back, h)
	}

	bad := append([]byte(nil), raw...)
	bad[0] = 'Y'
	if _, err := ParseHeader(bad); err == nil {
		t.Fatal("魔数错误应当被拒绝")
	}
	bad = append([]byte(nil), raw...)
	bad[4] = 9
	if _, err := ParseHeader(bad); err == nil {
		t.Fatal("版本错误应当被拒绝")
	}
	bad = append([]byte(nil), raw...)
	bad[20], bad[21], bad[22], bad[23] = 0x7f, 0xff, 0xff, 0xff
	if _, err := ParseHeader(bad); err == nil {
		t.Fatal("超长帧应当被拒绝")
	}
	if _, err := ParseHeader(raw[:10]); err == nil {
		t.Fatal("截断帧头应当被拒绝")
	}
}

// TestCipherSealOpen 校验两个方向的 AEAD：同密钥不同方向码互不可解。
func TestCipherSealOpen(t *testing.T) {
	payload := []byte("hello xtlp")
	c2s, err := NewCipher(testPSK, DirC2S)
	if err != nil {
		t.Fatal(err)
	}
	s2c, err := NewCipher(testPSK, DirS2C)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := c2s.Seal(FramePoll, 1, payload)
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := ParseHeader(frame[:HeaderSize])
	if err != nil {
		t.Fatal(err)
	}
	got, err := c2s.Open(hdr, frame[HeaderSize:])
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("同方向解码失败：%v %q", err, got)
	}
	if _, err := s2c.Open(hdr, frame[HeaderSize:]); err == nil {
		t.Fatal("反方向密钥不应能解同一帧")
	}
	tampered := append([]byte(nil), frame[HeaderSize:]...)
	tampered[0] ^= 0xff
	if _, err := c2s.Open(hdr, tampered); err == nil {
		t.Fatal("密文被篡改应当被发现")
	}
	// 帧头被改（长度字段是 AAD 的一部分）也必须失败。
	hdr2 := hdr
	hdr2.Seq = 2
	if _, err := c2s.Open(hdr2, frame[HeaderSize:]); err == nil {
		t.Fatal("帧头被改应当被发现")
	}
}

// TestCipherKeyLength 校验密钥与方向码的入参约束。
func TestCipherKeyLength(t *testing.T) {
	if _, err := NewCipher(make([]byte, 16), DirC2S); err == nil {
		t.Fatal("16 字节密钥应当被拒绝")
	}
	if _, err := NewCipher(testPSK, 9); err == nil {
		t.Fatal("非法方向码应当被拒绝")
	}
}

// TestSessionInterop 校验 beacon 与 listener 两侧会话能互相收发，且序号严格递增。
func TestSessionInterop(t *testing.T) {
	nonceC := bytes.Repeat([]byte{0xC1}, NonceSize)
	nonceS := bytes.Repeat([]byte{0x5E}, NonceSize)
	beacon, err := NewSessionKeys(testPSK, nonceC, nonceS, SideBeacon)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := NewSessionKeys(testPSK, nonceC, nonceS, SideListener)
	if err != nil {
		t.Fatal(err)
	}

	var first bytes.Buffer
	if err := beacon.Write(&first, FramePoll, []byte("poll-1")); err != nil {
		t.Fatal(err)
	}
	firstFrame := append([]byte(nil), first.Bytes()...)

	var wire bytes.Buffer
	wire.Write(firstFrame)
	if err := beacon.Write(&wire, FramePing, []byte("ping-2")); err != nil {
		t.Fatal(err)
	}
	typ, payload, err := listener.Read(&wire, false)
	if err != nil || typ != FramePoll || string(payload) != "poll-1" {
		t.Fatalf("监听器读第一帧失败：%v %s %q", err, typ, payload)
	}
	// 重放第一帧：序号不再等于期望值，必须报 ErrSequence。
	if _, _, err := listener.Read(bytes.NewReader(firstFrame), false); !errors.Is(err, ErrSequence) {
		t.Fatalf("重放帧应当报序号错误，实际：%v", err)
	}

	typ, payload, err = listener.Read(&wire, false)
	if err != nil || typ != FramePing || string(payload) != "ping-2" {
		t.Fatalf("监听器读第二帧失败：%v %s %q", err, typ, payload)
	}
	if listener.RecvSeq() != 3 || beacon.SendSeq() != 3 {
		t.Fatalf("序号未推进：recv=%d send=%d", listener.RecvSeq(), beacon.SendSeq())
	}
}

// TestPlainFrame 校验握手阶段明文帧的读写与类型限制。
func TestPlainFrame(t *testing.T) {
	var wire bytes.Buffer
	if err := WritePlainFrame(&wire, FrameHello, []byte("body")); err != nil {
		t.Fatal(err)
	}
	typ, body, err := ReadPlainFrame(&wire)
	if err != nil || typ != FrameHello || string(body) != "body" {
		t.Fatalf("明文帧往返失败：%v %s %q", err, typ, body)
	}
	if err := WritePlainFrame(&wire, FramePoll, nil); err == nil {
		t.Fatal("加密帧不应允许明文写出")
	}
	var enc bytes.Buffer
	c, _ := NewCipher(testPSK, DirC2S)
	frame, _ := c.Seal(FramePoll, 1, []byte("x"))
	enc.Write(frame)
	if _, _, err := ReadPlainFrame(&enc); err == nil {
		t.Fatal("握手阶段收到加密帧应当被拒绝")
	}
}

// TestGoldenCipherVector 是跨端防漂移的黄金向量：固定 PSK + 固定 seq + 固定明文
// → 固定密文。beacon 与 listener 各自实现一旦漂移（换 nonce 布局、改 AAD、改
// 密钥派生），这里立刻变红。
func TestGoldenCipherVector(t *testing.T) {
	c, err := NewCipher(testPSK, DirC2S)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := c.Seal(FramePoll, 1, []byte("xtlp-golden-vector"))
	if err != nil {
		t.Fatal(err)
	}
	got := hex.EncodeToString(frame)
	if got != goldenCipherHex {
		t.Fatalf("黄金密文不匹配\n实际：%s\n期望：%s", got, goldenCipherHex)
	}
}

// TestGoldenKeys 固定 nonce 对 → 固定双向会话密钥。
func TestGoldenKeys(t *testing.T) {
	nonceC := bytes.Repeat([]byte{0x11}, NonceSize)
	nonceS := bytes.Repeat([]byte{0x22}, NonceSize)
	kC2S, kS2C, err := DeriveKeys(testPSK, nonceC, nonceS)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(kC2S); got != goldenKC2S {
		t.Fatalf("k_c2s 不匹配\n实际：%s\n期望：%s", got, goldenKC2S)
	}
	if got := hex.EncodeToString(kS2C); got != goldenKS2C {
		t.Fatalf("k_s2c 不匹配\n实际：%s\n期望：%s", got, goldenKS2C)
	}
}

// 黄金向量常量。改动它们等于改协议，必须同步 beacon 与已有部署。
const (
	goldenCipherHex = "58544c500110000000000000000000000000000100000022d363a8bee3b98cb78e5271909da65bb31e3f8181fb724db21e26961c324021021a86"
	goldenKC2S      = "0e02a9c879c75a9c641e6431a73bc332953887b32ba336ffe92061d6688c29d0"
	goldenKS2C      = "ccdf13b5a7725f8518dffc750cc22eafc1c0bfdea47c4bd3481ee4e736a3e723"
)

// TestSessionErrorIsEncrypted 校验会话内错误帧走加密通道。
//
// 回归背景：会话内的错误此前用**明文** FrameError 承载，明文帧不带认证，
// 中间人注入一条就能把会话打死（DoS），而且能从「对端报了错」这个信号
// 推断协议实现细节。现在会话内的错误一律用 FrameSessionError（加密）。
func TestSessionErrorIsEncrypted(t *testing.T) {
	nonceC := bytes.Repeat([]byte{0xC1}, NonceSize)
	nonceS := bytes.Repeat([]byte{0x5E}, NonceSize)
	beacon, err := NewSessionKeys(testPSK, nonceC, nonceS, SideBeacon)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := NewSessionKeys(testPSK, nonceC, nonceS, SideListener)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	if err := beacon.WriteError(&wire, ProtoError{Code: ErrCodeProtocol, Msg: "POLL 报文非法"}); err != nil {
		t.Fatal(err)
	}
	// 线上字节必须不是明文 body。
	if bytes.Contains(wire.Bytes(), []byte("POLL 报文非法")) {
		t.Fatal("会话内错误帧不得以明文出现在链路上")
	}
	typ, payload, err := listener.Read(&wire, false)
	if err != nil {
		t.Fatalf("读取加密错误帧失败：%v", err)
	}
	if typ != FrameSessionError {
		t.Fatalf("帧类型应为 SESSION_ERROR，实得 %s", typ)
	}
	pe, err := ReadError(payload)
	if err != nil {
		t.Fatalf("解析错误帧失败：%v", err)
	}
	if pe.Code != ErrCodeProtocol || pe.Msg != "POLL 报文非法" {
		t.Fatalf("错误内容不符：%+v", pe)
	}
}

// TestSessionRejectsPlaintextError 校验会话内不接受明文 ERROR 帧。
//
// 这是 DoS 防护的核心：会话阶段只收加密帧，明文帧一律拒绝。
func TestSessionRejectsPlaintextError(t *testing.T) {
	nonceC := bytes.Repeat([]byte{0xC1}, NonceSize)
	nonceS := bytes.Repeat([]byte{0x5E}, NonceSize)
	listener, err := NewSessionKeys(testPSK, nonceC, nonceS, SideListener)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	body, _ := ProtoError{Code: ErrCodeProtocol, Msg: "注入"}.Encode()
	if err := WritePlainFrame(&wire, FrameError, body); err != nil {
		t.Fatal(err)
	}
	// allowPlaintext=false：明文帧必须被拒。
	if _, _, err := listener.Read(&wire, false); err == nil {
		t.Fatal("会话内必须拒绝明文错误帧")
	}
}
