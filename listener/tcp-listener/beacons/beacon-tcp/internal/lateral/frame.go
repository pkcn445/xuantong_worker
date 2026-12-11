package lateral

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	frameMagic   = "XTLF"
	frameVersion = 1
	frameHeader  = 24
	maxCipherLen = 64<<10 + 16
)

// 帧类型。
const (
	frameData      uint8 = 0x10
	frameOpen      uint8 = 0x11
	frameOpenOK    uint8 = 0x12
	frameOpenErr   uint8 = 0x13
	frameWindow    uint8 = 0x14
	framePing      uint8 = 0x15
	framePong      uint8 = 0x16
	frameGoAway    uint8 = 0x17
	frameClose     uint8 = 0x18
	frameLinkClose uint8 = 0x19
)

// 关闭/错误码。
const (
	CodeOK             uint16 = 0
	CodeProtocolError  uint16 = 1
	CodeAuthFailed     uint16 = 2
	CodeRevoked        uint16 = 3
	CodeExpired        uint16 = 4
	CodeParentGone     uint16 = 5
	CodeTooManyStreams uint16 = 6
	CodeFlowControl    uint16 = 7
	CodeTargetDenied   uint16 = 8
	CodeTargetDown     uint16 = 9
	CodeTimeout        uint16 = 10
	CodeInternal       uint16 = 11
)

type frame struct {
	typ      uint8
	flags    uint16
	streamID uint32
	seq      uint64
	payload  []byte
}

func writeFrame(w io.Writer, aead cipher.AEAD, seq uint64, dir uint32, f frame) error {
	if len(f.payload) > maxCipherLen-16 {
		return fmt.Errorf("帧过大：%d", len(f.payload))
	}
	hdr := make([]byte, frameHeader)
	copy(hdr[0:4], frameMagic)
	hdr[4] = frameVersion
	hdr[5] = f.typ
	binary.BigEndian.PutUint16(hdr[6:8], f.flags)
	binary.BigEndian.PutUint32(hdr[8:12], f.streamID)
	binary.BigEndian.PutUint64(hdr[12:20], seq)
	binary.BigEndian.PutUint32(hdr[20:24], uint32(len(f.payload)+aead.Overhead()))
	ct := aead.Seal(nil, nonceFor(dir, seq), f.payload, hdr)
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(ct)
	return err
}

func readFrame(r io.Reader, aead cipher.AEAD, wantSeq uint64, dir uint32) (frame, error) {
	hdr := make([]byte, frameHeader)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return frame{}, err
	}
	if string(hdr[0:4]) != frameMagic || hdr[4] != frameVersion {
		return frame{}, errors.New("链路帧魔数/版本不符")
	}
	n := binary.BigEndian.Uint32(hdr[20:24])
	if n < 16 || n > maxCipherLen {
		return frame{}, fmt.Errorf("链路帧长度非法：%d", n)
	}
	seq := binary.BigEndian.Uint64(hdr[12:20])
	if seq != wantSeq {
		return frame{}, fmt.Errorf("链路帧序号跳变：got %d want %d", seq, wantSeq)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(r, ct); err != nil {
		return frame{}, err
	}
	pt, err := aead.Open(nil, nonceFor(dir, seq), ct, hdr)
	if err != nil {
		return frame{}, errors.New("链路帧 AEAD 校验失败")
	}
	return frame{
		typ:      hdr[5],
		flags:    binary.BigEndian.Uint16(hdr[6:8]),
		streamID: binary.BigEndian.Uint32(hdr[8:12]),
		seq:      seq,
		payload:  pt,
	}, nil
}

func nonceFor(dir uint32, seq uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint32(n[0:4], dir)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("AEAD 密钥长度应为 32：%d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
