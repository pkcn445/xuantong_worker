package tcpproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// 编解码上限：防御对端送来的超大长度字段。
const (
	maxField16 = 16 << 10
	maxField32 = 1 << 20
)

// errShort 表示字节流被截断。
var errShort = errors.New("字节流长度不足")

// writer 是按大端序追加字段的缓冲区包装。
type writer struct{ bytes.Buffer }

func (w *writer) u8(v uint8) { w.WriteByte(v) }
func (w *writer) u16(v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	w.Write(b[:])
}
func (w *writer) u32(v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	w.Write(b[:])
}
func (w *writer) u64(v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	w.Write(b[:])
}

// str16 写入 u16 长度前缀 + 字节。
func (w *writer) str16(b []byte) error {
	if len(b) > maxField16 {
		return fmt.Errorf("字段超长：%d（上限 %d）", len(b), maxField16)
	}
	w.u16(uint16(len(b)))
	w.Write(b)
	return nil
}

// str8 写入 u8 长度前缀 + 字节。
func (w *writer) str8(b []byte) error {
	if len(b) > 255 {
		return fmt.Errorf("字段超长：%d（上限 255）", len(b))
	}
	w.u8(uint8(len(b)))
	w.Write(b)
	return nil
}

// blob32 写入 u32 长度前缀 + 字节（用于可能较大的结果正文）。
func (w *writer) blob32(b []byte) error {
	if len(b) > maxField32 {
		return fmt.Errorf("字段超长：%d（上限 %d）", len(b), maxField32)
	}
	w.u32(uint32(len(b)))
	w.Write(b)
	return nil
}

// reader 是按大端序读取字段的只读视图，所有读取都做边界检查。
type reader struct {
	b   []byte
	off int
}

func newReader(b []byte) *reader { return &reader{b: b} }

// remaining 返回未读字节数。
func (r *reader) remaining() int { return len(r.b) - r.off }

func (r *reader) nbytes(n int) ([]byte, error) {
	if n < 0 || r.remaining() < n {
		return nil, errShort
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out, nil
}

func (r *reader) u8() (uint8, error) {
	b, err := r.nbytes(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *reader) byte() (uint8, error) { return r.u8() }

func (r *reader) u16() (uint16, error) {
	b, err := r.nbytes(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func (r *reader) u32() (uint32, error) {
	b, err := r.nbytes(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *reader) u64() (uint64, error) {
	b, err := r.nbytes(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

// bytes8 读取 u8 长度前缀字段。
func (r *reader) bytes8() ([]byte, error) {
	n, err := r.u8()
	if err != nil {
		return nil, err
	}
	return r.nbytes(int(n))
}

// bytes16 读取 u16 长度前缀字段。
func (r *reader) bytes16() ([]byte, error) {
	n, err := r.u16()
	if err != nil {
		return nil, err
	}
	if int(n) > maxField16 {
		return nil, fmt.Errorf("字段长度超限：%d", n)
	}
	return r.nbytes(int(n))
}

// blob32 读取 u32 长度前缀字段。
func (r *reader) blob32() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	if int(n) > maxField32 {
		return nil, fmt.Errorf("字段长度超限：%d", n)
	}
	return r.nbytes(int(n))
}

// writeLen16 供握手编码复用：u16 长度 + 字节。
func writeLen16(b *bytes.Buffer, v []byte) error {
	if len(v) > maxField16 {
		return fmt.Errorf("字段超长：%d（上限 %d）", len(v), maxField16)
	}
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(v)))
	b.Write(l[:])
	b.Write(v)
	return nil
}
