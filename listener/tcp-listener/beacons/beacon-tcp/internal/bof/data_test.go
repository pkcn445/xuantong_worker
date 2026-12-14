//go:build amd64

package bof

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

func TestDataParserLayout(t *testing.T) {
	if DataParserSize != 24 {
		t.Fatalf("sizeof(datap)=%d", DataParserSize)
	}
	var p DataParser
	if unsafe.Offsetof(p.Original) != 0 || unsafe.Offsetof(p.Buffer) != 8 ||
		unsafe.Offsetof(p.Size) != 16 || unsafe.Offsetof(p.Length) != 20 {
		t.Fatalf("unexpected offsets: %d %d %d %d",
			unsafe.Offsetof(p.Original), unsafe.Offsetof(p.Buffer),
			unsafe.Offsetof(p.Size), unsafe.Offsetof(p.Length))
	}
}

func TestDataParseIntShortExtract(t *testing.T) {
	var buf [32]byte
	binary.LittleEndian.PutUint32(buf[0:4], 0x11223344)
	binary.LittleEndian.PutUint16(buf[4:6], 0x5566)
	binary.LittleEndian.PutUint32(buf[6:10], 3)
	copy(buf[10:13], "abc")

	var p DataParser
	DataParse(unsafe.Pointer(&p), uintptr(unsafe.Pointer(&buf[0])), int32(len(buf)))
	if got := DataInt(unsafe.Pointer(&p)); got != 0x11223344 {
		t.Fatalf("int=%x", got)
	}
	if got := DataShort(unsafe.Pointer(&p)); got != 0x5566 {
		t.Fatalf("short=%x", got)
	}
	ptr, n := DataExtract(unsafe.Pointer(&p))
	if n != 3 || string(unsafe.Slice((*byte)(unsafe.Pointer(ptr)), n)) != "abc" {
		t.Fatalf("extract n=%d", n)
	}
	if got := DataLength(unsafe.Pointer(&p)); got != int32(len(buf)-13) {
		t.Fatalf("length=%d", got)
	}
}

func TestDataMalformed(t *testing.T) {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], 100)
	var p DataParser
	DataParse(unsafe.Pointer(&p), uintptr(unsafe.Pointer(&buf[0])), 4)
	if ptr, n := DataExtract(unsafe.Pointer(&p)); ptr != 0 || n != 0 {
		t.Fatalf("malformed extract=%x/%d", ptr, n)
	}

	var empty DataParser
	DataParse(unsafe.Pointer(&empty), 0, 0)
	if DataInt(unsafe.Pointer(&empty)) != 0 || DataShort(unsafe.Pointer(&empty)) != 0 {
		t.Fatal("empty parser should return zero")
	}
	if DataLength(unsafe.Pointer(&empty)) != 0 {
		t.Fatal("empty length")
	}
}

func TestDataPtr(t *testing.T) {
	var buf [16]byte
	copy(buf[0:4], "abcd")
	copy(buf[4:8], "efgh")

	var p DataParser
	DataParse(unsafe.Pointer(&p), uintptr(unsafe.Pointer(&buf[0])), int32(len(buf)))
	ptr := DataPtr(unsafe.Pointer(&p), 4)
	if ptr == 0 || string(unsafe.Slice((*byte)(unsafe.Pointer(ptr)), 4)) != "abcd" {
		t.Fatalf("ptr=%x", ptr)
	}
	if got := DataLength(unsafe.Pointer(&p)); got != 12 {
		t.Fatalf("length=%d", got)
	}
	// 零长度取当前指针、不推进。
	again := DataPtr(unsafe.Pointer(&p), 0)
	if again != uintptr(unsafe.Pointer(&buf[4])) {
		t.Fatalf("zero-size ptr=%x", again)
	}
	if got := DataLength(unsafe.Pointer(&p)); got != 12 {
		t.Fatalf("length after zero=%d", got)
	}
	// 越界返回 0 且不消费。
	if bad := DataPtr(unsafe.Pointer(&p), 13); bad != 0 {
		t.Fatalf("oob ptr=%x", bad)
	}
	if got := DataLength(unsafe.Pointer(&p)); got != 12 {
		t.Fatalf("length after oob=%d", got)
	}
	if got := DataPtr(nil, 4); got != 0 {
		t.Fatal("nil parser should return 0")
	}
}
