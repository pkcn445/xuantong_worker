//go:build amd64

package bof

import (
	"encoding/binary"
	"strings"
	"testing"
)

// buildTestPE 构造一个最小 x64 PE32+ 映像：
//   - 两个节：.text（0x1000）、.rdata（0x1200）
//   - 导出：go（RVA 0x1000）、Run（RVA 0x1010）
//   - 导入：kernel32.dll 的 CreateFileW（按名）与序数 42
//   - 重定位：一页一条 DIR64（页 0x1000 内偏移 0x50）
//
// 布局常量与 pe.go 的解析一一对应，改动布局时两边同步。
func buildTestPE() []byte {
	data := make([]byte, 0x800)
	copy(data, "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:], 0x80)
	copy(data[0x80:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(data[0x84:], 0x8664) // machine
	binary.LittleEndian.PutUint16(data[0x86:], 2)      // sections
	binary.LittleEndian.PutUint16(data[0x94:], 240)    // opt size
	// 可选头
	binary.LittleEndian.PutUint16(data[0x98:], 0x20b) // PE32+
	binary.LittleEndian.PutUint64(data[0xb0:], 0x140000000)
	binary.LittleEndian.PutUint32(data[0xd0:], 0x1600) // SizeOfImage
	binary.LittleEndian.PutUint32(data[0x104:], 16)    // NumberOfRvaAndSizes
	dir := func(idx int, rva, size uint32) {
		off := 0x108 + idx*8
		binary.LittleEndian.PutUint32(data[off:], rva)
		binary.LittleEndian.PutUint32(data[off+4:], size)
	}
	dir(0, 0x1200, 40)  // export
	dir(1, 0x1260, 40)  // import
	dir(5, 0x12e0, 0xa) // reloc
	// 节表：.text 与 .rdata
	sec := func(off int, name string, vsize, vaddr, rsize, rptr, chars uint32) {
		copy(data[off:], name)
		binary.LittleEndian.PutUint32(data[off+8:], vsize)
		binary.LittleEndian.PutUint32(data[off+12:], vaddr)
		binary.LittleEndian.PutUint32(data[off+16:], rsize)
		binary.LittleEndian.PutUint32(data[off+20:], rptr)
		binary.LittleEndian.PutUint32(data[off+36:], chars)
	}
	sec(0x188, ".text", 0x200, 0x1000, 0x200, 0x200, 0x60000020)
	sec(0x1b0, ".rdata", 0x400, 0x1200, 0x400, 0x400, 0x40000040)
	for i := 0x200; i < 0x400; i++ {
		data[i] = 0xcc
	}
	// rdata @0x400（RVA 0x1200）
	u32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(data[off:], v) }
	u16 := func(off int, v uint16) { binary.LittleEndian.PutUint16(data[off:], v) }
	// 导出目录
	u32(0x400+16, 1) // ordinal base
	u32(0x400+20, 2) // addr table entries
	u32(0x400+24, 2) // name ptr count
	u32(0x400+28, 0x1228)
	u32(0x400+32, 0x1230)
	u32(0x400+36, 0x1238)
	u32(0x428, 0x1000) // go
	u32(0x42c, 0x1010) // Run
	u32(0x430, 0x123c) // name -> "go"
	u32(0x434, 0x123f) // name -> "Run"
	u16(0x438, 0)
	u16(0x43a, 1)
	copy(data[0x43c:], "go\x00")
	copy(data[0x43f:], "Run\x00")
	copy(data[0x443:], "kernel32.dll\x00")
	// 导入描述符
	u32(0x460, 0x1290) // OFT
	u32(0x460+12, 0x1243)
	u32(0x460+16, 0x12c0) // FirstThunk/IAT
	// 0x474 是全零终止描述符
	binary.LittleEndian.PutUint64(data[0x490:], 0x12b0)                // CreateFileW 按名
	binary.LittleEndian.PutUint64(data[0x498:], 0x8000000000000000|42) // 序数 42
	binary.LittleEndian.PutUint64(data[0x4a0:], 0)                     // 终止
	u16(0x4b0, 0)                                                      // hint
	copy(data[0x4b2:], "CreateFileW\x00")                              // RVA 0x12b0
	binary.LittleEndian.PutUint64(data[0x4c0:], 0)                     // IAT 槽 0（RVA 0x12c0）
	binary.LittleEndian.PutUint64(data[0x4c8:], 0)                     // IAT 槽 1（RVA 0x12c8）
	u32(0x4e0, 0x1000)                                                 // reloc page
	u32(0x4e4, 0xa)                                                    // block size
	u16(0x4e8, uint16(10<<12|0x50))                                    // DIR64 @+0x50
	return data
}

func TestParsePEOK(t *testing.T) {
	f, err := ParsePE(buildTestPE())
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if f.Machine != 0x8664 || f.ImageBase != 0x140000000 || f.SizeOfImage != 0x1600 {
		t.Fatalf("头字段不对: %+v", f)
	}
	if len(f.Sections) != 2 || f.Sections[0].Name != ".text" || f.Sections[1].Name != ".rdata" {
		t.Fatalf("节表不对: %+v", f.Sections)
	}
	if f.ExportFuncs["go"] != 0x1000 || f.ExportFuncs["Run"] != 0x1010 {
		t.Fatalf("导出不对: %+v", f.ExportFuncs)
	}
}

func TestCheckPEHeaderEntry(t *testing.T) {
	data := buildTestPE()
	if err := CheckPEHeader(data, "go"); err != nil {
		t.Fatalf("go 应通过: %v", err)
	}
	if err := CheckPEHeader(data, ""); err != nil {
		t.Fatalf("缺省入口 go 应通过: %v", err)
	}
	err := CheckPEHeader(data, "nope")
	if err == nil || !strings.Contains(err.Error(), "入口") {
		t.Fatalf("缺失入口应报错, got %v", err)
	}
}

func TestPEImports(t *testing.T) {
	f, err := ParsePE(buildTestPE())
	if err != nil {
		t.Fatal(err)
	}
	imps, err := f.Imports()
	if err != nil {
		t.Fatalf("导入解析失败: %v", err)
	}
	if len(imps) != 1 || imps[0].DLL != "kernel32.dll" {
		t.Fatalf("导入 DLL 不对: %+v", imps)
	}
	fns := imps[0].Functions
	if len(fns) != 2 {
		t.Fatalf("导入项应为 2, got %d", len(fns))
	}
	if fns[0].Name != "CreateFileW" || fns[0].IsOrdinal || fns[0].IATRVA != 0x12c0 {
		t.Fatalf("按名导入不对: %+v", fns[0])
	}
	if !fns[1].IsOrdinal || fns[1].Ordinal != 42 || fns[1].IATRVA != 0x12c8 {
		t.Fatalf("序数导入不对: %+v", fns[1])
	}
}

func TestPERelocBlocks(t *testing.T) {
	f, err := ParsePE(buildTestPE())
	if err != nil {
		t.Fatal(err)
	}
	blocks, err := f.RelocBlocks()
	if err != nil {
		t.Fatalf("重定位解析失败: %v", err)
	}
	if len(blocks) != 1 || blocks[0].PageRVA != 0x1000 {
		t.Fatalf("块不对: %+v", blocks)
	}
	if len(blocks[0].Entries) != 1 || blocks[0].Entries[0].Type != PERelocHigh64 || blocks[0].Entries[0].Offset != 0x50 {
		t.Fatalf("重定位项不对: %+v", blocks[0].Entries)
	}
}

func TestParsePERejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func([]byte)
		want   string
	}{
		{"not mz", func(d []byte) { d[0] = 'X' }, "MZ"},
		{"i386", func(d []byte) { binary.LittleEndian.PutUint16(d[0x84:], 0x14c) }, "i386"},
		{"arm64", func(d []byte) { binary.LittleEndian.PutUint16(d[0x84:], 0xaa64) }, "ARM64"},
		{"pe32", func(d []byte) { binary.LittleEndian.PutUint16(d[0x98:], 0x10b) }, "PE32+"},
		{"too many sections", func(d []byte) { binary.LittleEndian.PutUint16(d[0x86:], 200) }, "节"},
		{"bad image size", func(d []byte) { binary.LittleEndian.PutUint32(d[0xd0:], 0) }, "SizeOfImage"},
		{"section raw overflow", func(d []byte) {
			binary.LittleEndian.PutUint32(d[0x1b0+20:], 0x400)
			binary.LittleEndian.PutUint32(d[0x1b0+16:], 0x100000)
		}, "越界"},
	}
	for _, c := range cases {
		data := buildTestPE()
		c.mutate(data)
		_, err := ParsePE(data)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: 期望含 %q 的错误, got %v", c.name, c.want, err)
		}
	}
}
