package bof

import (
	"encoding/binary"
	"fmt"
)

// PE（bof-pe）形态的纯结构解析：DOS/NT 头、节表、导入/重定位/导出目录。
// 与 coff.go 一样刻意不依赖平台，可在任意 OS 上单测；映射、IAT 填充与
// 重定位写入由后门模板树的 peloader_windows.go 完成。
//
// 上限与 COFF 侧同量级，防恶意或损坏映像拖垮后门。
const (
	MaxPEImageSize  = 32 << 20
	MaxPESections   = 96
	MaxPEImports    = 64    // 导入描述符（DLL）个数
	MaxPEExportName = 4096  // 按名导出的个数
	maxPENameBytes  = 65536 // 单个 DLL/导出名的字节上限
)

// PE 数据目录下标。
const (
	peDirExport = 0
	peDirImport = 1
	peDirReloc  = 5
	peDirCount  = 16
)

// AMD64 基址重定位类型（IMAGE_REL_BASED_*，见 winnt.h 的基址重定位表）。
const (
	PERelocAbsolute = 0  // pad，跳过
	PERelocHigh     = 1  // 高 16 位
	PERelocLow      = 2  // 低 16 位
	PERelocHighLow  = 3  // 高低 16 位（32 位映像）
	PERelocHighAdj  = 4  // 高 16 位 + 带符号补值
	PERelocHigh64   = 10 // IMAGE_REL_BASED_DIR64：64 位 delta（x64 唯一应出现的类型）
)

// PESection 是 PE 节表条目。
type PESection struct {
	Name            string
	VirtualSize     uint32
	VirtualAddress  uint32
	SizeOfRawData   uint32
	PointerToRaw    uint32
	Characteristics uint32
}

// PEImportFunc 是一个导入项：按名或按序数，IATRVA 是该函数 IAT 槽的 RVA。
type PEImportFunc struct {
	Name      string
	Ordinal   uint32
	IsOrdinal bool
	IATRVA    uint32
}

// PEImport 是一个导入描述符（一个 DLL 及其导入项）。
type PEImport struct {
	DLL       string
	Functions []PEImportFunc
}

// PERelocBlock 是一页基址重定位项。
type PERelocBlock struct {
	PageRVA uint32
	Entries []PERelocEntry
}

// PERelocEntry 是一条重定位：Type 与页内偏移。
type PERelocEntry struct {
	Type   uint16
	Offset uint16
}

// PEFile 是解析后的 PE 映像。ExportFuncs 把按名导出映射到函数 RVA
// （导出地址表里的值），入口查找与 Beacon API 导出覆写都用它。
type PEFile struct {
	Machine          uint16
	Characteristics  uint16
	ImageBase        uint64
	SizeOfImage      uint32
	Sections         []PESection
	ExportFuncs      map[string]uint32
	data             []byte
	dirExportRVA     uint32
	dirImportRVA     uint32
	dirRelocRVA      uint32
	dirImportSize    uint32
	dirRelocSize     uint32
	ordBase          uint32
	ordTableRVA      uint32
	addrTableRVA     uint32
	addrTableEntries uint32
	namePtrRVA       uint32
	namePtrCount     uint32
}

// CheckPEHeader 校验 PE 映像并可读地报告缺失的入口导出。entry 为空时按 go。
func CheckPEHeader(data []byte, entry string) error {
	f, err := ParsePE(data)
	if err != nil {
		return err
	}
	if entry == "" {
		entry = "go"
	}
	if _, ok := f.ExportFuncs[entry]; !ok {
		return fmt.Errorf("PE 导出表不含入口 %q", entry)
	}
	return nil
}

// ParsePE 解析并校验一个 x64 PE32+ 映像。
func ParsePE(data []byte) (*PEFile, error) {
	if len(data) < 64 {
		return nil, fmt.Errorf("PE 映像过短")
	}
	if data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("不是 PE 映像（缺 MZ 头）")
	}
	if len(data) > MaxPEImageSize {
		return nil, fmt.Errorf("PE 映像超过 %d MiB 上限", MaxPEImageSize>>20)
	}
	lfanew := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if lfanew < 0 || lfanew+4+20+240 > len(data) {
		return nil, fmt.Errorf("PE 头偏移越界")
	}
	if string(data[lfanew:lfanew+4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("缺 PE 签名")
	}
	coff := lfanew + 4
	f := &PEFile{data: data, ExportFuncs: map[string]uint32{}}
	f.Machine = binary.LittleEndian.Uint16(data[coff : coff+2])
	switch f.Machine {
	case 0x8664:
	case 0x14c:
		return nil, fmt.Errorf("不支持 i386 PE，必须为 x64 (0x8664)")
	case 0xaa64:
		return nil, fmt.Errorf("不支持 ARM64 PE，必须为 x64 (0x8664)")
	default:
		return nil, fmt.Errorf("不支持的 PE Machine 0x%04x，必须为 x64 (0x8664)", f.Machine)
	}
	f.Characteristics = binary.LittleEndian.Uint16(data[coff+18 : coff+20])
	nsec := int(binary.LittleEndian.Uint16(data[coff+2 : coff+4]))
	if nsec == 0 {
		return nil, fmt.Errorf("PE 没有节")
	}
	if nsec > MaxPESections {
		return nil, fmt.Errorf("PE 节数量过多（%d）", nsec)
	}
	optSize := int(binary.LittleEndian.Uint16(data[coff+16 : coff+18]))
	opt := coff + 20
	if optSize < 240 || opt+optSize > len(data) {
		return nil, fmt.Errorf("可选头长度非法（%d），不是 PE32+ 映像", optSize)
	}
	if magic := binary.LittleEndian.Uint16(data[opt : opt+2]); magic != 0x20b {
		return nil, fmt.Errorf("不是 PE32+（Magic 0x%04x），仅支持 x64 映像", magic)
	}
	f.ImageBase = binary.LittleEndian.Uint64(data[opt+24 : opt+32])
	f.SizeOfImage = binary.LittleEndian.Uint32(data[opt+56 : opt+60])
	if f.SizeOfImage == 0 || uint64(f.SizeOfImage) > MaxPEImageSize {
		return nil, fmt.Errorf("SizeOfImage 非法（%d 字节）", f.SizeOfImage)
	}
	ndirs := int(binary.LittleEndian.Uint32(data[opt+108 : opt+112]))
	dirs := opt + 112
	if ndirs > peDirCount {
		ndirs = peDirCount
	}
	dirAt := func(idx int) (rva, size uint32) {
		if idx >= ndirs {
			return 0, 0
		}
		off := dirs + idx*8
		return binary.LittleEndian.Uint32(data[off : off+4]), binary.LittleEndian.Uint32(data[off+4 : off+8])
	}
	f.dirExportRVA, _ = dirAt(peDirExport)
	f.dirImportRVA, f.dirImportSize = dirAt(peDirImport)
	f.dirRelocRVA, f.dirRelocSize = dirAt(peDirReloc)

	secTab := opt + optSize
	for i := 0; i < nsec; i++ {
		off := secTab + i*40
		if off+40 > len(data) {
			return nil, fmt.Errorf("第 %d 节头越界", i+1)
		}
		end := 0
		for end < 8 && data[off+end] != 0 {
			end++
		}
		s := PESection{
			Name:            string(data[off : off+end]),
			VirtualSize:     binary.LittleEndian.Uint32(data[off+8 : off+12]),
			VirtualAddress:  binary.LittleEndian.Uint32(data[off+12 : off+16]),
			SizeOfRawData:   binary.LittleEndian.Uint32(data[off+16 : off+20]),
			PointerToRaw:    binary.LittleEndian.Uint32(data[off+20 : off+24]),
			Characteristics: binary.LittleEndian.Uint32(data[off+36 : off+40]),
		}
		if s.VirtualAddress+s.VirtualSize > f.SizeOfImage {
			return nil, fmt.Errorf("第 %s 节虚拟范围越界", s.Name)
		}
		if s.SizeOfRawData > 0 {
			if uint64(s.PointerToRaw)+uint64(s.SizeOfRawData) > uint64(len(data)) {
				return nil, fmt.Errorf("第 %s 节原始数据越界", s.Name)
			}
		}
		f.Sections = append(f.Sections, s)
	}

	if err := f.parseExports(); err != nil {
		return nil, err
	}
	return f, nil
}

// SectionRaw 返回一个节的原始文件字节（未初始化节返回 nil）。
func (f *PEFile) SectionRaw(s PESection) []byte {
	if s.SizeOfRawData == 0 {
		return nil
	}
	end := uint64(s.PointerToRaw) + uint64(s.SizeOfRawData)
	if end > uint64(len(f.data)) {
		return nil
	}
	return f.data[s.PointerToRaw:end]
}

// rvaOffset 把 RVA 映射到文件偏移；不在任何节的原始数据里时 ok=false。
func (f *PEFile) rvaOffset(rva uint32) (int, bool) {
	for _, s := range f.Sections {
		size := s.VirtualSize
		if s.SizeOfRawData > size {
			size = s.SizeOfRawData
		}
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+size {
			off := int(s.PointerToRaw) + int(rva-s.VirtualAddress)
			if s.SizeOfRawData == 0 || off >= int(s.PointerToRaw)+int(s.SizeOfRawData) {
				return 0, false
			}
			if off < 0 || off >= len(f.data) {
				return 0, false
			}
			return off, true
		}
	}
	return 0, false
}

// cstrAt 读取文件偏移处 NUL 结尾字符串，长度受 maxPENameBytes 钳制。
func (f *PEFile) cstrAt(off int) (string, error) {
	if off < 0 || off >= len(f.data) {
		return "", fmt.Errorf("字符串偏移越界")
	}
	end := off
	limit := off + maxPENameBytes
	if limit > len(f.data) {
		limit = len(f.data)
	}
	for end < limit && f.data[end] != 0 {
		end++
	}
	if end >= limit {
		return "", fmt.Errorf("字符串未终止")
	}
	return string(f.data[off:end]), nil
}

// parseExports 建立按名导出 → 函数 RVA 的映射。
func (f *PEFile) parseExports() error {
	if f.dirExportRVA == 0 {
		return nil
	}
	off, ok := f.rvaOffset(f.dirExportRVA)
	if !ok || off+40 > len(f.data) {
		return fmt.Errorf("导出目录越界")
	}
	d := f.data[off : off+40]
	f.ordBase = binary.LittleEndian.Uint32(d[16:20])
	f.addrTableEntries = binary.LittleEndian.Uint32(d[20:24])
	f.namePtrCount = binary.LittleEndian.Uint32(d[24:28])
	f.addrTableRVA = binary.LittleEndian.Uint32(d[28:32])
	f.namePtrRVA = binary.LittleEndian.Uint32(d[32:36])
	f.ordTableRVA = binary.LittleEndian.Uint32(d[36:40])
	if f.namePtrCount > MaxPEExportName {
		return fmt.Errorf("导出名数量过多（%d）", f.namePtrCount)
	}
	if f.addrTableEntries == 0 || f.addrTableEntries > MaxPEExportName {
		return fmt.Errorf("导出地址表数量非法（%d）", f.addrTableEntries)
	}
	addrOff, ok := f.rvaOffset(f.addrTableRVA)
	if !ok || addrOff+int(f.addrTableEntries)*4 > len(f.data) {
		return fmt.Errorf("导出地址表越界")
	}
	for i := uint32(0); i < f.namePtrCount; i++ {
		nameOff, ok := f.rvaOffset(f.namePtrRVA + i*4)
		if !ok || nameOff+4 > len(f.data) {
			return fmt.Errorf("导出名指针表越界")
		}
		strRVA := binary.LittleEndian.Uint32(f.data[nameOff : nameOff+4])
		name, err := f.cstrAt(f.mustFileOff(strRVA))
		if err != nil {
			return fmt.Errorf("导出名 %d：%w", i, err)
		}
		ordOff, ok := f.rvaOffset(f.ordTableRVA + i*2)
		if !ok || ordOff+2 > len(f.data) {
			return fmt.Errorf("导出序数表越界")
		}
		idx := binary.LittleEndian.Uint16(f.data[ordOff : ordOff+2])
		if uint32(idx) >= f.addrTableEntries {
			return fmt.Errorf("导出 %q 的序数越界", name)
		}
		f.ExportFuncs[name] = binary.LittleEndian.Uint32(f.data[addrOff+int(idx)*4 : addrOff+int(idx)*4+4])
	}
	return nil
}

// mustFileOff 把 RVA 转文件偏移；越界时返回一个必然越界的偏移，由调用方报错。
func (f *PEFile) mustFileOff(rva uint32) int {
	off, ok := f.rvaOffset(rva)
	if !ok {
		return len(f.data) + 1
	}
	return off
}

// Imports 解析导入表（每个 DLL 的按名/按序数导入与 IAT 槽 RVA）。
func (f *PEFile) Imports() ([]PEImport, error) {
	if f.dirImportRVA == 0 {
		return nil, nil
	}
	var out []PEImport
	for i := 0; ; i++ {
		if i >= MaxPEImports {
			return nil, fmt.Errorf("导入描述符过多（>%d 个 DLL）", MaxPEImports)
		}
		off, ok := f.rvaOffset(f.dirImportRVA + uint32(i*20))
		if !ok || off+20 > len(f.data) {
			return nil, fmt.Errorf("第 %d 个导入描述符越界", i+1)
		}
		d := f.data[off : off+20]
		oft := binary.LittleEndian.Uint32(d[0:4])
		nameRVA := binary.LittleEndian.Uint32(d[12:16])
		ft := binary.LittleEndian.Uint32(d[16:20])
		if oft == 0 && nameRVA == 0 && ft == 0 {
			break
		}
		dll, err := f.cstrAt(f.mustFileOff(nameRVA))
		if err != nil {
			return nil, fmt.Errorf("第 %d 个导入 DLL 名：%w", i+1, err)
		}
		thunks := oft
		if thunks == 0 {
			thunks = ft
		}
		imp := PEImport{DLL: dll}
		for j := uint32(0); ; j++ {
			if j > MaxPEExportName {
				return nil, fmt.Errorf("DLL %s 的导入项过多", dll)
			}
			tOff, ok := f.rvaOffset(thunks + j*8)
			if !ok || tOff+8 > len(f.data) {
				return nil, fmt.Errorf("DLL %s 的导入查找表越界", dll)
			}
			thunk := binary.LittleEndian.Uint64(f.data[tOff : tOff+8])
			if thunk == 0 {
				break
			}
			fn := PEImportFunc{IATRVA: ft + j*8}
			if thunk&0x8000000000000000 != 0 {
				fn.IsOrdinal = true
				fn.Ordinal = uint32(thunk & 0xffff)
			} else {
				nOff := f.mustFileOff(uint32(thunk))
				if nOff+2 > len(f.data) {
					return nil, fmt.Errorf("DLL %s 的导入名越界", dll)
				}
				name, err := f.cstrAt(nOff + 2) // 跳过 2 字节 hint
				if err != nil {
					return nil, fmt.Errorf("DLL %s 的导入名：%w", dll, err)
				}
				fn.Name = name
			}
			imp.Functions = append(imp.Functions, fn)
		}
		out = append(out, imp)
	}
	return out, nil
}

// RelocBlocks 解析基址重定位表。
func (f *PEFile) RelocBlocks() ([]PERelocBlock, error) {
	if f.dirRelocRVA == 0 || f.dirRelocSize == 0 {
		return nil, nil
	}
	var out []PERelocBlock
	end := f.dirRelocRVA + f.dirRelocSize
	for rva := f.dirRelocRVA; rva < end; {
		off, ok := f.rvaOffset(rva)
		if !ok || off+8 > len(f.data) {
			return nil, fmt.Errorf("重定位块头越界")
		}
		page := binary.LittleEndian.Uint32(f.data[off : off+4])
		size := binary.LittleEndian.Uint32(f.data[off+4 : off+8])
		if size < 8 || size%2 != 0 || rva+size > end {
			return nil, fmt.Errorf("重定位块大小非法")
		}
		block := PERelocBlock{PageRVA: page}
		for i := uint32(0); i < (size-8)/2; i++ {
			eo := off + 8 + int(i)*2
			e := binary.LittleEndian.Uint16(f.data[eo : eo+2])
			if t := e >> 12; t != PERelocAbsolute {
				block.Entries = append(block.Entries, PERelocEntry{Type: t, Offset: e & 0xfff})
			}
		}
		out = append(out, block)
		rva += size
	}
	return out, nil
}
