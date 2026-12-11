// Package bof implements the pure-Go parts of the Windows BOF loader:
// COFF parsing, image layout, symbol binding, AMD64 relocations, Beacon
// data/format helpers and output collection. It deliberately has no
// platform-specific dependencies so it can be unit tested on any OS; the
// Windows-only memory and API glue lives in the beacon core/bof package.
package bof

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// COFF machine types.
const (
	MachineUnknown = 0x0000
	MachineI386    = 0x014c
	MachineAMD64   = 0x8664
	MachineARMNT   = 0x01c4
	MachineIA64    = 0x0200
	MachineARM64   = 0xaa64
	MachineBigObj  = 0xffff
)

// COFF limits keep a hostile or corrupt object from exhausting the beacon.
const (
	MaxObjectSize       = 16 << 20
	MaxSections         = 96
	MaxSymbols          = 100000
	MaxRelocsPerSection = 200000
	MaxImageSize        = 64 << 20
)

// COFF section characteristics.
const (
	ScnCntCode          = 0x00000020
	ScnCntInitialized   = 0x00000040
	ScnCntUninitialized = 0x00000080
	ScnLnkInfo          = 0x00000200
	ScnLnkRemove        = 0x00000800
	ScnLnkComdat        = 0x00001000
	ScnLnkNRelocOvfl    = 0x01000000
	ScnMemDiscardable   = 0x02000000
	ScnMemExecute       = 0x20000000
	ScnMemRead          = 0x40000000
	ScnMemWrite         = 0x80000000
	ScnAlignMask        = 0x00f00000
)

// COFF symbol storage classes.
const (
	SymClassExternal     = 2
	SymClassStatic       = 3
	SymClassFile         = 103
	SymClassWeakExternal = 105
	SymClassLabel        = 6
)

// COFF symbol section numbers.
const (
	SymUndefined = 0
	SymAbsolute  = -1
	SymDebug     = -2
)

// File is a parsed COFF object file.
type File struct {
	Machine       uint16
	TimeDateStamp uint32
	Sections      []*Section
	Symbols       []*Symbol
	StringTable   []byte
}

// Section is a COFF section with its raw data and relocations.
type Section struct {
	Name                 string
	VirtualSize          uint32
	VirtualAddress       uint32
	SizeOfRawData        uint32
	PointerToRawData     uint32
	PointerToRelocations uint32
	NumberOfRelocations  uint16
	Characteristics      uint32
	Relocs               []Reloc
	Data                 []byte
}

// MemSize is the number of bytes the section occupies in memory.
func (s *Section) MemSize() uint32 {
	if s.VirtualSize > s.SizeOfRawData {
		return s.VirtualSize
	}
	return s.SizeOfRawData
}

// IsLoadable reports whether the section should be mapped into the image.
func (s *Section) IsLoadable() bool {
	if s == nil {
		return false
	}
	if s.Characteristics&ScnLnkRemove != 0 || s.Characteristics&ScnMemDiscardable != 0 {
		return false
	}
	if s.Characteristics&ScnLnkInfo != 0 {
		return false
	}
	return true
}

// Reloc is a COFF relocation entry (10 bytes).
type Reloc struct {
	VirtualAddress   uint32
	SymbolTableIndex uint32
	Type             uint16
}

// Symbol is a COFF symbol table entry (18 bytes). Aux entries are skipped
// during parsing but Index keeps the original table index used by relocs.
type Symbol struct {
	Index              uint32
	Name               string
	Value              uint32
	SectionNumber      int16
	Type               uint16
	StorageClass       uint8
	NumberOfAuxSymbols uint8
}

// CheckHeader validates the fixed COFF header before a full parse. It is
// used by the file node when a BOF package is registered.
func CheckHeader(data []byte) error {
	if len(data) < 20 {
		return errors.New("COFF 对象过短")
	}
	if len(data) > MaxObjectSize {
		return fmt.Errorf("COFF 对象超过 %d 字节上限", MaxObjectSize)
	}
	if data[0] == 'M' && data[1] == 'Z' {
		return errors.New("该文件是 PE 映像（MZ 头），不是 COFF 对象")
	}
	machine := binary.LittleEndian.Uint16(data[0:2])
	switch machine {
	case MachineAMD64:
		// ok
	case MachineI386:
		return errors.New("不支持 i386 COFF，BOF 必须为 x64 (0x8664)")
	case MachineARM64:
		return errors.New("不支持 ARM64 COFF，BOF 必须为 x64 (0x8664)")
	case MachineARMNT:
		return errors.New("不支持 ARM COFF，BOF 必须为 x64 (0x8664)")
	case MachineIA64:
		return errors.New("不支持 IA64 COFF，BOF 必须为 x64 (0x8664)")
	case MachineBigObj:
		return errors.New("不支持 BigObj COFF")
	default:
		return fmt.Errorf("不支持的 COFF Machine 0x%04x，BOF 必须为 x64 (0x8664)", machine)
	}
	nsections := binary.LittleEndian.Uint16(data[2:4])
	if nsections == 0 {
		return errors.New("COFF 对象没有节")
	}
	if nsections > MaxSections {
		return fmt.Errorf("COFF 节数量过多（%d）", nsections)
	}
	return nil
}

// Parse parses and validates an x64 COFF object.
func Parse(data []byte) (*File, error) {
	if err := CheckHeader(data); err != nil {
		return nil, err
	}
	f := &File{Machine: MachineAMD64}
	f.TimeDateStamp = binary.LittleEndian.Uint32(data[4:8])
	nsections := int(binary.LittleEndian.Uint16(data[2:4]))
	symoff := binary.LittleEndian.Uint32(data[8:12])
	nsyms := binary.LittleEndian.Uint32(data[12:16])
	optSize := binary.LittleEndian.Uint16(data[16:18])

	if optSize != 0 {
		return nil, fmt.Errorf("COFF 可选头长度非 0（%d），不是目标文件", optSize)
	}
	if nsyms > MaxSymbols {
		return nil, fmt.Errorf("COFF 符号数量过多（%d）", nsyms)
	}
	if nsyms > 0 {
		if symoff == 0 {
			return nil, errors.New("COFF 符号表偏移为 0")
		}
		end := uint64(symoff) + uint64(nsyms)*18
		if end > uint64(len(data)) {
			return nil, errors.New("COFF 符号表越界")
		}
	}

	// String table follows the symbol table.
	if nsyms > 0 || symoff > 0 {
		start := uint64(symoff) + uint64(nsyms)*18
		if start+4 <= uint64(len(data)) {
			size := uint64(binary.LittleEndian.Uint32(data[start : start+4]))
			if size < 4 || start+size > uint64(len(data)) {
				return nil, errors.New("COFF 字符串表越界")
			}
			f.StringTable = data[start : start+size]
		}
	}

	secTable := 20
	if secTable+nsections*40 > len(data) {
		return nil, errors.New("COFF 节表越界")
	}
	for i := 0; i < nsections; i++ {
		off := secTable + i*40
		raw := data[off : off+40]
		name, err := coffName(raw[0:8], f.StringTable)
		if err != nil {
			return nil, fmt.Errorf("第 %d 节名称非法: %w", i+1, err)
		}
		s := &Section{
			Name:                 name,
			VirtualSize:          binary.LittleEndian.Uint32(raw[8:12]),
			VirtualAddress:       binary.LittleEndian.Uint32(raw[12:16]),
			SizeOfRawData:        binary.LittleEndian.Uint32(raw[16:20]),
			PointerToRawData:     binary.LittleEndian.Uint32(raw[20:24]),
			PointerToRelocations: binary.LittleEndian.Uint32(raw[24:28]),
			NumberOfRelocations:  binary.LittleEndian.Uint16(raw[32:34]),
			Characteristics:      binary.LittleEndian.Uint32(raw[36:40]),
		}
		if s.NumberOfRelocations == 0xffff && s.Characteristics&ScnLnkNRelocOvfl != 0 {
			return nil, fmt.Errorf("第 %d 节使用重定位溢出格式，暂不支持", i+1)
		}
		if int(s.NumberOfRelocations) > MaxRelocsPerSection {
			return nil, fmt.Errorf("第 %d 节重定位数量过多（%d）", i+1, s.NumberOfRelocations)
		}
		if s.SizeOfRawData > 0 {
			end := uint64(s.PointerToRawData) + uint64(s.SizeOfRawData)
			if end > uint64(len(data)) {
				return nil, fmt.Errorf("第 %d 节原始数据越界", i+1)
			}
			s.Data = data[s.PointerToRawData:end]
		}
		if s.NumberOfRelocations > 0 {
			end := uint64(s.PointerToRelocations) + uint64(s.NumberOfRelocations)*10
			if end > uint64(len(data)) {
				return nil, fmt.Errorf("第 %d 节重定位表越界", i+1)
			}
			s.Relocs = make([]Reloc, 0, s.NumberOfRelocations)
			for j := 0; j < int(s.NumberOfRelocations); j++ {
				ro := int(s.PointerToRelocations) + j*10
				s.Relocs = append(s.Relocs, Reloc{
					VirtualAddress:   binary.LittleEndian.Uint32(data[ro : ro+4]),
					SymbolTableIndex: binary.LittleEndian.Uint32(data[ro+4 : ro+8]),
					Type:             binary.LittleEndian.Uint16(data[ro+8 : ro+10]),
				})
			}
		}
		f.Sections = append(f.Sections, s)
	}

	if nsyms > 0 {
		symEnd := uint64(symoff) + uint64(nsyms)*18
		for i := uint32(0); i < nsyms; {
			off := uint64(symoff) + uint64(i)*18
			if off+18 > symEnd || off+18 > uint64(len(data)) {
				return nil, errors.New("COFF 符号记录越界")
			}
			raw := data[off : off+18]
			name, err := coffName(raw[0:8], f.StringTable)
			if err != nil {
				return nil, fmt.Errorf("符号 %d 名称非法: %w", i, err)
			}
			sym := &Symbol{
				Index:              i,
				Name:               name,
				Value:              binary.LittleEndian.Uint32(raw[8:12]),
				SectionNumber:      int16(binary.LittleEndian.Uint16(raw[12:14])),
				Type:               binary.LittleEndian.Uint16(raw[14:16]),
				StorageClass:       raw[16],
				NumberOfAuxSymbols: raw[17],
			}
			if sym.SectionNumber > int16(len(f.Sections)) {
				return nil, fmt.Errorf("符号 %q 的节号 %d 越界", name, sym.SectionNumber)
			}
			f.Symbols = append(f.Symbols, sym)
			next := i + 1 + uint32(sym.NumberOfAuxSymbols)
			if next < i || next > nsyms {
				return nil, fmt.Errorf("符号 %q 的 aux 记录越界", name)
			}
			i = next
		}
	}

	// Validate relocation symbol indexes and addresses.
	for _, s := range f.Sections {
		for _, r := range s.Relocs {
			if r.SymbolTableIndex >= nsyms {
				return nil, fmt.Errorf("第 %s 节重定位符号下标 %d 越界", s.Name, r.SymbolTableIndex)
			}
			if s.MemSize() > 0 && uint64(r.VirtualAddress) >= uint64(s.MemSize()) {
				return nil, fmt.Errorf("第 %s 节重定位地址 0x%x 越界", s.Name, r.VirtualAddress)
			}
		}
	}
	return f, nil
}

// SymbolByIndex returns the symbol with the given table index.
func (f *File) SymbolByIndex(idx uint32) *Symbol {
	for _, s := range f.Symbols {
		if s.Index == idx {
			return s
		}
	}
	return nil
}

// FindEntry returns the symbol with the requested name. The CS convention is
// "go"; callers may pass an explicit entry name from the task.
func (f *File) FindEntry(name string) (*Symbol, error) {
	if name == "" {
		name = "go"
	}
	var found *Symbol
	for _, s := range f.Symbols {
		if s.Name != name {
			continue
		}
		if s.SectionNumber <= 0 {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("入口符号 %q 重复定义", name)
		}
		found = s
	}
	if found == nil {
		return nil, fmt.Errorf("找不到 BOF 入口符号 %q", name)
	}
	return found, nil
}

// coffName decodes an 8-byte COFF name, following /nnn string-table
// references for long section names.
func coffName(raw []byte, strtab []byte) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	// MSVC/LLVM encode a long name as 4 zero bytes followed by a 32-bit
	// string-table offset (libcoff also accepts "/nnn").
	if len(raw) == 8 && raw[0] == 0 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 {
		return stringTableName(int(binary.LittleEndian.Uint32(raw[4:8])), strtab)
	}
	if raw[0] == '/' {
		n := 0
		for i := 1; i < len(raw); i++ {
			c := raw[i]
			if c == 0 {
				break
			}
			if c < '0' || c > '9' {
				return "", errors.New("长名称偏移不是十进制")
			}
			n = n*10 + int(c-'0')
		}
		return stringTableName(n, strtab)
	}
	// Inline name: stop at NUL; some objects use all 8 bytes.
	end := 0
	for end < len(raw) && raw[end] != 0 {
		end++
	}
	return string(raw[:end]), nil
}

func stringTableName(off int, strtab []byte) (string, error) {
	if off == 0 {
		return "", errors.New("长名称偏移为 0")
	}
	if off < 4 || off >= len(strtab) {
		return "", errors.New("长名称偏移越界")
	}
	end := off
	for end < len(strtab) && strtab[end] != 0 {
		end++
	}
	if end >= len(strtab) {
		return "", errors.New("长名称未终止")
	}
	return string(strtab[off:end]), nil
}
