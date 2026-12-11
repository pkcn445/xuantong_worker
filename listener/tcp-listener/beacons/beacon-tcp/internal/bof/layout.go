package bof

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// AMD64 relocation types.
const (
	RelAbs      = 0x0000
	RelAddr64   = 0x0001
	RelAddr32   = 0x0002
	RelAddr32NB = 0x0003
	RelRel32    = 0x0004
	RelRel32_1  = 0x0005
	RelRel32_2  = 0x0006
	RelRel32_3  = 0x0007
	RelRel32_4  = 0x0008
	RelRel32_5  = 0x0009
	RelSection  = 0x000a
	RelSecRel   = 0x000b
	RelSecRel7  = 0x000c
	RelToken    = 0x000d
	RelSRel32   = 0x000e
	RelPair     = 0x000f
	RelSSPan32  = 0x0010
)

const (
	pageAlign   = 0x1000
	commonAlign = 16
	importAlign = 8
)

// Memory abstracts the mapped image so layout and relocation logic can be
// tested without Windows.
type Memory interface {
	Base() uintptr
	Read(addr uintptr, n int) []byte
	Write(addr uintptr, b []byte)
}

// Resolver resolves external symbol names to addresses. For __imp_X symbols
// the loader strips the prefix and asks for X; the returned address is written
// into the import slot.
type Resolver interface {
	Resolve(name string) (uintptr, error)
}

// SectionPlacement describes where a section lands in the image.
type SectionPlacement struct {
	Section         *Section
	Index           int // 1-based COFF section index
	Offset          uintptr
	Size            uintptr
	Characteristics uint32
}

// Layout is the planned in-memory image. Offsets are relative to Base.
type Layout struct {
	Base       uintptr
	ImageSize  uintptr
	Sections   []SectionPlacement
	Common     map[string]uintptr
	CommonSize map[string]uintptr
	Imports    map[string]uintptr // original symbol name (__imp_X) -> slot offset
	ImportFunc map[string]string  // original symbol name -> X
}

// PlanLayout computes section, COMMON and import-slot offsets. The caller
// allocates ImageSize bytes and then calls BindSymbols with Base set.
func PlanLayout(f *File) (*Layout, error) {
	if f == nil {
		return nil, fmt.Errorf("COFF 对象为空")
	}
	l := &Layout{
		Common:     make(map[string]uintptr),
		CommonSize: make(map[string]uintptr),
		Imports:    make(map[string]uintptr),
		ImportFunc: make(map[string]string),
	}
	var off uintptr
	for i, s := range f.Sections {
		if !s.IsLoadable() {
			continue
		}
		size := uintptr(s.MemSize())
		off = alignUp(off, pageAlign)
		l.Sections = append(l.Sections, SectionPlacement{
			Section: s, Index: i + 1, Offset: off, Size: size,
			Characteristics: s.Characteristics,
		})
		off += size
	}

	// COMMON symbols: undefined externals with a non-zero size.
	for _, sym := range f.Symbols {
		if sym.SectionNumber != SymUndefined || sym.Value == 0 {
			continue
		}
		if sym.StorageClass != SymClassExternal && sym.StorageClass != SymClassWeakExternal {
			continue
		}
		if sym.Name == "" || strings.HasPrefix(sym.Name, "__imp_") {
			continue
		}
		size := uintptr(sym.Value)
		if old, ok := l.CommonSize[sym.Name]; ok && old >= size {
			continue
		}
		if _, ok := l.Common[sym.Name]; !ok {
			off = alignUp(off, commonAlign)
			l.Common[sym.Name] = off
			off += size
		} else if size > l.CommonSize[sym.Name] {
			// Grow the previous allocation in place is unsafe once later
			// symbols were placed; reserve the difference at the end.
			off = alignUp(off, commonAlign)
			l.Common[sym.Name] = off
			off += size
		}
		l.CommonSize[sym.Name] = size
	}

	// Import slots for __imp_X symbols.
	for _, sym := range f.Symbols {
		if sym.SectionNumber != SymUndefined || !strings.HasPrefix(sym.Name, "__imp_") {
			continue
		}
		if _, ok := l.Imports[sym.Name]; ok {
			continue
		}
		off = alignUp(off, importAlign)
		l.Imports[sym.Name] = off
		l.ImportFunc[sym.Name] = strings.TrimPrefix(sym.Name, "__imp_")
		off += 8
	}

	if off > MaxImageSize {
		return nil, fmt.Errorf("BOF 映像超过 %d 字节上限", MaxImageSize)
	}
	l.ImageSize = alignUp(off, pageAlign)
	return l, nil
}

// PlanWithBase sets Base and returns the layout.
func (l *Layout) PlanWithBase(base uintptr) {
	l.Base = base
}

// SectionBase returns the absolute address of a 1-based section index.
func (l *Layout) SectionBase(index int) (uintptr, bool) {
	for _, p := range l.Sections {
		if p.Index == index {
			return l.Base + p.Offset, true
		}
	}
	return 0, false
}

// CopySections copies raw section bytes into the mapped image. The caller's
// allocation is expected to be zero-initialized (VirtualAlloc guarantees it),
// so .bss and the tail of partially initialized sections need no writes.
func CopySections(l *Layout, mem Memory) error {
	if l == nil || mem == nil {
		return fmt.Errorf("节拷贝参数不完整")
	}
	for _, p := range l.Sections {
		if len(p.Section.Data) == 0 {
			continue
		}
		if uintptr(len(p.Section.Data)) > p.Size {
			return fmt.Errorf("节 %s 原始数据超过映像大小", p.Section.Name)
		}
		mem.Write(l.Base+p.Offset, p.Section.Data)
	}
	return nil
}

// BindSymbols resolves every symbol table entry to an absolute address.
// Defined symbols use section base + value; COMMON symbols use the planned
// zero-filled area; __imp_ symbols get a slot containing the resolved function
// pointer; all other undefined symbols are resolved through r.
func BindSymbols(f *File, l *Layout, r Resolver, mem Memory) (map[uint32]uintptr, error) {
	if f == nil || l == nil || r == nil || mem == nil {
		return nil, fmt.Errorf("符号绑定参数不完整")
	}
	out := make(map[uint32]uintptr, len(f.Symbols))
	for _, sym := range f.Symbols {
		addr, err := bindOne(f, l, r, mem, sym)
		if err != nil {
			return nil, err
		}
		out[sym.Index] = addr
	}
	return out, nil
}

func bindOne(f *File, l *Layout, r Resolver, mem Memory, sym *Symbol) (uintptr, error) {
	switch {
	case sym.SectionNumber > 0:
		base, ok := l.SectionBase(int(sym.SectionNumber))
		if !ok {
			// Section was not mapped (discardable/info); keep it harmless.
			return 0, nil
		}
		return base + uintptr(sym.Value), nil
	case sym.SectionNumber == SymAbsolute:
		return uintptr(sym.Value), nil
	case sym.SectionNumber == SymDebug:
		return 0, nil
	}

	// Undefined symbol.
	if sym.Value > 0 && sym.StorageClass != SymClassFile &&
		!strings.HasPrefix(sym.Name, "__imp_") {
		off, ok := l.Common[sym.Name]
		if !ok {
			return 0, fmt.Errorf("COMMON 符号 %q 未分配空间", sym.Name)
		}
		return l.Base + off, nil
	}
	if strings.HasPrefix(sym.Name, "__imp_") {
		off, ok := l.Imports[sym.Name]
		if !ok {
			return 0, fmt.Errorf("导入槽 %q 未分配", sym.Name)
		}
		fnName := l.ImportFunc[sym.Name]
		fn, err := r.Resolve(fnName)
		if err != nil {
			return 0, fmt.Errorf("未解析符号 %q: %w", sym.Name, err)
		}
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], uint64(fn))
		mem.Write(l.Base+off, buf[:])
		return l.Base + off, nil
	}
	if sym.Name == "__ImageBase" {
		return l.Base, nil
	}
	if sym.StorageClass == SymClassFile {
		return 0, nil
	}
	addr, err := r.Resolve(sym.Name)
	if err != nil {
		return 0, fmt.Errorf("未解析符号 %q: %w", sym.Name, err)
	}
	return addr, nil
}

// ApplyRelocations applies every relocation in loadable sections.
func ApplyRelocations(f *File, l *Layout, symAddr map[uint32]uintptr, mem Memory) error {
	if f == nil || l == nil || symAddr == nil || mem == nil {
		return fmt.Errorf("重定位参数不完整")
	}
	for _, p := range l.Sections {
		for _, rel := range p.Section.Relocs {
			sym := f.SymbolByIndex(rel.SymbolTableIndex)
			if sym == nil {
				return fmt.Errorf("重定位引用了不存在的符号下标 %d", rel.SymbolTableIndex)
			}
			S, ok := symAddr[sym.Index]
			if !ok {
				return fmt.Errorf("符号 %q 未绑定", sym.Name)
			}
			if w := relocWidth(rel.Type); w > 0 &&
				uint64(rel.VirtualAddress)+uint64(w) > uint64(p.Size) {
				return fmt.Errorf("节 %s 偏移 0x%x 的重定位越界", p.Section.Name, rel.VirtualAddress)
			}
			P := l.Base + p.Offset + uintptr(rel.VirtualAddress)
			if err := applyReloc(l, f, sym, S, P, rel.Type, mem); err != nil {
				return fmt.Errorf("节 %s 偏移 0x%x: %w", p.Section.Name, rel.VirtualAddress, err)
			}
		}
	}
	return nil
}

// relocWidth is the number of bytes a relocation writes; 0 means no write.
func relocWidth(typ uint16) int {
	switch typ {
	case RelAbs:
		return 0
	case RelAddr64:
		return 8
	case RelAddr32, RelAddr32NB, RelRel32, RelRel32_1, RelRel32_2,
		RelRel32_3, RelRel32_4, RelRel32_5, RelSecRel:
		return 4
	case RelSection:
		return 2
	default:
		return 0
	}
}

func applyReloc(l *Layout, f *File, sym *Symbol, S, P uintptr, typ uint16, mem Memory) error {
	switch typ {
	case RelAbs:
		return nil
	case RelAddr64:
		A := binary.LittleEndian.Uint64(mem.Read(P, 8))
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], uint64(S)+A)
		mem.Write(P, buf[:])
		return nil
	case RelAddr32:
		A := binary.LittleEndian.Uint32(mem.Read(P, 4))
		v := uint64(S) + uint64(A)
		if v > 0xffffffff {
			return fmt.Errorf("ADDR32 溢出")
		}
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], uint32(v))
		mem.Write(P, buf[:])
		return nil
	case RelAddr32NB:
		A := binary.LittleEndian.Uint32(mem.Read(P, 4))
		v := int64(S) + int64(A) - int64(l.Base)
		if v < 0 || v > 0xffffffff {
			return fmt.Errorf("ADDR32NB 溢出")
		}
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], uint32(v))
		mem.Write(P, buf[:])
		return nil
	case RelRel32, RelRel32_1, RelRel32_2, RelRel32_3, RelRel32_4, RelRel32_5:
		A := int32(binary.LittleEndian.Uint32(mem.Read(P, 4)))
		extra := int64(typ - RelRel32)
		v := int64(S) + int64(A) - int64(P+4) - extra
		if v < -0x80000000 || v > 0x7fffffff {
			return fmt.Errorf("REL32 溢出")
		}
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], uint32(int32(v)))
		mem.Write(P, buf[:])
		return nil
	case RelSection:
		if sym.SectionNumber <= 0 {
			return fmt.Errorf("SECTION 重定位的符号 %q 不在节内", sym.Name)
		}
		var buf [2]byte
		binary.LittleEndian.PutUint16(buf[:], uint16(sym.SectionNumber))
		mem.Write(P, buf[:])
		return nil
	case RelSecRel:
		if sym.SectionNumber <= 0 {
			return fmt.Errorf("SECREL 重定位的符号 %q 不在节内", sym.Name)
		}
		secBase, ok := l.SectionBase(int(sym.SectionNumber))
		if !ok {
			return fmt.Errorf("SECREL 重定位的节 %d 未映射", sym.SectionNumber)
		}
		A := binary.LittleEndian.Uint32(mem.Read(P, 4))
		v := int64(S) + int64(A) - int64(secBase)
		if v < 0 || v > 0xffffffff {
			return fmt.Errorf("SECREL 溢出")
		}
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], uint32(v))
		mem.Write(P, buf[:])
		return nil
	default:
		return fmt.Errorf("不支持的重定位类型 0x%04x", typ)
	}
}

func alignUp(v, align uintptr) uintptr {
	if align <= 1 {
		return v
	}
	return (v + align - 1) &^ (align - 1)
}

// RelocTypeName is used in error messages and documentation.
func RelocTypeName(t uint16) string {
	switch t {
	case RelAbs:
		return "ABSOLUTE"
	case RelAddr64:
		return "ADDR64"
	case RelAddr32:
		return "ADDR32"
	case RelAddr32NB:
		return "ADDR32NB"
	case RelRel32:
		return "REL32"
	case RelSection:
		return "SECTION"
	case RelSecRel:
		return "SECREL"
	default:
		return fmt.Sprintf("0x%04x", t)
	}
}
