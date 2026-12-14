//go:build amd64

package bof

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
)

type tsec struct {
	name   string
	data   []byte
	chars  uint32
	relocs []trel
}

type trel struct {
	off uint32
	sym string
	typ uint16
}

type tsym struct {
	name    string
	value   uint32
	section int16
	typ     uint16
	class   uint8
	aux     uint8
}

func buildTestCOFF(t *testing.T, secs []tsec, syms []tsym) []byte {
	t.Helper()
	symIndex := make(map[string]uint32, len(syms))
	var total uint32
	for _, s := range syms {
		if _, dup := symIndex[s.name]; dup {
			t.Fatalf("duplicate symbol %q", s.name)
		}
		symIndex[s.name] = total
		total += 1 + uint32(s.aux)
	}

	strtab := &bytes.Buffer{}
	strtab.Write(make([]byte, 4))
	name8 := func(name string) [8]byte {
		var b [8]byte
		if len(name) <= 8 {
			copy(b[:], name)
			return b
		}
		off := strtab.Len()
		strtab.WriteString(name)
		strtab.WriteByte(0)
		binary.LittleEndian.PutUint32(b[4:8], uint32(off))
		return b
	}

	var symtab bytes.Buffer
	for _, s := range syms {
		nb := name8(s.name)
		var rec [18]byte
		copy(rec[0:8], nb[:])
		binary.LittleEndian.PutUint32(rec[8:12], s.value)
		binary.LittleEndian.PutUint16(rec[12:14], uint16(s.section))
		binary.LittleEndian.PutUint16(rec[14:16], s.typ)
		rec[16] = s.class
		rec[17] = s.aux
		symtab.Write(rec[:])
		for i := uint8(0); i < s.aux; i++ {
			symtab.Write(make([]byte, 18))
		}
	}

	secNames := make([][8]byte, len(secs))
	for i := range secs {
		secNames[i] = name8(secs[i].name)
	}

	headerSize := 20
	secTableSize := 40 * len(secs)
	rawOff := make([]int, len(secs))
	relOff := make([]int, len(secs))
	cursor := headerSize + secTableSize
	var rawBuf bytes.Buffer
	for i := range secs {
		rawOff[i] = 0
		if len(secs[i].data) > 0 {
			rawOff[i] = cursor + rawBuf.Len()
			rawBuf.Write(secs[i].data)
		}
	}
	cursor += rawBuf.Len()
	var relBuf bytes.Buffer
	for i := range secs {
		relOff[i] = 0
		if len(secs[i].relocs) == 0 {
			continue
		}
		relOff[i] = cursor + relBuf.Len()
		for _, r := range secs[i].relocs {
			idx, ok := symIndex[r.sym]
			if !ok {
				t.Fatalf("reloc references unknown symbol %q", r.sym)
			}
			var rec [10]byte
			binary.LittleEndian.PutUint32(rec[0:4], r.off)
			binary.LittleEndian.PutUint32(rec[4:8], idx)
			binary.LittleEndian.PutUint16(rec[8:10], r.typ)
			relBuf.Write(rec[:])
		}
	}
	cursor += relBuf.Len()
	symOff := cursor
	cursor += symtab.Len()
	strOff := cursor
	st := strtab.Bytes()
	binary.LittleEndian.PutUint32(st[0:4], uint32(len(st)))
	cursor += len(st)

	out := make([]byte, cursor)
	binary.LittleEndian.PutUint16(out[0:2], MachineAMD64)
	binary.LittleEndian.PutUint16(out[2:4], uint16(len(secs)))
	binary.LittleEndian.PutUint32(out[8:12], uint32(symOff))
	binary.LittleEndian.PutUint32(out[12:16], total)
	for i := range secs {
		off := 20 + i*40
		copy(out[off:off+8], secNames[i][:])
		binary.LittleEndian.PutUint32(out[off+8:off+12], uint32(len(secs[i].data)))
		binary.LittleEndian.PutUint32(out[off+16:off+20], uint32(len(secs[i].data)))
		binary.LittleEndian.PutUint32(out[off+20:off+24], uint32(rawOff[i]))
		binary.LittleEndian.PutUint32(out[off+24:off+28], uint32(relOff[i]))
		binary.LittleEndian.PutUint16(out[off+32:off+34], uint16(len(secs[i].relocs)))
		binary.LittleEndian.PutUint32(out[off+36:off+40], secs[i].chars)
	}
	copy(out[headerSize+secTableSize:], rawBuf.Bytes())
	copy(out[headerSize+secTableSize+rawBuf.Len():], relBuf.Bytes())
	copy(out[symOff:], symtab.Bytes())
	copy(out[strOff:], st)
	return out
}

type fakeMem struct {
	base uintptr
	buf  []byte
}

func (m *fakeMem) Base() uintptr { return m.base }

func (m *fakeMem) Read(addr uintptr, n int) []byte {
	off := int(addr - m.base)
	if off < 0 || n < 0 || off+n > len(m.buf) {
		panic(fmt.Sprintf("read out of range addr=%x n=%d size=%d", addr, n, len(m.buf)))
	}
	out := make([]byte, n)
	copy(out, m.buf[off:off+n])
	return out
}

func (m *fakeMem) Write(addr uintptr, b []byte) {
	off := int(addr - m.base)
	if off < 0 || off+len(b) > len(m.buf) {
		panic(fmt.Sprintf("write out of range addr=%x n=%d size=%d", addr, len(b), len(m.buf)))
	}
	copy(m.buf[off:], b)
}

type fakeResolver map[string]uintptr

func (r fakeResolver) Resolve(name string) (uintptr, error) {
	v, ok := r[name]
	if !ok {
		return 0, fmt.Errorf("not found")
	}
	return v, nil
}

func testObject(t *testing.T) []byte {
	t.Helper()
	text := make([]byte, 24)
	text[4] = 0x10 // ADDR64 addend
	data := make([]byte, 16)
	return buildTestCOFF(t, []tsec{
		{name: ".text", data: text, chars: 0x60000020, relocs: []trel{
			{off: 0, sym: "ExtFunc", typ: RelRel32},
			{off: 4, sym: "DataSym", typ: RelAddr64},
			{off: 12, sym: "go", typ: RelSection},
		}},
		{name: ".data", data: data, chars: 0xc0000040, relocs: []trel{
			{off: 0, sym: "go", typ: RelAddr32NB},
			{off: 4, sym: "go", typ: RelSecRel},
			{off: 8, sym: "ExtFunc", typ: RelAddr32},
		}},
	}, []tsym{
		{name: ".text", section: 1, class: SymClassStatic, aux: 1},
		{name: ".data", section: 2, class: SymClassStatic, aux: 1},
		{name: "go", section: 1, class: SymClassExternal},
		{name: "DataSym", section: 2, class: SymClassExternal},
		{name: "ExtFunc", section: 0, class: SymClassExternal},
		{name: "CommonVar", value: 32, section: 0, class: SymClassExternal},
		{name: "__imp_LoadLibraryA", section: 0, class: SymClassExternal},
	})
}

func TestLayoutAndRelocations(t *testing.T) {
	f, err := Parse(testObject(t))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	l, err := PlanLayout(f)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	const base = uintptr(0x10000000)
	l.PlanWithBase(base)
	mem := &fakeMem{base: base, buf: make([]byte, l.ImageSize)}
	if err := CopySections(l, mem); err != nil {
		t.Fatalf("copy sections: %v", err)
	}
	res := fakeResolver{
		"ExtFunc":           0x20000000,
		"LoadLibraryA":      0x30000000,
		"__security_cookie": 0x40000000,
	}
	symAddr, err := BindSymbols(f, l, res, mem)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := ApplyRelocations(f, l, symAddr, mem); err != nil {
		t.Fatalf("reloc: %v", err)
	}

	textBase, ok := l.SectionBase(1)
	if !ok {
		t.Fatal("missing .text")
	}
	dataBase, ok := l.SectionBase(2)
	if !ok {
		t.Fatal("missing .data")
	}
	var goSym, dataSym, commonSym, impSym *Symbol
	for _, s := range f.Symbols {
		switch s.Name {
		case "go":
			goSym = s
		case "DataSym":
			dataSym = s
		case "CommonVar":
			commonSym = s
		case "__imp_LoadLibraryA":
			impSym = s
		}
	}
	if goSym == nil || dataSym == nil || commonSym == nil || impSym == nil {
		t.Fatal("symbols missing")
	}
	if symAddr[goSym.Index] != textBase {
		t.Fatalf("go addr=%x want %x", symAddr[goSym.Index], textBase)
	}
	if symAddr[dataSym.Index] != dataBase {
		t.Fatalf("DataSym addr=%x want %x", symAddr[dataSym.Index], dataBase)
	}
	commonAddr := symAddr[commonSym.Index]
	if commonAddr != base+l.Common["CommonVar"] {
		t.Fatalf("common addr=%x", commonAddr)
	}
	impAddr := symAddr[impSym.Index]
	if impAddr != base+l.Imports["__imp_LoadLibraryA"] {
		t.Fatalf("import addr=%x", impAddr)
	}
	if got := binary.LittleEndian.Uint64(mem.Read(impAddr, 8)); got != 0x30000000 {
		t.Fatalf("import slot=%x", got)
	}

	if got := uint32(binary.LittleEndian.Uint32(mem.Read(textBase, 4))); int32(got) != int32(0x20000000-(textBase+4)) {
		t.Fatalf("REL32=%x", got)
	}
	if got := binary.LittleEndian.Uint64(mem.Read(textBase+4, 8)); got != uint64(dataBase+0x10) {
		t.Fatalf("ADDR64=%x", got)
	}
	if got := binary.LittleEndian.Uint16(mem.Read(textBase+12, 2)); got != 1 {
		t.Fatalf("SECTION=%d", got)
	}
	if got := uint32(binary.LittleEndian.Uint32(mem.Read(dataBase, 4))); got != uint32(textBase-base) {
		t.Fatalf("ADDR32NB=%x", got)
	}
	if got := uint32(binary.LittleEndian.Uint32(mem.Read(dataBase+4, 4))); got != 0 {
		t.Fatalf("SECREL=%x", got)
	}
	if got := uint32(binary.LittleEndian.Uint32(mem.Read(dataBase+8, 4))); got != 0x20000000 {
		t.Fatalf("ADDR32=%x", got)
	}
}

func TestBindUnresolvedSymbol(t *testing.T) {
	f, err := Parse(testObject(t))
	if err != nil {
		t.Fatal(err)
	}
	l, err := PlanLayout(f)
	if err != nil {
		t.Fatal(err)
	}
	l.PlanWithBase(0x10000000)
	mem := &fakeMem{base: l.Base, buf: make([]byte, l.ImageSize)}
	_, err = BindSymbols(f, l, fakeResolver{"LoadLibraryA": 1}, mem)
	if err == nil {
		t.Fatal("expected unresolved symbol error")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("ExtFunc")) {
		t.Fatalf("error should name symbol: %v", err)
	}
}

func TestUnknownRelocationType(t *testing.T) {
	obj := buildTestCOFF(t, []tsec{
		{name: ".text", data: []byte{0, 0, 0, 0}, chars: 0x60000020, relocs: []trel{
			{off: 0, sym: "ExtFunc", typ: 0x7777},
		}},
	}, []tsym{
		{name: "ExtFunc", section: 0, class: SymClassExternal},
	})
	f, err := Parse(obj)
	if err != nil {
		t.Fatal(err)
	}
	l, err := PlanLayout(f)
	if err != nil {
		t.Fatal(err)
	}
	l.PlanWithBase(0x10000000)
	mem := &fakeMem{base: l.Base, buf: make([]byte, l.ImageSize)}
	sym, err := BindSymbols(f, l, fakeResolver{"ExtFunc": 0x20000000}, mem)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyRelocations(f, l, sym, mem); err == nil {
		t.Fatal("expected unsupported relocation error")
	}
}
