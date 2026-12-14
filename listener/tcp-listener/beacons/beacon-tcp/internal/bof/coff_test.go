//go:build amd64

package bof

import (
	"encoding/binary"
	"os"
	"testing"
)

func loadSample(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/sample_bof.o")
	if err != nil {
		t.Fatalf("读取样本失败: %v", err)
	}
	return data
}

func TestParseSampleBOF(t *testing.T) {
	f, err := Parse(loadSample(t))
	if err != nil {
		t.Fatalf("解析样本失败: %v", err)
	}
	if f.Machine != MachineAMD64 {
		t.Fatalf("Machine=%x", f.Machine)
	}
	if len(f.Sections) != 2 {
		t.Fatalf("sections=%d", len(f.Sections))
	}
	if f.Sections[0].Name != ".text" || f.Sections[1].Name != ".data" {
		t.Fatalf("unexpected section names: %q %q", f.Sections[0].Name, f.Sections[1].Name)
	}
	entry, err := f.FindEntry("go")
	if err != nil {
		t.Fatalf("FindEntry: %v", err)
	}
	if entry.SectionNumber != 1 || entry.Value != 0 {
		t.Fatalf("entry=%+v", entry)
	}
	var beacon *Symbol
	for _, s := range f.Symbols {
		if s.Name == "BeaconPrintf" {
			beacon = s
		}
	}
	if beacon == nil {
		t.Fatal("BeaconPrintf symbol missing")
	}
	if len(f.Sections[0].Relocs) != 1 {
		t.Fatalf("relocs=%d", len(f.Sections[0].Relocs))
	}
	r := f.Sections[0].Relocs[0]
	if r.Type != RelRel32 || r.SymbolTableIndex != beacon.Index {
		t.Fatalf("reloc=%+v beaconIndex=%d", r, beacon.Index)
	}
}

func TestParseRejects(t *testing.T) {
	sample := loadSample(t)
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"short", []byte{0x64, 0x86}},
		{"mz", append([]byte{'M', 'Z'}, sample[2:]...)},
		{"i386", withMachine(sample, MachineI386)},
		{"arm64", withMachine(sample, MachineARM64)},
		{"bigobj", withMachine(sample, MachineBigObj)},
		{"no-sections", withSectionCount(sample, 0)},
		{"truncated-section-table", sample[:40]},
		{"truncated-raw", sample[:105]},
		{"truncated-symbols", sample[:140]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(tc.data); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestParseDoesNotPanicOnTruncation(t *testing.T) {
	sample := loadSample(t)
	for n := 0; n < len(sample); n++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("length %d panicked: %v", n, r)
				}
			}()
			_, _ = Parse(sample[:n])
		}()
	}
}

func TestFindEntryMissing(t *testing.T) {
	f, err := Parse(loadSample(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.FindEntry("nope"); err == nil {
		t.Fatal("expected missing entry error")
	}
}

func withMachine(data []byte, m uint16) []byte {
	cp := append([]byte(nil), data...)
	binary.LittleEndian.PutUint16(cp[0:2], m)
	return cp
}

func withSectionCount(data []byte, n uint16) []byte {
	cp := append([]byte(nil), data...)
	binary.LittleEndian.PutUint16(cp[2:4], n)
	return cp
}
