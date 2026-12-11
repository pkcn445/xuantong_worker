//go:build ignore

// gen_sample.go emits a minimal AMD64 COFF object with a `go` entry symbol
// and a REL32 relocation against BeaconPrintf. It keeps the test fixture
// reproducible without requiring mingw-w64 on the development host.
//
// Run: go run testdata/gen_sample.go
package main

import (
	"encoding/binary"
	"os"
)

func main() {
	text := []byte{0xe8, 0x00, 0x00, 0x00, 0x00} // call rel32 0
	data := []byte{1, 2, 3, 4}

	// Symbol table entries (18 bytes each, including the two aux records).
	syms := make([]byte, 0, 6*18)
	add := func(name [8]byte, value uint32, section int16, typ uint16, class uint8, aux uint8) {
		var b [18]byte
		copy(b[0:8], name[:])
		binary.LittleEndian.PutUint32(b[8:12], value)
		binary.LittleEndian.PutUint16(b[12:14], uint16(section))
		binary.LittleEndian.PutUint16(b[14:16], typ)
		b[16] = class
		b[17] = aux
		syms = append(syms, b[:]...)
	}
	add([8]byte{'.', 't', 'e', 'x', 't'}, 0, 1, 0, 3, 1)
	syms = append(syms, make([]byte, 18)...) // aux
	add([8]byte{'.', 'd', 'a', 't', 'a'}, 0, 2, 0, 3, 1)
	syms = append(syms, make([]byte, 18)...) // aux
	add([8]byte{'g', 'o'}, 0, 1, 0x20, 2, 0)

	// BeaconPrintf uses a string-table offset (name length > 8).
	var longName [8]byte
	binary.LittleEndian.PutUint32(longName[4:8], 4)
	add(longName, 0, 0, 0, 2, 0)

	// String table: 4-byte size + "BeaconPrintf\0".
	strtab := make([]byte, 4, 4+len("BeaconPrintf")+1)
	binary.LittleEndian.PutUint32(strtab[0:4], uint32(4+len("BeaconPrintf")+1))
	strtab = append(strtab, []byte("BeaconPrintf")...)
	strtab = append(strtab, 0)

	header := 20
	secTable := header + 2*40
	textOff := secTable
	dataOff := textOff + len(text)
	relocOff := dataOff + len(data)
	symOff := relocOff + 10
	strOff := symOff + len(syms)

	out := make([]byte, strOff+len(strtab))
	binary.LittleEndian.PutUint16(out[0:2], 0x8664) // Machine
	binary.LittleEndian.PutUint16(out[2:4], 2)      // NumberOfSections
	binary.LittleEndian.PutUint32(out[8:12], uint32(symOff))
	binary.LittleEndian.PutUint32(out[12:16], 6) // NumberOfSymbols
	binary.LittleEndian.PutUint16(out[16:18], 0) // SizeOfOptionalHeader

	// .text section header.
	copy(out[20:28], []byte(".text"))
	binary.LittleEndian.PutUint32(out[20+16:20+20], uint32(len(text)))
	binary.LittleEndian.PutUint32(out[20+20:20+24], uint32(textOff))
	binary.LittleEndian.PutUint32(out[20+24:20+28], uint32(relocOff))
	binary.LittleEndian.PutUint16(out[20+32:20+34], 1)
	binary.LittleEndian.PutUint32(out[20+36:20+40], 0x60000020)

	// .data section header.
	copy(out[60:68], []byte(".data"))
	binary.LittleEndian.PutUint32(out[60+16:60+20], uint32(len(data)))
	binary.LittleEndian.PutUint32(out[60+20:60+24], uint32(dataOff))
	binary.LittleEndian.PutUint32(out[60+36:60+40], 0xc0000040)

	copy(out[textOff:], text)
	copy(out[dataOff:], data)

	// Relocation: VA 1, symbol index 5 (BeaconPrintf), REL32.
	binary.LittleEndian.PutUint32(out[relocOff:], 1)
	binary.LittleEndian.PutUint32(out[relocOff+4:], 5)
	binary.LittleEndian.PutUint16(out[relocOff+8:], 4)

	copy(out[symOff:], syms)
	copy(out[strOff:], strtab)

	if err := os.WriteFile("testdata/sample_bof.o", out, 0644); err != nil {
		panic(err)
	}
}
