package bof

import "unsafe"

// DataParser mirrors the C layout from beacon.h:
//
//	typedef struct { char *original; char *buffer; int size; int length; } datap;
//
// On x64 it is 24 bytes with fields at 0, 8, 16 and 20. The BOF allocates
// this structure itself; the loader only reads/writes the passed pointer.
type DataParser struct {
	Original uintptr
	Buffer   uintptr
	Size     int32
	Length   int32
}

// DataParserSize is the expected sizeof(datap) on x64.
const DataParserSize = int(unsafe.Sizeof(DataParser{}))

// DataParse implements BeaconDataParse.
func DataParse(p unsafe.Pointer, buf uintptr, size int32) {
	if p == nil {
		return
	}
	dp := (*DataParser)(p)
	dp.Original = buf
	dp.Buffer = buf
	dp.Size = size
	dp.Length = size
}

// DataInt implements BeaconDataInt: 4-byte little-endian, then advance.
func DataInt(p unsafe.Pointer) int32 {
	if p == nil {
		return 0
	}
	dp := (*DataParser)(p)
	if dp.Length < 4 || dp.Buffer == 0 {
		return 0
	}
	v := *(*uint32)(unsafe.Pointer(dp.Buffer))
	dp.Buffer += 4
	dp.Length -= 4
	return int32(v)
}

// DataShort implements BeaconDataShort: 2-byte little-endian, then advance.
func DataShort(p unsafe.Pointer) int16 {
	if p == nil {
		return 0
	}
	dp := (*DataParser)(p)
	if dp.Length < 2 || dp.Buffer == 0 {
		return 0
	}
	v := *(*uint16)(unsafe.Pointer(dp.Buffer))
	dp.Buffer += 2
	dp.Length -= 2
	return int16(v)
}

// DataPtr implements BeaconDataPtr: return a pointer to the next size bytes
// in the argument buffer and advance the cursor without copying. An
// out-of-bounds size returns 0 and consumes nothing.
func DataPtr(p unsafe.Pointer, size int32) uintptr {
	if p == nil || size < 0 || size > (*DataParser)(p).Length {
		return 0
	}
	dp := (*DataParser)(p)
	if dp.Buffer == 0 {
		return 0
	}
	ptr := dp.Buffer
	dp.Buffer += uintptr(size)
	dp.Length -= size
	return ptr
}

// DataLength implements BeaconDataLength: remaining bytes.
func DataLength(p unsafe.Pointer) int32 {
	if p == nil {
		return 0
	}
	return (*DataParser)(p).Length
}

// DataExtract implements BeaconDataExtract: read a 4-byte length prefix,
// return a pointer into the argument buffer and its length. Malformed lengths
// return (0, 0) without reading past the buffer.
func DataExtract(p unsafe.Pointer) (uintptr, int32) {
	if p == nil {
		return 0, 0
	}
	dp := (*DataParser)(p)
	if dp.Length < 4 || dp.Buffer == 0 {
		return 0, 0
	}
	n := int32(*(*uint32)(unsafe.Pointer(dp.Buffer)))
	dp.Buffer += 4
	dp.Length -= 4
	if n < 0 || n > dp.Length {
		return 0, 0
	}
	ptr := dp.Buffer
	dp.Buffer += uintptr(n)
	dp.Length -= n
	return ptr, n
}
