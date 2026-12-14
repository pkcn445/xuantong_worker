//go:build windows

package main

import (
	"encoding/binary"
	"os"
	"runtime"
	"strconv"
	"testing"
)

// TestWinArchSelf 校验逐进程架构判定：本测试进程的实际架构必须与自己一致。
// （386 测试进程跑在 64 位系统上是 WOW64，应判为 x86；amd64 为 x64。）
func TestWinArchSelf(t *testing.T) {
	want := "x64"
	if runtime.GOARCH == "386" {
		want = "x86"
	}
	if got := winArch(uint32(os.Getpid())); got != want {
		t.Fatalf("winArch(self)=%q，期望 %q（%s/%s）", got, want, runtime.GOOS, runtime.GOARCH)
	}
	if got := winArch(0); got != "" {
		t.Fatalf("winArch(0) 应为空，实际 %q", got)
	}
}

// TestWinArchExternal 可选：用 XT_ARCH_PID / XT_ARCH_WANT 校验目标进程判定。
func TestWinArchExternal(t *testing.T) {
	pidStr, want := os.Getenv("XT_ARCH_PID"), os.Getenv("XT_ARCH_WANT")
	if pidStr == "" || want == "" {
		t.Skip("未设置 XT_ARCH_PID / XT_ARCH_WANT，跳过")
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		t.Fatalf("XT_ARCH_PID 非法：%q", pidStr)
	}
	if got := winArch(uint32(pid)); got != want {
		t.Fatalf("winArch(%d)=%q，期望 %q", pid, got, want)
	}
}

// TestPEMachineDetection 校验 PE 机器识别与 MZ 判定。
func TestPEMachineDetection(t *testing.T) {
	mk := func(machine uint16) []byte {
		b := make([]byte, 0x80)
		copy(b, "MZ")
		binary.LittleEndian.PutUint32(b[0x3c:], 0x40)
		copy(b[0x40:], "PE\x00\x00")
		binary.LittleEndian.PutUint16(b[0x44:], machine)
		return b
	}
	for _, tc := range []struct {
		machine uint16
		want    uint16
	}{
		{peMachineI386, peMachineI386},
		{peMachineAMD64, peMachineAMD64},
		{peMachineARM64, peMachineARM64},
	} {
		got, err := peMachine(mk(tc.machine))
		if err != nil || got != tc.want {
			t.Fatalf("peMachine(0x%x)=0x%x,%v", tc.machine, got, err)
		}
	}
	if _, err := peMachine([]byte("not-pe")); err == nil {
		t.Fatal("非 PE 数据应报错")
	}
	if !isPEPayload([]byte{'M', 'Z'}) || isPEPayload([]byte{'M', 'X'}) {
		t.Fatal("isPEPayload 判定错误")
	}
}

// TestParsePE32BuildImage 用最小合法 PE32 校验解析、节映射与本地映像构造。
func TestParsePE32BuildImage(t *testing.T) {
	raw := make([]byte, 0x400)
	copy(raw, "MZ")
	binary.LittleEndian.PutUint32(raw[0x3c:], 0x40)
	copy(raw[0x40:], "PE\x00\x00")
	// IMAGE_FILE_HEADER at 0x44
	binary.LittleEndian.PutUint16(raw[0x44:], peMachineI386)
	binary.LittleEndian.PutUint16(raw[0x46:], 1)     // NumberOfSections
	binary.LittleEndian.PutUint16(raw[0x54:], 0xE0)  // SizeOfOptionalHeader
	binary.LittleEndian.PutUint16(raw[0x56:], 0x102) // Characteristics
	opt := 0x58
	binary.LittleEndian.PutUint16(raw[opt:], 0x10b)       // Magic
	binary.LittleEndian.PutUint32(raw[opt+16:], 0x1000)   // AddressOfEntryPoint
	binary.LittleEndian.PutUint32(raw[opt+28:], 0x400000) // ImageBase
	binary.LittleEndian.PutUint32(raw[opt+32:], 0x1000)   // SectionAlignment
	binary.LittleEndian.PutUint32(raw[opt+36:], 0x200)    // FileAlignment
	binary.LittleEndian.PutUint32(raw[opt+56:], 0x2000)   // SizeOfImage
	binary.LittleEndian.PutUint32(raw[opt+60:], 0x200)    // SizeOfHeaders
	binary.LittleEndian.PutUint32(raw[opt+92:], 16)       // NumberOfRvaAndSizes
	sec := opt + 0xE0
	copy(raw[sec:], ".text\x00\x00\x00")
	binary.LittleEndian.PutUint32(raw[sec+8:], 0x100)       // VirtualSize
	binary.LittleEndian.PutUint32(raw[sec+12:], 0x1000)     // VirtualAddress
	binary.LittleEndian.PutUint32(raw[sec+16:], 0x200)      // SizeOfRawData
	binary.LittleEndian.PutUint32(raw[sec+20:], 0x200)      // PointerToRawData
	binary.LittleEndian.PutUint32(raw[sec+36:], 0x60000020) // CODE|EXECUTE|READ
	for i := 0; i < 0x200; i++ {
		raw[0x200+i] = 0x90
	}
	img, err := parsePE32(raw)
	if err != nil {
		t.Fatalf("parsePE32: %v", err)
	}
	if img.sizeOfImage != 0x2000 || img.entryRVA != 0x1000 || len(img.sections) != 1 {
		t.Fatalf("解析结果不完整：%+v", img)
	}
	built, err := img.buildImage(0x500000, func(dll, proc string) (uint32, error) {
		t.Fatalf("不应解析导入：%s!%s", dll, proc)
		return 0, nil
	})
	if err != nil {
		t.Fatalf("buildImage: %v", err)
	}
	if len(built) != 0x2000 || built[0] != 'M' || built[1] != 'Z' {
		t.Fatal("构造的映像头/长度非法")
	}
	if built[0x1000] != 0x90 || built[0x11FF] != 0x90 {
		t.Fatal("节数据未按 VirtualAddress 映射")
	}
}
