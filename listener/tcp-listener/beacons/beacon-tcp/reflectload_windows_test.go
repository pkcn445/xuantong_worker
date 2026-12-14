//go:build windows && amd64

package main

import (
	"bytes"
	"os"
	"testing"
)

// TestIsPEPayload 校验 PE 载荷识别：只有 MZ 开头才走反射加载。
func TestIsPEPayload(t *testing.T) {
	if !isPEPayload([]byte{'M', 'Z', 0, 0}) {
		t.Fatal("MZ 开头应识别为 PE 载荷")
	}
	for _, data := range [][]byte{nil, {}, {'M'}, {'M', 'X', 0}, {0x90, 0x90}} {
		if isPEPayload(data) {
			t.Fatalf("非 PE 数据不应识别为 PE：%v", data)
		}
	}
}

// TestBaseNameAndEqual 校验模块名归一：注入链路的导入表修复按 DLL 基名匹配。
func TestBaseNameAndEqual(t *testing.T) {
	cases := []struct{ in, want string }{
		{`C:\Windows\System32\KERNEL32.dll`, "kernel32.dll"},
		{"KERNEL32.dll", "kernel32.dll"},
		{`C:\Windows\system32\ws2_32.dll`, "ws2_32.dll"},
		{"", ""},
	}
	for _, c := range cases {
		if got := baseName(c.in); got != c.want {
			t.Fatalf("baseName(%q)=%q，期望 %q", c.in, got, c.want)
		}
	}
	if !equalBaseName(`C:\Windows\System32\KERNEL32.DLL`, "kernel32.dll") {
		t.Fatal("同一 DLL 的不同路径/大小写应判等")
	}
	if !equalBaseName("kernel32", "kernel32.dll") {
		t.Fatal("带/不带 .dll 后缀应判等（api-ms-win-* 形态）")
	}
	if equalBaseName("kernel32.dll", "user32.dll") {
		t.Fatal("不同 DLL 不应判等")
	}
}

// TestStubLoadLibraryShape 校验远程 LoadLibrary stub 的机器码骨架。
func TestStubLoadLibraryShape(t *testing.T) {
	code := stubLoadLibrary(0x1122334455667788, 0x1000, 0x2000)
	if len(code) < 30 {
		t.Fatalf("stub 过短：%d", len(code))
	}
	if code[0] != 0x48 || code[1] != 0x83 || code[2] != 0xEC {
		t.Fatalf("stub 缺少 sub rsp 序言：% x", code[:3])
	}
	if code[len(code)-1] != 0xC3 {
		t.Fatalf("stub 应以 ret 结尾：%x", code[len(code)-1])
	}
	// 两个 imm64 都应出现在机器码里（LoadLibraryA 地址与 DLL 名指针）。
	if !bytes.Contains(code, []byte{0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11}) {
		t.Fatal("stub 里没有 LoadLibraryA 地址")
	}
}

// TestParsePEAndBuildImage 用测试二进制自身（Go 编译出的 PE32+）验证解析与本地
// 映像构造：头/节复制、重定位应用、导入表修复都要成功且长度一致。
func TestParsePEAndBuildImage(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("取测试二进制路径失败：%v", err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("读取测试二进制失败：%v", err)
	}
	img, err := parsePE(raw)
	if err != nil {
		t.Fatalf("解析测试二进制失败：%v", err)
	}
	if img.sizeOfImage == 0 || img.entryRVA == 0 || len(img.sections) == 0 {
		t.Fatalf("PE 解析结果不完整：%+v", img)
	}
	remoteBase := img.imageBase + 0x10000
	dllBase := func(name string) (uint64, error) {
		return localModuleBase(name)
	}
	built, err := img.buildRemoteImage(uint32(os.Getpid()), remoteBase, dllBase)
	if err != nil {
		t.Fatalf("构造本地映像失败：%v", err)
	}
	if uint32(len(built)) != img.sizeOfImage {
		t.Fatalf("映像长度不符：%d != %d", len(built), img.sizeOfImage)
	}
	if built[0] != 'M' || built[1] != 'Z' {
		t.Fatal("映像头不是 MZ")
	}
	// 入口点必须落在映像范围内。
	if int(img.entryRVA)+1 > len(built) {
		t.Fatalf("入口点越界：%x", img.entryRVA)
	}
}
