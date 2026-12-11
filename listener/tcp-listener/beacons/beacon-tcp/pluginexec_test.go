//go:build linux

package main

import (
	"strings"
	"testing"
)

// TestRunExternalPluginScript 校「其它类型」的落盘执行路径（用 sh 解释器）。
func TestRunExternalPluginScript(t *testing.T) {
	script := []byte("#!/bin/sh\necho \"arg=$1\"\nexit 0\n")
	out, err := runExternalPlugin(script, "sh", "sh", "hello")
	if err != nil {
		t.Fatalf("脚本执行失败：%v", err)
	}
	if !strings.Contains(out, "arg=hello") || !strings.Contains(out, "[exit code: 0]") {
		t.Fatalf("脚本输出不符：%q", out)
	}
}

// TestRunExternalPluginNonZeroExit 校非零退出码如实回报（不算框架失败）。
func TestRunExternalPluginNonZeroExit(t *testing.T) {
	script := []byte("#!/bin/sh\necho boom 1>&2\nexit 3\n")
	out, err := runExternalPlugin(script, "sh", "sh", "")
	if err != nil {
		t.Fatalf("非零退出不应报框架错误：%v", err)
	}
	if !strings.Contains(out, "boom") || !strings.Contains(out, "[exit code: 3]") {
		t.Fatalf("退出码回报不符：%q", out)
	}
}

// TestCheckELFArch 校架构/位数校验（拒绝非 64 位与错误机器）。
func TestCheckELFArch(t *testing.T) {
	good := make([]byte, 64)
	copy(good, []byte{0x7f, 'E', 'L', 'F'})
	good[4] = 2                            // ELFCLASS64
	good[18], good[19] = byte(62), byte(0) // EM_X86_64（低字节在前）
	if err := checkELFArch(good); err != nil {
		t.Fatalf("合法 ELF 头应当通过：%v", err)
	}

	bad32 := append([]byte(nil), good...)
	bad32[4] = 1
	if err := checkELFArch(bad32); err == nil {
		t.Fatal("32 位 ELF 应当被拒绝")
	}

	wrongArch := append([]byte(nil), good...)
	wrongArch[18] = 200
	if err := checkELFArch(wrongArch); err == nil {
		t.Fatal("错误机器类型应当被拒绝")
	}

	if err := checkELFArch([]byte("short")); err == nil {
		t.Fatal("过短的 ELF 应当被拒绝")
	}
	if err := checkELFArch([]byte("not-an-elf-object-at-all")); err == nil {
		t.Fatal("魔数不符应当被拒绝")
	}
}
