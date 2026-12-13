//go:build windows && amd64

package main

// Nt 直接调用层与 Sleep Mask 的自检用例（只在 Windows x64 上编译/运行）。
//
// 这些用例默认都会在本地 Windows 上真实执行 Nt 调用：unhook 只会把当前进程的
// ntdll 恢复到磁盘干净副本，对系统无副作用。

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"testing"
	"time"
	"unsafe"
)

// maskTestData 必须是堆上的包级缓冲：机器码通过 uintptr 拿到地址，栈上对象
// 一旦遇到调用入口的栈增长就会失效。
var maskTestData = make([]byte, 4096)

// TestNtLayerReady 校验 Nt 层可用、SSN 解析正确。
func TestNtLayerReady(t *testing.T) {
	ntInit()
	if !ntL.ready {
		t.Fatalf("Nt 层不可用：%v", ntL.err)
	}
	if ntL.clean == nil {
		t.Fatal("干净 ntdll 未解析")
	}
	for _, name := range []string{"NtDelayExecution", "NtQuerySystemInformation", "NtOpenProcess", "NtCreateThreadEx", "NtProtectVirtualMemory", "NtSuspendThread", "NtResumeThread"} {
		ssn, ok := ntSSN(name)
		if !ok {
			t.Fatalf("解析 %s 的 SSN 失败", name)
		}
		if name == "NtDelayExecution" && ssn == 0 {
			t.Fatalf("%s 的 SSN 不应为 0", name)
		}
		if addr, err := ntStub(name); err != nil || addr == 0 {
			t.Fatalf("生成 %s 跳板失败：%v", name, err)
		}
	}
	if ntL.gadget == 0 {
		t.Fatal("没有找到 ntdll 的 syscall;ret gadget")
	}
	t.Logf("ntdll base=0x%X gadget=0x%X unhook=%d bytes", ntL.imageBase, ntL.gadget, ntL.unhookPatched)
}

// TestNtDelayExecution 校验直接系统调用睡眠确实生效。
func TestNtDelayExecution(t *testing.T) {
	if !ntAvailable() {
		t.Skip("Nt 层不可用")
	}
	start := time.Now()
	ntDelayExecution(80 * time.Millisecond)
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("NtDelayExecution 没有等到时长：%s", elapsed)
	}
}

// TestMaskStubCryptRoundTrip 校验 Sleep Mask 机器码的加解密对称性。
//
// 构造只有一块区域的上下文（指向堆上的 buffer），让机器码加密 → 睡 150ms →
// 解密；测试 goroutine 在睡眠窗口内轮询 buffer，必须看到“被改过的内容”，
// 结束后 buffer 必须与原始内容逐字节一致。上下文里 handleCount=0，
// 所以机器码不会真的挂起任何线程。
func TestMaskStubCryptRoundTrip(t *testing.T) {
	ntInit()
	if !ntL.ready {
		t.Skip("Nt 层不可用")
	}
	ssnDelay, ok1 := ntSSN("NtDelayExecution")
	ssnSuspend, ok2 := ntSSN("NtSuspendThread")
	ssnResume, ok3 := ntSSN("NtResumeThread")
	if !ok1 || !ok2 || !ok3 {
		t.Fatal("解析 Nt* 系统调用号失败")
	}
	code, err := buildMaskStub(ssnDelay, ssnSuspend, ssnResume, ntL.gadget)
	if err != nil {
		t.Fatalf("构建测试机器码失败：%v", err)
	}
	mem, _, _ := ntProcVirtualAlloc.Call(0, 0x1000, ntMemCommit|ntMemReserve, pageRW)
	if mem == 0 {
		t.Fatal("机器码内存分配失败")
	}
	defer smVirtualFree.Call(mem, 0, 0x8000)
	dst := unsafe.Slice((*byte)(unsafe.Pointer(mem)), len(code))
	copy(dst, code)
	var old uint32
	ntProcVirtualProtect.Call(mem, 0x1000, ntPageExecuteRead, uintptr(unsafe.Pointer(&old)))

	buf := maskTestData
	for i := range buf {
		buf[i] = byte(i * 7)
	}
	orig := append([]byte(nil), buf...)
	arena, aerr := maskArena()
	if aerr != nil {
		t.Fatalf("分配掩码上下文页失败：%v", aerr)
	}
	ctx := unsafe.Slice((*byte)(arena), maskCtxSize)
	binary.LittleEndian.PutUint64(ctx[0:], 1) // count
	delay100ns := int64(-(150 * time.Millisecond / 100))
	binary.LittleEndian.PutUint64(ctx[8:], uint64(delay100ns))
	binary.LittleEndian.PutUint64(ctx[0x10:], 0x1122334455667788) // seed
	binary.LittleEndian.PutUint32(ctx[0x18:], ssnDelay)
	binary.LittleEndian.PutUint32(ctx[0x1C:], ssnSuspend)
	binary.LittleEndian.PutUint32(ctx[0x20:], ssnResume)
	binary.LittleEndian.PutUint64(ctx[0x28:], 0) // handleCount = 0（不挂起线程）
	binary.LittleEndian.PutUint64(ctx[0x30:], 0) // handlesPtr
	entryArr := unsafe.Slice((*uint64)(unsafe.Add(arena, maskEntriesOff)), 2)
	entryArr[0] = uint64(uintptr(unsafe.Pointer(&buf[0])))
	entryArr[1] = uint64(len(buf))
	binary.LittleEndian.PutUint64(ctx[0x38:], uint64(uintptr(arena)+maskEntriesOff))

	// 用原生线程执行机器码；测试 goroutine 在它睡眠期间轮询 buffer，观察加密状态。
	done := make(chan error, 1)
	go func() {
		done <- runStubOnThread(mem, uintptr(unsafe.Pointer(&ctx[0])), 5*time.Second)
	}()
	seenEncrypted := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !bytes.Equal(buf, orig) {
			seenEncrypted = true
			break
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("机器码执行失败：%v", err)
			}
			goto finished
		case <-time.After(5 * time.Millisecond):
		}
	}
	if !seenEncrypted {
		t.Fatal("睡眠窗口内没有观察到 buffer 被加密")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("机器码执行失败：%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("等待机器码结束超时")
	}
finished:
	if !bytes.Equal(buf, orig) {
		t.Fatalf("解密后内容与原始不一致：len=%d", len(buf))
	}
}

// TestSleepMaskedRestoresImage 校验完整 Sleep Mask 流程：结束后映像节内容复原、
// 自检标记仍可检索（说明解密成功），且进程/Go 运行时仍然正常。
func TestSleepMaskedRestoresImage(t *testing.T) {
	ntInit()
	if !ntL.ready {
		t.Skip("Nt 层不可用")
	}
	regions, err := ownImageRegions()
	if err != nil || len(regions) == 0 {
		t.Fatalf("解析自身映像节失败：%v", err)
	}
	if maskSelfCheck() != "found" {
		t.Fatal("自检标记不在映像节里（测试前提不成立）")
	}
	start := time.Now()
	if err := sleepMasked(400 * time.Millisecond); err != nil {
		t.Fatalf("sleepMasked 失败：%v", err)
	}
	fmt.Println("TEST: after first sleepMasked")
	if elapsed := time.Since(start); elapsed < 350*time.Millisecond {
		t.Fatalf("sleepMasked 睡眠时长不足：%s", elapsed)
	}
	if maskSelfCheck() != "found" {
		t.Fatal("睡眠结束后自检标记没有恢复（解密失败）")
	}
	// 再跑一轮，确认可重复（线程挂起/恢复/页保护都正确还原）。
	if err := sleepMasked(300 * time.Millisecond); err != nil {
		t.Fatalf("第二轮 sleepMasked 失败：%v", err)
	}
	// 事后做一次内存分配，确认 Go 运行时状态正常。
	_ = make([]byte, 1<<20)
	t.Logf("映像节数=%d", len(regions))
}

// TestCollectProcessesNt 校验 Nt 进程快照能返回完整字段。
func TestCollectProcessesNt(t *testing.T) {
	entries, err := collectProcessesNt()
	if err != nil {
		t.Fatalf("Nt 进程快照失败：%v", err)
	}
	if len(entries) < 5 {
		t.Fatalf("进程数量异常：%d", len(entries))
	}
	self := int32(os.Getpid())
	found := false
	for _, e := range entries {
		if e.PID == self {
			found = true
			if e.Name == "" {
				t.Fatalf("本进程条目的映像是空")
			}
		}
	}
	if !found {
		t.Fatalf("Nt 进程快照里没有本进程 PID %d", self)
	}
	if len(entries) > 0 {
		t.Logf("条目示例：pid=%d ppid=%d name=%q session=%d path=%q user=%q",
			entries[0].PID, entries[0].PPID, entries[0].Name, entries[0].Session, entries[0].Path, entries[0].User)
	}
}
