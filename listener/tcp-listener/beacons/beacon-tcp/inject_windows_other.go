//go:build windows && !amd64

package main

// 非 amd64 的 Windows 构建（如 386）的注入/远程内存原语：直接用 kernel32。
// 这些构建不声明 proc_inject_v1 / proc_clone_v1，实际不会执行注入任务；
// 保留实现只为编译通过。

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	injKernel32 = syscall.NewLazyDLL("kernel32.dll")

	injVirtualAllocEx     = injKernel32.NewProc("VirtualAllocEx")
	injVirtualFreeEx      = injKernel32.NewProc("VirtualFreeEx")
	injVirtualProtectEx   = injKernel32.NewProc("VirtualProtectEx")
	injWriteProcessMemory = injKernel32.NewProc("WriteProcessMemory")
	injReadProcessMemory  = injKernel32.NewProc("ReadProcessMemory")
	injCreateRemoteThread = injKernel32.NewProc("CreateRemoteThread")
	injWaitForSingle      = injKernel32.NewProc("WaitForSingleObject")
	injGetExitCodeThread  = injKernel32.NewProc("GetExitCodeThread")
	injFlushInstruction   = injKernel32.NewProc("FlushInstructionCache")
)

func winOpenProcess(pid uint32, access uint32) (syscall.Handle, error) {
	return syscall.OpenProcess(access, false, pid)
}

func winAllocRemote(h syscall.Handle, size uintptr, protect uint32) (uintptr, error) {
	addr, _, lastErr := injVirtualAllocEx.Call(uintptr(h), 0, size,
		injMemCommit|injMemReserve, uintptr(protect))
	if addr == 0 {
		return 0, fmt.Errorf("远程内存分配失败：%v", lastErr)
	}
	return addr, nil
}

func winWriteRemote(h syscall.Handle, addr uintptr, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	var written uintptr
	ok, _, lastErr := injWriteProcessMemory.Call(uintptr(h), addr,
		uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(unsafe.Pointer(&written)))
	if ok == 0 {
		return fmt.Errorf("写入远程内存失败：%v", lastErr)
	}
	return nil
}

func winReadRemote(h syscall.Handle, addr uintptr, buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	var read uintptr
	ok, _, lastErr := injReadProcessMemory.Call(uintptr(h), addr,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&read)))
	if ok == 0 {
		return fmt.Errorf("读取远程内存失败：%v", lastErr)
	}
	return nil
}

func winProtectRemote(h syscall.Handle, addr, size uintptr, protect uint32) (uint32, error) {
	var old uint32
	ok, _, lastErr := injVirtualProtectEx.Call(uintptr(h), addr, size, uintptr(protect),
		uintptr(unsafe.Pointer(&old)))
	if ok == 0 {
		return 0, fmt.Errorf("修改远程内存保护失败：%v", lastErr)
	}
	return old, nil
}

func winFreeRemote(h syscall.Handle, addr, size uintptr) error {
	ok, _, lastErr := injVirtualFreeEx.Call(uintptr(h), addr, 0, injMemRelease)
	if ok == 0 {
		return fmt.Errorf("释放远程内存失败：%v", lastErr)
	}
	return nil
}

func winCreateRemoteThread(h syscall.Handle, entry uintptr) (syscall.Handle, error) {
	th, _, lastErr := injCreateRemoteThread.Call(uintptr(h), 0, 0, entry, 0, 0, 0)
	if th == 0 {
		return 0, fmt.Errorf("创建远程线程失败：%v", lastErr)
	}
	return syscall.Handle(th), nil
}

func winWaitThread(th syscall.Handle, millis uint32) bool {
	r, _, _ := injWaitForSingle.Call(uintptr(th), uintptr(millis))
	return r == 0
}

func winThreadExitCode(th syscall.Handle) uint32 {
	var code uint32
	injGetExitCodeThread.Call(uintptr(th), uintptr(unsafe.Pointer(&code)))
	return code
}

func winFlushInstructionCache(h syscall.Handle) {
	injFlushInstruction.Call(uintptr(h), 0, 0)
}
