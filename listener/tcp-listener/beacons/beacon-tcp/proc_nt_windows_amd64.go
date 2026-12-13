//go:build windows && amd64

package main

// 进程快照的 Nt 直接调用实现。
//
// NtQuerySystemInformation(SystemProcessInformation) 返回一条
// SYSTEM_PROCESS_INFORMATION 链表：每个条目自带进程名（UNICODE_STRING）、PID、
// 父 PID 与会话号，不需要 OpenProcess 就能拿到主体信息。相比 Toolhelp32：
//   - 不创建快照句柄（CreateToolhelp32Snapshot 是 360/EDR 的常见监控点）；
//   - 一次系统调用拿到全量数据，快照过程中进程不会“闪断”。
//
// 结构偏移在 Windows 7~11 x64 上稳定（ImageName 0x38 / PID 0x50 / PPID 0x58 /
// SessionId 0x64）；取不到的字段（路径、账户）再按需 OpenProcess 补齐。

import (
	"errors"
	"runtime"
	"syscall"
	"unsafe"
)

// 以下偏移是 SYSTEM_PROCESS_INFORMATION（x64）的公开布局。
const (
	spiNextEntryOffset            = 0x00
	spiImageName                  = 0x38 // UNICODE_STRING
	spiImageNameBuffer            = 0x40
	spiUniqueProcessID            = 0x50
	spiInheritedFromUniqueProcess = 0x58
	spiSessionID                  = 0x64
	spiMinEntrySize               = 0x70
)

// collectProcessesNt 用 NtQuerySystemInformation 采集进程列表。
func collectProcessesNt() ([]procEntry, error) {
	if !ntAvailable() {
		return nil, errors.New("Nt 层不可用")
	}
	raw, err := ntQuerySystemInformation(ntSystemProcessInformation, 1<<20)
	if err != nil {
		return nil, err
	}
	if len(raw) < spiMinEntrySize {
		return nil, errors.New("系统进程信息过短")
	}
	base := uintptr(unsafe.Pointer(&raw[0]))
	end := base + uintptr(len(raw))
	entries := make([]procEntry, 0, 256)
	for off := uintptr(0); off+spiMinEntrySize <= uintptr(len(raw)); {
		p := base + off
		next := *(*uint32)(unsafe.Pointer(p + spiNextEntryOffset))
		nameLen := *(*uint16)(unsafe.Pointer(p + spiImageName))
		nameBuf := *(*uintptr)(unsafe.Pointer(p + spiImageNameBuffer))
		pid := uint32(*(*uintptr)(unsafe.Pointer(p + spiUniqueProcessID)))
		ppid := uint32(*(*uintptr)(unsafe.Pointer(p + spiInheritedFromUniqueProcess)))
		session := *(*uint32)(unsafe.Pointer(p + spiSessionID))

		e := procEntry{
			PID:     int32(pid),
			PPID:    int32(ppid),
			Arch:    runtime.GOARCH,
			Session: int32(session),
		}
		if nameLen > 0 && nameLen <= 520 && nameBuf >= base && nameBuf+uintptr(nameLen) <= end {
			e.Name = utf16At(nameBuf, int(nameLen))
		}
		if h, err := winOpenProcess(pid, processQueryLimitedInfo); err == nil {
			e.Path = processImagePath(pid, h)
			e.User = processUser(h)
			syscall.CloseHandle(h)
		}
		entries = append(entries, e)

		if next == 0 {
			break
		}
		off += uintptr(next)
	}
	if len(entries) == 0 {
		return nil, errors.New("系统进程信息为空")
	}
	return entries, nil
}

// utf16At 把内存里的 UTF-16LE 字节转成字符串。
//
//go:nocheckptr
func utf16At(ptr uintptr, byteLen int) string {
	if byteLen <= 0 || byteLen%2 != 0 {
		return ""
	}
	n := byteLen / 2
	slice := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), n)
	return syscall.UTF16ToString(slice)
}
