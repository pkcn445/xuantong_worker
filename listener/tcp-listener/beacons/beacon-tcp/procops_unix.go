//go:build !windows

package main

// 本文件是 0xAA / 0xA3 / 0xB4 的非 Windows 实现：
//   - 0xAA：syscall.Kill(pid, SIGKILL)，EPERM / ESRCH 转可读原因；
//   - 0xA3 / 0xB4：不实现（x64 shellcode 注入是 Windows 专属），如实回报不支持。
//
// 注意：executeProcessClone / executeProcessInject 会先判 processInjectSupported，
// 正常路径不会走到下面的占位实现；保留它们只是为了让本包在非 Windows 上编译。

import (
	"errors"
	"fmt"
	"syscall"
)

// processInjectSupported 返回本平台是否支持 0xA3/0xB4：非 Windows 一律不支持。
func processInjectSupported() bool {
	return false
}

// injectShellcode 是 0xB4 在非 Windows 上的占位（正常路径不会走到这里）。
func injectShellcode(pid int, shellcode []byte) error {
	return fmt.Errorf("不支持该功能：进程注入仅支持 windows/amd64")
}

// cloneAndInject 是 0xA3 在非 Windows 上的占位（正常路径不会走到这里）。
func cloneAndInject(templatePID int, shellcode []byte) error {
	return fmt.Errorf("不支持该功能：进程克隆仅支持 windows/amd64")
}

// terminateProcess 用 SIGKILL 终止指定 PID（0xAA）。
func terminateProcess(pid int) error {
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		switch {
		case errors.Is(err, syscall.EPERM):
			return fmt.Errorf("终止进程 %d 失败：权限不足（EPERM）", pid)
		case errors.Is(err, syscall.ESRCH):
			return fmt.Errorf("终止进程 %d 失败：进程不存在（ESRCH）", pid)
		default:
			return fmt.Errorf("终止进程 %d 失败：%v", pid, err)
		}
	}
	return nil
}
