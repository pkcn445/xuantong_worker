//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// hideChildCommand 给子进程加“不弹窗”的创建属性：
//   - CREATE_NO_WINDOW：控制台程序不再分配控制台窗口；
//   - HideWindow（STARTF_USESHOWWINDOW + SW_HIDE）：老启动器/部分 HIPS 只看这个。
//
// 节点默认是 GUI 子系统（-H=windowsgui），进程本身没有控制台；此时若按默认方式
// 启动 cmd.exe / powershell.exe / 插件 exe 这类控制台程序，Windows 会给子进程
// 新分配一个控制台窗口（黑窗一闪而过）。所以所有子进程创建点统一走本函数。
func hideChildCommand(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	attr := cmd.SysProcAttr
	if attr == nil {
		attr = &syscall.SysProcAttr{}
	}
	attr.HideWindow = true
	attr.CreationFlags |= createNoWindow
	cmd.SysProcAttr = attr
}
