//go:build !windows

package main

import "os/exec"

// hideChildCommand 在非 Windows 平台没有控制台窗口问题，保持空实现，
// 让子进程创建点不需要平台分支。
func hideChildCommand(cmd *exec.Cmd) {}
