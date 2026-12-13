//go:build !windows

package main

// 非 Windows 平台没有控制台窗口问题，保持空实现以便 main.go 无条件调用，
// 也让交叉编译/单元测试不需要平台分支。
func hideConsoleWindow() {}
