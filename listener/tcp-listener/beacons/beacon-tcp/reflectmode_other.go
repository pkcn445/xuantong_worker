//go:build !(windows && amd64)

package main

// runningReflected 在非 windows/amd64 平台上恒为 false：反射 PE 加载链路
// （0xA3/0xB4 与 bof-pe）只在 Windows x64 上存在。
func runningReflected() bool { return false }
