//go:build !(windows && amd64)

package main

// 非 windows/amd64 平台上的占位实现：bof 与 bof-pe 必须进程内加载，
// 这两条路径只在 Windows x64 上存在。dispatch 层已经在类型检查阶段拦下它们
// （pluginTypeUnsupported），这里返回可读错误只是兜底。

import "fmt"

// runBOFPlugin 在非 Windows 平台不可用。
func runBOFPlugin([]byte, string, []byte) (string, error) {
	return "", fmt.Errorf("bof 插件只能在 windows/amd64 上内存加载")
}

// runPEPlugin 在非 Windows 平台不可用。
func runPEPlugin([]byte, string, []byte) (string, error) {
	return "", fmt.Errorf("pe（bof-pe）插件只能在 windows/amd64 上内存加载")
}

// runBOFPluginRegistered 在非 Windows 平台同样不可用（治理版）。
func runBOFPluginRegistered(*pluginEntry, string, []byte, []byte) (string, error) {
	return "", fmt.Errorf("bof 插件只能在 windows/amd64 上内存加载")
}

// runPEPluginRegistered 在非 Windows 平台同样不可用（治理版，反射实例回退路径）。
func runPEPluginRegistered(*pluginEntry, string, []byte, []byte) (string, error) {
	return "", fmt.Errorf("pe（bof-pe）插件只能在 windows/amd64 上内存加载")
}
