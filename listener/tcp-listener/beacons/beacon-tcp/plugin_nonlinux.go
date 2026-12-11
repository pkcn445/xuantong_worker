//go:build !linux

package main

// 非 Linux 平台上的 elf 占位：elf 插件只在 Linux 上执行（memfd），
// dispatch 层会先拦下并回报「不支持该功能」，这里只是编译期兜底。

import "fmt"

// runELFPlugin 在非 Linux 平台不可用。
func runELFPlugin([]byte, string, string) (string, error) {
	return "", fmt.Errorf("elf 插件只能在 Linux 上执行")
}

// runELFPluginRegistered 在非 Linux 平台同样不可用（治理版）。
func runELFPluginRegistered(*pluginEntry, []byte, string, string) (string, error) {
	return "", fmt.Errorf("elf 插件只能在 Linux 上执行")
}
