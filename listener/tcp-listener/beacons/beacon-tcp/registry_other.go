//go:build !windows

package main

// registryValue 在非 Windows 平台没有注册表可读。
func registryValue(key, name string) string { return "" }
