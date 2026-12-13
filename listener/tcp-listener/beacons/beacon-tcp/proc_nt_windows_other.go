//go:build windows && !amd64

package main

// 非 amd64 的 Windows 构建（如 386）没有 Nt 直接调用层：进程快照退回 Toolhelp32。
// 这里只需要给 Windows 平台提供与 amd64 同名的函数，保持上层调用一致。

import "errors"

func collectProcessesNt() ([]procEntry, error) {
	return nil, errors.New("非 amd64 构建不支持 Nt 直接调用")
}
