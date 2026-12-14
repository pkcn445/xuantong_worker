//go:build windows && amd64

package main

import "sync"

var (
	reflectedOnce sync.Once
	reflectedVal  bool
)

// runningReflected 判断当前进程是否是反射/注入实例（结果缓存）。
//
// 只在 windows/amd64 上有意义（0xA3/0xB4 反射加载链路仅该平台可用）；其它平台
// 恒为 false（见 reflectmode_other.go）。
//
// 初始化顺序：selfImageBase 经 kernel32!VirtualQuery 反查自身映像，主模块基址
// 走 kernel32!GetModuleHandleW(NULL)；两者都不依赖 ntInit/Nt 直接调用层，因此
// 可以在 hideConsoleWindow / stealthStart 之前安全调用。
func runningReflected() bool {
	reflectedOnce.Do(func() {
		selfBase, _, ok := selfImageBase()
		if !ok {
			return
		}
		// GetModuleHandleW(NULL)：lpModuleName 为 NULL 时返回进程主模块句柄。
		// 先 Find 再 Call，避免符号缺失时 LazyProc.Call panic（正常 Windows 必有）。
		var moduleBase uintptr
		if err := ntProcGetModule.Find(); err == nil {
			moduleBase, _, _ = ntProcGetModule.Call(0)
		}
		reflectedVal = isReflectedImage(selfBase, moduleBase)
	})
	return reflectedVal
}
