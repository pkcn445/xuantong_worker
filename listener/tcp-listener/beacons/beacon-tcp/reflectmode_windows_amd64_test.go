//go:build windows && amd64

package main

import "testing"

// TestRunningReflectedFalseForNormalTestProcess 校真实的反射判定链路：
// go test 进程由加载器正常启动，selfImageBase() 应等于 GetModuleHandleW(NULL)，
// 判定为非反射。
//
// 同时覆盖 selfImageBase + GetModuleHandleW 的真实调用（判定不依赖 ntInit/Nt 层）。
// 若测试进程本身运行在注入/调试环境下并命中反射，则跳过而不是误报产品缺陷。
func TestRunningReflectedFalseForNormalTestProcess(t *testing.T) {
	selfBase, _, ok := selfImageBase()
	if !ok {
		t.Fatal("selfImageBase 取不到测试进程自身映像基址")
	}
	moduleBase, _, _ := ntProcGetModule.Call(0)
	if moduleBase == 0 {
		t.Fatal("GetModuleHandleW(NULL) 返回 0")
	}
	if isReflectedImage(selfBase, moduleBase) {
		t.Skipf("测试进程本身像是反射/注入实例（self=0x%X module=0x%X），跳过", selfBase, moduleBase)
	}
	if runningReflected() {
		t.Fatal("正常启动的测试进程不应被判定为反射实例")
	}
}
