package main

// 测试入口：默认关闭 Sleep Mask。
//
// 混淆会挂起进程内其它线程并加密自身映像；单元测试里频繁创建 goroutine/连接，
// 开启混淆只会让测试不稳定。需要专门验证混淆的用例（stealth_windows_amd64_test.go）
// 会自行打开开关。

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	disableSleepMaskForTests()
	os.Exit(m.Run())
}
