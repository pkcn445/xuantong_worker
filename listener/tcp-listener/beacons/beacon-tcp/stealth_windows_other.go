//go:build windows && !amd64

package main

// 非 amd64 的 Windows 构建：没有 Nt 直接调用层与 Sleep Mask，保留最简实现，
// 保证 386 等目标仍可编译（与既有行为一致：Windows 7 / 32 位不在免杀加固范围内）。

import (
	"context"
	"time"
)

func stealthStart() {}

func startupDelay(configuredSeconds int) {
	secs := configuredSeconds
	if secs <= 0 {
		secs = 2
	}
	time.Sleep(time.Duration(secs) * time.Second)
}

func sleepContext(ctx context.Context, d time.Duration, disableMask bool) error {
	if d <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return ctx.Err()
	}
}

func disableSleepMaskForTests() {}

func runSleepMaskSelfTest() {}

// setSleepMaskPolicy 在非 x64 Windows 构建上是空实现（无 Nt 层/睡眠混淆）。
func setSleepMaskPolicy(cfg *config, hostname, username, localIP string) {}
