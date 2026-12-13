//go:build !windows

package main

// 非 Windows 平台：没有 Sleep Mask / Nt 层，睡眠走 Go 计时器，保持原有行为。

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

// setSleepMaskPolicy 在非 Windows 平台是空实现（无睡眠混淆/堆加密）。
func setSleepMaskPolicy(cfg *config, hostname, username, localIP string) {}
