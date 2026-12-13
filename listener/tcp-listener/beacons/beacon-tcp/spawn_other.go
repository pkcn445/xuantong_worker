//go:build !windows

package main

// 非 Windows 平台的命令/程序执行保持原样（/bin/sh -c）。
// Windows 的隐蔽实现见 spawn_windows.go。

import (
	"context"
	"fmt"
	"os/exec"
)

func runShellPlatform(ctx context.Context, command string) (string, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	out, err := cmd.CombinedOutput()
	text := truncateOutput(string(out))
	if ctx.Err() == context.DeadlineExceeded {
		return text + fmt.Sprintf("\n[执行超时：%s]", shellTimeout), fmt.Errorf("命令执行超时")
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return text + fmt.Sprintf("\n[exit code: %d]", exitErr.ExitCode()), nil
		}
		return text + "\n[error: " + err.Error() + "]", err
	}
	return text + "\n[exit code: 0]", nil
}

func runProgramPlatform(ctx context.Context, path string, args []string) (string, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	out, err := cmd.CombinedOutput()
	text := truncateOutput(string(out))
	if ctx.Err() == context.DeadlineExceeded {
		return text + fmt.Sprintf("\n[执行超时：%s]", shellTimeout), fmt.Errorf("程序执行超时")
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return text + fmt.Sprintf("\n[exit code: %d]", exitErr.ExitCode()), nil
		}
		return text + "\n[error: " + err.Error() + "]", err
	}
	return text + "\n[exit code: 0]", nil
}

func collectProcessesNative() ([]procEntry, error) {
	return nil, fmt.Errorf("non-windows")
}
