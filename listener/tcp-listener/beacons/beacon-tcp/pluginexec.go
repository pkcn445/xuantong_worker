package main

// 本文件是「非 bof/pe/elf」插件类型的执行路径：把对象落到临时文件再执行。
//
// 适用文件类型：exe / ps1 / py / sh 等由 master 登记的既有类型。第 4 段
// （executor）在这些类型上的含义是「执行方式」——为空表示直接执行二进制，
// 非空表示用该解释器执行（sh / bash / cmd / powershell / python3 …）。
//
// bof / pe / elf 不走这里：它们必须进程内加载（bof/pe）或经 memfd 执行（elf），
// 见 plugin_windows.go 与 plugin_unix.go。

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

// pluginExecTimeout 是落盘类插件执行的时限。
const pluginExecTimeout = 120 * time.Second

// runExternalPlugin 把对象写到临时目录并执行。
func runExternalPlugin(obj []byte, fileType, executor, param string) (string, error) {
	if len(obj) == 0 {
		return "", fmt.Errorf("插件对象为空")
	}
	dir, err := os.MkdirTemp("", "xtplug-")
	if err != nil {
		return "", fmt.Errorf("创建临时目录失败：%w", err)
	}
	defer os.RemoveAll(dir)

	name := "plugin"
	if fileType != "" {
		name += "." + strings.TrimPrefix(fileType, ".")
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, obj, 0o700); err != nil {
		return "", fmt.Errorf("写入插件文件失败：%w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), pluginExecTimeout)
	defer cancel()

	var cmd *exec.Cmd
	args := splitArgs(param)
	switch strings.ToLower(strings.TrimSpace(executor)) {
	case "":
		if runtime.GOOS == "windows" {
			// Windows 上直接执行需要完整路径且由 CreateProcess 解析。
			cmd = exec.CommandContext(ctx, path, args...)
		} else {
			cmd = exec.CommandContext(ctx, path, args...)
		}
	case "cmd", "cmd.exe":
		cmd = exec.CommandContext(ctx, "cmd.exe", append([]string{"/C", path}, args...)...)
	case "powershell", "powershell.exe":
		cmd = exec.CommandContext(ctx, "powershell.exe", append([]string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path}, args...)...)
	default:
		// sh / bash / python3 等：解释器 + 脚本 + 参数。
		cmd = exec.CommandContext(ctx, executor, append([]string{path}, args...)...)
	}
	hideChildCommand(cmd)
	out, err := cmd.CombinedOutput()
	text := truncateOutput(string(out))
	if ctx.Err() == context.DeadlineExceeded {
		return text + fmt.Sprintf("\n[执行超时：%s]", pluginExecTimeout), fmt.Errorf("插件执行超时")
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return text + fmt.Sprintf("\n[exit code: %d]", exitErr.ExitCode()), nil
		}
		return text + "\n[error: " + err.Error() + "]", err
	}
	return text + "\n[exit code: 0]", nil
}

// runExternalPluginRegistered 是 runExternalPlugin 的 0xAB 治理版本。
//
// 落盘插件（exe / ps1 / py / sh）的终止语义（规范 §3.5「Windows 落盘插件」行）：
// 取消执行上下文并终止子进程。已知限制如实保留：子进程派生的子进程不被
// 连带终止。
func runExternalPluginRegistered(entry *pluginEntry, obj []byte, fileType, executor, param string) (string, error) {
	if len(obj) == 0 {
		return "", fmt.Errorf("插件对象为空")
	}
	dir, err := os.MkdirTemp("", "xtplug-")
	if err != nil {
		return "", fmt.Errorf("创建临时目录失败：%w", err)
	}
	defer os.RemoveAll(dir)

	name := "plugin"
	if fileType != "" {
		name += "." + strings.TrimPrefix(fileType, ".")
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, obj, 0o700); err != nil {
		return "", fmt.Errorf("写入插件文件失败：%w", err)
	}

	// 用可取消的上下文而不是 WithTimeout：超时应由操作员经 kill 决定，
	// 这里只保留「后端自己收尾」的兜底定时器。
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := time.AfterFunc(pluginExecTimeout, cancel)
	defer timer.Stop()

	var cmd *exec.Cmd
	args := splitArgs(param)
	switch strings.ToLower(strings.TrimSpace(executor)) {
	case "":
		cmd = exec.CommandContext(ctx, path, args...)
	case "cmd", "cmd.exe":
		cmd = exec.CommandContext(ctx, "cmd.exe", append([]string{"/C", path}, args...)...)
	case "powershell", "powershell.exe":
		cmd = exec.CommandContext(ctx, "powershell.exe", append([]string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path}, args...)...)
	default:
		cmd = exec.CommandContext(ctx, executor, append([]string{path}, args...)...)
	}
	hideChildCommand(cmd)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("启动插件失败：%w", err)
	}
	pid := cmd.Process.Pid
	entry.registry.SetPID(entry, pid)
	entry.registry.SetPhase(entry, phaseRunning)
	var killed atomic.Bool
	entry.registry.SetKill(entry, func() bool {
		if killed.Load() {
			return true
		}
		// 取消执行上下文 + 终止子进程（子进程派生的子孙不被连带终止——
		// 这是已知限制，规范要求如实写入文档）。
		cancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		killed.Store(true)
		return true
	})

	out, err := cmd.CombinedOutput()
	text := truncateOutput(string(out))
	if killed.Load() {
		return text + fmt.Sprintf("\n[已被操作员强制终止（插件编号 #%d）]", entry.ID), nil
	}
	if ctx.Err() != nil {
		return text + fmt.Sprintf("\n[执行超时：%s]", pluginExecTimeout), fmt.Errorf("插件执行超时")
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return text + fmt.Sprintf("\n[exit code: %d]", exitErr.ExitCode()), nil
		}
		return text + "\n[error: " + err.Error() + "]", err
	}
	return text + "\n[exit code: 0]", nil
}

// splitArgs 把参数字符串按空白切分（简单口径：插件参数一般不含空格；
// 需要空格时用引号包住整段）。
func splitArgs(param string) []string {
	param = strings.TrimSpace(param)
	if param == "" {
		return nil
	}
	return strings.Fields(param)
}
