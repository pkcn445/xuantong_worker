//go:build windows && amd64

package main

// 可选的注入链路自测：需要环境变量 XT_INJECT_PE 指向一个 Windows x64 PE
// （只导入 kernel32 的简单 PE，例如 hello.exe）。
//
//	go test -run TestInjectPELocal -v .
//
// 手工运行时（不设环境变量）自动跳过，不影响常规测试。

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestInjectPELocal(t *testing.T) {
	pePath := os.Getenv("XT_INJECT_PE")
	if pePath == "" {
		t.Skip("未设置 XT_INJECT_PE，跳过注入链路自测")
	}
	data, err := os.ReadFile(pePath)
	if err != nil {
		t.Fatalf("读取测试 PE 失败：%v", err)
	}
	// 起一个隐藏的 notepad 作为注入目标。
	cmd := exec.Command("notepad.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动 notepad 失败：%v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	pid := uint32(cmd.Process.Pid)
	time.Sleep(300 * time.Millisecond)

	alive, err := injectPE(pid, data, false)
	if err != nil {
		t.Fatalf("注入失败：%v", err)
	}
	if !alive {
		t.Fatal("注入线程已退出，载荷未能存活")
	}
	t.Logf("已注入 PID %d，载荷线程存活", pid)
	// 等待一会儿确认目标进程没被载荷带崩（载荷自己退出是允许的）。
	time.Sleep(1500 * time.Millisecond)
	if h, err := syscall.OpenProcess(processQueryLimitedInfo, false, pid); err != nil {
		t.Logf("目标进程在注入后 1.5 秒内退出（载荷可能自行结束）：%v", err)
	} else {
		_ = syscall.CloseHandle(h)
	}
}
