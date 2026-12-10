package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	pb "xuantong/sdk/proto"
	"xuantong/sdk/workersdk"
	"xuantong/tcpproto"
)

// buildExtras 用 SDK 的注册表校验器装配指令集：注册表不合法会直接失败，
// 等于把「启动期校验」搬进测试。
func hostCommandRegistry(t *testing.T, svc *service) *workersdk.HostCommandRegistry {
	t.Helper()
	reg, err := workersdk.NewHostCommandRegistry(svc.HostCommands()...)
	if err != nil {
		t.Fatalf("主机指令集不合法：%v", err)
	}
	return reg
}

func consoleRegistry(t *testing.T, svc *service) *workersdk.ConsoleRegistry {
	t.Helper()
	reg, err := workersdk.NewConsoleRegistry(svc.ConsoleCommands()...)
	if err != nil {
		t.Fatalf("控制台命令集不合法：%v", err)
	}
	return reg
}

// TestHostCommandsMapping 校验固定指令与扩展指令到任务码的映射。
func TestHostCommandsMapping(t *testing.T) {
	svc, _, _ := newTestService(t)
	reg := hostCommandRegistry(t, svc)
	ctx := context.Background()

	shell, ok := reg.Lookup(workersdk.HostCmdShell)
	if !ok || !shell.RawArgs {
		t.Fatal("shell 必须以 RawArgs=true 注册")
	}
	res, err := shell.Run(ctx, workersdk.HostCommandRequest{Raw: `echo "a b" && whoami`})
	if err != nil || res.Task == nil || res.Task.Type != tcpproto.TaskCommand || res.Task.Content != `echo "a b" && whoami` {
		t.Fatalf("shell 翻译不符：%+v %v", res, err)
	}

	execCmd, ok := reg.Lookup(workersdk.HostCmdExecute)
	if !ok || execCmd.RawArgs {
		t.Fatal("execute 必须以 RawArgs=false 注册")
	}
	res, err = execCmd.Run(ctx, workersdk.HostCommandRequest{Args: []string{`C:\Windows\System32\cmd.exe`, "/c", "whoami"}})
	if err != nil || res.Task == nil || res.Task.Type != tcpproto.TaskExecFile || res.Task.Content != `C:\Windows\System32\cmd.exe|/c whoami` {
		t.Fatalf("execute 翻译不符：%+v %v", res, err)
	}

	sleep, _ := reg.Lookup("sleep")
	res, err = sleep.Run(ctx, workersdk.HostCommandRequest{Args: []string{"30"}})
	if err != nil || res.Task.Type != tcpproto.TaskSetSleep || res.Task.Content != "30" {
		t.Fatalf("sleep 翻译不符：%+v %v", res, err)
	}
	if _, err := sleep.Run(ctx, workersdk.HostCommandRequest{Args: []string{"abc"}}); err == nil {
		t.Fatal("非法秒数应当报错")
	}

	dir, _ := reg.Lookup("dir")
	res, err = dir.Run(ctx, workersdk.HostCommandRequest{Raw: `C:\Windows`})
	if err != nil || res.Task.Type != tcpproto.TaskDirList || res.Task.Content != `C:\Windows` {
		t.Fatalf("dir 翻译不符：%+v %v", res, err)
	}

	proc, _ := reg.Lookup("proc")
	res, err = proc.Run(ctx, workersdk.HostCommandRequest{})
	if err != nil || res.Task.Type != tcpproto.TaskProcessList || res.Task.Content != "" {
		t.Fatalf("proc 翻译不符：%+v %v", res, err)
	}

	plugin, _ := reg.Lookup("plugin")
	// 后门没声明 plugin_ctl_v1 时不该下发 0xAB——给了也是必然失败。
	res, err = plugin.Run(ctx, workersdk.HostCommandRequest{Args: []string{"list"}})
	if err == nil || res.Task != nil {
		t.Fatalf("后门未声明 plugin_ctl_v1 时应当报错：%+v %v", res, err)
	}
	if !strings.Contains(err.Error(), capPluginControl) {
		t.Fatalf("错误信息应当指明缺少的能力：%v", err)
	}
	// 声明了才翻译成 0xAB 任务。
	res, err = plugin.Run(ctx, workersdk.HostCommandRequest{
		Args: []string{"list"},
		Host: workersdk.HostView{Caps: []string{capPluginControl}},
	})
	if err != nil || res.Task.Type != tcpproto.TaskPluginControl || res.Task.Content != "list" {
		t.Fatalf("plugin list 翻译不符：%+v %v", res, err)
	}
	if _, err := plugin.Run(ctx, workersdk.HostCommandRequest{Args: []string{"kill", "1"}}); err == nil {
		t.Fatal("不支持的子指令应当报错（不回落成任务）")
	}

	peers, _ := reg.Lookup("peers")
	res, err = peers.Run(ctx, workersdk.HostCommandRequest{})
	if err != nil || !strings.Contains(res.Output, "h1") || res.Task != nil {
		t.Fatalf("peers 应当只产出本地文本：%+v %v", res, err)
	}
}

// TestHostCommandExecutorIntegration 用 SDK 执行器走一遍「整行指令 → 入队」，
// 确认任务真的经 SendCommand 进了队列（执行器不自建队列）。
func TestHostCommandExecutorIntegration(t *testing.T) {
	svc, led, _ := newTestService(t)
	exec := workersdk.NewHostCommandExecutor(hostCommandRegistry(t, svc), nil)
	queue := func(ctx context.Context, taskType, content string) (string, error) {
		ack, err := svc.SendCommand(ctx, &pb.SendCommandReq{
			HostId: "h1", Type: taskType, Content: content, Operator: "admin",
		})
		if err != nil {
			return "", err
		}
		if !ack.GetOk() {
			return "", errors.New(ack.GetMessage())
		}
		return ack.GetTaskId(), nil
	}

	view := workersdk.HostView{ID: "h1", Hostname: "win7-h1", OS: "windows", Arch: "amd64", Online: true}
	res := exec.Exec(context.Background(), workersdk.HostExecRequest{Host: view, Line: "shell whoami", Operator: "admin"}, queue)
	if !res.OK || !res.Queued || res.TaskID == "" || res.TaskType != tcpproto.TaskCommand {
		t.Fatalf("shell 指令应当入队：%+v", res)
	}
	task := led.takeTask("h1")
	if task == nil || task.ID != res.TaskID || string(task.Content) != "whoami" {
		t.Fatalf("入队的任务不符：%+v", task)
	}

	// help 由 SDK 渲染，不产生任务。
	res = exec.Exec(context.Background(), workersdk.HostExecRequest{Host: view, Line: "help", Operator: "admin"}, queue)
	if !res.OK || res.Queued || !strings.Contains(res.Output, "shell") {
		t.Fatalf("help 应当返回本地文本：%+v", res)
	}
	// 未知指令返回可读错误，不回落成 shell。
	res = exec.Exec(context.Background(), workersdk.HostExecRequest{Host: view, Line: "rm -rf /", Operator: "admin"}, queue)
	if res.OK || !strings.Contains(res.Message, "未知指令") {
		t.Fatalf("未知指令应当业务失败：%+v", res)
	}
	// 主机离线时入队失败（SendCommand 的离线语义透传出来）。
	offline := workersdk.HostView{ID: "h1", Online: false}
	led.markOffline("h1")
	led.clearSession("h1", "sess-h1")
	res = exec.Exec(context.Background(), workersdk.HostExecRequest{Host: offline, Line: "shell whoami"}, queue)
	if res.OK || !strings.Contains(res.Message, "离线") {
		t.Fatalf("离线主机应当业务失败：%+v", res)
	}
}

// TestConsoleCommands 校验控制台命令集与输出。
func TestConsoleCommands(t *testing.T) {
	svc, led, _ := newTestService(t)
	reg := consoleRegistry(t, svc)
	ctx := context.Background()

	if _, ok := reg.Lookup("help"); ok {
		t.Fatal("help 是 SDK 保留名，不得注册")
	}

	hosts, _ := reg.Lookup("hosts")
	out, err := hosts.Run(ctx, nil)
	if err != nil || !strings.Contains(out, "h1") || !strings.Contains(out, "在线 1") {
		t.Fatalf("hosts 输出不符：%q %v", out, err)
	}
	if _, err := hosts.Run(ctx, []string{"--bogus"}); err == nil {
		t.Fatal("未知参数应当报错")
	}

	sessions, _ := reg.Lookup("sessions")
	out, err = sessions.Run(ctx, nil)
	if err != nil || !strings.Contains(out, "sess-h1") || !strings.Contains(out, "10.0.0.9") {
		t.Fatalf("sessions 输出不符：%q %v", out, err)
	}

	// kick 需要真实连接才能关闭；这里验证错误语义（未知主机）。
	kick, _ := reg.Lookup("kick")
	if _, err := kick.Run(ctx, []string{"ghost"}); err == nil {
		t.Fatal("kick 未知主机应当报错")
	}
	if _, err := kick.Run(ctx, nil); err == nil {
		t.Fatal("kick 缺参数应当报错")
	}

	stats, _ := reg.Lookup("stats")
	if out, err := stats.Run(ctx, nil); err != nil || !strings.Contains(out, "在线主机：1") {
		t.Fatalf("stats 输出不符：%q %v", out, err)
	}
	_ = led

	// 未启用数据面时 stats 里应显示「未启用」而不是崩。
	if !strings.Contains(mustConsole(t, stats), "未启用") {
		t.Fatal("未启用数据面时应当给出说明")
	}
}

// mustConsole 执行 stats 命令并返回输出（失败直接终止测试）。
func mustConsole(t *testing.T, cmd workersdk.ConsoleCommand) string {
	t.Helper()
	out, err := cmd.Run(context.Background(), nil)
	if err != nil {
		t.Fatalf("命令执行失败：%v", err)
	}
	return out
}

// TestConsoleExecutorHelp 校验 SDK 执行器渲染的 help 覆盖全部命令。
func TestConsoleExecutorHelp(t *testing.T) {
	svc, _, _ := newTestService(t)
	exec := workersdk.NewConsoleExecutor(consoleRegistry(t, svc), nil)
	res := exec.Exec(context.Background(), "help", "admin")
	if !res.OK {
		t.Fatalf("help 失败：%+v", res)
	}
	for _, name := range []string{"hosts", "sessions", "stats", "kick", "payload"} {
		if !strings.Contains(res.Output, name) {
			t.Fatalf("help 未列出 %s：%s", name, res.Output)
		}
	}
	if res := exec.Exec(context.Background(), "nope", "admin"); res.OK || !strings.Contains(res.Message, "未知命令") {
		t.Fatalf("未知命令应当业务失败：%+v", res)
	}
}
