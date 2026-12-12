package bridge

import (
	"context"
	"fmt"
	"strings"

	"xuantong/sdk/workersdk"
)

// HostCommands 实现 listenerworker.HostCommandProvider：主机详情页的指令集。
//
// 规范要求固定提供 shell（RawArgs=true）与 execute（RawArgs=false），help 由 SDK 渲染。
// 两者都翻译成 0xA1 任务——webshell 引擎的命令执行本身就是走 shell。
func (n *Node) HostCommands() []workersdk.HostCommand {
	return []workersdk.HostCommand{
		{
			Name:    "shell",
			Summary: "在主机上执行一条命令",
			Usage:   "shell <命令>",
			RawArgs: true,
			Run: func(ctx context.Context, req workersdk.HostCommandRequest) (workersdk.HostCommandResult, error) {
				cmd := strings.TrimSpace(req.Raw)
				if cmd == "" {
					return workersdk.HostCommandResult{}, fmt.Errorf("命令不能为空")
				}
				return workersdk.HostCommandResult{
					Task: &workersdk.HostTask{Type: TaskExec, Content: cmd},
				}, nil
			},
		},
		{
			Name:    "execute",
			Summary: "执行指定程序（引号感知分词）",
			Usage:   "execute <程序路径> [参数...]",
			RawArgs: false,
			Run: func(ctx context.Context, req workersdk.HostCommandRequest) (workersdk.HostCommandResult, error) {
				if len(req.Args) == 0 {
					return workersdk.HostCommandResult{}, fmt.Errorf("缺少程序路径")
				}
				// webshell 只有一层 shell，把分词后的参数原样拼回去
				return workersdk.HostCommandResult{
					Task: &workersdk.HostTask{Type: TaskExec, Content: strings.Join(req.Args, " ")},
				}, nil
			},
		},
		{
			Name:    "ls",
			Summary: "列目录",
			Usage:   "ls <路径>",
			RawArgs: true,
			Run: func(ctx context.Context, req workersdk.HostCommandRequest) (workersdk.HostCommandResult, error) {
				path := strings.TrimSpace(req.Raw)
				if path == "" {
					path = "/"
				}
				return workersdk.HostCommandResult{
					Task: &workersdk.HostTask{Type: TaskDir, Content: path},
				}, nil
			},
		},
		{
			Name:    "push",
			Summary: "把本地文件推到主机（路径\\nbase64）",
			Usage:   "push <远端路径> <base64>",
			RawArgs: false,
			Run: func(ctx context.Context, req workersdk.HostCommandRequest) (workersdk.HostCommandResult, error) {
				if len(req.Args) < 2 {
					return workersdk.HostCommandResult{}, fmt.Errorf("用法: push <远端路径> <base64>")
				}
				return workersdk.HostCommandResult{
					Task: &workersdk.HostTask{Type: TaskUpload, Content: req.Args[0] + "\n" + req.Args[1]},
				}, nil
			},
		},
	}
}
