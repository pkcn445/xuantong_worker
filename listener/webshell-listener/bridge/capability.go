package bridge

// 本节点的能力清单（xt-caps/v1）。
//
// 语义是「整体采用」：这里给什么，master 就认为本节点会什么。所以清单必须与
// 实现一一对应——**能做的必须声明**（否则 MCP 工具看不见），**不能做的绝不声明**
// （否则操作员点得动、后端必失败），这是 listenerworker.md §5 的硬要求。
//
// 本节点能做到的（0xA1/A2/A4/A5/A6/A7/A9/AA/B0/B1/B2 + 退出/睡眠 + Builder）：
//   host.cmd / host.dir.list / host.file.* / host.file.delete|zip|rename /
//   host.dir.create / host.proc.list|kill / host.exec / host.exit|settime /
//   host.tasklog* / host.command* / worker.console.exec / implant.*
//
// 结构上做不到、因此**刻意不声明**的：
//   0xA3 进程克隆、0xA8 插件加载、0xB3 终端、0xB4 注入、0xB5 端口转发、
//   0xB6-B9 横向与令牌 —— 全部依赖常驻植入体（出站能力 / 内存加载 / 进程注入），
//   webshell 是一段被 HTTP 调用的脚本，没有这些语义。横向四方法与 lateral_v1
//   同样不声明，SDK 对未实现的可选接口默认回 UNIMPLEMENTED。

import (
	"xuantong/sdk/workersdk"
)

// 本节点声明的操作（顺序无关，只影响展示排序）。
var listenerOps = []string{
	// 主机与台账
	"host.list", "host.detail", "host.remove", "host.remark",
	"host.tasklog", "host.task.get", "host.tasklog.clear",
	// 命令类：0xA1 / 0xB2 / 0x001 / 0x002
	"host.cmd", "host.exec", "host.exit", "host.settime",
	// 目录与文件：0xA4 / 0xA5 / 0xA6 / 0xA7 / 0xA9 / 0xB0 / 0xB1
	"host.dir.list", "host.dir.create",
	"host.file.upload", "host.file.download", "host.file.dispatch",
	"host.file.delete", "host.file.zip", "host.file.rename",
	// 进程：0xA2 / 0xAA
	"host.proc.list", "host.proc.kill",
	// 可选接口：控制台 / 主机指令 / 载荷生成
	"worker.console.exec", "worker.server.get", "worker.server.set",
	"host.command", "host.command.help",
	"implant.menu", "implant.generate",
}

// ListenerCapability 按上面的白名单从内置 listener 清单里取操作定义
// （标题、说明、参数 schema 都复用平台口径，避免自造一份漂移的文档）。
func ListenerCapability() *workersdk.CapabilityManifest {
	m := &workersdk.CapabilityManifest{
		Schema: workersdk.CapabilitySchema,
		Worker: workersdk.CapabilityWorker{Kind: workersdk.CapKindListener, Spec: "webshell/v1"},
	}
	for _, id := range listenerOps {
		if op := workersdk.BuiltinOperation(workersdk.CapKindListener, id); op != nil {
			m.Operations = append(m.Operations, *op)
		}
	}
	return m
}
