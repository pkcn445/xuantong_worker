package main

import "xuantong/sdk/workersdk"

// protocolID 是本节点向 master 声明的协议标识（spec）。
//
// master 按它区分 listener 类别下的不同协议实现；形态受 SDK 校验
// （^[a-z][a-z0-9-]{1,15}/v[0-9]{1,3}$）。meta_json.protocol 由 SDK 保证与它一致。
const protocolID = "tcp/v1"

// baseOps 是本通道**始终**支持的操作集合。
//
// 能力清单是「整体采用」语义：这里列出的就是全部，master 不补内置操作。因此这份
// 名单必须与实现逐项对得上——多一个就是给操作员一个必然失败的入口，少一个就是
// 把已实现的能力藏起来。
//
// 已实现：Service 的九个必需方法（列表/详情/命令/目录/进程/任务日志/备注/移除/
// 回连地址）+ HostCommandProvider（host.command、host.command.help）+
// ConsoleProvider（worker.console.exec）+ 0xA8 不透明中转（plugin.load）+
// 0xA5/0xA6 文件投递与回传 + 0xAB 插件治理中转。
//
// 关于 host.file.upload / host.file.download：这两个操作由**后门**实现
// （0xA5 拉取落地、0xA6 推送回传），节点侧只负责把任务原样下发——与
// plugin.load 同一条不透明中转路径。是否真正可用取决于目标后门是否声明
// file_cred_v1 / file_proto_v2 并配置了 file_node 路由，master 在下发前
// 会逐项校验（checkFileTaskHost），因此这里声明是安全的。
//
// 关于 host.plugin.list / host.plugin.kill：同理，由后门实现（0xAB 插件治理，
// 后门声明 plugin_ctl_v1 后才有）。master 下发前按主机 caps 门控，未声明
// plugin_ctl_v1 的主机不会被下发，因此这里声明是安全的。
//
// 关于超级终端（0xB3 / dp_key_v1）：终端会话的承载者是 pty 节点，本节点只把
// 0xB3 原样中转给后门；后门声明 dp_key_v1 并直连 pty_worker 的终端 WebSocket
// （字节流不经本节点）。`host.terminal.*` 操作属于 pty 节点类型，本节点**不声明**
// ——声明了会让 master 把终端入口挂到错误的节点类型上。
//
// 未实现：注入、克隆、终止进程、端口转发、文件删除/压缩/改名/
// 建目录（后门未实现 0xA7/0xA9/0xB0/0xB1 之外的治理面），
// 本节点不声明这些。
var baseOps = []string{
	"host.list",
	"host.detail",
	"host.cmd",
	"host.dir.list",
	"host.proc.list",
	"host.tasklog",
	"host.task.get",
	"host.tasklog.clear",
	"host.remove",
	"host.remark",
	"worker.server.get",
	"worker.server.set",
	"host.command",
	"host.command.help",
	"plugin.load",
	"host.file.upload",
	"host.file.download",
	"host.plugin.list",
	"host.plugin.kill",
	"worker.console.exec",
}

// lateralOps 是启用横向链路时追加的操作。
//
// 只声明真正实现的那几条：一键横向投递（host.lateral.exec）依赖 0xB8 的
// 自动投递，本节点未实现，不声明——声明了就是给操作员一个必然失败的入口。
var lateralOps = []string{
	"host.lateral.list",
	"host.lateral.create",
	"host.lateral.start",
	"host.lateral.close",
	"host.lateral.remove",
	"implant.menu",
	"implant.generate",
}

// buildCapability 组装 xt-caps/v1 完整清单。
//
// 操作定义复用 SDK 内置的 listener 清单文案（同一份说明给 AI 与操作员看，
// 不另写一份容易漂移的副本），只按声明的操作裁剪。kind/spec 必须与本节点
// 身份一致，SDK 在启动期校验。
func buildCapability(lateralOK bool) *workersdk.CapabilityManifest {
	declaredOps := append([]string{}, baseOps...)
	if lateralOK {
		declaredOps = append(declaredOps, lateralOps...)
	}
	builtin := workersdk.BuiltinCapability(workersdk.CapKindListener)
	keep := make(map[string]struct{}, len(declaredOps))
	for _, id := range declaredOps {
		keep[id] = struct{}{}
	}
	ops := make([]workersdk.CapabilityOperation, 0, len(declaredOps))
	seen := make(map[string]struct{}, len(declaredOps))
	for _, op := range builtin.Operations {
		if _, ok := keep[op.ID]; !ok {
			continue
		}
		ops = append(ops, op)
		seen[op.ID] = struct{}{}
	}
	// 内置清单里缺少的自定义操作由本节点自带文案补齐（目前没有；保留这条路径，
	// 避免将来新增操作时静默漏声明）。
	for _, id := range declaredOps {
		if _, ok := seen[id]; ok {
			continue
		}
		ops = append(ops, workersdk.CapabilityOperation{
			ID: id, Title: id, Description: "由监听器节点实现的操作。",
			Category: "主机管理", Risk: workersdk.RiskNormal,
			Params: workersdk.CapabilityParamSchema{Type: "object"},
		})
	}
	return &workersdk.CapabilityManifest{
		Schema:     workersdk.CapabilitySchema,
		Worker:     workersdk.CapabilityWorker{Kind: workersdk.CapKindListener, Spec: protocolID},
		Operations: ops,
	}
}
