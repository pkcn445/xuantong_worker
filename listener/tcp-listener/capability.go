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
// 0xA5/0xA6 文件投递与回传 + 0xAB 插件治理中转 + 文件治理（0xA7 删除 /
// 0xA9 压缩 / 0xB0 改名 / 0xB1 建目录）+ 0xB2 直接执行（host.exec）+
// 进程治理（0xAA 终止 / 0xB4 注入 / 0xA3 克隆）+ 代理端口转发（0xB5）。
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
// 关于文件治理（host.file.delete / host.file.zip / host.file.rename /
// host.dir.create）与 host.exec：同样由后门执行（0xA7/0xA9/0xB0/0xB1/0xB2），
// 节点只做不透明中转；host.file.delete 在 master 侧另有危险操作审批。
//
// 关于进程治理（host.proc.kill / host.inject / host.clone）：后门侧实现
// 0xAA / 0xB4 / 0xA3 并如实声明 proc_kill_v1 / proc_inject_v1 / proc_clone_v1；
// master 按主机 caps 与平台（Windows x64/x86 注入/克隆）fail-closed 门控，
// 未声明对应 caps 的主机不会被下发，因此这里声明是安全的。
//
// 关于端口转发（proxy.forward.create）：转发由**代理节点**承载（proxy/v1），
// 本节点只把 master 拼好的 0xB5 六段任务原样中转给后门；后门声明
// proxy_stream_key_v1（+ mode=socks5 时的 proxy_socks_v1）后 master 才会
// 下发。声明这条操作让 master 的代理编排面知道本节点通道能承载 0xB5。
//
// 关于超级终端（0xB3 / dp_key_v1）：终端会话的承载者是 pty 节点，本节点只把
// 0xB3 原样中转给后门；后门声明 dp_key_v1 并直连 pty_worker 的终端 WebSocket
// （字节流不经本节点）。`host.terminal.*` 操作属于 pty 节点类型，本节点**不声明**
// ——声明了会让 master 把终端入口挂到错误的节点类型上。
//
// 未实现：一键横向投递（0xB8 / host.lateral.exec）——后门未实现 0xB8 的自动
// 投递链路，本节点不声明。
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
	"host.exec",
	"plugin.load",
	"host.file.upload",
	"host.file.download",
	"host.file.delete",
	"host.file.zip",
	"host.file.rename",
	"host.dir.create",
	"host.plugin.list",
	"host.plugin.kill",
	"host.proc.kill",
	"host.inject",
	"host.clone",
	"proxy.forward.create",
	"worker.console.exec",
	// 载荷生成（implant.menu / implant.generate）**不依赖横向链路开关**：
	// Builder 由节点常驻实现，菜单在工具链/源码树不可用时返回 available=false
	// + 可读原因（与平台内置监听器一致）。master 的注入（0xB4）与克隆（0xA3）
	// 编排按 windows_shellcode 调 GeneratePayload，因此未启用横向链路的节点也
	// 必须能生成载荷，否则 host.inject / host.clone 就是「点得动但必然失败」的
	// 入口（声明与实现不一致）。
	"implant.menu",
	"implant.generate",
}

// lateralOps 是启用横向链路时追加的操作。
//
// 只声明真正实现的那几条：一键横向投递（host.lateral.exec）依赖 0xB8 的
// 自动投递，本节点未实现，不声明——声明了就是给操作员一个必然失败的入口。
// 载荷生成（implant.*）不在这里：它始终声明（见 baseOps 注释）。
var lateralOps = []string{
	"host.lateral.list",
	"host.lateral.create",
	"host.lateral.start",
	"host.lateral.close",
	"host.lateral.remove",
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
