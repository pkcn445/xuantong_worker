// Command webshell-listener 把 webshell（哥斯拉 / 冰蝎 / 一句话）接成
// 玄同 master 可管理的「监听器节点」。
//
// 它只做三件事：
//  1. 用 SDK 的 listenerworker 起一个合规节点（鉴权、GetStatus、能力声明都由 SDK 负责）；
//  2. 把 master 的 RPC 翻译成 engines 层的 webshell 操作（bridge 包）；
//  3. 暴露节点控制台与主机指令，便于直接运维与排障。
package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"xuantong/sdk/listenerworker"
	"xuantong/sdk/workersdk"

	"xuantong/webshelllistener/bridge"
	"xuantong/webshelllistener/engines"
	_ "xuantong/webshelllistener/engines/behinder" // 注册冰蝎引擎
	_ "xuantong/webshelllistener/engines/godzilla" // 注册哥斯拉引擎
	_ "xuantong/webshelllistener/engines/xt"       // 注册 xuantong_webshell 引擎
)

// version 由发布打包脚本通过 `-ldflags -X main.version=<VERSION>` 注入；
// 本地直接 go build 时为空字符串，节点会回落到 SDK 默认版本（workersdk.Version）。
var version string

func main() {
	dataDir := os.Getenv("GZL_DATA")
	if dataDir == "" {
		dataDir = "node-data"
	}

	pubAddr := publicAddr()
	ensurePublicAddr(pubAddr)

	node, err := bridge.NewNode(dataDir)
	if err != nil {
		log.Fatalf("初始化节点失败: %v", err)
	}
	defer node.Store().CloseAll()

	// 启动时先补探一轮主机信息：master 第一次拉列表就能看到主机名 / IP / PID 与
	// 真实在线状态（webshell 没有心跳，在线只能靠「刚才通没通」）。
	bootCtx, bootCancel := context.WithTimeout(context.Background(), 20*time.Second)
	node.BootProbe(bootCtx)
	bootCancel()

	err = listenerworker.RunCLI(context.Background(), node, listenerworker.Options{
		Name:     "webshell-listener",
		Protocol: "webshell/v1",
		Version:  version,
		// meta_json.public_addr 是必填项：webshell 节点没有「后门回连地址」，
		// 这里填本节点 gRPC 的可达地址（master 只展示、不解析）。
		PublicAddr: pubAddr,
		ExtraMeta: map[string]any{
			"engines":  enginesList(),
			"data_dir": dataDir,
			// 与 translate() 的分支逐项对应：结构性做不到的类型（0xA3/A8/B3/B4/B5/B6-B9）
			// 不列在这里，也不在能力清单里声明。
			"task_types": []string{
				"0x001", "0x002",
				"0xA1", "0xA2", "0xA4", "0xA5", "0xA6", "0xA7", "0xA9", "0xAA",
				"0xB0", "0xB1", "0xB2",
			},
			"file_relay": "listener", // 0xA5/0xA6 的字节流由本节点中继
			"file_nodes": node.Files().Count(),
			"sleep_time": 1,
		},
		Features: []string{
			workersdk.FeatureConsoleV1,
			workersdk.FeatureHostCommandV1,
			workersdk.FeatureBuilderV1, // 实现了 listenerworker.Builder：GetBuilderMenu + GeneratePayload
		},
		// 能力清单显式给全：SDK 缺省清单会把 host.proc.list 无条件算进来，
		// 而本节点只有真做了 0xA2 才算（ASP 主机还不声明）。见 bridge/capability.go。
		Capability: bridge.ListenerCapability(),
		Stats:      node.Stats,
	})
	if err != nil {
		log.Fatalln(err)
	}
}

// enginesList 返回已注册引擎名（写进 meta_json.extra 供 master 展示）。
func enginesList() []string { return engines.Names() }

// publicAddr 取 meta_json.public_addr：显式配置（GZL_PUBLIC_ADDR）优先，
// 否则用本机出口 IP + gRPC 端口（GZL_RPC_PORT，缺省 7970）。
func publicAddr() string {
	if v := os.Getenv("GZL_PUBLIC_ADDR"); v != "" {
		return v
	}
	port := os.Getenv("GZL_RPC_PORT")
	if port == "" {
		port = "7970"
	} else if _, err := strconv.Atoi(port); err != nil {
		port = "7970"
	}
	ip := localIP()
	if ip == "" {
		ip = "127.0.0.1"
	}
	return net.JoinHostPort(ip, port)
}

// localIP 取本机出口 IP（不发起真实流量，仅用于挑一个可达地址展示）。
func localIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return ""
	}
	defer conn.Close()
	if a, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return a.IP.String()
	}
	return ""
}

// ensurePublicAddr 把 public_addr 补进本地配置文件。
//
// SDK 的既有语义是「配置文件优先于 Options」，而 public_addr 是 GetStatus 的
// 必填项（workercheck 缺它会判不合规）。webshell 节点没有后门回连地址，操作员
// 也未必记得先 --set，所以这里在启动前把空值补齐——已经有值就不动。
func ensurePublicAddr(addr string) {
	path := configPathFromArgs(os.Args)
	b, err := os.ReadFile(path)
	if err != nil {
		return // 首次启动还没有配置：Options.PublicAddr 会写进新配置
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		log.Printf("配置文件 %s 解析失败（跳过 public_addr 补齐）：%v", path, err)
		return
	}
	if v, _ := cfg["public_addr"].(string); strings.TrimSpace(v) != "" {
		return
	}
	cfg["public_addr"] = addr
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		log.Printf("写入 public_addr 失败：%v", err)
		return
	}
	log.Printf("已在 %s 补写 public_addr=%s", path, addr)
}

// configPathFromArgs 复刻 SDK CLI 的配置路径解析（-c/--config，缺省 listener.json）。
func configPathFromArgs(args []string) string {
	for i, a := range args {
		if (a == "-c" || a == "--config" || a == "-config") && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, "--config="); ok {
			return v
		}
		if v, ok := strings.CutPrefix(a, "-c="); ok {
			return v
		}
	}
	return "listener.json"
}
